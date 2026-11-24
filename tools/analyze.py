"""Static analysis of the chomp ARM ELF for recompilation: recursive-descent disassembly.

Program(path).analyze() gives:
  insns    : addr -> armdec.Insn (every reachable instruction)
  funcs    : function entry addresses
  strong   : entries that are certainly functions (symbols, bl targets, exidx, pointers in data)
  jtables  : addr of a computed jump -> list of target addrs
  imports  : plt stub addr -> symbol name
  lits     : addresses of literal-pool words read by pc-relative loads
  names    : addr -> exported symbol name
"""
import struct, sys, collections
from elftools.elf.elffile import ELFFile
from armdec import decode, PC, LR, SP, COND, mnemonic

NORETURN = {"exit", "_exit", "abort", "longjmp", "siglongjmp", "__assert_fail", "pthread_exit", "__stack_chk_fail"}


class Program:
    def __init__(self, path):
        self.path = path
        self.f = open(path, "rb")
        self.elf = ELFFile(self.f)
        self.segs = []
        for s in self.elf.iter_segments():
            if s["p_type"] == "PT_LOAD":
                self.segs.append((s["p_vaddr"], s["p_filesz"], s["p_memsz"], s.data(), s["p_flags"]))
        self.secs = {}
        for s in self.elf.iter_sections():
            if s["sh_addr"]:
                self.secs[s.name] = (s["sh_addr"], s["sh_size"])
        self.text_lo, sz = self.secs[".text"]
        self.text_hi = self.text_lo + sz
        self.code_ranges = [self.secs[n] for n in (".init", ".text", ".fini") if n in self.secs]
        self.entry = self.elf.header["e_entry"]
        self.names = {}
        self.objects = {}
        dynsym = self.elf.get_section_by_name(".dynsym")
        for s in dynsym.iter_symbols():
            if s["st_shndx"] == "SHN_UNDEF" or not s.name:
                continue
            t = s["st_info"]["type"]
            if t == "STT_FUNC":
                self.names[s["st_value"] & ~1] = s.name
            elif t == "STT_OBJECT":
                self.objects[s["st_value"]] = (s.name, s["st_size"])
        self.imports = self._plt_imports()

    # ---- memory access on the file image
    def read(self, addr, n):
        for va, fs, ms, data, fl in self.segs:
            if va <= addr and addr + n <= va + ms:
                off = addr - va
                b = data[off:off + n]
                return b + b"\0" * (n - len(b))
        return None

    def u32(self, addr):
        b = self.read(addr, 4)
        return None if b is None else struct.unpack("<I", b)[0]

    def is_code(self, a):
        return any(lo <= a < lo + sz for lo, sz in self.code_ranges)

    def _plt_imports(self):
        """PLT stub address -> imported symbol name (stub: add ip,pc,#a ; add ip,ip,#b ; ldr pc,[ip,#c]!)."""
        dynsym = self.elf.get_section_by_name(".dynsym")
        got_to_name = {}
        for r in self.elf.get_section_by_name(".rel.plt").iter_relocations():
            got_to_name[r["r_offset"]] = dynsym.get_symbol(r["r_info_sym"]).name
        self.got_to_name = got_to_name
        imp = {}
        lo, sz = self.secs[".plt"]
        a = lo + 20
        while a + 12 <= lo + sz:
            i0, i1, i2 = (decode(self.u32(a + 4 * k), a + 4 * k) for k in range(3))
            if not (i0.kind == "dp" and i0.op == "add" and i0.rn == PC and i1.kind == "dp" and i2.kind == "ldst"):
                raise RuntimeError("unexpected PLT stub at %x" % a)
            got = a + 8 + i0.op2[1] + i1.op2[1] + i2.off[1]
            imp[a] = got_to_name[got]
            a += 12
        self.data_imports = {}
        for r in self.elf.get_section_by_name(".rel.dyn").iter_relocations():
            sym = dynsym.get_symbol(r["r_info_sym"])
            self.data_imports[r["r_offset"]] = (sym.name, r["r_info_type"], sym["st_size"])
        return imp

    def exidx_funcs(self):
        out = set()
        if ".ARM.exidx" not in self.secs:
            return out
        lo, sz = self.secs[".ARM.exidx"]
        for a in range(lo, lo + sz, 8):
            v = self.u32(a)
            off = v & 0x7fffffff
            if off & 0x40000000:
                off -= 0x80000000
            out.add((a + off) & 0xffffffff)
        return out

    def decode(self, a):
        v = self.u32(a)
        return None if v is None else decode(v, a)

    # ---- recursive descent
    def analyze(self, extra_entries=()):
        self.insns = {}
        self.funcs = set()
        self.strong = set()
        self.jtables = {}
        self.lits = set()
        self.bad = []
        self.blt = set()
        self.unbounded = []
        work = []

        def add_func(a, strong=True):
            if not self.is_code(a) or a in self.imports or a & 3:
                return
            if strong:
                self.strong.add(a)
            if a not in self.funcs:
                self.funcs.add(a)
                work.append(a)

        add_func(self.entry)
        for n in (".init", ".fini"):
            if n in self.secs:
                add_func(self.secs[n][0])
        for n in (".init_array", ".fini_array"):
            if n in self.secs:
                lo, sz = self.secs[n]
                for a in range(lo, lo + sz, 4):
                    add_func(self.u32(a))
        for a in self.names:
            add_func(a)
        for a in self.exidx_funcs():
            add_func(a)
        for a in extra_entries:
            add_func(a)
        # aligned code pointers in data sections
        self.data_ptrs = set()
        for n in (".rodata", ".data", ".init_array", ".fini_array"):
            if n not in self.secs:
                continue
            lo, sz = self.secs[n]
            for a in range(lo, lo + sz - 3, 4):
                v = self.u32(a)
                if v and self.text_lo <= v < self.text_hi and not v & 3:
                    self.data_ptrs.add((a, v))
                    add_func(v)

        while work:
            fa = work.pop()
            stack = [fa]
            while stack:
                a = stack.pop()
                while True:
                    if a in self.insns:
                        break
                    if not self.is_code(a) or a in self.lits:
                        self.bad.append((a, "out of code / literal", fa))
                        break
                    i = self.decode(a)
                    self.insns[a] = i
                    k = i.kind
                    nxt = a + 4
                    if k in ("undef", "svc"):
                        self.bad.append((a, k, fa))
                        break
                    # pc-relative literal loads
                    if k == "ldst" and i.rn == PC and i.off[0] == "imm" and i.rt != PC:
                        la = a + 8 + (i.off[1] if i.u else -i.off[1])
                        self.lits.add(la)
                        if i.op == "ldrd":
                            self.lits.add(la + 4)
                        v = self.u32(la)
                        if i.op == "ldr" and v is not None and self.text_lo <= v < self.text_hi and not v & 3:
                            add_func(v, strong=False)
                    if k == "vldst" and i.rn == PC:
                        la = a + 8 + i.off
                        self.lits.add(la)
                        if i.dbl:
                            self.lits.add(la + 4)
                    if k == "b":
                        t = i.target
                        if i.op == "bl":
                            if t in self.imports:
                                if self.imports[t] in NORETURN and i.cond == 14:
                                    break
                            else:
                                self.blt.add(t)
                                add_func(t)
                            a = nxt
                            continue
                        if t in self.imports:
                            if i.cond == 14:
                                break
                            a = nxt
                            continue
                        stack.append(t)
                        if i.cond == 14:
                            break
                        a = nxt
                        continue
                    if i.writes_pc():
                        tg = self._jtable(i)
                        if tg is not None:
                            self.jtables[a] = tg
                            stack.extend(tg)
                            # the instruction after the table dispatch is the default case
                            if i.cond != 14:
                                stack.append(nxt)
                            break
                        if i.cond == 14:
                            break
                        a = nxt
                        continue
                    a = nxt
        return self

    def _jtable(self, i):
        """addls pc, pc, rX, lsl #2  (table of branches)  /  ldrls pc, [pc, rX, lsl #2]  (table of addresses)."""
        a = i.addr
        bound = None
        idx = None
        if i.kind == "dp" and i.op == "add" and i.rn == PC and i.op2[0] == "reg" and i.op2[2] == 0 and i.op2[3] == 2:
            idx = i.op2[1]
            form = "b"
        elif i.kind == "ldst" and i.op == "ldr" and i.rn == PC and i.off[0] == "reg" and i.off[2] == 0 and i.off[3] == 2 and i.p and i.u:
            idx = i.off[1]
            form = "w"
        else:
            return None
        # find the bounding cmp idx, #N a few instructions back
        for back in range(1, 6):
            j = self.decode(a - 4 * back)
            if j and j.kind == "dp" and j.op == "cmp" and j.rn == idx and j.op2[0] == "imm":
                bound = j.op2[1]
                break
        if bound is None or i.cond not in (9, 3):   # ls / lo(cc)
            self.unbounded.append(a)
            return None
        n = bound + 1 if i.cond == 9 else bound
        if form == "b":
            for k in range(n):
                self.lits.discard(a + 8 + 4 * k)
            return [a + 8 + 4 * k for k in range(n)]
        out = []
        for k in range(n):
            self.lits.add(a + 8 + 4 * k)
            out.append(self.u32(a + 8 + 4 * k))
        return out


def crosscheck(p):
    """compare decoded mnemonics against capstone for every reached instruction."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    bad = collections.Counter()
    ex = {}
    alias = {"push": ("stm",), "pop": ("ldm", "ldr"), "vpush": ("vstm",), "vpop": ("vldm",),
             "lsl": ("mov",), "lsr": ("mov",), "asr": ("mov",), "ror": ("mov",), "rrx": ("mov",),
             "ldmib": ("ldm",), "ldmda": ("ldm",), "ldmdb": ("ldm",), "stmdb": ("stm",), "stmib": ("stm",), "stmda": ("stm",),
             "nop": ("nop", "dp"), "pld": ("nop",), "vmrs": ("vmrs",), "vmsr": ("vmsr",), "adr": ("add", "sub"),
             "str": ("str",), "ldr": ("ldr",), "vldmia": ("vldm",), "vstmia": ("vstm",), "vldmdb": ("vldm",), "vstmdb": ("vstm",),
             "vcvtr": ("vcvt",), "vnmls": ("vnmls",), "vnmla": ("vnmla",)}
    for a, i in sorted(p.insns.items()):
        cs = list(md.disasm(struct.pack("<I", i.word), a))
        csm = cs[0].mnemonic if cs else "?"
        base = csm.split(".")[0]
        c = COND[i.cond]
        if c and base.endswith(c) and base not in ("teq", "vcmpe"):
            base = base[:-2]
        if base.endswith("s") and base[:-1] in ("mov", "add", "sub", "and", "orr", "eor", "rsb", "bic", "mvn", "mul", "mla",
                                                  "adc", "sbc", "rsc", "lsl", "lsr", "asr", "ror", "rrx", "umull", "smull", "umlal", "smlal"):
            base = base[:-1]
        mine = mnemonic(i)
        if base == mine or mine in alias.get(base, ()):
            continue
        if base[:-1] in ("smulb", "smult", "smlab", "smlat") or base[:5] in ("smulb", "smult", "smlab", "smlat"):
            if i.kind == "smulxy":
                continue
        bad[(base, mine)] += 1
        ex.setdefault((base, mine), "%08x %08x %s %s" % (a, i.word, csm, cs[0].op_str if cs else ""))
    return bad, ex


if __name__ == "__main__":
    p = Program(sys.argv[1]).analyze()
    print("entry %x imports %d data imports %s" % (p.entry, len(p.imports), p.data_imports))
    print("funcs", len(p.funcs), "strong", len(p.strong), "insns", len(p.insns), "of", (p.text_hi - p.text_lo) // 4)
    print("jump tables", len(p.jtables), "lits", len(p.lits), "unbounded", [hex(x) for x in p.unbounded])
    print("bad", len(p.bad), [(hex(a), k, hex(f)) for a, k, f in p.bad[:40]])
    kinds = collections.Counter(i.kind for i in p.insns.values())
    print(kinds)
    ops = collections.Counter((i.kind, i.f.get("op")) for i in p.insns.values())
    print(sorted(ops.items(), key=lambda x: -x[1]))
    # indirect transfers that are not returns or tables
    ind = []
    for a, i in sorted(p.insns.items()):
        if a in p.jtables:
            continue
        if i.kind == "bx" and not (i.op == "bx" and i.rm == LR):
            ind.append("%x %r" % (a, i))
        elif i.writes_pc() and i.kind == "dp" and not (i.op == "mov" and i.op2 == ("reg", LR, 0, 0)):
            ind.append("%x %r" % (a, i))
        elif i.kind == "ldst" and i.writes_pc() and i.rn != SP:
            ind.append("%x %r" % (a, i))
        elif i.kind == "ldm" and i.writes_pc() and i.rn != SP:
            ind.append("%x %r" % (a, i))
    print("odd indirect transfers", len(ind))
    for s in ind[:40]:
        print("  ", s)
    # coverage gaps
    cov = bytearray((p.text_hi - p.text_lo) // 4)
    for a in p.insns:
        if p.text_lo <= a < p.text_hi:
            cov[(a - p.text_lo) // 4] = 1
    for a in p.lits:
        if p.text_lo <= a < p.text_hi:
            cov[(a - p.text_lo) // 4] = 2
    gaps, s = [], None
    for k, c in enumerate(list(cov) + [1]):
        if not c and s is None:
            s = k
        if c and s is not None:
            gaps.append((p.text_lo + 4 * s, 4 * (k - s))); s = None
    print("gaps", len(gaps), "bytes", sum(n for _, n in gaps))
    print([(hex(a), n) for a, n in gaps if n >= 16][:50])
    bad, ex = crosscheck(p)
    print("capstone mismatches", sum(bad.values()))
    for k, n in bad.most_common(40):
        print("  ", n, k, ex[k])
