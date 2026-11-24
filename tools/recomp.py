"""Static recompiler: ARMv6/VFPv2 ELF (chomp) -> portable C for the Win64 runtime in rt/.

Every reachable guest instruction becomes C operating on a CPU context (r0-r14, VFP registers).
Condition flags live in C locals (fN fZ fC fV): the ABI never keeps them across calls, so the
C compiler drops the ones nobody reads. Guest memory is a 4 GB window at a fixed host address
(rt/cpu.h: M32(a) = *(u32 *)(GM + a)). bl becomes a direct C call, returns (bx lr, pop {..pc})
become C returns, and PLT calls go to the runtime's IMP_<name>(CPU *) handlers.

usage: python tools/recomp.py bin/chomp.elf genchomp
"""
import os, sys, struct, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import Program, NORETURN
from armdec import PC, LR, SP, COND

# ovr:  guest functions replaced by runtime C implementations, runtime name -> guest address
# wrap: like ovr, but the original is still emitted as F_<addr> for the override to call
# sym:  values for rt/syms.h (S_<name>)
BUILDS = {
    "chomp": {
        "ver": b"Pac-Man Battle Royale Chompionship",
        "ovr": {
            # libgcc (ARM EABI helpers, base-AAPCS: everything in core registers)
            "rt_aeabi_uidiv": 0x5678C, "rt_aeabi_uidivmod": 0x56978,
            "rt_aeabi_idiv": 0x56998, "rt_aeabi_idiv_nz": 0x569A0, "rt_aeabi_idivmod": 0x56BB8,
            "rt_aeabi_ul2f": 0x56D9C, "rt_aeabi_uldivmod": 0x56E28, "rt_udivmoddi4": 0x56E74,
        },
        "wrap": {
            "ovr_IO_GetHubInfo": 0x53FF0,   # returns an uninitialised local when there is no hub
        },
        "sym": {
        },
    },
}
OVERRIDES = {}
WRAPS = set()

CC = ["fZ", "!fZ", "fC", "!fC", "fN", "!fN", "fV", "!fV", "(fC && !fZ)", "(!fC || fZ)",
      "(fN == fV)", "(fN != fV)", "(!fZ && fN == fV)", "(fZ || fN != fV)", "1", "0"]
SHN = ["lsl", "lsr", "asr", "ror"]


def hx(v):
    return "0x%xu" % (v & 0xffffffff)


class Gen:
    def __init__(self, p):
        self.p = p
        self.ins = p.insns
        self.imports = p.imports
        self.strong = set(p.strong) | set(OVERRIDES)
        self.funcs = sorted(set(p.funcs) | set(OVERRIDES))
        self.unimpl = collections.Counter()
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM)

    def fname(self, a):
        if a in OVERRIDES:
            return OVERRIDES[a]
        return "F_%08x" % a

    def text(self, i):
        d = list(self.md.disasm(struct.pack("<I", i.word), i.addr))
        s = ("%s %s" % (d[0].mnemonic, d[0].op_str)) if d else ".word 0x%08x" % i.word
        return s.replace("*/", "* /")

    # ------------------------------------------------------------ control flow
    def is_return(self, i):
        k = i.kind
        if k == "bx":
            return i.op == "bx" and i.rm == LR
        if k == "dp":
            return i.rd == PC and i.op == "mov" and i.op2 == ("reg", LR, 0, 0)
        if k == "ldm":
            return i.op == "ldm" and PC in i.regs and i.rn == SP
        if k == "ldst":
            return i.op == "ldr" and i.rt == PC and i.rn == SP and not i.p and i.off == ("imm", 4)
        return False

    def ends(self, i):
        """unconditional end of straight-line flow."""
        if i.kind in ("undef", "svc"):
            return True
        if i.cond != 14:
            return False
        if i.kind == "b":
            if i.op == "b":
                return True
            return i.target in self.imports and self.imports[i.target] in NORETURN
        return i.writes_pc()

    def body(self, entry):
        seen = set()
        targets = set()
        work = [entry]
        while work:
            a = work.pop()
            while a not in seen:
                i = self.ins.get(a)
                if i is None:
                    raise RuntimeError("no insn at %x (func %x)" % (a, entry))
                seen.add(a)
                if i.kind == "b" and i.op == "b":
                    t = i.target
                    if not (t in self.imports or (t in self.strong and t != entry)):
                        targets.add(t)
                        work.append(t)
                elif a in self.p.jtables:
                    for t in self.p.jtables[a]:
                        targets.add(t)
                        work.append(t)
                if self.ends(i):
                    break
                a += 4
                if a in self.strong and a != entry:
                    break   # falls into the next function: emitted as a tail call
        return sorted(seen), targets

    # ------------------------------------------------------------ operands
    def R(self, n, a, pcoff=8):
        return hx(a + pcoff) if n == PC else "c->r[%d]" % n

    def W(self, n, val):
        if n == PC:
            raise RuntimeError("pc write")
        return "c->r[%d] = %s;" % (n, val)

    def shifted(self, op2, a):
        """(value expr, carry-out expr) of a shifter operand."""
        if op2[0] == "imm":
            v, rot = op2[1], op2[2]
            return hx(v), ("%du" % (v >> 31) if rot else "fC")
        if op2[0] == "reg":
            _, rm, st, amt = op2
            r = self.R(rm, a)
            if st == 0:
                if amt == 0:
                    return r, "fC"
                return "(%s << %d)" % (r, amt), "((%s >> %d) & 1)" % (r, 32 - amt)
            if st == 1:
                if amt == 32:
                    return "0u", "(%s >> 31)" % r
                return "(%s >> %d)" % (r, amt), "((%s >> %d) & 1)" % (r, amt - 1)
            if st == 2:
                if amt == 32:
                    return "(u32)((s32)%s >> 31)" % r, "(%s >> 31)" % r
                return "(u32)((s32)%s >> %d)" % (r, amt), "((%s >> %d) & 1)" % (r, amt - 1)
            if st == 3:
                return "ror32(%s, %d)" % (r, amt), "((%s >> %d) & 1)" % (r, amt - 1)
            return "((fC << 31) | (%s >> 1))" % r, "(%s & 1)" % r   # rrx
        _, rm, st, rs = op2
        r = self.R(rm, a, 12)
        s = self.R(rs, a, 12)
        return "sh_%s(%s, %s)" % (SHN[st], r, s), "shc_%s(%s, %s, fC)" % (SHN[st], r, s)

    def offset(self, off, a):
        if off[0] == "imm":
            return hx(off[1]) if off[1] else None
        return self.shifted(("reg",) + tuple(off[1:]), a)[0]

    # ------------------------------------------------------------ codegen
    def gen_func(self, entry):
        if entry in OVERRIDES and entry not in WRAPS:
            return None
        addrs, targets = self.body(entry)
        body_set = set(addrs)
        labels = set(targets)
        tail_fall = {}
        fall_goto = {}
        for k, a in enumerate(addrs):
            i = self.ins[a]
            if self.ends(i):
                continue
            nxt = a + 4
            if nxt not in body_set:
                if nxt in self.strong:
                    tail_fall[a] = nxt
                else:
                    raise RuntimeError("fallthrough out of body %x (func %x)" % (a, entry))
            elif k + 1 >= len(addrs) or addrs[k + 1] != nxt:
                fall_goto[a] = nxt
                labels.add(nxt)
        self.labels = labels
        self.entry = entry
        out = []
        out.append("void F_%08x(CPU *c) {" % entry)
        out.append("  u32 fN = 0, fZ = 0, fC = 0, fV = 0;")
        out.append("  ENTER(c, 0x%08xu);" % entry)
        if addrs[0] != entry:
            labels.add(entry)
            out.append("  goto L_%08x;" % entry)
        for a in addrs:
            i = self.ins[a]
            if a in labels:
                out.append("L_%08x:;" % a)
            code = self.gen_insn(a, i)
            if i.cond != 14 and i.kind not in ("nop",):
                code = "if (%s) { %s }" % (CC[i.cond], code)
            out.append("  /* %05x: %s */ %s" % (a, self.text(i), code))
            if a in fall_goto:
                out.append("  goto L_%08x;" % fall_goto[a])
            if a in tail_fall:
                out.append("  %s(c); return;   /* falls into the next function */" % self.fname(tail_fall[a]))
        out.append("}")
        return "\n".join(out)

    def call(self, t, a):
        if t in self.imports:
            n = self.imports[t]
            if n == "_setjmp":
                return "{ RtJmp *j_ = rt_setjmp_prep(c, c->r[0]); if (setjmp(j_->jb)) rt_setjmp_back(c, j_); else c->r[0] = 0; }"
            s = "IMP_%s(c);" % n
            if n in NORETURN:
                s += " return;"
            return s
        return "c->r[14] = %s; %s(c);" % (hx(a + 4), self.fname(t))

    def jump(self, t, a):
        if t in self.imports or (t in self.strong and t != self.entry):
            if t in self.imports:
                return "IMP_%s(c); return;" % self.imports[t]
            return "%s(c); return;" % self.fname(t)
        return "goto L_%08x;" % t

    def gen_insn(self, a, i):
        k = i.kind
        g = getattr(self, "g_" + k, None)
        if g is None:
            self.unimpl[k] += 1
            return "rt_unimpl(c, %s); return;" % hx(a)
        return g(a, i)

    def g_nop(self, a, i):
        return ""

    def g_undef(self, a, i):
        self.unimpl["undef"] += 1
        return "rt_unimpl(c, %s); return;" % hx(a)

    def g_svc(self, a, i):
        return "rt_svc(c, %s);" % hx(a)

    def g_b(self, a, i):
        if i.op == "bl":
            return self.call(i.target, a)
        return self.jump(i.target, a)

    def g_bx(self, a, i):
        if i.op == "bx":
            if i.rm == LR:
                return "return;"
            return "rt_call_ind(c, %s); return;" % self.R(i.rm, a)
        return "{ u32 t_ = %s; c->r[14] = %s; rt_call_ind(c, t_); }" % (self.R(i.rm, a), hx(a + 4))

    def switch(self, a, idx):
        tg = self.p.jtables[a]
        cases = " ".join("case %d: goto L_%08x;" % (n, t) for n, t in enumerate(tg))
        return "switch (c->r[%d]) { %s default: rt_unimpl(c, %s); return; }" % (idx, cases, hx(a))

    def g_dp(self, a, i):
        op, rd, rn, s = i.op, i.rd, i.rn, i.s
        if rd == PC and op not in ("tst", "teq", "cmp", "cmn"):
            if self.is_return(i):
                return "return;"
            if a in self.p.jtables:
                return self.switch(a, i.op2[1])
        v, sc = self.shifted(i.op2, a)
        rnv = self.R(rn, a)
        logic = op in ("and", "eor", "orr", "bic", "mov", "mvn", "tst", "teq")
        if logic:
            e = {"and": "%s & %s" % (rnv, v), "eor": "%s ^ %s" % (rnv, v), "orr": "%s | %s" % (rnv, v),
                 "bic": "%s & ~%s" % (rnv, v), "mov": v, "mvn": "~%s" % v,
                 "tst": "%s & %s" % (rnv, v), "teq": "%s ^ %s" % (rnv, v)}[op]
            if not s:
                res = "(u32)(%s)" % e
                return self.dst(rd, res, a)
            parts = ["u32 sc_ = %s; u32 r_ = %s;" % (sc, e), "fN = r_ >> 31; fZ = r_ == 0; fC = sc_;"]
            if op not in ("tst", "teq"):
                parts.append(self.dst(rd, "r_", a))
            return "{ " + " ".join(parts) + " }"
        # arithmetic
        A, B = (v, rnv) if op in ("rsb", "rsc") else (rnv, v)
        base = {"add": "add", "adc": "adc", "cmn": "add", "sub": "sub", "rsb": "sub", "cmp": "sub",
                "sbc": "sbc", "rsc": "sbc"}[op]
        if not s:
            e = {"add": "%s + %s", "adc": "%s + %s + fC", "sub": "%s - %s", "sbc": "%s - %s - !fC"}[base] % (A, B)
            return self.dst(rd, "(u32)(%s)" % e, a)
        parts = ["u32 a_ = %s, b_ = %s;" % (A, B)]
        if base == "add":
            parts.append("u32 r_ = a_ + b_; fC = r_ < a_; fV = ((a_ ^ r_) & (b_ ^ r_)) >> 31;")
        elif base == "adc":
            parts.append("u32 r_ = a_ + b_ + fC; fC = fC ? r_ <= a_ : r_ < a_; fV = ((a_ ^ r_) & (b_ ^ r_)) >> 31;")
        elif base == "sub":
            parts.append("u32 r_ = a_ - b_; fC = a_ >= b_; fV = ((a_ ^ b_) & (a_ ^ r_)) >> 31;")
        else:
            parts.append("u32 r_ = a_ - b_ - !fC; fC = fC ? a_ >= b_ : a_ > b_; fV = ((a_ ^ b_) & (a_ ^ r_)) >> 31;")
        parts.append("fN = r_ >> 31; fZ = r_ == 0;")
        if op not in ("cmp", "cmn"):
            parts.append(self.dst(rd, "r_", a))
        return "{ " + " ".join(parts) + " }"

    def dst(self, rd, val, a):
        if rd == PC:
            return "rt_call_ind(c, %s); return;" % val
        return "c->r[%d] = %s;" % (rd, val)

    def g_mul(self, a, i):
        rm, rs = self.R(i.rm, a), self.R(i.rs, a)
        if i.op in ("mul", "mla"):
            e = "%s * %s" % (rm, rs)
            if i.op == "mla":
                e += " + %s" % self.R(i.rn, a)
            if not i.s:
                return "c->r[%d] = (u32)(%s);" % (i.rd, e)
            return "{ u32 r_ = (u32)(%s); fN = r_ >> 31; fZ = r_ == 0; c->r[%d] = r_; }" % (e, i.rd)
        if i.op[0] == "u":
            e = "(u64)%s * (u64)%s" % (rm, rs)
        else:
            e = "(u64)((s64)(s32)%s * (s64)(s32)%s)" % (rm, rs)
        if i.op.endswith("lal"):
            e += " + (((u64)c->r[%d] << 32) | c->r[%d])" % (i.rdhi, i.rdlo)
        s = "u64 p_ = %s; c->r[%d] = (u32)p_; c->r[%d] = (u32)(p_ >> 32);" % (e, i.rdlo, i.rdhi)
        if i.s:
            s += " fN = (u32)(p_ >> 63); fZ = p_ == 0;"
        return "{ " + s + " }"

    def g_smulxy(self, a, i):
        h = lambda r, t: "(s32)(s16)(%s >> 16)" % self.R(r, a) if t else "(s32)(s16)%s" % self.R(r, a)
        e = "%s * %s" % (h(i.rn, i.x), h(i.rm, i.y))
        if i.ra is not None:
            e += " + (s32)%s" % self.R(i.ra, a)
        return "c->r[%d] = (u32)(%s);" % (i.rd, e)

    def g_clz(self, a, i):
        return "c->r[%d] = clz32(%s);" % (i.rd, self.R(i.rm, a))

    def g_ext(self, a, i):
        v = self.R(i.rm, a)
        if i.rot:
            v = "ror32(%s, %d)" % (v, i.rot)
        t = {"b": "u8", "h": "u16"}[i.op[-1]]
        if i.op[0] == "s":
            e = "(u32)(s32)(s%s)%s" % (t[1:], v)
        else:
            e = "(u32)(%s)%s" % (t, v)
        if i.rn is not None:
            e = "%s + %s" % (self.R(i.rn, a), e)
        return "c->r[%d] = (u32)(%s);" % (i.rd, e)

    def g_rev(self, a, i):
        v = self.R(i.rm, a)
        if i.op == "rev":
            e = "bswap32(%s)" % v
        elif i.op == "rev16":
            e = "(((%s >> 8) & 0x00ff00ffu) | ((%s << 8) & 0xff00ff00u))" % (v, v)
        else:
            e = "(u32)(s32)(s16)(((%s >> 8) & 0xff) | ((%s & 0xff) << 8))" % (v, v)
        return "c->r[%d] = %s;" % (i.rd, e)

    def g_sat(self, a, i):
        v = self.R(i.rn, a)
        if i.amount:
            v = ("(u32)((s32)%s >> %d)" if i.shtype == 2 else "(%s << %d)") % (v, i.amount % 32 if i.amount < 32 else 31)
        if i.op == "usat":
            hi = (1 << i.sat) - 1
            return "{ s32 v_ = (s32)%s; c->r[%d] = v_ < 0 ? 0 : v_ > %d ? %du : (u32)v_; }" % (v, i.rd, hi, hi)
        hi = (1 << (i.sat - 1)) - 1
        return "{ s32 v_ = (s32)%s; c->r[%d] = (u32)(v_ < %d ? %d : v_ > %d ? %d : v_); }" % (v, i.rd, -hi - 1, -hi - 1, hi, hi)

    # ---- loads / stores
    def g_ldst(self, a, i):
        op, rt, rn = i.op, i.rt, i.rn
        load = op.startswith("ldr")
        if load and rt == PC:
            if self.is_return(i):
                return "c->r[13] += 4; return;"
            if a in self.p.jtables:
                return self.switch(a, i.off[1])
        # pc-relative literal
        if rn == PC and i.off[0] == "imm" and load and rt != PC:
            la = a + 8 + (i.off[1] if i.u else -i.off[1])
            if op == "ldr":
                return "c->r[%d] = %s;   /* =%s */" % (rt, hx(self.p.u32(la)), hx(la))
            if op == "ldrd":
                return "c->r[%d] = %s; c->r[%d] = %s;" % (rt, hx(self.p.u32(la)), rt + 1, hx(self.p.u32(la + 4)))
        off = self.offset(i.off, a)
        base = self.R(rn, a)
        sign = "+" if i.u else "-"
        if off is None:
            ea, nb = "b_", "b_"
        else:
            ea = "b_ %s %s" % (sign, off) if i.p else "b_"
            nb = "b_ %s %s" % (sign, off)
        parts = ["u32 b_ = %s; u32 ea_ = %s;" % (base, ea)]
        wb = "c->r[%d] = %s;" % (rn, "ea_" if i.p else nb) if i.w else ""
        if load:
            ld = {"ldr": "M32(ea_)", "ldrb": "M8(ea_)", "ldrh": "M16(ea_)", "ldrsb": "(u32)(s32)MS8(ea_)",
                  "ldrsh": "(u32)(s32)MS16(ea_)"}
            if op == "ldrd":
                parts.append("u32 v_ = M32(ea_), v2_ = M32(ea_ + 4); %s c->r[%d] = v_; c->r[%d] = v2_;" % (wb, rt, rt + 1))
            elif rt == PC:
                parts.append("u32 v_ = M32(ea_); %s rt_call_ind(c, v_); return;" % wb)
            else:
                parts.append("u32 v_ = %s; %s c->r[%d] = v_;" % (ld[op], wb, rt))
        else:
            v = self.R(rt, a, 12)
            if op == "strd":
                parts.append("M32(ea_) = %s; M32(ea_ + 4) = %s; %s" % (v, self.R(rt + 1, a), wb))
            else:
                st = {"str": "M32(ea_) = %s;", "strb": "M8(ea_) = (u8)%s;", "strh": "M16(ea_) = (u16)%s;"}[op]
                parts.append((st % v) + " " + wb)
        return "{ " + " ".join(parts) + " }"

    def g_ldm(self, a, i):
        n = len(i.regs)
        base = self.R(i.rn, a)
        start = {(0, 1): 0, (1, 1): 4, (0, 0): -4 * n + 4, (1, 0): -4 * n}[(i.p, i.u)]
        parts = ["u32 b_ = %s;" % base]
        nb = "b_ %s %d" % ("+" if i.u else "-", 4 * n)
        ret = None
        for k, r in enumerate(i.regs):
            off = start + 4 * k
            ad = "b_ + %d" % off if off > 0 else ("b_ - %d" % -off if off < 0 else "b_")
            if i.op == "ldm":
                if r == PC:
                    ret = ad
                else:
                    parts.append("c->r[%d] = M32(%s);" % (r, ad))
            else:
                v = "b_" if r == i.rn else self.R(r, a, 12)
                parts.append("M32(%s) = %s;" % (ad, v))
        if i.w and not (i.op == "ldm" and i.rn in i.regs):
            parts.append("c->r[%d] = %s;" % (i.rn, nb))
        if ret is not None:
            if i.rn == SP:
                parts.append("return;")
            else:
                parts.insert(1, "u32 t_ = M32(%s);" % ret)
                parts.append("rt_call_ind(c, t_); return;")
        return "{ " + " ".join(parts) + " }"

    # ---- VFP
    def fr(self, dbl, n):
        return ("c->v.d[%d]" if dbl else "c->v.s[%d]") % n

    def g_vdp(self, a, i):
        op, dbl = i.op, i.dbl
        d = self.fr(dbl, i.d)
        m = self.fr(dbl, i.m)
        n = self.fr(dbl, i.n) if i.n is not None else None
        raw = "c->v.ud[%d]" if dbl else "c->v.u[%d]"
        sbit = "0x8000000000000000ull" if dbl else "0x80000000u"
        if op == "vmov":
            return "%s = %s;" % (raw % i.d, raw % i.m)
        if op == "vabs":
            return "%s = %s & ~%s;" % (raw % i.d, raw % i.m, sbit)
        if op == "vneg":
            return "%s = %s ^ %s;" % (raw % i.d, raw % i.m, sbit)
        if op == "vsqrt":
            return "%s = %s(%s);" % (d, "sqrt" if dbl else "sqrtf", m)
        e = {"vadd": "%s + %s" % (n, m), "vsub": "%s - %s" % (n, m), "vmul": "%s * %s" % (n, m),
             "vdiv": "%s / %s" % (n, m), "vnmul": "-(%s * %s)" % (n, m),
             "vmla": "%s + %s * %s" % (d, n, m), "vmls": "%s - %s * %s" % (d, n, m),
             "vnmla": "-%s - %s * %s" % (d, n, m), "vnmls": "-%s + %s * %s" % (d, n, m)}[op]
        if op in ("vmla", "vmls", "vnmla", "vnmls"):
            # VFP multiply-accumulate rounds the product first
            t = "double" if dbl else "float"
            e = {"vmla": "%s + p_", "vmls": "%s - p_", "vnmla": "-%s - p_", "vnmls": "-%s + p_"}[op] % d
            return "{ %s p_ = %s * %s; %s = %s; }" % (t, n, m, d, e)
        return "%s = %s;" % (d, e)

    def g_vcmp(self, a, i):
        d = self.fr(i.dbl, i.d)
        m = self.fr(i.dbl, i.m) if i.m is not None else "0.0"
        return "c->fpf = vcmp_f(%s, %s);" % (d, m)

    def g_vmrs(self, a, i):
        if i.reg != 1:
            return "c->r[%d] = 0;" % i.rt if i.rt != PC else ""
        if i.rt == PC:
            return "fN = c->fpf >> 3; fZ = (c->fpf >> 2) & 1; fC = (c->fpf >> 1) & 1; fV = c->fpf & 1;"
        return "c->r[%d] = (c->fpscr & 0x0fffffffu) | (c->fpf << 28);" % i.rt

    def g_vmsr(self, a, i):
        if i.reg != 1:
            return ""
        return "c->fpscr = %s; c->fpf = c->fpscr >> 28;" % self.R(i.rt, a)

    def g_vcvt(self, a, i):
        if i.op == "f2d":
            return "c->v.d[%d] = (double)c->v.s[%d];" % (i.d, i.m)
        if i.op == "d2f":
            return "c->v.s[%d] = (float)c->v.d[%d];" % (i.d, i.m)
        if i.op == "i2f":
            src = "(%s)c->v.u[%d]" % ("s32" if i.signed else "u32", i.m)
            return "%s = (%s)%s;" % (self.fr(i.dbl, i.d), "double" if i.dbl else "float", src)
        fn = ("f2s32" if i.signed else "f2u32") + ("" if i.rz else "r")
        return "c->v.u[%d] = (u32)%s(%s);" % (i.d, fn, self.fr(i.dbl, i.m))

    def g_vldst(self, a, i):
        raw = ("c->v.ud[%d]" if i.dbl else "c->v.u[%d]") % i.d
        M = "M64" if i.dbl else "M32"
        if i.rn == PC:
            la = a + 8 + i.off
            if i.op == "vldr":
                if i.dbl:
                    v = self.p.u32(la) | (self.p.u32(la + 4) << 32)
                    return "%s = 0x%016xull;   /* =%s */" % (raw, v, hx(la))
                return "%s = %s;   /* =%s */" % (raw, hx(self.p.u32(la)), hx(la))
        ea = self.R(i.rn, a)
        if i.off:
            ea = "%s %s %s" % (ea, "+" if i.off > 0 else "-", hx(abs(i.off)))
        if i.op == "vldr":
            return "%s = %s(%s);" % (raw, M, ea)
        return "%s(%s) = %s;" % (M, ea, raw)

    def g_vldm(self, a, i):
        sz = 8 if i.dbl else 4
        tot = sz * i.n
        parts = ["u32 b_ = %s;" % self.R(i.rn, a)]
        start = "b_" if i.u else "b_ - %d" % tot
        parts.append("u32 ea_ = %s;" % start)
        for k in range(i.n):
            raw = ("c->v.ud[%d]" if i.dbl else "c->v.u[%d]") % (i.d + k)
            M = "M64" if i.dbl else "M32"
            if i.op == "vldm":
                parts.append("%s = %s(ea_ + %d);" % (raw, M, k * sz))
            else:
                parts.append("%s(ea_ + %d) = %s;" % (M, k * sz, raw))
        if i.w:
            parts.append("c->r[%d] = b_ %s %d;" % (i.rn, "+" if i.u else "-", tot))
        return "{ " + " ".join(parts) + " }"

    def g_vmovrs(self, a, i):
        if i.to_core:
            return "c->r[%d] = c->v.u[%d];" % (i.rt, i.s)
        return "c->v.u[%d] = %s;" % (i.s, self.R(i.rt, a))

    def g_vmovrrd(self, a, i):
        if i.to_core:
            return "c->r[%d] = c->v.u[%d]; c->r[%d] = c->v.u[%d];" % (i.rt, 2 * i.d, i.rt2, 2 * i.d + 1)
        return "c->v.u[%d] = %s; c->v.u[%d] = %s;" % (2 * i.d, self.R(i.rt, a), 2 * i.d + 1, self.R(i.rt2, a))

    def g_vmovrrs(self, a, i):
        if i.to_core:
            return "c->r[%d] = c->v.u[%d]; c->r[%d] = c->v.u[%d];" % (i.rt, i.s, i.rt2, i.s + 1)
        return "c->v.u[%d] = %s; c->v.u[%d] = %s;" % (i.s, self.R(i.rt, a), i.s + 1, self.R(i.rt2, a))

    def g_vmovrdh(self, a, i):
        if i.to_core:
            return "c->r[%d] = c->v.u[%d];" % (i.rt, 2 * i.d + i.h)
        return "c->v.u[%d] = %s;" % (2 * i.d + i.h, self.R(i.rt, a))


def emit_bytes(name, data):
    out = ["static const unsigned char %s[%d] = {" % (name, max(1, len(data)))]
    for k in range(0, len(data), 32):
        out.append(",".join(str(b) for b in data[k:k + 32]) + ",")
    out.append("};")
    return "\n".join(out)


def main():
    elf, outdir = sys.argv[1], sys.argv[2]
    p0 = Program(elf)
    blob = open(elf, "rb").read()
    build = None
    for k, b in BUILDS.items():
        if b["ver"] in blob:
            build = b
            break
    if build is None:
        raise SystemExit("unknown build")
    for n, a in list(build["ovr"].items()) + list(build["wrap"].items()):
        OVERRIDES[a] = n
    WRAPS.update(build["wrap"].values())
    p = p0.analyze(extra_entries=list(OVERRIDES))
    g = Gen(p)
    os.makedirs(outdir, exist_ok=True)
    for f in os.listdir(outdir):
        if f.endswith((".c", ".h")):
            os.remove(os.path.join(outdir, f))

    # declarations
    decl = ["#pragma once", '#include "../rt/cpu.h"']
    for f in g.funcs:
        if f in OVERRIDES and f not in WRAPS:
            decl.append("void %s(CPU *c);" % OVERRIDES[f])
        else:
            decl.append("void F_%08x(CPU *c);" % f)
            if f in WRAPS:
                decl.append("void %s(CPU *c);" % OVERRIDES[f])
    for n in sorted(set(p.imports.values())):
        decl.append("void IMP_%s(CPU *c);" % n)
    open(os.path.join(outdir, "decls.h"), "w").write("\n".join(decl) + "\n")

    # function bodies, split into files
    chunk, size, nfile = [], 0, 0
    nfun = 0

    def flush():
        nonlocal chunk, size, nfile
        if chunk:
            with open(os.path.join(outdir, "f%03d.c" % nfile), "w") as fo:
                fo.write('#include "decls.h"\n\n' + "\n\n".join(chunk) + "\n")
            nfile += 1
        chunk, size = [], 0

    for f in g.funcs:
        try:
            src = g.gen_func(f)
        except RuntimeError as e:
            print("func %x: %s" % (f, e), file=sys.stderr)
            src = "void F_%08x(CPU *c) { rt_unimpl(c, 0x%08xu); }" % (f, f)
        if src is None:
            continue
        nfun += 1
        if f in p.names:
            src = "/* %s */\n" % p.names[f] + src
        chunk.append(src)
        size += src.count("\n")
        if size > 6000:
            flush()
    flush()

    # dispatch table: functions + PLT stubs
    ents = []
    for f in g.funcs:
        ents.append((f, g.fname(f) if (f in OVERRIDES and f not in WRAPS) else ("F_%08x" % f if f not in WRAPS else OVERRIDES[f])))
    for st, n in p.imports.items():
        ents.append((st, "IMP_%s" % n))
    ents.sort()
    d = ['#include "decls.h"', "const DispEnt guest_dispatch[] = {"]
    d += ["  {0x%08xu, %s}," % (a, fn) for a, fn in ents]
    d += ["};", "const int guest_dispatch_n = %d;" % len(ents), "const u32 guest_entry = 0x%08xu;" % p.entry]
    stub_of = {v: k for k, v in p.imports.items()}
    d.append("const GotEnt guest_got[] = {")
    for got, n in sorted(p.got_to_name.items()):
        d.append('  {0x%08xu, 0x%08xu, "%s"},' % (got, stub_of.get(n, 0), n))
    d.append("};")
    d.append("const int guest_got_n = %d;" % len(p.got_to_name))
    open(os.path.join(outdir, "dispatch.c"), "w").write("\n".join(d) + "\n")

    # image
    im = ['#include "decls.h"']
    for k, (va, fs, ms, data, fl) in enumerate(p.segs):
        im.append(emit_bytes("seg%d" % k, data[:fs]))
    im.append("const ImgSeg guest_segs[] = {")
    for k, (va, fs, ms, data, fl) in enumerate(p.segs):
        im.append("  {0x%08xu, 0x%xu, 0x%xu, seg%d}," % (va, fs, ms, k))
    im.append("};")
    im.append("const int guest_nsegs = %d;" % len(p.segs))
    open(os.path.join(outdir, "image.c"), "w").write("\n".join(im) + "\n")

    # syms.h
    sy = ["#pragma once"] + ["#define S_%s 0x%xu" % (k, v) for k, v in build["sym"].items()]
    open(os.path.join(outdir, "syms.h"), "w").write("\n".join(sy) + "\n")
    print("functions %d, files %d, imports %d, unimplemented %s" % (nfun, nfile, len(set(p.imports.values())), dict(g.unimpl)))


if __name__ == "__main__":
    main()

