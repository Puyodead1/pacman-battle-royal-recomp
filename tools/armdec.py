"""A32 (ARMv6 + VFPv2) instruction decoder for the chomp recompiler.

decode(word, addr) -> Insn. Only the user-mode instructions gcc emits for ARMv6/VFPv2 are
decoded in full; anything else comes back as kind 'undef' (the recompiler turns it into a
runtime trap, so data words reached by mistake do not break code generation).
"""

COND = ["eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "", "nv"]
DP_OPS = ["and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq", "cmp", "cmn", "orr", "mov", "bic", "mvn"]
SHIFTS = ["lsl", "lsr", "asr", "ror"]
PC, LR, SP = 15, 14, 13


def ror32(v, n):
    n &= 31
    return ((v >> n) | (v << (32 - n))) & 0xffffffff if n else v


class Insn:
    """Decoded instruction. Fields by kind:
    dp:      op, s, rd, rn, op2   (op2 = ('imm', value, rot) | ('reg', rm, shtype, amount) | ('rsr', rm, shtype, rs))
    mul:     op (mul mla umull umlal smull smlal), s, rd, rn, rm, rs, rdlo, rdhi
    ldst:    op (ldr str ldrb strb ldrh strh ldrsb ldrsh ldrd strd), rt, rn, off, p, u, w
             off = ('imm', n) | ('reg', rm, shtype, amount)
    ldm:     op (ldm stm), rn, regs (list), p, u, w
    b:       op (b bl), target
    bx:      op (bx blx), rm
    clz:     rd, rm
    ext:     op (sxtb sxth uxtb uxth sxtab sxtah uxtab uxtah), rd, rn, rm, rot
    rev:     op (rev rev16 revsh), rd, rm
    sat:     op (usat ssat), rd, sat, rn, shtype, amount
    smulxy:  op, rd, rn, rm, ra, x, y
    vdp:     op (vmla vmls vnmla vnmls vmul vnmul vadd vsub vdiv vmov vabs vneg vsqrt), dbl, d, n, m
    vcmp:    e, dbl, d, m (None = compare with zero)
    vcvt:    op (f2d d2f i2f f2i), dbl (double side involved), signed, rz, d, m
    vldst:   op (vldr vstr), dbl, d, rn, off (signed byte offset)
    vldm:    op (vldm vstm), dbl, d, n (count of regs), rn, p, u, w
    vmovrs:  to_core, rt, s       (vmov rt <-> sN)
    vmovrrd: to_core, rt, rt2, d  (vmov rt, rt2 <-> dN)
    vmovrrs: to_core, rt, rt2, s  (vmov rt, rt2 <-> sN, sN+1)
    vmovrdh: to_core, rt, d, h    (vmov rt <-> dN[h])
    vmrs:    rt (15 = APSR_nzcv), reg (fpscr number)
    vmsr:    rt, reg
    nop / svc / undef
    """
    __slots__ = ("addr", "word", "cond", "kind", "f")

    def __init__(self, addr, word, cond, kind, **f):
        self.addr = addr
        self.word = word
        self.cond = cond
        self.kind = kind
        self.f = f

    def __getattr__(self, k):
        try:
            return self.f[k]
        except KeyError:
            raise AttributeError(k)

    def __repr__(self):
        return "%08x %s%s %r" % (self.addr, self.kind, COND[self.cond], self.f)

    # ---- control-flow helpers
    def writes_pc(self):
        k = self.kind
        if k == "dp":
            return self.rd == PC and self.op not in ("tst", "teq", "cmp", "cmn")
        if k == "ldst":
            return self.op == "ldr" and self.rt == PC
        if k == "ldm":
            return self.op == "ldm" and PC in self.regs
        if k == "bx":
            return self.op == "bx"
        return k == "b" and self.op == "b"


def _op2_imm(w):
    rot = ((w >> 8) & 15) * 2
    return ("imm", ror32(w & 0xff, rot), rot)


def _op2_reg(w):
    rm = w & 15
    st = (w >> 5) & 3
    if w & 0x10:
        return ("rsr", rm, st, (w >> 8) & 15)
    amt = (w >> 7) & 31
    if st in (1, 2) and amt == 0:
        amt = 32
    if st == 3 and amt == 0:
        return ("reg", rm, 4, 1)   # rrx
    return ("reg", rm, st, amt)


def _sreg(v, b):   # single-precision register number: Vx:bit
    return (v << 1) | b


def _dreg(v, b):
    return (b << 4) | v


def decode(w, a):
    cond = w >> 28
    I = lambda kind, **f: Insn(a, w, cond, kind, **f)
    if cond == 15:
        if (w & 0x0d70f000) == 0x0550f000:   # pld
            return Insn(a, w, 14, "nop")
        return I("undef")
    op = (w >> 25) & 7

    if op in (0, 1):
        if op == 0 and (w & 0x90) == 0x90:
            # multiply / extra load-store
            if (w & 0x60) == 0:
                if (w >> 24) & 1:
                    return I("undef")   # swp
                sub = (w >> 21) & 7
                s = (w >> 20) & 1
                rd, rn, rs, rm = (w >> 16) & 15, (w >> 12) & 15, (w >> 8) & 15, w & 15
                if sub == 0:
                    return I("mul", op="mul", s=s, rd=rd, rn=None, rm=rm, rs=rs)
                if sub == 1:
                    return I("mul", op="mla", s=s, rd=rd, rn=rn, rm=rm, rs=rs)
                if sub >= 4:
                    return I("mul", op=["umull", "umlal", "smull", "smlal"][sub - 4], s=s,
                             rdhi=rd, rdlo=rn, rm=rm, rs=rs)
                return I("undef")
            p, u, imm, wb, l = (w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1, (w >> 20) & 1
            sh = (w >> 5) & 3
            rn, rt = (w >> 16) & 15, (w >> 12) & 15
            off = ("imm", ((w >> 4) & 0xf0) | (w & 15)) if imm else ("reg", w & 15, 0, 0)
            if sh == 1:
                o = "ldrh" if l else "strh"
            elif sh == 2:
                o = "ldrsb" if l else "ldrd"
            else:
                o = "ldrsh" if l else "strd"
            if not p and wb:
                return I("undef")   # ldrht etc.
            return I("ldst", op=o, rt=rt, rn=rn, off=off, p=p, u=u, w=wb or not p)
        opc = (w >> 21) & 15
        s = (w >> 20) & 1
        if 8 <= opc <= 11 and not s:
            # misc instructions
            if op == 1:
                if (w & 0x0fff00ff) == 0x0320f000 or (w & 0x0fff0000) == 0x0320f000:
                    return I("nop")
                return I("undef")   # msr imm, movw/movt (not ARMv6)
            if (w & 0x0ffffff0) == 0x012fff10:
                return I("bx", op="bx", rm=w & 15)
            if (w & 0x0ffffff0) == 0x012fff30:
                return I("bx", op="blx", rm=w & 15)
            if (w & 0x0fff0ff0) == 0x016f0f10:
                return I("clz", rd=(w >> 12) & 15, rm=w & 15)
            if (w & 0x0f900090) == 0x01000080:   # smulxy / smlaxy
                o = (w >> 21) & 3
                x, y = (w >> 5) & 1, (w >> 6) & 1
                rd, ra, rs, rm = (w >> 16) & 15, (w >> 12) & 15, (w >> 8) & 15, w & 15
                if o == 3:
                    return I("smulxy", op="smul", rd=rd, rn=rm, rm=rs, ra=None, x=x, y=y)
                if o == 0:
                    return I("smulxy", op="smla", rd=rd, rn=rm, rm=rs, ra=ra, x=x, y=y)
                return I("undef")
            return I("undef")   # mrs/msr/qadd...
        op2 = _op2_imm(w) if op == 1 else _op2_reg(w)
        return I("dp", op=DP_OPS[opc], s=s, rd=(w >> 12) & 15, rn=(w >> 16) & 15, op2=op2)

    if op in (2, 3):
        if op == 3 and (w & 0x10):
            return _media(w, a, cond)
        p, u, b, wb, l = (w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1, (w >> 20) & 1
        if not p and wb:
            return I("undef")   # ldrt/strt
        off = ("imm", w & 0xfff) if op == 2 else ("reg",) + _op2_reg(w)[1:]
        o = ("ldr" if l else "str") + ("b" if b else "")
        return I("ldst", op=o, rt=(w >> 12) & 15, rn=(w >> 16) & 15, off=off, p=p, u=u, w=wb or not p)

    if op == 4:
        if (w >> 22) & 1:
            return I("undef")   # ldm with user regs / ^
        regs = [r for r in range(16) if (w >> r) & 1]
        return I("ldm", op="ldm" if (w >> 20) & 1 else "stm", rn=(w >> 16) & 15, regs=regs,
                 p=(w >> 24) & 1, u=(w >> 23) & 1, w=(w >> 21) & 1)

    if op == 5:
        off = w & 0xffffff
        if off & 0x800000:
            off -= 0x1000000
        return I("b", op="bl" if (w >> 24) & 1 else "b", target=(a + 8 + off * 4) & 0xffffffff)

    cp = (w >> 8) & 15
    if op == 6:
        if cp not in (10, 11):
            return I("undef")
        dbl = cp == 11
        rn = (w >> 16) & 15
        D = (w >> 22) & 1
        Vd = (w >> 12) & 15
        if (w & 0x0fe00000) == 0x0c400000:   # vmov two core regs
            rt, rt2 = (w >> 12) & 15, (w >> 16) & 15
            to_core = (w >> 20) & 1
            M, Vm = (w >> 5) & 1, w & 15
            if (w & 0xd0) != 0x10:
                return I("undef")
            if dbl:
                return I("vmovrrd", to_core=to_core, rt=rt, rt2=rt2, d=_dreg(Vm, M))
            return I("vmovrrs", to_core=to_core, rt=rt, rt2=rt2, s=_sreg(Vm, M))
        p, u, wb, l = (w >> 24) & 1, (w >> 23) & 1, (w >> 21) & 1, (w >> 20) & 1
        imm8 = w & 0xff
        d = _dreg(Vd, D) if dbl else _sreg(Vd, D)
        if p and not wb:
            return I("vldst", op="vldr" if l else "vstr", dbl=dbl, d=d, rn=rn,
                     off=(imm8 * 4) if u else -(imm8 * 4))
        if p == u:
            return I("undef")
        n = imm8 // 2 if dbl else imm8
        return I("vldm", op="vldm" if l else "vstm", dbl=dbl, d=d, n=n, rn=rn, p=p, u=u, w=wb)

    # op == 7
    if (w >> 24) & 1:
        return I("svc", imm=w & 0xffffff)
    if cp not in (10, 11):
        return I("undef")
    dbl = cp == 11
    if w & 0x10:
        # vmov core<->single / vmrs / vmsr / vmov core<->dN[x]
        l = (w >> 20) & 1
        rt = (w >> 12) & 15
        opc1 = (w >> 21) & 7
        if not dbl and opc1 == 0:
            return I("vmovrs", to_core=l, rt=rt, s=_sreg((w >> 16) & 15, (w >> 7) & 1))
        if not dbl and opc1 == 7:
            reg = (w >> 16) & 15
            return I("vmrs" if l else "vmsr", rt=rt, reg=reg)
        if dbl and (opc1 & 6) == 0 and (w & 0x6f) == 0x10:
            return I("vmovrdh", to_core=l, rt=rt, d=_dreg((w >> 16) & 15, (w >> 7) & 1), h=opc1 & 1)
        return I("undef")
    D, N, M = (w >> 22) & 1, (w >> 7) & 1, (w >> 5) & 1
    Vd, Vn, Vm = (w >> 12) & 15, (w >> 16) & 15, w & 15
    R = (lambda v, b: _dreg(v, b)) if dbl else (lambda v, b: _sreg(v, b))
    p, q, r, s = (w >> 23) & 1, (w >> 21) & 1, (w >> 20) & 1, (w >> 6) & 1
    o = (p, q, r)
    if o == (0, 0, 0):
        return I("vdp", op="vmls" if s else "vmla", dbl=dbl, d=R(Vd, D), n=R(Vn, N), m=R(Vm, M))
    if o == (0, 0, 1):
        return I("vdp", op="vnmla" if s else "vnmls", dbl=dbl, d=R(Vd, D), n=R(Vn, N), m=R(Vm, M))
    if o == (0, 1, 0):
        return I("vdp", op="vnmul" if s else "vmul", dbl=dbl, d=R(Vd, D), n=R(Vn, N), m=R(Vm, M))
    if o == (0, 1, 1):
        return I("vdp", op="vsub" if s else "vadd", dbl=dbl, d=R(Vd, D), n=R(Vn, N), m=R(Vm, M))
    if o == (1, 0, 0) and not s:
        return I("vdp", op="vdiv", dbl=dbl, d=R(Vd, D), n=R(Vn, N), m=R(Vm, M))
    if o == (1, 1, 1) and s:
        opc2 = Vn
        if opc2 == 0:
            return I("vdp", op="vabs" if N else "vmov", dbl=dbl, d=R(Vd, D), n=None, m=R(Vm, M))
        if opc2 == 1:
            return I("vdp", op="vsqrt" if N else "vneg", dbl=dbl, d=R(Vd, D), n=None, m=R(Vm, M))
        if opc2 in (4, 5):
            return I("vcmp", e=N, dbl=dbl, d=R(Vd, D), m=R(Vm, M) if opc2 == 4 else None)
        if opc2 == 7 and N:
            # vcvt between double and single: dbl tells the source precision
            if dbl:
                return I("vcvt", op="d2f", dbl=True, signed=0, rz=0, d=_sreg(Vd, D), m=_dreg(Vm, M))
            return I("vcvt", op="f2d", dbl=True, signed=0, rz=0, d=_dreg(Vd, D), m=_sreg(Vm, M))
        if opc2 == 8:
            return I("vcvt", op="i2f", dbl=dbl, signed=N, rz=0, d=R(Vd, D), m=_sreg(Vm, M))
        if opc2 in (12, 13):
            return I("vcvt", op="f2i", dbl=dbl, signed=opc2 & 1, rz=N, d=_sreg(Vd, D), m=R(Vm, M))
    return I("undef")


def _media(w, a, cond):
    I = lambda kind, **f: Insn(a, w, cond, kind, **f)
    op1 = (w >> 20) & 31
    op2 = (w >> 5) & 7
    rd, rn, rm = (w >> 12) & 15, (w >> 16) & 15, w & 15
    if (op1 & 0x18) == 0x08:   # 01xxx: pack, saturate, extend, reverse
        if op2 == 3:
            ext = {0b01010: "sxtab", 0b01011: "sxtah", 0b01110: "uxtab", 0b01111: "uxtah"}.get(op1)
            if ext and ((w >> 8) & 3) == 0:
                rot = ((w >> 10) & 3) * 8
                if rn == 15:
                    return I("ext", op=ext[:3] + ext[4], rd=rd, rn=None, rm=rm, rot=rot)
                return I("ext", op=ext, rd=rd, rn=rn, rm=rm, rot=rot)
        if op1 == 0b01011 and op2 == 1 and (w & 0x000f0f00) == 0x000f0f00:
            return I("rev", op="rev", rd=rd, rm=rm)
        if op1 == 0b01011 and op2 == 5 and (w & 0x000f0f00) == 0x000f0f00:
            return I("rev", op="rev16", rd=rd, rm=rm)
        if op1 == 0b01111 and op2 == 5 and (w & 0x000f0f00) == 0x000f0f00:
            return I("rev", op="revsh", rd=rd, rm=rm)
        if (op1 & 0x1a) == 0x0a and (op2 & 1) == 0:   # ssat/usat
            u = (op1 >> 2) & 1
            sat = (w >> 16) & 31
            sh = (w >> 6) & 1
            amt = (w >> 7) & 31
            if sh and amt == 0:
                amt = 32
            return I("sat", op="usat" if u else "ssat", rd=rd, sat=sat if u else sat + 1, rn=rm,
                     shtype=2 if sh else 0, amount=amt)
    return I("undef")


def mnemonic(i):
    """capstone-style mnemonic (without condition/size suffixes) for cross-checking."""
    k = i.kind
    if k in ("dp", "mul", "ldst", "ldm", "b", "bx", "ext", "rev", "sat"):
        return i.op
    if k == "clz":
        return "clz"
    if k == "vdp":
        return i.op
    if k == "vcmp":
        return "vcmpe" if i.e else "vcmp"
    if k == "vcvt":
        return "vcvt"
    if k == "vldst":
        return i.op
    if k == "vldm":
        return i.op
    if k.startswith("vmovr"):
        return "vmov"
    return k
