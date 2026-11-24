/* Guest CPU model for recompiled ARMv6/VFPv2 code (chomp).
 * Guest memory is a 4 GB window at a fixed host address: guest address a lives at GM + a. */
#pragma once
#include <stdint.h>
#include <string.h>
#include <math.h>

typedef uint8_t u8;   typedef int8_t s8;
typedef uint16_t u16; typedef int16_t s16;
typedef uint32_t u32; typedef int32_t s32;
typedef uint64_t u64; typedef int64_t s64;

#define GBASE 0x1000000000ull
#define GM ((u8 *)GBASE)
#define HP(a) ((void *)(GM + (u32)(a)))                 /* guest address -> host pointer */
#define GA(p) ((u32)((const u8 *)(p) - GM))             /* host pointer inside the window -> guest address */

#define M8(a)  (*(u8  *)(GM + (u32)(a)))
#define M16(a) (*(u16 *)(GM + (u32)(a)))
#define M32(a) (*(u32 *)(GM + (u32)(a)))
#define M64(a) (*(u64 *)(GM + (u32)(a)))
#define MS8(a)  (*(s8  *)(GM + (u32)(a)))
#define MS16(a) (*(s16 *)(GM + (u32)(a)))
#define MF32(a) (*(float *)(GM + (u32)(a)))
#define MF64(a) (*(double *)(GM + (u32)(a)))

typedef struct CPU {
    u32 r[16];                /* r13 = sp, r14 = lr; r15 unused (pc reads are constants) */
    union { float s[32]; double d[16]; u32 u[32]; u64 ud[16]; } v;
    u32 fpscr;
    u32 fpf;                  /* NZCV of the last vcmp (bits 3..0) */
    u32 cur;                  /* current guest function (debug) */
    u32 trace[64];
    u32 ti;
    int err;                  /* errno, guest-visible through __errno_location */
    u32 errno_ga;             /* guest address of this thread's errno word */
    int tid;
    u32 stack_lo, stack_hi;
    void *jmpchain;           /* active setjmp records (rt) */
} CPU;

#define SREG(n) (c->v.s[n])
#define DREG(n) (c->v.d[n])

/* ---- shifts with ARM semantics for register amounts (amount = low byte) */
static __inline u32 ror32(u32 v, u32 n) { n &= 31; return n ? (v >> n) | (v << (32 - n)) : v; }
static __inline u32 sh_lsl(u32 v, u32 n) { n &= 0xff; return n >= 32 ? 0 : v << n; }
static __inline u32 sh_lsr(u32 v, u32 n) { n &= 0xff; return n >= 32 ? 0 : v >> n; }
static __inline u32 sh_asr(u32 v, u32 n) { n &= 0xff; return n >= 32 ? (u32)((s32)v >> 31) : (u32)((s32)v >> n); }
static __inline u32 sh_ror(u32 v, u32 n) { n &= 0xff; return ror32(v, n); }
static __inline u32 shc_lsl(u32 v, u32 n, u32 cf) { n &= 0xff; return n == 0 ? cf : n < 32 ? (v >> (32 - n)) & 1 : n == 32 ? v & 1 : 0; }
static __inline u32 shc_lsr(u32 v, u32 n, u32 cf) { n &= 0xff; return n == 0 ? cf : n <= 32 ? (v >> (n - 1)) & 1 : 0; }
static __inline u32 shc_asr(u32 v, u32 n, u32 cf) { n &= 0xff; return n == 0 ? cf : n < 32 ? (v >> (n - 1)) & 1 : v >> 31; }
static __inline u32 shc_ror(u32 v, u32 n, u32 cf) { n &= 0xff; return n == 0 ? cf : (ror32(v, n) >> 31); }

static __inline u32 clz32(u32 v) {
    u32 n = 0;
    if (!v) return 32;
    while (!(v & 0x80000000u)) { v <<= 1; n++; }
    return n;
}
static __inline u32 bswap32(u32 v) { return (v >> 24) | ((v >> 8) & 0xff00) | ((v << 8) & 0xff0000) | (v << 24); }

/* ---- VFP helpers */
static __inline u32 vcmp_f(double a, double b) {
    if (a != a || b != b) return 0x3;
    if (a == b) return 0x6;
    return a < b ? 0x8 : 0x2;
}
static __inline s32 f2s32(double v) {   /* round toward zero, saturating, NaN -> 0 */
    if (v != v) return 0;
    if (v >= 2147483647.0) return 0x7fffffff;
    if (v <= -2147483648.0) return (s32)0x80000000u;
    return (s32)v;
}
static __inline u32 f2u32(double v) {
    if (v != v || v <= 0.0) return 0;
    if (v >= 4294967295.0) return 0xffffffffu;
    return (u32)v;
}
static __inline s32 f2s32r(double v) { return f2s32(nearbyint(v)); }   /* FPSCR rounding (nearest) */
static __inline u32 f2u32r(double v) { return f2u32(nearbyint(v)); }
static __inline float u2f(u32 v) { float f; memcpy(&f, &v, 4); return f; }
static __inline u32 f2u(float f) { u32 v; memcpy(&v, &f, 4); return v; }

/* ---- runtime services used by generated code */
#define ENTER(c, a) do { (c)->cur = (a); (c)->trace[(c)->ti++ & 63] = (a); } while (0)
void rt_call_ind(CPU *c, u32 target);
void rt_unimpl(CPU *c, u32 at);
void rt_svc(CPU *c, u32 at);

/* setjmp support: the guest's _setjmp call is expanded inline so the host setjmp frame is the
 * recompiled caller's frame. */
#include <setjmp.h>
typedef struct RtJmp {
    jmp_buf jb;
    u32 gjb, val;
    u32 regs[11];             /* r4..r14 */
    u64 dregs[8];             /* d8..d15 */
    struct RtJmp *next;
} RtJmp;
RtJmp *rt_setjmp_prep(CPU *c, u32 guest_jb);
void rt_setjmp_back(CPU *c, RtJmp *j);

/* ---- image / dispatch tables produced by the recompiler */
typedef void (*GFn)(CPU *c);
typedef struct { u32 addr; GFn fn; } DispEnt;
typedef struct { u32 got, stub; const char *name; } GotEnt;
typedef struct { u32 va, filesz, memsz; const unsigned char *data; } ImgSeg;
extern const DispEnt guest_dispatch[];
extern const int guest_dispatch_n;
extern const u32 guest_entry;
extern const GotEnt guest_got[];
extern const int guest_got_n;
extern const ImgSeg guest_segs[];
extern const int guest_nsegs;
