/* chomp Win64 runtime: guest memory window, image loading, dispatch, startup, crash reports. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <stdlib.h>
#include <string.h>
#include "rt.h"
#include "../genchomp/decls.h"

__declspec(thread) CPU *rt_cpu;
char rt_root[MAX_PATH];
char rt_savedir[MAX_PATH];
static CRITICAL_SECTION log_cs;
static FILE *log_f;

void rt_log(const char *fmt, ...)
{
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    EnterCriticalSection(&log_cs);
    fputs(buf, stderr);
    if (log_f) { fputs(buf, log_f); fflush(log_f); }
    LeaveCriticalSection(&log_cs);
}

static void dump_cpu(CPU *c)
{
    if (!c) { rt_log("  (no guest cpu on this thread)\n"); return; }
    rt_log("  guest function %08x, thread %d\n", c->cur, c->tid);
    rt_log("  r0 %08x r1 %08x r2 %08x r3 %08x r4 %08x r5 %08x r6 %08x r7 %08x\n",
           c->r[0], c->r[1], c->r[2], c->r[3], c->r[4], c->r[5], c->r[6], c->r[7]);
    rt_log("  r8 %08x r9 %08x r10 %08x fp %08x ip %08x sp %08x lr %08x\n",
           c->r[8], c->r[9], c->r[10], c->r[11], c->r[12], c->r[13], c->r[14]);
    rt_log("  recent functions:");
    for (u32 k = 16; k > 0; k--) rt_log(" %x", c->trace[(c->ti - k) & 63]);
    rt_log("\n");
}

void rt_fatal(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    rt_log("FATAL: %s\n", buf);
    dump_cpu(rt_cpu);
    fflush(NULL);
    TerminateProcess(GetCurrentProcess(), 3);
    for (;;) ;
}

static LONG CALLBACK crash_handler(EXCEPTION_POINTERS *e)
{
    DWORD code = e->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != EXCEPTION_ILLEGAL_INSTRUCTION && code != EXCEPTION_STACK_OVERFLOW &&
        code != EXCEPTION_INT_DIVIDE_BY_ZERO && code != EXCEPTION_PRIV_INSTRUCTION)
        return EXCEPTION_CONTINUE_SEARCH;
    u64 at = 0;
    if (code == EXCEPTION_ACCESS_VIOLATION && e->ExceptionRecord->NumberParameters >= 2)
        at = e->ExceptionRecord->ExceptionInformation[1];
    u64 base = (u64)GetModuleHandleA(NULL), pc = (u64)e->ExceptionRecord->ExceptionAddress;
    rt_log("CRASH: exception %08lx at host %p (chomp.exe+%llx), data address %llx", code, (void *)pc, pc - base, at);
    {
        HANDLE ph = GetCurrentProcess();
        SymSetOptions(SYMOPT_LOAD_LINES | SYMOPT_UNDNAME);
        SymInitialize(ph, NULL, TRUE);
        union { SYMBOL_INFO si; char b[sizeof(SYMBOL_INFO) + 256]; } u = { 0 };
        u.si.SizeOfStruct = sizeof(SYMBOL_INFO);
        u.si.MaxNameLen = 255;
        DWORD64 d64 = 0;
        DWORD d32 = 0;
        IMAGEHLP_LINE64 ln = { sizeof ln };
        if (SymFromAddr(ph, pc, &d64, &u.si)) rt_log(" in %s+%llx", u.si.Name, d64);
        if (SymGetLineFromAddr64(ph, pc, &d32, &ln)) rt_log(" (%s:%lu)", ln.FileName, ln.LineNumber);
    }
    if (at >= GBASE && at < GBASE + 0x100010000ull) rt_log(" (guest %08llx)", at - GBASE);
    rt_log("\n");
    dump_cpu(rt_cpu);
    fflush(NULL);
    TerminateProcess(GetCurrentProcess(), 4);
    return EXCEPTION_CONTINUE_SEARCH;
}

int rt_getenv_int(const char *name, int def)
{
    const char *v = getenv(name);
    return (v && *v) ? atoi(v) : def;
}

/* ---- dispatch */
GFn rt_lookup(u32 addr)
{
    int lo = 0, hi = guest_dispatch_n - 1;
    while (lo <= hi) {
        int m = (lo + hi) / 2;
        if (guest_dispatch[m].addr == addr) return guest_dispatch[m].fn;
        if (guest_dispatch[m].addr < addr) lo = m + 1; else hi = m - 1;
    }
    return NULL;
}

/* host functions handed to the guest as function pointers (e.g. libjpeg error-manager methods) */
#define HOSTCB_BASE 0xFFFF0000u
static GFn host_cb[64];
static volatile LONG host_cb_n;
u32 rt_host_cb(GFn f)
{
    LONG k = InterlockedIncrement(&host_cb_n) - 1;
    if (k >= 64) rt_fatal("too many host callbacks");
    host_cb[k] = f;
    return HOSTCB_BASE + 4u * (u32)k;
}

void rt_call_ind(CPU *c, u32 target)
{
    if (target >= HOSTCB_BASE && target < HOSTCB_BASE + 4u * 64) { host_cb[(target - HOSTCB_BASE) / 4](c); return; }
    GFn f = rt_lookup(target);
    if (!f) rt_fatal("indirect call to unknown address %08x", target);
    f(c);
}

u32 rt_call_guest(CPU *c, u32 fn, int nargs, ...)
{
    va_list ap;
    u32 save_lr = c->r[14];
    va_start(ap, nargs);
    for (int k = 0; k < nargs && k < 4; k++) c->r[k] = va_arg(ap, u32);
    va_end(ap);
    c->r[14] = 0;
    rt_call_ind(c, fn);
    c->r[14] = save_lr;
    return c->r[0];
}

void rt_unimpl(CPU *c, u32 at)
{
    rt_fatal("unimplemented / undecodable instruction at %08x (word %08x)", at, M32(at));
}

void rt_svc(CPU *c, u32 at)
{
    rt_fatal("svc at %08x (r7 %u)", at, c->r[7]);
}

/* ---- setjmp / longjmp */
RtJmp *rt_setjmp_prep(CPU *c, u32 gjb)
{
    RtJmp *j;
    for (j = c->jmpchain; j; j = j->next)
        if (j->gjb == gjb) break;
    if (!j) {
        j = calloc(1, sizeof *j);
        j->gjb = gjb;
        j->next = c->jmpchain;
        c->jmpchain = j;
    }
    memcpy(j->regs, &c->r[4], sizeof j->regs);
    memcpy(j->dregs, &c->v.ud[8], sizeof j->dregs);
    return j;
}

void rt_setjmp_back(CPU *c, RtJmp *j)
{
    memcpy(&c->r[4], j->regs, sizeof j->regs);
    memcpy(&c->v.ud[8], j->dregs, sizeof j->dregs);
    c->r[0] = j->val;
}

IMP(longjmp)
{
    u32 gjb = c->r[0], val = c->r[1] ? c->r[1] : 1;
    for (RtJmp *j = c->jmpchain; j; j = j->next)
        if (j->gjb == gjb) { j->val = val; longjmp(j->jb, 1); }
    rt_fatal("longjmp to unknown jmp_buf %08x", gjb);
}

/* ---- libgcc helpers (base AAPCS) */
void rt_aeabi_uidiv(CPU *c) { u32 a = c->r[0], b = c->r[1]; c->r[0] = b ? a / b : 0; }
void rt_aeabi_uidivmod(CPU *c) { u32 a = c->r[0], b = c->r[1]; c->r[0] = b ? a / b : 0; c->r[1] = b ? a % b : a; }
static void idivmod(CPU *c)
{
    s32 a = (s32)c->r[0], b = (s32)c->r[1];
    if (!b) { c->r[0] = 0; c->r[1] = (u32)a; return; }
    if (a == (s32)0x80000000 && b == -1) { c->r[0] = (u32)a; c->r[1] = 0; return; }
    c->r[0] = (u32)(a / b);
    c->r[1] = (u32)(a % b);
}
void rt_aeabi_idiv(CPU *c) { idivmod(c); }
void rt_aeabi_idiv_nz(CPU *c) { idivmod(c); }
void rt_aeabi_idivmod(CPU *c) { idivmod(c); }
void rt_aeabi_ul2f(CPU *c) { float f = (float)(((u64)c->r[1] << 32) | c->r[0]); c->r[0] = f2u(f); }
void rt_aeabi_uldivmod(CPU *c)
{
    u64 a = ((u64)c->r[1] << 32) | c->r[0], b = ((u64)c->r[3] << 32) | c->r[2];
    u64 q = b ? a / b : ~0ull, r = b ? a % b : 0;
    c->r[0] = (u32)q; c->r[1] = (u32)(q >> 32); c->r[2] = (u32)r; c->r[3] = (u32)(r >> 32);
}
void rt_udivmoddi4(CPU *c)
{
    u64 a = ((u64)c->r[1] << 32) | c->r[0], b = ((u64)c->r[3] << 32) | c->r[2];
    u32 rp = M32(c->r[13]);
    u64 q = b ? a / b : 0, r = b ? a % b : a;
    if (rp) M64(rp) = r;
    c->r[0] = (u32)q; c->r[1] = (u32)(q >> 32);
}

/* IO_GetHubInfo returns an uninitialised local when the hub port cannot be opened; with no hub it
 * must return NULL or the ROM check fails. CHOMP_KEEP_HUBINFO=1 runs the original. */
void ovr_IO_GetHubInfo(CPU *c)
{
    if (rt_getenv_int("CHOMP_KEEP_HUBINFO", 0)) { F_00053ff0(c); return; }
    c->r[0] = 0;
}

/* ---- CPU contexts */
static volatile LONG next_tid = 1;

CPU *rt_new_cpu(u32 stack_size)
{
    CPU *c = calloc(1, sizeof *c);
    c->tid = InterlockedIncrement(&next_tid) - 1;
    c->stack_lo = g_malloc(stack_size);
    if (!c->stack_lo) rt_fatal("out of guest memory for a %u byte stack", stack_size);
    c->stack_hi = c->stack_lo + stack_size;
    c->r[13] = c->stack_hi & ~15u;
    c->errno_ga = g_calloc(1, 16);
    c->fpscr = 0;
    return c;
}

void rt_exit(int code)
{
    rt_log("[rt] exit(%d)\n", code);
    fflush(NULL);
    ExitProcess((UINT)code);
}

/* __libc_start_main(main, argc, argv, init, fini, rtld_fini, stack_end) */
IMP(__libc_start_main)
{
    u32 mainf = c->r[0], argc = c->r[1], argv = c->r[2], init = c->r[3];
    u32 envp = argv + 4 * (argc + 1);
    if (init) rt_call_guest(c, init, 3, argc, argv, envp);
    u32 r = rt_call_guest(c, mainf, 3, argc, argv, envp);
    rt_exit((int)r);
}

IMP(abort) { rt_fatal("guest abort()"); }
IMP(_setjmp) { rt_fatal("_setjmp reached through a pointer (calls are expanded inline)"); }

/* ---- startup */
static void exe_dir(char *out, size_t cap)
{
    GetModuleFileNameA(NULL, out, (DWORD)cap);
    char *s = strrchr(out, '\\');
    if (s) *s = 0;
}

int main(int argc, char **argv)
{
    InitializeCriticalSection(&log_cs);
    AddVectoredExceptionHandler(1, crash_handler);
    /* Like the original, chomp.exe lives in the game folder next to its assets, and that folder is the
     * working directory. Guest "/" is the folder's parent, so the guest sees /<folder>/... (the
     * updater works on sibling folders of the game folder, as on the cabinet). */
    exe_dir(rt_savedir, sizeof rt_savedir);
    snprintf(rt_root, MAX_PATH, "%s", rt_savedir);
    char *sl = strrchr(rt_root, '\\');
    if (!sl) rt_fatal("cannot place the game folder %s", rt_savedir);
    *sl = 0;
    path_set_cwd_host_name(sl + 1);
    {
        char lp[MAX_PATH];
        snprintf(lp, sizeof lp, "%s\\rt.log", rt_savedir);
        log_f = fopen(lp, "w");
    }
    {
        char probe[MAX_PATH];
        snprintf(probe, sizeof probe, "%s\\art", rt_savedir);
        if (GetFileAttributesA(probe) == INVALID_FILE_ATTRIBUTES)
            rt_log("[rt] warning: no art\\ next to chomp.exe in %s: chomp.exe belongs in the game folder\n", rt_savedir);
    }

    /* guest memory window */
    if (!VirtualAlloc((void *)GBASE, 0x100000000ull + 0x10000, MEM_RESERVE, PAGE_NOACCESS))
        rt_fatal("cannot reserve the guest memory window at %llx (error %lu)", GBASE, GetLastError());
    for (int k = 0; k < guest_nsegs; k++) {
        const ImgSeg *s = &guest_segs[k];
        u32 lo = s->va & ~0xfffu, hi = (s->va + s->memsz + 0xfff) & ~0xfffu;
        if (!VirtualAlloc(GM + lo, hi - lo, MEM_COMMIT, PAGE_READWRITE)) rt_fatal("commit image");
        memcpy(GM + s->va, s->data, s->filesz);
    }
    for (int k = 0; k < guest_got_n; k++)
        M32(guest_got[k].got) = guest_got[k].stub;
    heap_init();

    CPU *c = rt_new_cpu(8u << 20);
    rt_cpu = c;
    libc_init(c);
    hw_init();

    /* initial process stack: argc, argv[], NULL, envp[], NULL, auxv AT_NULL */
    const char *gargv[32];
    int gargc = 0;
    char g_arg0[300];
    snprintf(g_arg0, sizeof g_arg0, "%s/chomp", g_cwd);
    gargv[gargc++] = g_arg0;
    for (int k = 1; k < argc && gargc < 30; k++) gargv[gargc++] = argv[k];
    if (gargc == 1) gargv[gargc++] = "--no_hub";
    const char *genv[] = { "HOME=/root", "PATH=/usr/bin:/bin", "LANG=C", "DISPLAY=:0", NULL };
    u32 gav[32], gev[8];
    int nenv = 0;
    for (int k = 0; k < gargc; k++) gav[k] = g_strdup(gargv[k]);
    for (; genv[nenv]; nenv++) gev[nenv] = g_strdup(genv[nenv]);
    u32 words = 1 + gargc + 1 + nenv + 1 + 2;
    u32 sp = (c->r[13] - 4 * words) & ~15u;
    u32 p = sp;
    M32(p) = gargc; p += 4;
    for (int k = 0; k < gargc; k++) { M32(p) = gav[k]; p += 4; }
    M32(p) = 0; p += 4;
    for (int k = 0; k < nenv; k++) { M32(p) = gev[k]; p += 4; }
    M32(p) = 0; p += 4;
    M32(p) = 0; M32(p + 4) = 0;
    c->r[13] = sp;
    rt_log("[rt] chomp recompiled, game folder %s (guest %s), args:", rt_savedir, g_cwd);
    for (int k = 1; k < gargc; k++) rt_log(" %s", gargv[k]);
    rt_log("\n");
    GFn entry = rt_lookup(guest_entry);
    entry(c);
    rt_exit((int)c->r[0]);
    return 0;
}
