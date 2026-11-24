/* glibc imports: strings, memory, stdio, files and directories, time, process, math, SHA1. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <errno.h>
#include <direct.h>
#include <io.h>
#include "rt.h"

void path_guest_abs(char *out, size_t cap, const char *gpath);

/* ------------------------------------------------------------------ errno */
int rt_errno_from_host(int e)
{
    switch (e) {
    case ENOENT: return G_ENOENT;
    case EACCES: return G_EACCES;
    case EEXIST: return G_EEXIST;
    case EBADF: return G_EBADF;
    case EINVAL: return G_EINVAL;
    case ENOMEM: return G_ENOMEM;
    case EISDIR: return G_EISDIR;
    case ENOTDIR: return G_ENOTDIR;
    default: return G_EIO;
    }
}

IMP(__errno_location) { RET(c->errno_ga); }

static const char *err_text(int e)
{
    switch (e) {
    case 0: return "Success";
    case G_EPERM: return "Operation not permitted";
    case G_ENOENT: return "No such file or directory";
    case G_EINTR: return "Interrupted system call";
    case G_EIO: return "Input/output error";
    case G_ENXIO: return "No such device or address";
    case G_EBADF: return "Bad file descriptor";
    case G_EAGAIN: return "Resource temporarily unavailable";
    case G_ENOMEM: return "Cannot allocate memory";
    case G_EACCES: return "Permission denied";
    case G_EEXIST: return "File exists";
    case G_ENOTDIR: return "Not a directory";
    case G_EISDIR: return "Is a directory";
    case G_EINVAL: return "Invalid argument";
    case G_ENOTTY: return "Inappropriate ioctl for device";
    case G_ENOSYS: return "Function not implemented";
    case G_EAFNOSUPPORT: return "Address family not supported by protocol";
    case G_ETIMEDOUT: return "Connection timed out";
    default: return NULL;
    }
}

static u32 errbuf;
IMP(strerror)
{
    const char *t = err_text((int)c->r[0]);
    char tmp[64];
    if (!t) { snprintf(tmp, sizeof tmp, "Unknown error %d", (int)c->r[0]); t = tmp; }
    strcpy(HP(errbuf), t);
    RET(errbuf);
}

/* ------------------------------------------------------------------ memory and strings */
IMP(malloc) { RET(g_malloc(c->r[0])); }
IMP(calloc) { RET(g_calloc(c->r[0], c->r[1])); }
IMP(realloc) { RET(g_realloc(c->r[0], c->r[1])); }
IMP(free) { g_free(c->r[0]); }
IMP(memcmp) { RET(memcmp(HP(c->r[0]), HP(c->r[1]), c->r[2])); }
IMP(memcpy) { memmove(HP(c->r[0]), HP(c->r[1]), c->r[2]); }
IMP(memset) { memset(HP(c->r[0]), (int)c->r[1], c->r[2]); }
IMP(strlen) { RET(strlen(STR(c->r[0]))); }
IMP(strcmp) { RET(strcmp(STR(c->r[0]), STR(c->r[1]))); }
IMP(strncmp) { RET(strncmp(STR(c->r[0]), STR(c->r[1]), c->r[2])); }
IMP(strcpy) { strcpy(HP(c->r[0]), STR(c->r[1])); }
IMP(strncpy) { strncpy(HP(c->r[0]), STR(c->r[1]), c->r[2]); }
IMP(strcat) { strcat(HP(c->r[0]), STR(c->r[1])); }
IMP(stpcpy) { size_t n = strlen(STR(c->r[1])); memmove(HP(c->r[0]), HP(c->r[1]), n + 1); RET(c->r[0] + n); }
IMP(strdup) { RET(g_strdup(STR(c->r[0]))); }
IMP(strstr) { const char *h = STR(c->r[0]); const char *r = strstr(h, STR(c->r[1])); RET(r ? c->r[0] + (u32)(r - h) : 0); }
IMP(tolower) { int ch = (int)c->r[0]; RET(ch >= 'A' && ch <= 'Z' ? ch + 32 : ch); }

IMP(strtol)
{
    const char *s = STR(c->r[0]);
    char *e;
    long long v = strtoll(s, &e, (int)c->r[2]);
    if (v > 0x7fffffffLL) v = 0x7fffffffLL;
    if (v < -0x80000000LL) v = -0x80000000LL;
    if (c->r[1]) M32(c->r[1]) = c->r[0] + (u32)(e - s);
    RET((s32)v);
}

IMP(strtoll)
{
    const char *s = STR(c->r[0]);
    char *e;
    long long v = strtoll(s, &e, (int)c->r[2]);
    if (c->r[1]) M32(c->r[1]) = c->r[0] + (u32)(e - s);
    RET64(v);
}

IMP(strtof)
{
    const char *s = STR(c->r[0]);
    char *e;
    float v = strtof(s, &e);
    if (c->r[1]) M32(c->r[1]) = c->r[0] + (u32)(e - s);
    RETF(v);
}

/* glibc ctype table: unsigned short flags indexed -128..255 */
static u32 ctype_slot;
static void ctype_init(void)
{
    u32 tbl = g_calloc(384, 2);
    for (int ch = 0; ch < 256; ch++) {
        u16 f = 0;
        if (ch < 128) {
            if (isupper(ch)) f |= 0x100;
            if (islower(ch)) f |= 0x200;
            if (isalpha(ch)) f |= 0x400;
            if (isdigit(ch)) f |= 0x800;
            if (isxdigit(ch)) f |= 0x1000;
            if (isspace(ch)) f |= 0x2000;
            if (isprint(ch)) f |= 0x4000;
            if (isgraph(ch)) f |= 0x8000;
            if (ch == ' ' || ch == '\t') f |= 0x1;
            if (iscntrl(ch)) f |= 0x2;
            if (ispunct(ch)) f |= 0x4;
            if (isalnum(ch)) f |= 0x8;
        }
        M16(tbl + 2 * (ch + 128)) = f;
    }
    ctype_slot = g_malloc(4);
    M32(ctype_slot) = tbl + 256;
}
IMP(__ctype_b_loc) { RET(ctype_slot); }

/* glibc random() TYPE_3 */
static CRITICAL_SECTION rand_cs;
static s32 rnd[34];
static int rnd_i;
static void rnd_seed(u32 seed)
{
    s32 r[344];
    if (!seed) seed = 1;
    r[0] = (s32)seed;
    for (int i = 1; i < 31; i++) {
        s64 v = (16807LL * r[i - 1]) % 2147483647;
        if (v < 0) v += 2147483647;
        r[i] = (s32)v;
    }
    for (int i = 31; i < 34; i++) r[i] = r[i - 31];
    for (int i = 34; i < 344; i++) r[i] = (s32)((u32)r[i - 31] + (u32)r[i - 3]);
    for (int i = 0; i < 34; i++) rnd[i] = r[310 + i];
    rnd_i = 0;
}
static u32 rnd_next(void)
{
    /* rnd holds the last 34 values, rnd_i is the oldest slot */
    s32 v = (s32)((u32)rnd[(rnd_i + 34 - 31) % 34] + (u32)rnd[(rnd_i + 34 - 3) % 34]);
    rnd[rnd_i] = v;
    rnd_i = (rnd_i + 1) % 34;
    return (u32)v >> 1;
}
IMP(srand) { EnterCriticalSection(&rand_cs); rnd_seed(c->r[0]); LeaveCriticalSection(&rand_cs); }
IMP(rand) { EnterCriticalSection(&rand_cs); u32 v = rnd_next(); LeaveCriticalSection(&rand_cs); RET(v); }

/* qsort with a guest comparator */
static __declspec(thread) CPU *qs_c;
static __declspec(thread) u32 qs_fn;
static int qs_thunk(const void *a, const void *b) { return (int)(s32)rt_call_guest(qs_c, qs_fn, 2, GA(a), GA(b)); }
IMP(qsort)
{
    CPU *oc = qs_c; u32 of = qs_fn;
    qs_c = c; qs_fn = c->r[3];
    if (c->r[1] > 1) qsort(HP(c->r[0]), c->r[1], c->r[2], qs_thunk);
    qs_c = oc; qs_fn = of;
}

/* ------------------------------------------------------------------ stdio */
#define FMAGIC 0x46494C45u
static FILE *ftab[256];
static CRITICAL_SECTION f_cs;
static u32 g_stdin, g_stdout, g_stderr;

static u32 file_new(FILE *f)
{
    EnterCriticalSection(&f_cs);
    int k;
    for (k = 3; k < 256 && ftab[k]; k++) ;
    if (k == 256) { LeaveCriticalSection(&f_cs); return 0; }
    ftab[k] = f;
    LeaveCriticalSection(&f_cs);
    u32 tok = g_calloc(1, 16);
    M32(tok) = (u32)k;
    M32(tok + 4) = FMAGIC;
    return tok;
}

FILE *file_host(u32 gf)
{
    if (!gf || M32(gf + 4) != FMAGIC || M32(gf) >= 256) return NULL;
    return ftab[M32(gf)];
}

static int is_console(FILE *f) { return f == stdout || f == stderr; }

static void out_write(FILE *f, const char *s, size_t n)
{
    if (is_console(f)) rt_log("%.*s", (int)n, s);
    else fwrite(s, 1, n, f);
}

/* virtual /proc and /sys files */
static const char *vfile(const char *abs_)
{
    if (!strcmp(abs_, "/proc/cpuinfo"))
        return "processor\t: 0\nmodel name\t: ARMv7 Processor rev 4 (v7l)\nHardware\t: BCM2835\nRevision\t: a02082\nSerial\t\t: 0000000000000000\nModel\t\t: Raspberry Pi 3 Model B Rev 1.2\n";
    if (strstr(abs_, "/cpufreq/scaling_cur_freq") || strstr(abs_, "/cpufreq/cpuinfo_cur_freq")) return "1200000\n";
    if (strstr(abs_, "/cpufreq/scaling_max_freq")) return "1200000\n";
    if (!strcmp(abs_, "/sys/class/thermal/thermal_zone0/temp")) return "45000\n";
    return NULL;
}

IMP(fopen)
{
    const char *path = STR(c->r[0]), *mode = STR(c->r[1]);
    char abs_[1024], host[1200], m[16];
    path_guest_abs(abs_, sizeof abs_, path);
    const char *vf = vfile(abs_);
    FILE *f = NULL;
    if (vf) {
        f = tmpfile();
        if (f) { fputs(vf, f); rewind(f); }
    } else if (!strncmp(abs_, "/sys/class/gpio", 15)) {
        f = tmpfile();   /* export / direction writes are swallowed */
    } else if (!strncmp(abs_, "/proc/", 6) || !strncmp(abs_, "/sys/", 5) || !strncmp(abs_, "/dev/", 5)) {
        SET_ERRNO(G_ENOENT);
        RET(0);
        return;
    } else {
        size_t k = 0;
        for (const char *q = mode; *q && k < 12; q++) if (*q != 'b' && *q != 't') m[k++] = *q;
        m[k++] = 'b'; m[k] = 0;
        path_host(host, sizeof host, path);
        f = fopen(host, m);
    }
    if (!f) { SET_ERRNO(rt_errno_from_host(errno)); RET(0); return; }
    u32 tok = file_new(f);
    if (!tok) { fclose(f); SET_ERRNO(G_ENOMEM); }
    RET(tok);
}

IMP(fclose)
{
    u32 gf = c->r[0];
    FILE *f = file_host(gf);
    if (!f) { RET(-1); return; }
    int r = 0;
    if (!is_console(f) && f != stdin) {
        r = fclose(f);
        EnterCriticalSection(&f_cs);
        ftab[M32(gf)] = NULL;
        LeaveCriticalSection(&f_cs);
        M32(gf + 4) = 0;
        g_free(gf);
    }
    RET(r);
}

IMP(fflush) { FILE *f = c->r[0] ? file_host(c->r[0]) : NULL; if (f && !is_console(f)) fflush(f); RET(0); }
IMP(fileno) { FILE *f = file_host(c->r[0]); RET(f == stdin ? 0 : f == stdout ? 1 : f == stderr ? 2 : 100 + M32(c->r[0])); }
IMP(fread) { FILE *f = file_host(c->r[3]); RET(f ? fread(HP(c->r[0]), c->r[1], c->r[2], f) : 0); }
IMP(fwrite)
{
    FILE *f = file_host(c->r[3]);
    if (!f) { RET(0); return; }
    if (is_console(f)) { out_write(f, HP(c->r[0]), (size_t)c->r[1] * c->r[2]); RET(c->r[2]); return; }
    RET(fwrite(HP(c->r[0]), c->r[1], c->r[2], f));
}
IMP(fseek) { FILE *f = file_host(c->r[0]); RET(f ? fseek(f, (s32)c->r[1], (int)c->r[2]) : -1); }
IMP(ftell) { FILE *f = file_host(c->r[0]); RET(f ? (u32)ftell(f) : (u32)-1); }
IMP(fputc) { FILE *f = file_host(c->r[1]); char ch = (char)c->r[0]; if (f) out_write(f, &ch, 1); RET((u8)ch); }
IMP(putchar) { char ch = (char)c->r[0]; out_write(stdout, &ch, 1); RET((u8)ch); }
IMP(puts) { const char *s = STR(c->r[0]); out_write(stdout, s, strlen(s)); out_write(stdout, "\n", 1); RET(1); }
IMP(perror)
{
    const char *s = STR(c->r[0]);
    const char *t = err_text((int)M32(c->errno_ga));
    rt_log("%s%s%s\n", s ? s : "", s && *s ? ": " : "", t ? t : "error");
}

IMP(getline)
{
    u32 lp = c->r[0], np = c->r[1];
    FILE *f = file_host(c->r[2]);
    if (!f) { RET(-1); return; }
    u32 buf = M32(lp), cap = M32(np);
    u32 n = 0;
    int ch;
    for (;;) {
        ch = fgetc(f);
        if (ch == EOF) break;
        if (n + 2 > cap || !buf) {
            cap = cap < 120 ? 120 : cap * 2;
            buf = g_realloc(buf, cap);
            M32(lp) = buf; M32(np) = cap;
        }
        M8(buf + n++) = (u8)ch;
        if (ch == '\n') break;
    }
    if (!n) { RET(-1); return; }
    M8(buf + n) = 0;
    RET(n);
}

static void do_printf(CPU *c, FILE *f, u32 fmt, VaCur *va)
{
    char *s;
    int n = g_vformat(&s, STR(fmt), va);
    if (f) out_write(f, s, n);
    free(s);
    RET(n);
}

IMP(printf) { VaCur v; va_from_regs(&v, c, 1); do_printf(c, stdout, c->r[0], &v); }
IMP(fprintf) { VaCur v; va_from_regs(&v, c, 2); do_printf(c, file_host(c->r[0]), c->r[1], &v); }
IMP(vfprintf) { VaCur v; va_from_list(&v, c, c->r[2]); do_printf(c, file_host(c->r[0]), c->r[1], &v); }
IMP(sprintf)
{
    VaCur v; char *s;
    va_from_regs(&v, c, 2);
    int n = g_vformat(&s, STR(c->r[1]), &v);
    memcpy(HP(c->r[0]), s, n + 1);
    free(s);
    RET(n);
}
IMP(vsprintf)
{
    VaCur v; char *s;
    va_from_list(&v, c, c->r[2]);
    int n = g_vformat(&s, STR(c->r[1]), &v);
    memcpy(HP(c->r[0]), s, n + 1);
    free(s);
    RET(n);
}

/* ------------------------------------------------------------------ files and directories */
IMP(mkdir)
{
    char host[1200];
    path_host(host, sizeof host, STR(c->r[0]));
    if (CreateDirectoryA(host, NULL)) { RET(0); return; }
    SET_ERRNO(GetLastError() == ERROR_ALREADY_EXISTS ? G_EEXIST : G_ENOENT);
    RET(-1);
}

IMP(remove)
{
    char host[1200];
    path_host(host, sizeof host, STR(c->r[0]));
    if (DeleteFileA(host) || RemoveDirectoryA(host)) { RET(0); return; }
    SET_ERRNO(G_ENOENT);
    RET(-1);
}

IMP(chdir)
{
    char abs_[1024], host[1200];
    path_guest_abs(abs_, sizeof abs_, STR(c->r[0]));
    path_host(host, sizeof host, abs_);
    DWORD a = GetFileAttributesA(host);
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) { SET_ERRNO(G_ENOENT); RET(-1); return; }
    strcpy(g_cwd, abs_);
    RET(0);
}

IMP(getcwd)
{
    u32 buf = c->r[0], sz = c->r[1];
    size_t n = strlen(g_cwd) + 1;
    if (!buf) { buf = g_malloc(sz > n ? sz : (u32)n); }
    else if (n > sz) { SET_ERRNO(34); RET(0); return; }
    memcpy(HP(buf), g_cwd, n);
    RET(buf);
}

static u32 dot_str;
IMP(dirname)
{
    u32 p = c->r[0];
    if (!p || !M8(p)) { RET(dot_str); return; }
    char *s = HP(p);
    char *e = s + strlen(s);
    while (e > s + 1 && e[-1] == '/') e--;
    while (e > s && e[-1] != '/') e--;
    if (e == s) { RET(dot_str); return; }
    while (e > s + 1 && e[-1] == '/') e--;
    *e = 0;
    if (e == s) { s[0] = '/'; s[1] = 0; }
    RET(p);
}

IMP(__xpg_basename)
{
    u32 p = c->r[0];
    if (!p || !M8(p)) { RET(dot_str); return; }
    char *s = HP(p);
    size_t n = strlen(s);
    while (n > 1 && s[n - 1] == '/') s[--n] = 0;
    char *b = strrchr(s, '/');
    if (b && b[1]) RET(p + (u32)(b + 1 - s));
    else RET(p);
}

IMP(alphasort)
{
    const char *a = HP(M32(c->r[0]) + 11), *b = HP(M32(c->r[1]) + 11);
    RET(strcmp(a, b));
}

static __declspec(thread) CPU *sd_c;
static __declspec(thread) u32 sd_fn;
static int sd_thunk(const void *a, const void *b) { return (int)(s32)rt_call_guest(sd_c, sd_fn, 2, GA(a), GA(b)); }

/* scandir(dir, namelist, filter, compar): struct dirent (armhf) = ino u32, off s32, reclen u16, type u8, name[256] */
IMP(scandir)
{
    u32 dirp = c->r[0], nlp = c->r[1], filt = c->r[2], cmp = c->r[3];
    char host[1200], pat[1210];
    path_host(host, sizeof host, STR(dirp));
    snprintf(pat, sizeof pat, "%s\\*", host);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) { SET_ERRNO(G_ENOENT); RET(-1); return; }
    u32 cap = 16, n = 0;
    u32 list = g_malloc(cap * 4);
    do {
        u32 e = g_calloc(1, 268);
        M32(e) = n + 1;
        M16(e + 8) = 268;
        M8(e + 10) = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 4 : 8;
        strncpy(HP(e + 11), fd.cFileName, 255);
        if (filt && !rt_call_guest(c, filt, 1, e)) { g_free(e); continue; }
        if (n == cap) { cap *= 2; list = g_realloc(list, cap * 4); }
        M32(list + 4 * n++) = e;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    if (cmp && n > 1) {
        CPU *oc = sd_c; u32 of = sd_fn;
        sd_c = c; sd_fn = cmp;
        qsort(HP(list), n, 4, sd_thunk);
        sd_c = oc; sd_fn = of;
    }
    M32(nlp) = list;
    RET(n);
}

IMP(mount) { rt_log("[rt] mount(%s, %s) refused\n", STR(c->r[0]) ? STR(c->r[0]) : "", STR(c->r[1]) ? STR(c->r[1]) : ""); SET_ERRNO(G_EPERM); RET(-1); }
IMP(umount) { SET_ERRNO(G_EINVAL); RET(-1); }
IMP(sync) { }
/* armhf struct stat (88 bytes): dev u64 @0, ino @12, mode @16, nlink @20, uid @24, gid @28, rdev u64 @32,
 * size s32 @44, blksize @48, blocks @52, atim @56, mtim @64, ctim @72 */
static void fill_stat(u32 st, int dir, u64 size, FILETIME mt)
{
    memset(HP(st), 0, 88);
    s64 t = (s64)((((u64)mt.dwHighDateTime << 32) | mt.dwLowDateTime) - 116444736000000000ULL);
    M32(st + 12) = 1;
    M32(st + 16) = dir ? 040755 : 0100644;
    M32(st + 20) = 1;
    M32(st + 44) = (u32)(size > 0x7fffffff ? 0x7fffffff : size);
    M32(st + 48) = 4096;
    M32(st + 52) = (u32)((size + 511) / 512);
    for (int k = 0; k < 3; k++) { M32(st + 56 + 8 * k) = (u32)(t / 10000000); M32(st + 60 + 8 * k) = (u32)(t % 10000000 * 100); }
}

/* __xstat(ver, path, struct stat *) */
IMP(__xstat)
{
    char host[1200];
    WIN32_FILE_ATTRIBUTE_DATA a;
    path_host(host, sizeof host, STR(c->r[1]));
    if (!GetFileAttributesExA(host, GetFileExInfoStandard, &a)) { SET_ERRNO(G_ENOENT); RET(-1); return; }
    fill_stat(c->r[2], !!(a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY), ((u64)a.nFileSizeHigh << 32) | a.nFileSizeLow,
              a.ftLastWriteTime);
    RET(0);
}

void rt_fill_stat(u32 st, int dir, u64 size, FILETIME mt) { fill_stat(st, dir, size, mt); }

/* ------------------------------------------------------------------ time */
static LARGE_INTEGER qpf, qp0;

static void mono_now(s64 *sec, s64 *nsec)
{
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    s64 d = t.QuadPart - qp0.QuadPart;
    *sec = d / qpf.QuadPart + 1000;   /* never 0: some code treats 0 as unset */
    *nsec = (d % qpf.QuadPart) * 1000000000LL / qpf.QuadPart;
}

static s64 unix_now_100ns(void)
{
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    return (s64)((((u64)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 116444736000000000ULL);
}

IMP(clock_gettime)
{
    u32 clk = c->r[0], ts = c->r[1];
    s64 s, ns;
    if (clk == 0 || clk == 5 || clk == 8) {
        s64 t = unix_now_100ns();
        s = t / 10000000; ns = (t % 10000000) * 100;
    } else mono_now(&s, &ns);
    M32(ts) = (u32)s;
    M32(ts + 4) = (u32)ns;
    RET(0);
}

IMP(time)
{
    u32 t = (u32)(unix_now_100ns() / 10000000);
    if (c->r[0]) M32(c->r[0]) = t;
    RET(t);
}

static u32 tm_buf, asc_buf;
IMP(localtime)
{
    time_t t = (time_t)(s32)M32(c->r[0]);
    struct tm tmv;
    localtime_s(&tmv, &t);
    s32 *g = HP(tm_buf);
    g[0] = tmv.tm_sec; g[1] = tmv.tm_min; g[2] = tmv.tm_hour; g[3] = tmv.tm_mday; g[4] = tmv.tm_mon;
    g[5] = tmv.tm_year; g[6] = tmv.tm_wday; g[7] = tmv.tm_yday; g[8] = tmv.tm_isdst; g[9] = 0; g[10] = 0;
    RET(tm_buf);
}

IMP(asctime)
{
    static const char wd[] = "SunMonTueWedThuFriSat", mn[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const s32 *g = HP(c->r[0]);
    snprintf(HP(asc_buf), 32, "%.3s %.3s%3d %.2d:%.2d:%.2d %d\n", wd + 3 * (g[6] % 7), mn + 3 * (g[4] % 12),
             g[3], g[2], g[1], g[0], 1900 + g[5]);
    RET(asc_buf);
}

/* Set when the window is closed: sleeps end at once so the game's shutdown, which joins threads
 * that poll in long sleeps (the cec thread sleeps 15 s), finishes promptly. */
static HANDLE quit_ev;
void rt_quit_signal(void) { if (quit_ev) SetEvent(quit_ev); }

void rt_usleep(u32 us)
{
    static __declspec(thread) HANDLE tmr;
    if (!us) { SwitchToThread(); return; }
    if (!tmr) tmr = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    if (tmr) {
        LARGE_INTEGER due;
        due.QuadPart = -(LONGLONG)us * 10;
        if (SetWaitableTimer(tmr, &due, 0, NULL, NULL, FALSE)) {
            HANDLE hs[2] = { tmr, quit_ev };
            WaitForMultipleObjects(quit_ev ? 2 : 1, hs, FALSE, INFINITE);
            return;
        }
    }
    if (quit_ev) WaitForSingleObject(quit_ev, (us + 999) / 1000);
    else Sleep((us + 999) / 1000);
}
IMP(usleep) { rt_usleep(c->r[0]); RET(0); }

/* ------------------------------------------------------------------ process */
u32 sig_handlers[65];
static u32 locale_c;

IMP(exit) { rt_exit((int)c->r[0]); }
IMP(fork) { rt_log("[rt] fork() -> pretending to be the parent\n"); RET(4242); }
IMP(execlp) { rt_log("[rt] execlp(%s) not supported\n", STR(c->r[0])); SET_ERRNO(G_ENOENT); RET(-1); }
IMP(system) { rt_log("[rt] system(\"%s\") skipped\n", c->r[0] ? STR(c->r[0]) : "(null)"); RET(c->r[0] ? 0 : 1); }
IMP(getpid) { RET(GetCurrentProcessId()); }
IMP(getppid) { RET(1); }
IMP(getuid) { RET(1000); }
IMP(raise) { rt_log("[rt] raise(%u) ignored\n", c->r[0]); RET(0); }
IMP(setlocale) { RET(locale_c); }
IMP(syscall) { rt_log("[rt] syscall(%u) refused\n", c->r[0]); SET_ERRNO(G_ENOSYS); RET(-1); }
IMP(sigaction)
{
    u32 sig = c->r[0], act = c->r[1], old = c->r[2];
    if (old) { memset(HP(old), 0, 140); if (sig < 65) M32(old) = sig_handlers[sig]; }
    if (act && sig < 65) sig_handlers[sig] = M32(act);
    RET(0);
}
IMP(sysinfo)
{
    u32 p = c->r[0];
    memset(HP(p), 0, 64);
    M32(p) = (u32)(GetTickCount64() / 1000);
    M32(p + 16) = 1024u << 20;   /* totalram */
    M32(p + 20) = 768u << 20;    /* freeram */
    M16(p + 40) = 100;           /* procs */
    M32(p + 52) = 1;             /* mem_unit */
    RET(0);
}
IMP(__gmon_start__) { }

/* ------------------------------------------------------------------ math */
IMP(asinf) { RETF(asinf(FARG(0))); }
IMP(atanf) { RETF(atanf(FARG(0))); }
IMP(cosf) { RETF(cosf(FARG(0))); }
IMP(sinf) { RETF(sinf(FARG(0))); }
IMP(sqrtf) { RETF(sqrtf(FARG(0))); }
IMP(truncf) { RETF(truncf(FARG(0))); }
IMP(fmaxf) { RETF(fmaxf(FARG(0), FARG(1))); }
IMP(fminf) { RETF(fminf(FARG(0), FARG(1))); }
IMP(fmodf) { RETF(fmodf(FARG(0), FARG(1))); }
IMP(sin) { RETD(sin(DARG(0))); }
IMP(sqrt) { RETD(sqrt(DARG(0))); }
IMP(fmod) { RETD(fmod(DARG(0), DARG(1))); }

/* ------------------------------------------------------------------ SHA1 (OpenSSL one-shot) */
static u32 rol(u32 v, int n) { return (v << n) | (v >> (32 - n)); }
static void sha1(const u8 *d, size_t n, u8 out[20])
{
    u32 h[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    u64 bits = (u64)n * 8;
    size_t total = ((n + 9 + 63) / 64) * 64;
    u8 *m = calloc(1, total);
    memcpy(m, d, n);
    m[n] = 0x80;
    for (int k = 0; k < 8; k++) m[total - 1 - k] = (u8)(bits >> (8 * k));
    for (size_t off = 0; off < total; off += 64) {
        u32 w[80];
        for (int t = 0; t < 16; t++)
            w[t] = ((u32)m[off + 4 * t] << 24) | ((u32)m[off + 4 * t + 1] << 16) | ((u32)m[off + 4 * t + 2] << 8) | m[off + 4 * t + 3];
        for (int t = 16; t < 80; t++) w[t] = rol(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1);
        u32 a = h[0], b = h[1], cc = h[2], dd = h[3], e = h[4];
        for (int t = 0; t < 80; t++) {
            u32 f, k;
            if (t < 20) { f = (b & cc) | (~b & dd); k = 0x5A827999; }
            else if (t < 40) { f = b ^ cc ^ dd; k = 0x6ED9EBA1; }
            else if (t < 60) { f = (b & cc) | (b & dd) | (cc & dd); k = 0x8F1BBCDC; }
            else { f = b ^ cc ^ dd; k = 0xCA62C1D6; }
            u32 tmp = rol(a, 5) + f + e + k + w[t];
            e = dd; dd = cc; cc = rol(b, 30); b = a; a = tmp;
        }
        h[0] += a; h[1] += b; h[2] += cc; h[3] += dd; h[4] += e;
    }
    free(m);
    for (int k = 0; k < 5; k++) { out[4 * k] = (u8)(h[k] >> 24); out[4 * k + 1] = (u8)(h[k] >> 16); out[4 * k + 2] = (u8)(h[k] >> 8); out[4 * k + 3] = (u8)h[k]; }
}
static u32 sha_buf;
IMP(SHA1)
{
    u32 md = c->r[2] ? c->r[2] : sha_buf;
    sha1(HP(c->r[0]), c->r[1], HP(md));
    RET(md);
}

/* ------------------------------------------------------------------ init */
void libc_init(CPU *c)
{
    quit_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    InitializeCriticalSection(&rand_cs);
    InitializeCriticalSection(&f_cs);
    QueryPerformanceFrequency(&qpf);
    QueryPerformanceCounter(&qp0);
    timeBeginPeriod(1);
    rnd_seed(1);
    ctype_init();
    errbuf = g_calloc(1, 256);
    tm_buf = g_calloc(1, 64);
    asc_buf = g_calloc(1, 32);
    sha_buf = g_calloc(1, 32);
    dot_str = g_strdup(".");
    locale_c = g_strdup("C");
    ftab[0] = stdin; ftab[1] = stdout; ftab[2] = stderr;
    for (int k = 0; k < 3; k++) {
        u32 tok = g_calloc(1, 16);
        M32(tok) = (u32)k;
        M32(tok + 4) = FMAGIC;
        if (k == 0) g_stdin = tok; else if (k == 1) g_stdout = tok; else g_stderr = tok;
    }
    M32(0x8d000) = g_stdin;    /* R_ARM_COPY slots */
    M32(0x8cff8) = g_stdout;
    M32(0x8d008) = g_stderr;
}
