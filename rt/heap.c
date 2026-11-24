/* Guest heap inside the 4 GB window: size-class free lists for small blocks, a coalescing extent
 * list for large ones. Every block has an 8-byte header (size, magic); payloads are 8-aligned. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include "rt.h"

#define HEAP_LO 0x00400000u
#define HEAP_HI 0xF0000000u
#define MAGIC 0xC40FB10Cu
#define NCLASS 40
#define SMALL_MAX 65536u
#define CHUNK (4u << 20)

static CRITICAL_SECTION hcs;
static u32 brk_, committed;
static u32 cls_size[NCLASS];
static u32 freelist[NCLASS];
typedef struct { u32 a, n; } Ext;
static Ext *ext;
static int next_, ext_cap;

void g_commit(u32 a, u32 n)
{
    if (!VirtualAlloc(GM + a, n, MEM_COMMIT, PAGE_READWRITE))
        rt_fatal("guest commit %08x+%x failed (%lu)", a, n, GetLastError());
}

void heap_init(void)
{
    InitializeCriticalSection(&hcs);
    u32 s = 16;
    for (int k = 0; k < NCLASS; k++) {
        cls_size[k] = s;
        s = (k & 1) ? s / 3 * 4 : s * 3 / 2;    /* 16 24 32 48 64 96 ... */
        s = (s + 7) & ~7u;
    }
    brk_ = committed = HEAP_LO;
}

static u32 sbrk_(u32 n)
{
    u32 a = brk_;
    if (n > HEAP_HI - brk_) return 0;
    brk_ += n;
    if (brk_ > committed) {
        u32 nc = (brk_ + CHUNK - 1) & ~(CHUNK - 1);
        g_commit(committed, nc - committed);
        committed = nc;
    }
    return a;
}

static int cls_of(u32 n)
{
    for (int k = 0; k < NCLASS; k++)
        if (cls_size[k] >= n) return k;
    return -1;
}

__declspec(noinline) static u32 large_alloc(u32 n)
{
    for (int k = 0; k < next_; k++) {
        if (ext[k].n >= n) {
            u32 a = ext[k].a;
            if (ext[k].n == n) { memmove(&ext[k], &ext[k + 1], (next_ - k - 1) * sizeof *ext); next_--; }
            else { ext[k].a += n; ext[k].n -= n; }
            return a;
        }
    }
    return sbrk_(n);
}

__declspec(noinline) static void large_free(u32 a, u32 n)
{
    int k = 0;
    while (k < next_ && ext[k].a < a) k++;
    if (k > 0 && ext[k - 1].a + ext[k - 1].n == a) {
        ext[k - 1].n += n;
        if (k < next_ && ext[k - 1].a + ext[k - 1].n == ext[k].a) {
            ext[k - 1].n += ext[k].n;
            memmove(&ext[k], &ext[k + 1], (next_ - k - 1) * sizeof *ext);
            next_--;
        }
        return;
    }
    if (k < next_ && a + n == ext[k].a) { ext[k].a = a; ext[k].n += n; return; }
    if (next_ == ext_cap) {
        ext_cap = ext_cap ? ext_cap * 2 : 256;
        ext = realloc(ext, ext_cap * sizeof *ext);
    }
    memmove(&ext[k + 1], &ext[k], (next_ - k) * sizeof *ext);
    ext[k].a = a; ext[k].n = n;
    next_++;
}

u32 g_malloc(u32 n)
{
    u32 a;
    if (n > 0xE0000000u) return 0;
    EnterCriticalSection(&hcs);
    if (n + 8 <= SMALL_MAX) {
        int k = cls_of(n + 8);
        if (freelist[k]) {
            a = freelist[k];
            freelist[k] = M32(a + 8);
        } else {
            a = sbrk_(cls_size[k]);
        }
        if (a) { M32(a) = (u32)k; M32(a + 4) = MAGIC; }
    } else {
        u32 sz = (n + 8 + 0xfff) & ~0xfffu;
        a = large_alloc(sz);
        if (a) { M32(a) = 0x80000000u | sz; M32(a + 4) = MAGIC; }
    }
    LeaveCriticalSection(&hcs);
    return a ? a + 8 : 0;
}

u32 g_size(u32 p)
{
    u32 h = M32(p - 8);
    return (h & 0x80000000u) ? (h & 0x7fffffffu) - 8 : cls_size[h] - 8;
}

void g_free(u32 p)
{
    if (!p) return;
    u32 a = p - 8;
    if (M32(a + 4) != MAGIC) { rt_log("[heap] free of bad pointer %08x\n", p); return; }
    u32 h = M32(a);
    if (!(h & 0x80000000u) && h >= NCLASS)
        rt_fatal("[heap] free(%08x): corrupt header %08x %08x", p, M32(a), M32(a + 4));
    EnterCriticalSection(&hcs);
    M32(a + 4) = 0;
    if (h & 0x80000000u) {
        large_free(a, h & 0x7fffffffu);
    } else {
        M32(p) = freelist[h];
        freelist[h] = a;
    }
    LeaveCriticalSection(&hcs);
}

u32 g_calloc(u32 n, u32 sz)
{
    u64 t = (u64)n * sz;
    if (t > 0xE0000000u) return 0;
    u32 p = g_malloc((u32)t);
    if (p) memset(HP(p), 0, (size_t)t);
    return p;
}

u32 g_realloc(u32 p, u32 n)
{
    if (!p) return g_malloc(n);
    if (!n) { g_free(p); return 0; }
    u32 old = g_size(p);
    if (n <= old && n >= old / 2) return p;
    u32 q = g_malloc(n);
    if (!q) return 0;
    memcpy(HP(q), HP(p), old < n ? old : n);
    g_free(p);
    return q;
}

u32 g_strdup(const char *s)
{
    size_t n = strlen(s) + 1;
    u32 p = g_malloc((u32)n);
    if (p) memcpy(HP(p), s, n);
    return p;
}
