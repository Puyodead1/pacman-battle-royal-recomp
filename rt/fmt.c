/* printf family over guest varargs (base AAPCS: variadic args in r0-r3 then the stack, 64-bit
 * values in an even register pair or an 8-aligned stack slot; a va_list is a pointer to memory). */
#include <stdlib.h>
#include <string.h>
#include "rt.h"

void va_from_regs(VaCur *v, CPU *c, int first)
{
    v->c = c; v->nreg = first; v->sp = c->r[13]; v->use_mem = 0; v->mem = 0;
}

void va_from_list(VaCur *v, CPU *c, u32 ap)
{
    v->c = c; v->use_mem = 1; v->mem = ap; v->nreg = 4; v->sp = 0;
}

static u32 va_u32(VaCur *v)
{
    if (v->use_mem) { u32 x = M32(v->mem); v->mem += 4; return x; }
    if (v->nreg < 4) return v->c->r[v->nreg++];
    u32 x = M32(v->sp); v->sp += 4; return x;
}

static u64 va_u64(VaCur *v)
{
    if (v->use_mem) {
        v->mem = (v->mem + 7) & ~7u;
        u64 x = M64(v->mem); v->mem += 8; return x;
    }
    if (v->nreg & 1) v->nreg++;
    if (v->nreg <= 2) {
        u64 x = v->c->r[v->nreg] | ((u64)v->c->r[v->nreg + 1] << 32);
        v->nreg += 2;
        return x;
    }
    v->nreg = 4;
    v->sp = (v->sp + 7) & ~7u;
    u64 x = M64(v->sp); v->sp += 8; return x;
}

typedef struct { char *b; size_t n, cap; } Buf;

static void put(Buf *b, const char *s, size_t n)
{
    if (b->n + n + 1 > b->cap) {
        b->cap = (b->n + n + 1) * 2 + 64;
        b->b = realloc(b->b, b->cap);
    }
    memcpy(b->b + b->n, s, n);
    b->n += n;
    b->b[b->n] = 0;
}

int g_vformat(char **out, const char *fmt, VaCur *va)
{
    Buf b = { 0 };
    put(&b, "", 0);
    const char *p = fmt;
    while (*p) {
        if (*p != '%') {
            const char *q = strchr(p, '%');
            size_t n = q ? (size_t)(q - p) : strlen(p);
            put(&b, p, n);
            p += n;
            continue;
        }
        if (p[1] == '%') { put(&b, "%", 1); p += 2; continue; }
        /* parse %[flags][width][.prec][length]conv */
        char spec[64];
        size_t sn = 0;
        spec[sn++] = '%';
        p++;
        while (*p && strchr("-+ #0'", *p)) {
            if (*p != '\'' && sn < 20) spec[sn++] = *p;   /* thousands grouping: not supported, dropped */
            p++;
        }
        if (*p == '*') { sn += snprintf(spec + sn, sizeof spec - sn, "%d", (int)va_u32(va)); p++; }
        else while (*p >= '0' && *p <= '9') { if (sn < 40) spec[sn++] = *p; p++; }
        if (*p == '.') {
            spec[sn++] = '.';
            p++;
            if (*p == '*') { sn += snprintf(spec + sn, sizeof spec - sn, "%d", (int)va_u32(va)); p++; }
            else while (*p >= '0' && *p <= '9') { if (sn < 50) spec[sn++] = *p; p++; }
        }
        int lng = 0;   /* 0 int, 1 long (32-bit), 2 long long, -1 short, -2 char */
        for (;;) {
            if (*p == 'l') { lng = lng == 1 ? 2 : 1; p++; }
            else if (*p == 'h') { lng = lng == -1 ? -2 : -1; p++; }
            else if (*p == 'z' || *p == 't' || *p == 'j') { lng = *p == 'j' ? 2 : 1; p++; }
            else if (*p == 'q' || *p == 'L') { lng = 2; p++; }
            else break;
        }
        char conv = *p ? *p++ : 0;
        char tmp[512];
        int n = 0;
        switch (conv) {
        case 'd': case 'i': case 'u': case 'x': case 'X': case 'o': {
            spec[sn++] = 'l'; spec[sn++] = 'l'; spec[sn++] = conv; spec[sn] = 0;
            u64 v;
            int sgn = conv == 'd' || conv == 'i';
            if (lng == 2) v = va_u64(va);
            else {
                u32 x = va_u32(va);
                if (lng == -1) x = sgn ? (u32)(s32)(s16)x : (u16)x;
                if (lng == -2) x = sgn ? (u32)(s32)(s8)x : (u8)x;
                v = sgn ? (u64)(s64)(s32)x : (u64)x;
            }
            n = snprintf(tmp, sizeof tmp, spec, v);
            break;
        }
        case 'c':
            spec[sn++] = 'c'; spec[sn] = 0;
            n = snprintf(tmp, sizeof tmp, spec, (int)(u8)va_u32(va));
            break;
        case 'p':
            n = snprintf(tmp, sizeof tmp, "0x%x", va_u32(va));
            break;
        case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A': {
            spec[sn++] = conv; spec[sn] = 0;
            u64 bits = va_u64(va);
            double d;
            memcpy(&d, &bits, 8);
            n = snprintf(tmp, sizeof tmp, spec, d);
            break;
        }
        case 's': {
            spec[sn++] = 's'; spec[sn] = 0;
            u32 a = va_u32(va);
            const char *s = a ? STR(a) : "(null)";
            int need = snprintf(NULL, 0, spec, s);
            if (need >= (int)sizeof tmp) {
                char *big = malloc(need + 1);
                snprintf(big, need + 1, spec, s);
                put(&b, big, need);
                free(big);
                n = 0;
            } else n = snprintf(tmp, sizeof tmp, spec, s);
            break;
        }
        case 'n':
            va_u32(va);
            break;
        case 'm':
            n = snprintf(tmp, sizeof tmp, "error %u", M32(va->c->errno_ga));
            break;
        default:
            break;
        }
        if (n > 0) put(&b, tmp, n < (int)sizeof tmp ? (size_t)n : sizeof tmp - 1);
    }
    *out = b.b;
    return (int)b.n;
}
