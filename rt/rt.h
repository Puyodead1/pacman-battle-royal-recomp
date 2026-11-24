/* Shared runtime declarations for the chomp Win64 port. */
#pragma once
#include "cpu.h"
#include <stdio.h>
#include <stdarg.h>

/* ---- import argument access (AAPCS-VFP) */
#define ARG(n) ((n) < 4 ? c->r[n] : M32(c->r[13] + 4u * ((n) - 4)))
#define RET(v) (c->r[0] = (u32)(v))
#define RET64(v) do { u64 v_ = (u64)(v); c->r[0] = (u32)v_; c->r[1] = (u32)(v_ >> 32); } while (0)
#define FARG(n) (c->v.s[n])
#define DARG(n) (c->v.d[n])
#define RETF(x_) (c->v.s[0] = (float)(x_))
#define RETD(x_) (c->v.d[0] = (double)(x_))
#define PTR(a) ((a) ? HP(a) : NULL)
#define STR(a) ((const char *)PTR(a))
#define IMP(name) void IMP_##name(CPU *c)

/* guest errno values (Linux) */
enum { G_EPERM = 1, G_ENOENT = 2, G_EINTR = 4, G_EIO = 5, G_EBADF = 9, G_EAGAIN = 11, G_ENOMEM = 12, G_EACCES = 13,
       G_EEXIST = 17, G_ENOTDIR = 20, G_EISDIR = 21, G_EINVAL = 22, G_ENOTTY = 25, G_ENOSYS = 38, G_ETIMEDOUT = 110,
       G_ENXIO = 6, G_EAFNOSUPPORT = 97 };
#define SET_ERRNO(e) (M32(c->errno_ga) = (u32)(e))
int rt_errno_from_host(int e);

/* ---- main.c */
extern __declspec(thread) CPU *rt_cpu;
extern char rt_root[];          /* host directory that guest "/" maps to (parent of the game folder) */
extern char rt_savedir[];       /* the game folder: chomp.exe, assets, eeprom.bin, rt.log */void rt_log(const char *fmt, ...);
__declspec(noreturn) void rt_fatal(const char *fmt, ...);
CPU *rt_new_cpu(u32 stack_size);
u32 rt_call_guest(CPU *c, u32 fn, int nargs, ...);   /* integer args, returns r0 */
GFn rt_lookup(u32 addr);
void rt_exit(int code);
int rt_getenv_int(const char *name, int def);

/* ---- heap.c: guest allocator */
void heap_init(void);
u32 g_malloc(u32 n);
u32 g_calloc(u32 n, u32 sz);
u32 g_realloc(u32 a, u32 n);
void g_free(u32 a);
u32 g_strdup(const char *s);
u32 g_size(u32 a);
void g_commit(u32 a, u32 n);

/* ---- path.c: guest path -> host path */
void path_host(char *out, size_t cap, const char *gpath);
void path_set_cwd_host_name(const char *name);
void path_guest_abs(char *out, size_t cap, const char *gpath);
extern char g_cwd[];
void rt_usleep(u32 us);
u32 rt_host_cb(GFn f);

/* ---- fmt.c: printf family over guest varargs */
typedef struct VaCur { CPU *c; int nreg; u32 sp; u32 mem; int use_mem; } VaCur;
void va_from_regs(VaCur *v, CPU *c, int first);
void va_from_list(VaCur *v, CPU *c, u32 ap);
int g_vformat(char **out, const char *fmt, VaCur *va);   /* malloc'd host string, returns length */

/* ---- libc.c */
FILE *file_host(u32 gf);
void libc_init(CPU *c);

/* ---- hw.c: emulated devices and the fd table */
void hw_init(void);
extern volatile u16 kiosk_in[8];   /* active-high: bit0 right 1 left 2 down 3 up 4 push 8 coin1 9 coin2 */
extern volatile u8 oper_in;        /* operator buttons 0..3 */
extern volatile int test_btn;

/* ---- gl.c */
void gl_pump(void);
void gl_deliver_signals(CPU *c);
extern volatile int rt_quit;
void rt_quit_signal(void);     /* window closed: wake every sleeping thread for the shutdown */
extern u32 sig_handlers[65];
