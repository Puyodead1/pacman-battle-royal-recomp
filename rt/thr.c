/* pthreads over Win32. Guest mutexes and condition variables are keyed by their guest address
 * (a zero-filled object is a valid default-initialised one, so they are created on first use). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include "rt.h"

/* ------------------------------------------------------------------ object map */
typedef struct Obj { u32 ga; int kind; union { CRITICAL_SECTION cs; CONDITION_VARIABLE cv; } u; struct Obj *next; } Obj;
#define NB 1024
static Obj *bucket[NB];
static SRWLOCK map_lock = SRWLOCK_INIT;

static Obj *obj_get(u32 ga, int kind)
{
    u32 h = (ga >> 2) % NB;
    AcquireSRWLockShared(&map_lock);
    Obj *o;
    for (o = bucket[h]; o; o = o->next) if (o->ga == ga && o->kind == kind) break;
    ReleaseSRWLockShared(&map_lock);
    if (o) return o;
    AcquireSRWLockExclusive(&map_lock);
    for (o = bucket[h]; o; o = o->next) if (o->ga == ga && o->kind == kind) break;
    if (!o) {
        o = calloc(1, sizeof *o);
        o->ga = ga; o->kind = kind;
        if (kind == 0) InitializeCriticalSectionAndSpinCount(&o->u.cs, 400);
        else InitializeConditionVariable(&o->u.cv);
        o->next = bucket[h];
        bucket[h] = o;
    }
    ReleaseSRWLockExclusive(&map_lock);
    return o;
}

static void obj_drop(u32 ga, int kind)
{
    u32 h = (ga >> 2) % NB;
    AcquireSRWLockExclusive(&map_lock);
    for (Obj **pp = &bucket[h]; *pp; pp = &(*pp)->next) {
        Obj *o = *pp;
        if (o->ga == ga && o->kind == kind) {
            *pp = o->next;
            if (kind == 0) DeleteCriticalSection(&o->u.cs);
            free(o);
            break;
        }
    }
    ReleaseSRWLockExclusive(&map_lock);
}

IMP(pthread_mutex_init) { obj_drop(c->r[0], 0); obj_get(c->r[0], 0); RET(0); }
IMP(pthread_mutex_destroy) { obj_drop(c->r[0], 0); RET(0); }
IMP(pthread_mutex_lock) { EnterCriticalSection(&obj_get(c->r[0], 0)->u.cs); RET(0); }
IMP(pthread_mutex_unlock) { LeaveCriticalSection(&obj_get(c->r[0], 0)->u.cs); RET(0); }
IMP(pthread_cond_init) { obj_drop(c->r[0], 1); obj_get(c->r[0], 1); RET(0); }
IMP(pthread_cond_destroy) { obj_drop(c->r[0], 1); RET(0); }
IMP(pthread_cond_signal) { WakeConditionVariable(&obj_get(c->r[0], 1)->u.cv); RET(0); }

/* pthread_cond_timedwait(cond, mutex, abstime): abstime is CLOCK_REALTIME {s32 sec, s32 nsec} */
IMP(pthread_cond_timedwait)
{
    Obj *cv = obj_get(c->r[0], 1), *mx = obj_get(c->r[1], 0);
    u32 ts = c->r[2];
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    s64 now = (s64)((((u64)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 116444736000000000ULL); /* 100 ns */
    s64 due = (s64)(s32)M32(ts) * 10000000LL + (s64)(s32)M32(ts + 4) / 100;
    s64 ms = (due - now + 9999) / 10000;
    if (ms <= 0) { RET(G_ETIMEDOUT); return; }
    if (ms > 0x7ffffff0) ms = 0x7ffffff0;
    if (SleepConditionVariableCS(&cv->u.cv, &mx->u.cs, (DWORD)ms)) { RET(0); return; }
    RET(GetLastError() == ERROR_TIMEOUT ? G_ETIMEDOUT : G_EINVAL);
}

/* ------------------------------------------------------------------ threads */
typedef struct { HANDLE h; CPU *c; u32 fn, arg, ret; char name[16]; } Thr;
#define MAXT 64
static Thr thr[MAXT];
static CRITICAL_SECTION t_cs;
static INIT_ONCE t_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK t_init(PINIT_ONCE o, PVOID p, PVOID *x) { InitializeCriticalSection(&t_cs); return TRUE; }

static DWORD WINAPI thread_main(LPVOID p)
{
    Thr *t = p;
    CPU *c = t->c;
    rt_cpu = c;
    c->r[0] = t->arg;
    c->r[14] = 0;
    rt_call_ind(c, t->fn);
    t->ret = c->r[0];
    return 0;
}

/* pthread_create(pthread_t *out, attr, start, arg): pthread_t is the slot index + 1 */
IMP(pthread_create)
{
    InitOnceExecuteOnce(&t_once, t_init, NULL, NULL);
    EnterCriticalSection(&t_cs);
    int k;
    for (k = 1; k < MAXT && thr[k].c; k++) ;
    if (k == MAXT) { LeaveCriticalSection(&t_cs); RET(G_EAGAIN); return; }
    Thr *t = &thr[k];
    t->c = rt_new_cpu(8u << 20);
    t->fn = c->r[2];
    t->arg = c->r[3];
    LeaveCriticalSection(&t_cs);
    M32(c->r[0]) = (u32)k + 1;
    t->h = CreateThread(NULL, 64u << 20, thread_main, t, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (!t->h) { t->c = NULL; RET(G_EAGAIN); return; }
    RET(0);
}

void gl_release(void);

IMP(pthread_join)
{
    u32 id = c->r[0] - 1;
    gl_release();   /* a thread that waits gives the GL context to the one it waits for */
    if (id >= MAXT || !thr[id].h) { RET(3); return; }   /* ESRCH */
    if (rt_quit) rt_log("[rt] joining thread %u \"%s\"\n", id, thr[id].name);
    WaitForSingleObject(thr[id].h, INFINITE);
    if (rt_quit) rt_log("[rt] joined thread %u\n", id);
    if (c->r[1]) M32(c->r[1]) = thr[id].ret;
    CloseHandle(thr[id].h);
    EnterCriticalSection(&t_cs);
    thr[id].h = NULL;
    thr[id].c = NULL;   /* the guest stack is leaked: joins are rare */
    LeaveCriticalSection(&t_cs);
    RET(0);
}

IMP(pthread_setname_np)
{
    u32 id = c->r[0] - 1;
    const char *n = STR(c->r[1]);
    if (id < MAXT && thr[id].h && n) {
        wchar_t w[64];
        MultiByteToWideChar(CP_UTF8, 0, n, -1, w, 64);
        SetThreadDescription(thr[id].h, w);
        snprintf(thr[id].name, sizeof thr[id].name, "%s", n);
        rt_log("[rt] thread %u is \"%s\"\n", id, n);
    }
    RET(0);
}

/* attributes: accepted and ignored (Windows schedules the threads) */
IMP(pthread_attr_init) { memset(HP(c->r[0]), 0, 36); RET(0); }
IMP(pthread_attr_destroy) { RET(0); }
IMP(pthread_attr_setinheritsched) { RET(0); }
IMP(pthread_attr_setschedparam) { RET(0); }
IMP(pthread_attr_setschedpolicy) { RET(0); }
IMP(pthread_attr_setscope) { RET(0); }
IMP(pthread_attr_getschedpolicy) { M32(c->r[1]) = 0; RET(0); }
IMP(pthread_getattr_np) { memset(HP(c->r[1]), 0, 36); RET(0); }
