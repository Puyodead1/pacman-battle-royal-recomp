/* freeglut subset over Win32 + WGL, and the fixed-function GL calls the game makes.
 * The game drives its own loop (glutMainLoopEvent), renders in the display callback, and steps one
 * 1/60 s tick per displayed frame, so glutSwapBuffers paces frames to 60 Hz.
 * Keys: P1 arrows, Space/Z push, 5 coin | P2 WASD, Q push, 6 coin | 1-4 operator buttons | F2 TEST
 *       Alt+Enter or F11 fullscreen | F12 screenshot (shot_NNN.bmp in the root folder)
 * Env:  CHOMP_WINDOWED=1 ignore glutFullScreen | CHOMP_VSYNC=0/1 | CHOMP_FPS=1 log frame rate
 *       CHOMP_SHOT_EVERY=<seconds> with CHOMP_SHOT_DIR=<folder>: periodic screenshots (testing) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <GL/gl.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "rt.h"

void rt_usleep(u32 us);

volatile int rt_quit;
static HWND hwnd;
static HDC hdc;
static HGLRC hglrc;
static __declspec(thread) int on_gl;
static int win_w = 1920, win_h = 1080;      /* the game's framebuffer size */
static int cli_w, cli_h;
static int vp_x, vp_y, vp_w, vp_h;
static int vp_dirty = 1;
static int redisplay = 1;
static int fullscreen, want_windowed;
static int hide_cursor;
static RECT saved_rect;
static u32 display_fn, keyboard_fn;
static volatile int close_req;
static int shot_req, shot_no;
static double shot_every;
static char shot_dir[MAX_PATH];
static LARGE_INTEGER qpf;
static int vsync;

/* Threads: a private UI thread owns the window and pumps its messages. The GL context belongs to
 * one guest thread at a time: whoever draws takes it when it is free, and a thread gives it up
 * when it blocks in pthread_join (the game creates the window on its main thread, then renders
 * from its "video main" thread while main waits for it). */
static volatile LONG gl_owner;              /* owning thread id, 0 = free */
static char win_title[256];
static HANDLE ui_ready;
static volatile LONG chq[64];               /* typed characters for the guest keyboard callback */
static volatile LONG chq_w, chq_r;
#define WM_APP_FULLSCREEN (WM_APP + 1)

static int gl_acquire(void)
{
    if (on_gl) return 1;
    if (!hglrc) return 0;
    DWORD me = GetCurrentThreadId();
    if (InterlockedCompareExchange(&gl_owner, (LONG)me, 0) != 0) return 0;
    if (!wglMakeCurrent(hdc, hglrc)) { gl_owner = 0; return 0; }
    on_gl = 1;
    vp_dirty = 1;
    return 1;
}

void gl_release(void)
{
    if (!on_gl) return;
    glFinish();
    wglMakeCurrent(NULL, NULL);
    on_gl = 0;
    InterlockedExchange(&gl_owner, 0);
}

/* ------------------------------------------------------------------ input */
enum { B_RIGHT = 0, B_LEFT = 1, B_DOWN = 2, B_UP = 3, B_PUSH = 4, B_COIN1 = 8, B_COIN2 = 9 };
static void set_bit(int k, int bit, int down)
{
    if (down) kiosk_in[k] |= (u16)(1u << bit); else kiosk_in[k] &= (u16)~(1u << bit);
}

static void key_input(WPARAM vk, int down)
{
    switch (vk) {
    case VK_UP: set_bit(0, B_UP, down); break;
    case VK_DOWN: set_bit(0, B_DOWN, down); break;
    case VK_LEFT: set_bit(0, B_LEFT, down); break;
    case VK_RIGHT: set_bit(0, B_RIGHT, down); break;
    case VK_SPACE: case 'Z': set_bit(0, B_PUSH, down); break;
    case '5': set_bit(0, B_COIN1, down); break;
    case 'W': set_bit(1, B_UP, down); break;
    case 'S': set_bit(1, B_DOWN, down); break;
    case 'A': set_bit(1, B_LEFT, down); break;
    case 'D': set_bit(1, B_RIGHT, down); break;
    case 'Q': set_bit(1, B_PUSH, down); break;
    case '6': set_bit(1, B_COIN1, down); break;
    case '1': case '2': case '3': case '4':
        if (down) oper_in |= (u8)(1 << (vk - '1')); else oper_in &= (u8)~(1 << (vk - '1'));
        break;
    case VK_F2: test_btn = down; break;
    }
}

/* ------------------------------------------------------------------ window */
static void update_viewport(void)
{
    if (cli_w <= 0 || cli_h <= 0) return;
    double sx = (double)cli_w / win_w, sy = (double)cli_h / win_h, s = sx < sy ? sx : sy;
    vp_w = (int)(win_w * s + 0.5); vp_h = (int)(win_h * s + 0.5);
    vp_x = (cli_w - vp_w) / 2; vp_y = (cli_h - vp_h) / 2;
    vp_dirty = 1;
}

static void set_fullscreen(int on)
{
    if (on == fullscreen || !hwnd) return;
    if (on) {
        GetWindowRect(hwnd, &saved_rect);
        MONITORINFO mi = { sizeof mi };
        GetMonitorInfoA(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mi);
        SetWindowLongA(hwnd, GWL_STYLE, WS_POPUP | WS_VISIBLE);
        SetWindowPos(hwnd, HWND_TOP, mi.rcMonitor.left, mi.rcMonitor.top, mi.rcMonitor.right - mi.rcMonitor.left,
                     mi.rcMonitor.bottom - mi.rcMonitor.top, SWP_FRAMECHANGED | SWP_SHOWWINDOW);
    } else {
        SetWindowLongA(hwnd, GWL_STYLE, WS_OVERLAPPEDWINDOW | WS_VISIBLE);
        SetWindowPos(hwnd, HWND_NOTOPMOST, saved_rect.left, saved_rect.top, saved_rect.right - saved_rect.left,
                     saved_rect.bottom - saved_rect.top, SWP_FRAMECHANGED | SWP_SHOWWINDOW);
    }
    fullscreen = on;
}

static void clear_inputs(void)
{
    for (int k = 0; k < 8; k++) kiosk_in[k] = 0;
    oper_in = 0;
    test_btn = 0;
}

static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_CLOSE:
        /* the game shuts down on SIGINT (delivered by the render thread); a watchdog on this thread
         * ends the process if that stalls, and a second close ends it at once */
        if (close_req) rt_exit(0);
        close_req = 1;
        rt_quit = 1;
        rt_quit_signal();
        SetTimer(h, 1, 3000, NULL);
        return 0;
    case WM_TIMER:
        if (w == 1) { rt_log("[gl] shutdown did not finish in 3 s; exiting\n"); rt_exit(0); }
        break;
    case WM_SIZE: cli_w = LOWORD(l); cli_h = HIWORD(l); update_viewport(); return 0;
    case WM_KILLFOCUS: clear_inputs(); break;
    case WM_SETCURSOR:
        if (hide_cursor && LOWORD(l) == HTCLIENT) { SetCursor(NULL); return TRUE; }
        break;
    case WM_SYSKEYDOWN:
        if (w == VK_RETURN && !(l & (1 << 30))) { set_fullscreen(!fullscreen); return 0; }
        break;
    case WM_KEYDOWN:
        if (l & (1 << 30)) return 0;   /* auto-repeat */
        if (w == VK_F11) { set_fullscreen(!fullscreen); return 0; }
        if (w == VK_F12) { shot_req = 1; return 0; }
        key_input(w, 1);
        return 0;
    case WM_KEYUP:
        key_input(w, 0);
        return 0;
    case WM_CHAR:
        if (!(l & (1 << 30)) && chq_w - chq_r < 64) { chq[chq_w & 63] = (LONG)(u8)w; InterlockedIncrement(&chq_w); }
        return 0;
    case WM_APP_FULLSCREEN: set_fullscreen((int)w); return 0;
    case WM_ERASEBKGND: return 1;
    }
    return DefWindowProcA(h, m, w, l);
}

/* the UI thread pumps the window's messages; nothing to do on the game's threads */
void gl_pump(void) { }

static DWORD WINAPI ui_thread(LPVOID p)
{
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    WNDCLASSA wc = { 0 };
    wc.style = CS_OWNDC;
    wc.lpfnWndProc = wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.hCursor = LoadCursorA(NULL, IDC_ARROW);
    wc.hIcon = LoadIconA(wc.hInstance, MAKEINTRESOURCEA(1));
    wc.lpszClassName = "chomp";
    RegisterClassA(&wc);
    /* windowed size: the game's resolution, scaled down to fit the work area */
    RECT wa;
    SystemParametersInfoA(SPI_GETWORKAREA, 0, &wa, 0);
    int aw = (wa.right - wa.left) * 9 / 10, ah = (wa.bottom - wa.top) * 9 / 10;
    int w = win_w, h = win_h;
    if (w > aw || h > ah) {
        double s = (double)aw / w < (double)ah / h ? (double)aw / w : (double)ah / h;
        w = (int)(w * s); h = (int)(h * s);
    }
    RECT r = { 0, 0, w, h };
    AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, FALSE);
    hwnd = CreateWindowA("chomp", win_title, WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                         r.right - r.left, r.bottom - r.top, NULL, NULL, wc.hInstance, NULL);
    if (!hwnd) rt_fatal("CreateWindow failed (%lu)", GetLastError());
    ShowWindow(hwnd, SW_SHOW);
    RECT cr;
    GetClientRect(hwnd, &cr);
    cli_w = cr.right; cli_h = cr.bottom;
    update_viewport();
    SetEvent(ui_ready);
    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    return 0;
}

/* a close request becomes SIGINT for the game (its handler starts an orderly shutdown) */
void gl_deliver_signals(CPU *c)
{
    static DWORD first;
    if (!close_req) return;
    if (!first) {
        first = GetTickCount();
        u32 h = sig_handlers[2] > 1 ? sig_handlers[2] : sig_handlers[15];
        rt_log("[gl] window closed\n");
        if (h > 1) { rt_call_guest(c, h, 1, h == sig_handlers[2] ? 2u : 15u); return; }
        rt_exit(0);
    }
}

/* ------------------------------------------------------------------ GLUT */
IMP(glutInit) { }
IMP(glutInitDisplayMode) { }
IMP(glutInitWindowPosition) { }
IMP(glutInitWindowSize) { if ((s32)c->r[0] > 0 && (s32)c->r[1] > 0) { win_w = (int)c->r[0]; win_h = (int)c->r[1]; } }
IMP(glutSetOption) { }
IMP(glutLeaveGameMode) { }
IMP(glutSetCursor) { hide_cursor = c->r[0] == 101; }
IMP(glutDisplayFunc) { display_fn = c->r[0]; }
IMP(glutKeyboardFunc) { keyboard_fn = c->r[0]; }
IMP(glutPostRedisplay) { redisplay = 1; }
IMP(glutSetWindowTitle) { if (hwnd) SetWindowTextA(hwnd, STR(c->r[0])); }
IMP(glutFullScreen)
{
    if (want_windowed) { rt_log("[gl] staying windowed (CHOMP_WINDOWED)\n"); return; }
    if (hwnd) PostMessageA(hwnd, WM_APP_FULLSCREEN, 1, 0);
}

IMP(glutCreateWindow)
{
    QueryPerformanceFrequency(&qpf);
    want_windowed = rt_getenv_int("CHOMP_WINDOWED", 0);
    shot_every = rt_getenv_int("CHOMP_SHOT_EVERY", 0);
    const char *sd = getenv("CHOMP_SHOT_DIR");
    snprintf(shot_dir, sizeof shot_dir, "%s", sd && *sd ? sd : rt_savedir);
    snprintf(win_title, sizeof win_title, "%s", c->r[0] ? STR(c->r[0]) : "chomp");
    ui_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    CloseHandle(CreateThread(NULL, 0, ui_thread, NULL, 0, NULL));
    WaitForSingleObject(ui_ready, INFINITE);
    hdc = GetDC(hwnd);
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER,
                                  PFD_TYPE_RGBA, 32, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 24, 8, 0, PFD_MAIN_PLANE, 0, 0, 0, 0 };
    int pf = ChoosePixelFormat(hdc, &pfd);
    if (!pf || !SetPixelFormat(hdc, pf, &pfd)) rt_fatal("no usable OpenGL pixel format (%lu)", GetLastError());
    hglrc = wglCreateContext(hdc);
    if (!hglrc || !wglMakeCurrent(hdc, hglrc)) rt_fatal("cannot create an OpenGL context (%lu)", GetLastError());
    on_gl = 1;
    gl_owner = (LONG)GetCurrentThreadId();
    rt_log("[gl] %s / %s / %s, game resolution %dx%d\n", (const char *)glGetString(GL_VENDOR),
           (const char *)glGetString(GL_RENDERER), (const char *)glGetString(GL_VERSION), win_w, win_h);
    /* vsync only when the display runs at ~60 Hz (game speed = frame rate); otherwise timer pacing */
    DEVMODEA dm = { 0 };
    dm.dmSize = sizeof dm;
    EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dm);
    vsync = rt_getenv_int("CHOMP_VSYNC", dm.dmDisplayFrequency >= 59 && dm.dmDisplayFrequency <= 61);
    typedef BOOL(WINAPI * SwapIntervalFn)(int);
    SwapIntervalFn si = (SwapIntervalFn)wglGetProcAddress("wglSwapIntervalEXT");
    if (si) si(vsync ? 1 : 0);
    rt_log("[gl] display %lu Hz, vsync %s\n", dm.dmDisplayFrequency, vsync ? "on" : "off");
    RET(1);
}

IMP(glutGet)
{
    switch (c->r[0]) {
    case 102: case 200: RET(win_w); break;          /* GLUT_WINDOW_WIDTH, GLUT_SCREEN_WIDTH */
    case 103: case 201: RET(win_h); break;          /* GLUT_WINDOW_HEIGHT, GLUT_SCREEN_HEIGHT */
    case 700: { LARGE_INTEGER t; QueryPerformanceCounter(&t); RET((u32)(t.QuadPart * 1000 / qpf.QuadPart)); break; }
    default: rt_log("[gl] glutGet(%u) -> 0\n", c->r[0]); RET(0); break;
    }
}

static void save_shot(const char *path)
{
    int w = vp_w, h = vp_h;
    int stride = (w * 3 + 3) & ~3;
    u8 *px = malloc((size_t)stride * h);
    if (!px) return;
    glPixelStorei(GL_PACK_ALIGNMENT, 4);
    glReadBuffer(GL_BACK);
    glReadPixels(vp_x, cli_h - vp_y - vp_h, w, h, GL_BGR_EXT, GL_UNSIGNED_BYTE, px);
    FILE *f = fopen(path, "wb");
    if (f) {
        BITMAPFILEHEADER fh = { 0x4D42, (DWORD)(54 + stride * h), 0, 0, 54 };
        BITMAPINFOHEADER ih = { sizeof ih, w, h, 1, 24, BI_RGB, (DWORD)(stride * h), 2835, 2835, 0, 0 };
        fwrite(&fh, sizeof fh, 1, f);
        fwrite(&ih, sizeof ih, 1, f);
        fwrite(px, 1, (size_t)stride * h, f);
        fclose(f);
        rt_log("[gl] screenshot %s\n", path);
    }
    free(px);
}

static void pace(void)
{
    static s64 next;
    LARGE_INTEGER t;
    s64 period = qpf.QuadPart / 60;
    QueryPerformanceCounter(&t);
    if (vsync) period = period * 9 / 10;   /* the swap paces; this only caps a fast display */
    if (!next || t.QuadPart > next + 4 * period) next = t.QuadPart;
    next += period;
    for (;;) {
        QueryPerformanceCounter(&t);
        s64 left = next - t.QuadPart;
        if (left <= 0) break;
        s64 us = left * 1000000 / qpf.QuadPart;
        if (us > 1500) rt_usleep((u32)(us - 1000)); else SwitchToThread();
    }
}

IMP(glutSwapBuffers)
{
    static int frames;
    static LARGE_INTEGER t0;
    static double last_shot;
    if (!gl_acquire()) return;
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    if (!t0.QuadPart) t0 = t;
    double secs = (double)(t.QuadPart - t0.QuadPart) / qpf.QuadPart;
    if (shot_every > 0 && secs - last_shot >= shot_every) {
        last_shot = secs;
        char p[MAX_PATH + 32];
        snprintf(p, sizeof p, "%s\\shot_%03d.bmp", shot_dir, shot_no++);
        save_shot(p);
    }
    if (shot_req) {
        shot_req = 0;
        char p[MAX_PATH + 32];
        snprintf(p, sizeof p, "%s\\shot_%03d.bmp", rt_savedir, shot_no++);
        save_shot(p);
    }
    SwapBuffers(hdc);
    pace();
    static LARGE_INTEGER f0;
    frames++;
    if (!f0.QuadPart) f0 = t;
    double ft = (double)(t.QuadPart - f0.QuadPart) / qpf.QuadPart;
    if (ft >= 5.0) {
        if (rt_getenv_int("CHOMP_FPS", 0)) rt_log("[gl] %.1f fps\n", frames / ft);
        frames = 0;
        f0 = t;
    }
}

IMP(glutMainLoopEvent)
{
    while (chq_r != chq_w) {
        u32 ch = (u32)chq[chq_r & 63];
        InterlockedIncrement(&chq_r);
        if (keyboard_fn) rt_call_guest(c, keyboard_fn, 3, ch, 0u, 0u);
    }
    gl_deliver_signals(c);
    if (!redisplay || !display_fn || !gl_acquire()) { rt_usleep(1000); return; }
    redisplay = 0;
    if (vp_dirty) {
        vp_dirty = 0;
        glViewport(vp_x, cli_h - vp_y - vp_h, vp_w, vp_h);
        GLfloat cc[4];
        glGetFloatv(GL_COLOR_CLEAR_VALUE, cc);
        glClearColor(0, 0, 0, 1);
        for (int k = 0; k < 3; k++) { glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(hdc); }
        glClearColor(cc[0], cc[1], cc[2], cc[3]);
    }
    rt_call_guest(c, display_fn, 0);
}

/* ------------------------------------------------------------------ GL 1.1 passthrough */
#define GLCHK() do { if (!on_gl && !gl_acquire()) { gl_offthread(__func__); return; } } while (0)
static void gl_offthread(const char *fn)
{
    static int warned;
    if (!warned++) rt_log("[gl] %s called off the GL thread; ignored\n", fn);
}

IMP(glEnable)
{
    GLCHK();
    if (c->r[0] == 0x84F5) return;   /* GL_TEXTURE_RECTANGLE: the game binds 2D textures with 0..1 coords */
    glEnable(c->r[0]);
}
IMP(glDisable) { GLCHK(); if (c->r[0] != 0x84F5) glDisable(c->r[0]); }
IMP(glBlendFunc) { GLCHK(); glBlendFunc(c->r[0], c->r[1]); }
IMP(glTexEnvi) { GLCHK(); glTexEnvi(c->r[0], c->r[1], (GLint)c->r[2]); }
IMP(glMatrixMode) { GLCHK(); glMatrixMode(c->r[0]); }
IMP(glLoadIdentity) { GLCHK(); glLoadIdentity(); }
IMP(glPushMatrix) { GLCHK(); glPushMatrix(); }
IMP(glPopMatrix) { GLCHK(); glPopMatrix(); }
IMP(glTranslatef) { GLCHK(); glTranslatef(FARG(0), FARG(1), FARG(2)); }
IMP(glRotatef) { GLCHK(); glRotatef(FARG(0), FARG(1), FARG(2), FARG(3)); }
IMP(glScalef) { GLCHK(); glScalef(FARG(0), FARG(1), FARG(2)); }
IMP(glClearColor) { GLCHK(); glClearColor(FARG(0), FARG(1), FARG(2), FARG(3)); }
IMP(glClear) { GLCHK(); glClear(c->r[0]); }
IMP(glColor4ub) { GLCHK(); glColor4ub((GLubyte)c->r[0], (GLubyte)c->r[1], (GLubyte)c->r[2], (GLubyte)c->r[3]); }
IMP(glBegin) { GLCHK(); glBegin(c->r[0]); }
IMP(glEnd) { GLCHK(); glEnd(); }
IMP(glTexCoord2f) { GLCHK(); glTexCoord2f(FARG(0), FARG(1)); }
IMP(glVertex2i) { GLCHK(); glVertex2i((GLint)c->r[0], (GLint)c->r[1]); }
IMP(glBindTexture) { GLCHK(); glBindTexture(c->r[0], c->r[1]); }
IMP(glGenTextures) { GLCHK(); glGenTextures((GLsizei)c->r[0], (GLuint *)HP(c->r[1])); }
IMP(glDeleteTextures) { GLCHK(); glDeleteTextures((GLsizei)c->r[0], (const GLuint *)HP(c->r[1])); }
IMP(glPixelStorei) { GLCHK(); glPixelStorei(c->r[0], (GLint)c->r[1]); }
IMP(glTexParameteri) { GLCHK(); glTexParameteri(c->r[0], c->r[1], (GLint)c->r[2]); }
IMP(glTexImage2D)
{
    GLCHK();
    glTexImage2D(c->r[0], (GLint)c->r[1], (GLint)c->r[2], (GLsizei)c->r[3], (GLsizei)ARG(4), (GLint)ARG(5),
                 ARG(6), ARG(7), PTR(ARG(8)));
}
IMP(glAreTexturesResident)
{
    if (!on_gl && !gl_acquire()) { RET(0); return; }
    RET(glAreTexturesResident((GLsizei)c->r[0], (const GLuint *)HP(c->r[1]), (GLboolean *)HP(c->r[2])));
}
IMP(glGetError) { RET(on_gl || gl_acquire() ? glGetError() : 0); }

/* gluOrtho2D(left, right, bottom, top) */
IMP(gluOrtho2D) { GLCHK(); glOrtho(DARG(0), DARG(1), DARG(2), DARG(3), -1.0, 1.0); }

IMP(gluErrorString)
{
    static u32 strs[8];
    static const char *names[] = { "no error", "invalid enumerant", "invalid value", "invalid operation",
                                   "stack overflow", "stack underflow", "out of memory", "unknown error" };
    u32 e = c->r[0];
    int k = e == 0 ? 0 : (e >= 0x500 && e <= 0x505) ? (int)(e - 0x500 + 1) : 7;
    if (!strs[k]) strs[k] = g_strdup(names[k]);
    RET(strs[k]);
}
