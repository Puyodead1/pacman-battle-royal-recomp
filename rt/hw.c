/* Cabinet hardware and the POSIX fd layer.
 *   /dev/i2c-10      24Cxx EEPROM at 0x50, 2-byte addressing, 16 KB, backed by game\eeprom.bin
 *   /dev/spidev0.0   I/O board loop (12-byte transfers):
 *                    rx[7-j] = kiosk j inputs, active low: bits 0-3 stick, 4 push, 5/6 coin1/2;
 *                    bit 7 of rx[0..3] = board version id, bit 7 of rx[7..4] = operator buttons (active low);
 *                    rx[8..9] = previous tx[10..11], rx[10..11] = tx[0..1]
 *   /sys/class/gpio  gpio2 value = TEST button (active low); other writes are swallowed
 * Scripted input: when $CHOMP_CTL names a file, each change to it is applied on the next SPI poll:
 * lines "k<N> <hex>" (kiosk N input bits), "op <hex>" (operator buttons), "test 0|1". */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <io.h>
#include <errno.h>
#include "rt.h"

void path_guest_abs(char *out, size_t cap, const char *gpath);
void rt_usleep(u32 us);

#define EEPROM_SIZE 16384
#define HWVER_IDX 13          /* reported as "hardware version 0.2" */

volatile u16 kiosk_in[8];
volatile u8 oper_in;
volatile int test_btn;

enum { FD_FREE, FD_NULL, FD_FILE, FD_EEPROM, FD_SPI, FD_GPIO };
typedef struct { int kind; int hfd; char gpio_val; int gpio_done; } Fd;
#define NFD 256
static Fd fds[NFD];
static CRITICAL_SECTION fd_cs;

static u8 eeprom[EEPROM_SIZE];
static u32 i2c_ptr;
static char eeprom_path[MAX_PATH];
static u8 spi_prev10, spi_prev11;
static char ctl_path[MAX_PATH];
static FILETIME ctl_mtime;

void hw_init(void)
{
    InitializeCriticalSection(&fd_cs);
    for (int k = 0; k < 3; k++) fds[k].kind = FD_NULL;
    snprintf(eeprom_path, sizeof eeprom_path, "%s\\eeprom.bin", rt_savedir);
    FILE *f = fopen(eeprom_path, "rb");
    if (f) { fread(eeprom, 1, EEPROM_SIZE, f); fclose(f); }
    const char *cp = getenv("CHOMP_CTL");
    if (cp && *cp) snprintf(ctl_path, sizeof ctl_path, "%s", cp);
}

static void eeprom_save(u32 off, u32 n)
{
    FILE *f = fopen(eeprom_path, "r+b");
    if (!f) f = fopen(eeprom_path, "w+b");
    if (!f) { rt_log("[hw] cannot write %s\n", eeprom_path); return; }
    fseek(f, 0, SEEK_END);
    if (ftell(f) < EEPROM_SIZE) { fseek(f, 0, SEEK_SET); fwrite(eeprom, 1, EEPROM_SIZE, f); }
    else { fseek(f, off, SEEK_SET); fwrite(eeprom + off, 1, n, f); }
    fclose(f);
}

static void ctl_poll(void)
{
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!ctl_path[0] || !GetFileAttributesExA(ctl_path, GetFileExInfoStandard, &a)) return;
    if (!CompareFileTime(&a.ftLastWriteTime, &ctl_mtime)) return;
    ctl_mtime = a.ftLastWriteTime;
    FILE *f = fopen(ctl_path, "r");
    char line[64];
    if (!f) return;
    while (fgets(line, sizeof line, f)) {
        int k; unsigned v;
        if (sscanf(line, "k%d %x", &k, &v) == 2 && k >= 0 && k < 8) kiosk_in[k] = (u16)v;
        else if (sscanf(line, "op %x", &v) == 1) oper_in = (u8)v;
        else if (sscanf(line, "test %u", &v) == 1) test_btn = (int)v;
    }
    fclose(f);
    rt_log("[hw] ctl: k0=%03x k1=%03x op=%x test=%d\n", kiosk_in[0], kiosk_in[1], oper_in, test_btn);
}

static int fd_new(int kind)
{
    EnterCriticalSection(&fd_cs);
    int k;
    for (k = 3; k < NFD && fds[k].kind != FD_FREE; k++) ;
    if (k < NFD) { memset(&fds[k], 0, sizeof fds[k]); fds[k].kind = kind; fds[k].hfd = -1; }
    LeaveCriticalSection(&fd_cs);
    return k < NFD ? k : -1;
}

static Fd *fd_get(u32 fd) { return fd < NFD && fds[fd].kind != FD_FREE ? &fds[fd] : NULL; }

/* open(path, flags, mode) */
IMP(open)
{
    const char *path = STR(c->r[0]);
    u32 fl = c->r[1];
    char abs_[1024];
    path_guest_abs(abs_, sizeof abs_, path);
    int fd;
    if (!strncmp(abs_, "/sys/class/gpio", 15)) {
        int pin;
        fd = fd_new(FD_NULL);
        if (fd >= 0 && (fl & 3) == 0 && sscanf(abs_, "/sys/class/gpio/gpio%d/value", &pin) == 1) {
            fds[fd].kind = FD_GPIO;
            fds[fd].gpio_val = pin == 2 ? (test_btn ? '0' : '1') : '0';
        }
    } else if (!strcmp(abs_, "/dev/i2c-10")) {
        fd = fd_new(FD_EEPROM);
        i2c_ptr = 0;
    } else if (!strcmp(abs_, "/dev/spidev0.0")) {
        fd = fd_new(FD_SPI);
    } else if (!strcmp(abs_, "/dev/null")) {
        fd = fd_new(FD_NULL);
    } else if (!strncmp(abs_, "/dev/", 5) || !strncmp(abs_, "/proc/", 6) || !strncmp(abs_, "/sys/", 5)) {
        rt_log("[hw] open(%s) -> ENOENT\n", abs_);
        SET_ERRNO(G_ENOENT);
        RET(-1);
        return;
    } else {
        char host[1200];
        int hf = _O_BINARY;
        switch (fl & 3) { case 0: hf |= _O_RDONLY; break; case 1: hf |= _O_WRONLY; break; default: hf |= _O_RDWR; }
        if (fl & 0100) hf |= _O_CREAT;
        if (fl & 01000) hf |= _O_TRUNC;
        if (fl & 02000) hf |= _O_APPEND;
        if (fl & 0200) hf |= _O_EXCL;
        path_host(host, sizeof host, abs_);
        int h = _open(host, hf, 0666);
        if (h < 0) { SET_ERRNO(rt_errno_from_host(errno)); RET(-1); return; }
        fd = fd_new(FD_FILE);
        if (fd < 0) _close(h); else fds[fd].hfd = h;
    }
    if (fd < 0) { SET_ERRNO(24); RET(-1); return; }   /* EMFILE */
    RET(fd);
}

IMP(close)
{
    Fd *f = fd_get(c->r[0]);
    if (!f || c->r[0] < 3) { if (!f) SET_ERRNO(G_EBADF); RET(f ? 0 : -1); return; }
    if (f->kind == FD_FILE) _close(f->hfd);
    f->kind = FD_FREE;
    RET(0);
}

IMP(read)
{
    Fd *f = fd_get(c->r[0]);
    u32 buf = c->r[1], n = c->r[2];
    if (!f) { SET_ERRNO(G_EBADF); RET(-1); return; }
    switch (f->kind) {
    case FD_GPIO:
        if (f->gpio_done || !n) { RET(0); return; }
        M8(buf) = (u8)f->gpio_val;
        f->gpio_done = 1;
        RET(1);
        return;
    case FD_FILE: RET(_read(f->hfd, HP(buf), n)); return;
    case FD_EEPROM:
        for (u32 k = 0; k < n; k++) M8(buf + k) = eeprom[(i2c_ptr + k) % EEPROM_SIZE];
        i2c_ptr += n;
        RET(n);
        return;
    default: RET(0); return;
    }
}

IMP(write)
{
    u32 fdn = c->r[0], buf = c->r[1], n = c->r[2];
    Fd *f = fd_get(fdn);
    if (!f) { SET_ERRNO(G_EBADF); RET(-1); return; }
    if (fdn == 1 || fdn == 2) { rt_log("%.*s", (int)n, (const char *)HP(buf)); RET(n); return; }
    if (f->kind == FD_FILE) { RET(_write(f->hfd, HP(buf), n)); return; }
    RET(n);
}

/* struct i2c_rdwr_ioctl_data { i2c_msg *msgs; u32 nmsgs }, i2c_msg { u16 addr, flags, len; u8 *buf } */
static int i2c_rdwr(CPU *c, u32 d)
{
    u32 msgs = M32(d), n = M32(d + 4);
    for (u32 m = 0; m < n; m++) {
        u32 msg = msgs + 12 * m;
        u16 addr = M16(msg), flags = M16(msg + 2), len = M16(msg + 4);
        u32 buf = M32(msg + 8);
        if (addr != 0x50) { SET_ERRNO(G_ENXIO); return -1; }
        if (flags & 1) {
            for (u32 k = 0; k < len; k++) M8(buf + k) = eeprom[(i2c_ptr + k) % EEPROM_SIZE];
            i2c_ptr += len;
        } else {
            if (len < 2) { SET_ERRNO(G_EINVAL); return -1; }
            i2c_ptr = ((u32)M8(buf) << 8) | M8(buf + 1);
            if (len > 2) {
                u32 off = i2c_ptr % EEPROM_SIZE, cnt = len - 2u;
                for (u32 k = 0; k < cnt; k++) eeprom[(i2c_ptr + k) % EEPROM_SIZE] = M8(buf + 2 + k);
                if (off + cnt <= EEPROM_SIZE) eeprom_save(off, cnt); else eeprom_save(0, EEPROM_SIZE);
                i2c_ptr += cnt;
            }
        }
    }
    return (int)n;
}

/* struct spi_ioc_transfer { u64 tx_buf, rx_buf; u32 len, speed_hz; ... } */
static int spi_xfer(u32 t)
{
    u32 tx = M32(t), rx = M32(t + 8), len = M32(t + 16);
    ctl_poll();
    if (len < 12) { for (u32 k = 0; k < len; k++) M8(rx + k) = 0xFF; return (int)len; }
    for (int j = 0; j < 8; j++) {
        u16 in = kiosk_in[j];
        u8 b = (u8)((in & 0x1F) | ((in >> 3) & 0x60));
        b = ~b & 0x7F;
        int r = 7 - j;
        if (r <= 3) { if (HWVER_IDX & (8 >> r)) b |= 0x80; }
        else if (!(oper_in & (1 << (7 - r)))) b |= 0x80;
        M8(rx + r) = b;
    }
    M8(rx + 8) = spi_prev10; M8(rx + 9) = spi_prev11;
    M8(rx + 10) = M8(tx); M8(rx + 11) = M8(tx + 1);
    spi_prev10 = M8(tx + 10); spi_prev11 = M8(tx + 11);
    rt_usleep(5000);   /* about the real transfer time; keeps the I/O thread from spinning */
    return (int)len;
}

IMP(ioctl)
{
    Fd *f = fd_get(c->r[0]);
    u32 req = c->r[1], arg = c->r[2];
    if (!f) { SET_ERRNO(G_EBADF); RET(-1); return; }
    if (f->kind == FD_EEPROM) { RET(req == 0x0707 ? i2c_rdwr(c, arg) : 0); return; }
    if (f->kind == FD_SPI) { RET(req == 0x40206b00 ? spi_xfer(arg) : 0); return; }
    SET_ERRNO(G_ENOTTY);
    RET(-1);
}

void rt_fill_stat(u32 st, int dir, u64 size, FILETIME mt);

/* __fxstat(ver, fd, struct stat *) */
IMP(__fxstat)
{
    Fd *f = fd_get(c->r[1]);
    u32 st = c->r[2];
    FILETIME ft = { 0 };
    if (!f) { SET_ERRNO(G_EBADF); RET(-1); return; }
    if (f->kind == FD_FILE) {
        HANDLE h = (HANDLE)_get_osfhandle(f->hfd);
        BY_HANDLE_FILE_INFORMATION bi;
        if (h != INVALID_HANDLE_VALUE && GetFileInformationByHandle(h, &bi)) {
            rt_fill_stat(st, 0, ((u64)bi.nFileSizeHigh << 32) | bi.nFileSizeLow, bi.ftLastWriteTime);
            RET(0);
            return;
        }
    }
    rt_fill_stat(st, 0, f->kind == FD_EEPROM ? 0 : 0, ft);
    M32(st + 16) = 020660;   /* character device */
    RET(0);
}

IMP(access)
{
    char abs_[1024], host[1200];
    path_guest_abs(abs_, sizeof abs_, STR(c->r[0]));
    if (!strcmp(abs_, "/dev/i2c-10") || !strcmp(abs_, "/dev/spidev0.0") || !strncmp(abs_, "/sys/class/gpio", 15)) { RET(0); return; }
    path_host(host, sizeof host, abs_);
    if (GetFileAttributesA(host) != INVALID_FILE_ATTRIBUTES) { RET(0); return; }
    SET_ERRNO(G_ENOENT);
    RET(-1);
}

/* poll(struct pollfd {int fd; short events, revents} *fds, nfds, timeout_ms) */
IMP(poll)
{
    u32 p = c->r[0], n = c->r[1];
    s32 to = (s32)c->r[2];
    int ready = 0;
    for (u32 k = 0; k < n; k++) {
        u32 e = p + 8 * k;
        Fd *f = fd_get(M32(e));
        u16 rev = 0;
        if (f && f->kind != FD_NULL) rev = M16(e + 4) & 5;   /* POLLIN | POLLOUT */
        else if (!f) rev = 0x20;                             /* POLLNVAL */
        M16(e + 6) = rev;
        if (rev) ready++;
    }
    if (!ready && to) rt_usleep(to < 0 || to > 100 ? 100000 : (u32)to * 1000);
    RET(ready);
}

/* select(nfds, readfds, writefds, exceptfds, timeval*) */
IMP(select)
{
    u32 n = c->r[0], rs = c->r[1], ws = c->r[2], es = c->r[3], tv = ARG(4);
    int ready = 0;
    for (u32 fd = 0; fd < n && fd < 1024; fd++) {
        Fd *f = fd_get(fd);
        int ok = f && f->kind != FD_NULL && fd >= 3;
        u32 w = fd / 32, b = 1u << (fd % 32);
        if (rs && (M32(rs + 4 * w) & b)) { if (ok) ready++; else M32(rs + 4 * w) &= ~b; }
        if (ws && (M32(ws + 4 * w) & b)) { if (ok) ready++; else M32(ws + 4 * w) &= ~b; }
        if (es && (M32(es + 4 * w) & b)) M32(es + 4 * w) &= ~b;
    }
    if (!ready) {
        u32 us = 100000;
        if (tv) { u64 t = (u64)M32(tv) * 1000000 + M32(tv + 4); us = t < 100000 ? (u32)t : 100000; }
        if (us) rt_usleep(us);
    }
    RET(ready);
}

/* termios: no serial ports here (the hub port fails to open) */
IMP(tcgetattr) { SET_ERRNO(G_ENOTTY); RET(-1); }
IMP(tcsetattr) { SET_ERRNO(G_ENOTTY); RET(-1); }
IMP(tcflush) { RET(0); }
IMP(tcdrain) { RET(0); }
IMP(tcflow) { RET(0); }
IMP(cfmakeraw) { }
IMP(cfgetospeed) { RET(0); }
IMP(cfsetispeed) { RET(0); }
IMP(cfsetospeed) { RET(0); }
IMP(cfsetspeed) { RET(0); }

/* sockets: the mobile-player server is not supported */
IMP(socket) { rt_log("[rt] socket(%u, %u) refused\n", c->r[0], c->r[1]); SET_ERRNO(G_EAFNOSUPPORT); RET(-1); }
IMP(bind) { SET_ERRNO(G_EBADF); RET(-1); }
IMP(listen) { SET_ERRNO(G_EBADF); RET(-1); }
IMP(accept) { SET_ERRNO(G_EBADF); RET(-1); }
IMP(recv) { SET_ERRNO(G_EBADF); RET(-1); }
IMP(send) { SET_ERRNO(G_EBADF); RET(-1); }
IMP(setsockopt) { SET_ERRNO(G_EBADF); RET(-1); }
IMP(htons) { RET(((c->r[0] & 0xff) << 8) | ((c->r[0] >> 8) & 0xff)); }
IMP(getifaddrs) { M32(c->r[0]) = 0; RET(0); }
IMP(freeifaddrs) { }
static u32 ntoa_buf;
IMP(inet_ntoa)
{
    u32 a = c->r[0];
    if (!ntoa_buf) ntoa_buf = g_calloc(1, 20);
    snprintf(HP(ntoa_buf), 20, "%u.%u.%u.%u", a & 255, (a >> 8) & 255, (a >> 16) & 255, a >> 24);
    RET(ntoa_buf);
}
