/* libjpeg 6.2 decompression subset over WIC. Only the fields JPEG_Load reads are maintained:
 * err (+0), image_width/height (+28/+32), num_components (+36), jpeg_color_space (+40),
 * out_color_space (+44), output_width/height (+112/+116), out_color_components (+120),
 * output_components (+124), output_scanline (+140). The decoded image is kept host-side. */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <wincodec.h>
#include <stdlib.h>
#include <string.h>
#include "rt.h"

u32 rt_host_cb(GFn f);

typedef struct Dec { u32 cinfo; u32 file; u8 *rgb; u32 w, h; char msg[160]; struct Dec *next; } Dec;
static Dec *decs;
static CRITICAL_SECTION j_cs;
static INIT_ONCE j_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK j_init(PINIT_ONCE o, PVOID p, PVOID *x) { InitializeCriticalSection(&j_cs); return TRUE; }

static Dec *dec_get(u32 cinfo, int create)
{
    InitOnceExecuteOnce(&j_once, j_init, NULL, NULL);
    EnterCriticalSection(&j_cs);
    Dec *d;
    for (d = decs; d; d = d->next) if (d->cinfo == cinfo) break;
    if (!d && create) {
        d = calloc(1, sizeof *d);
        d->cinfo = cinfo;
        d->next = decs;
        decs = d;
    }
    LeaveCriticalSection(&j_cs);
    return d;
}

static void dec_drop(u32 cinfo)
{
    EnterCriticalSection(&j_cs);
    for (Dec **pp = &decs; *pp; pp = &(*pp)->next) {
        if ((*pp)->cinfo == cinfo) {
            Dec *d = *pp;
            *pp = d->next;
            free(d->rgb);
            free(d);
            break;
        }
    }
    LeaveCriticalSection(&j_cs);
}

/* jpeg_error_mgr methods the guest may call: error_exit(0) emit_message(4) output_message(8)
 * format_message(12) reset_error_mgr(16) */
static void cb_format_message(CPU *c)
{
    Dec *d = dec_get(c->r[0], 0);
    const char *m = d && d->msg[0] ? d->msg : "JPEG decode error";
    strcpy(HP(c->r[1]), m);
}
static void cb_output_message(CPU *c) { Dec *d = dec_get(c->r[0], 0); rt_log("[jpeg] %s\n", d ? d->msg : "error"); }
static void cb_error_exit(CPU *c) { cb_output_message(c); rt_fatal("libjpeg error_exit with no handler"); }
static void cb_nop(CPU *c) { }
static u32 cb_fmt, cb_out, cb_exit, cb_none;

IMP(jpeg_std_error)
{
    u32 e = c->r[0];
    if (!cb_fmt) {
        cb_fmt = rt_host_cb(cb_format_message);
        cb_out = rt_host_cb(cb_output_message);
        cb_exit = rt_host_cb(cb_error_exit);
        cb_none = rt_host_cb(cb_nop);
    }
    memset(HP(e), 0, 132);
    M32(e) = cb_exit; M32(e + 4) = cb_none; M32(e + 8) = cb_out; M32(e + 12) = cb_fmt; M32(e + 16) = cb_none;
    RET(e);
}

static void jerror(CPU *c, u32 cinfo, const char *msg)
{
    Dec *d = dec_get(cinfo, 1);
    snprintf(d->msg, sizeof d->msg, "%s", msg);
    u32 err = M32(cinfo);
    rt_call_guest(c, M32(err), 1, cinfo);   /* error_exit: does not return (guest longjmp) */
    rt_fatal("libjpeg error_exit returned");
}

IMP(jpeg_CreateDecompress)
{
    u32 ci = c->r[0], err = M32(ci);
    memset(HP(ci), 0, c->r[2] ? c->r[2] : 464);
    M32(ci) = err;
    M32(ci + 16) = 1;   /* is_decompressor */
    dec_drop(ci);
    dec_get(ci, 1);
}

IMP(jpeg_stdio_src) { dec_get(c->r[0], 1)->file = c->r[1]; }

static int wic_decode(Dec *d, const u8 *data, size_t n)
{
    static __declspec(thread) int com;
    if (!com) { CoInitializeEx(NULL, COINIT_MULTITHREADED); com = 1; }
    IWICImagingFactory *f = NULL;
    IWICStream *s = NULL;
    IWICBitmapDecoder *dec = NULL;
    IWICBitmapFrameDecode *fr = NULL;
    IWICBitmapSource *rgb = NULL;
    int ok = 0;
    if (FAILED(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&f))) goto out;
    if (FAILED(IWICImagingFactory_CreateStream(f, &s))) goto out;
    if (FAILED(IWICStream_InitializeFromMemory(s, (BYTE *)data, (DWORD)n))) goto out;
    if (FAILED(IWICImagingFactory_CreateDecoderFromStream(f, (IStream *)s, NULL, WICDecodeMetadataCacheOnDemand, &dec))) goto out;
    if (FAILED(IWICBitmapDecoder_GetFrame(dec, 0, &fr))) goto out;
    if (FAILED(WICConvertBitmapSource(&GUID_WICPixelFormat24bppRGB, (IWICBitmapSource *)fr, &rgb))) goto out;
    UINT w, h;
    IWICBitmapSource_GetSize(rgb, &w, &h);
    d->rgb = malloc((size_t)w * h * 3);
    if (!d->rgb) goto out;
    if (FAILED(IWICBitmapSource_CopyPixels(rgb, NULL, w * 3, w * h * 3, d->rgb))) { free(d->rgb); d->rgb = NULL; goto out; }
    d->w = w; d->h = h;
    ok = 1;
out:
    if (rgb) IWICBitmapSource_Release(rgb);
    if (fr) IWICBitmapFrameDecode_Release(fr);
    if (dec) IWICBitmapDecoder_Release(dec);
    if (s) IWICStream_Release(s);
    if (f) IWICImagingFactory_Release(f);
    return ok;
}

IMP(jpeg_read_header)
{
    u32 ci = c->r[0];
    Dec *d = dec_get(ci, 1);
    FILE *fp = file_host(d->file);
    if (!fp) jerror(c, ci, "no data source");
    size_t cap = 1 << 20, n = 0, got;
    u8 *buf = malloc(cap);
    while ((got = fread(buf + n, 1, cap - n, fp)) > 0) {
        n += got;
        if (n == cap) buf = realloc(buf, cap *= 2);
    }
    int ok = n > 2 && buf[0] == 0xFF && buf[1] == 0xD8 && wic_decode(d, buf, n);
    free(buf);
    if (!ok) jerror(c, ci, n ? "Not a JPEG file or corrupt data" : "Empty input file");
    M32(ci + 28) = d->w; M32(ci + 32) = d->h;
    M32(ci + 36) = 3; M32(ci + 40) = 3; M32(ci + 44) = 2;
    RET(1);   /* JPEG_HEADER_OK */
}

IMP(jpeg_start_decompress)
{
    u32 ci = c->r[0];
    Dec *d = dec_get(ci, 0);
    if (!d || !d->rgb) jerror(c, ci, "Improper call to JPEG library in state 200");
    M32(ci + 112) = d->w; M32(ci + 116) = d->h;
    M32(ci + 120) = 3; M32(ci + 124) = 3; M32(ci + 128) = 1;
    M32(ci + 140) = 0;
    RET(1);
}

/* jpeg_read_scanlines(cinfo, JSAMPARRAY rows, max_lines) */
IMP(jpeg_read_scanlines)
{
    u32 ci = c->r[0], rows = c->r[1], max = c->r[2];
    Dec *d = dec_get(ci, 0);
    u32 y = M32(ci + 140), k;
    for (k = 0; k < max && d && y < d->h; k++, y++)
        memcpy(HP(M32(rows + 4 * k)), d->rgb + (size_t)y * d->w * 3, (size_t)d->w * 3);
    M32(ci + 140) = y;
    RET(k);
}

IMP(jpeg_finish_decompress) { RET(1); }
IMP(jpeg_destroy_decompress) { dec_drop(c->r[0]); }
