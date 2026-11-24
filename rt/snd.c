/* ALSA playback subset over waveOut. The game opens one S16_LE stereo stream, asks for a period of
 * rate/60 frames, and feeds it from its audio thread with blocking snd_pcm_writei.
 * CHOMP_MUTE=1 plays nothing but still consumes samples in real time. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <stdlib.h>
#include <string.h>
#include "rt.h"

void rt_usleep(u32 us);

/* guest hw_params blob layout (our own; the game only allocates it by size) */
enum { P_RATE = 0, P_CHAN = 4, P_FMT = 8, P_PERIOD = 12, P_BUFFER = 16, P_SIZE = 64 };

#define NBUF 4
typedef struct {
    HWAVEOUT wo;
    HANDLE ev;
    WAVEHDR hdr[NBUF];
    u8 *mem[NBUF];
    u32 cap[NBUF];
    int next;
    u32 rate, chans, period, buffer;
    int muted;
    s64 play_t;             /* muted: running playback clock, in qpc ticks */
} Pcm;

static Pcm pcm0;
static u32 pcm_handle;
static LARGE_INTEGER qpf;

IMP(snd_pcm_hw_params_sizeof) { RET(P_SIZE); }
IMP(snd_pcm_sw_params_sizeof) { RET(P_SIZE); }
IMP(snd_pcm_format_width) { RET(c->r[0] == 2 ? 16 : 8); }

/* snd_pcm_open(pcm_t **pcm, name, stream, mode) */
IMP(snd_pcm_open)
{
    if (!pcm_handle) pcm_handle = g_calloc(1, 16);
    QueryPerformanceFrequency(&qpf);
    pcm0.muted = rt_getenv_int("CHOMP_MUTE", 0);
    rt_log("[snd] snd_pcm_open(%s)%s\n", STR(c->r[1]), pcm0.muted ? " muted" : "");
    M32(c->r[0]) = pcm_handle;
    RET(0);
}

IMP(snd_pcm_hw_params_any)
{
    u32 p = c->r[1];
    memset(HP(p), 0, P_SIZE);
    M32(p + P_RATE) = 44100; M32(p + P_CHAN) = 2; M32(p + P_FMT) = 2;
    M32(p + P_PERIOD) = 735; M32(p + P_BUFFER) = 1472;
    RET(0);
}
IMP(snd_pcm_hw_params_set_access) { RET(0); }
IMP(snd_pcm_hw_params_set_format) { M32(c->r[1] + P_FMT) = c->r[2]; RET(c->r[2] == 2 ? 0 : -22); }
IMP(snd_pcm_hw_params_set_channels) { M32(c->r[1] + P_CHAN) = c->r[2]; RET(0); }
IMP(snd_pcm_hw_params_set_rate) { M32(c->r[1] + P_RATE) = c->r[2]; RET(0); }
IMP(snd_pcm_hw_params_set_period_size_near) { M32(c->r[1] + P_PERIOD) = M32(c->r[2]); if (c->r[3]) M32(c->r[3]) = 0; RET(0); }
IMP(snd_pcm_hw_params_set_buffer_size_near) { M32(c->r[1] + P_BUFFER) = M32(c->r[2]); RET(0); }
IMP(snd_pcm_hw_params_get_period_size) { M32(c->r[1]) = M32(c->r[0] + P_PERIOD); if (c->r[2]) M32(c->r[2]) = 0; RET(0); }
IMP(snd_pcm_hw_params_get_buffer_size) { M32(c->r[1]) = M32(c->r[0] + P_BUFFER); RET(0); }
IMP(snd_pcm_hw_params_get_rate) { M32(c->r[1]) = M32(c->r[0] + P_RATE); if (c->r[2]) M32(c->r[2]) = 0; RET(0); }

/* snd_pcm_hw_params(pcm, params): open the device */
IMP(snd_pcm_hw_params)
{
    Pcm *p = &pcm0;
    u32 hp = c->r[1];
    p->rate = M32(hp + P_RATE); p->chans = M32(hp + P_CHAN);
    p->period = M32(hp + P_PERIOD); p->buffer = M32(hp + P_BUFFER);
    rt_log("[snd] %u Hz, %u ch, period %u, buffer %u\n", p->rate, p->chans, p->period, p->buffer);
    if (p->muted || p->wo) { RET(0); return; }
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, (WORD)p->chans, p->rate, p->rate * p->chans * 2, (WORD)(p->chans * 2), 16, 0 };
    p->ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    MMRESULT r = waveOutOpen(&p->wo, WAVE_MAPPER, &wf, (DWORD_PTR)p->ev, 0, CALLBACK_EVENT);
    if (r != MMSYSERR_NOERROR) {
        rt_log("[snd] waveOutOpen failed (%u); continuing muted\n", r);
        p->wo = NULL;
        p->muted = 1;
    }
    RET(0);
}

IMP(snd_pcm_sw_params_current) { RET(0); }
IMP(snd_pcm_sw_params_set_avail_min) { RET(0); }
IMP(snd_pcm_sw_params_set_start_threshold) { RET(0); }
IMP(snd_pcm_sw_params) { RET(0); }
IMP(snd_pcm_nonblock) { RET(0); }
IMP(snd_pcm_prepare) { RET(0); }

IMP(snd_pcm_close)
{
    Pcm *p = &pcm0;
    if (p->wo) {
        waveOutReset(p->wo);
        for (int k = 0; k < NBUF; k++)
            if (p->hdr[k].dwFlags & WHDR_PREPARED) waveOutUnprepareHeader(p->wo, &p->hdr[k], sizeof(WAVEHDR));
        waveOutClose(p->wo);
        p->wo = NULL;
    }
    RET(0);
}

/* snd_pcm_writei(pcm, buf, frames): blocks until there is room, like a blocking ALSA stream */
IMP(snd_pcm_writei)
{
    Pcm *p = &pcm0;
    u32 buf = c->r[1], frames = c->r[2];
    u32 bytes = frames * p->chans * 2;
    if (!p->rate) p->rate = 44100, p->chans = 2;
    if (p->muted || !p->wo) {
        LARGE_INTEGER t;
        QueryPerformanceCounter(&t);
        s64 dur = (s64)frames * qpf.QuadPart / p->rate;
        if (!p->play_t || t.QuadPart > p->play_t + 4 * dur) p->play_t = t.QuadPart;
        p->play_t += dur;
        s64 ahead = p->play_t - t.QuadPart - dur;   /* keep about one period queued */
        if (ahead > 0) rt_usleep((u32)(ahead * 1000000 / qpf.QuadPart));
        RET(frames);
        return;
    }
    WAVEHDR *h = &p->hdr[p->next];
    while ((h->dwFlags & WHDR_PREPARED) && !(h->dwFlags & WHDR_DONE)) WaitForSingleObject(p->ev, 20);
    if (h->dwFlags & WHDR_PREPARED) waveOutUnprepareHeader(p->wo, h, sizeof *h);
    if (p->cap[p->next] < bytes) {
        p->mem[p->next] = realloc(p->mem[p->next], bytes);
        p->cap[p->next] = bytes;
    }
    memcpy(p->mem[p->next], HP(buf), bytes);
    memset(h, 0, sizeof *h);
    h->lpData = (LPSTR)p->mem[p->next];
    h->dwBufferLength = bytes;
    waveOutPrepareHeader(p->wo, h, sizeof *h);
    waveOutWrite(p->wo, h, sizeof *h);
    p->next = (p->next + 1) % NBUF;
    RET(frames);
}
