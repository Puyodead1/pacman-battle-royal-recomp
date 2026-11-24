/* Guest (Linux) paths -> host paths. The game folder (where chomp.exe sits) is the guest working
 * directory "/<folder name>"; guest "/" is its parent folder (rt_root). The working directory is
 * tracked here as a guest path. */
#include <string.h>
#include "rt.h"

char g_cwd[1024] = "/";

void path_set_cwd_host_name(const char *name)
{
    snprintf(g_cwd, sizeof g_cwd, "/%s", name);
}

/* normalise an absolute guest path in place: collapse //, ., .. */
static void norm(char *p)
{
    char out[1024];
    size_t o = 0;
    const char *s = p;
    while (*s) {
        while (*s == '/') s++;
        if (!*s) break;
        const char *e = strchr(s, '/');
        size_t n = e ? (size_t)(e - s) : strlen(s);
        if (n == 1 && s[0] == '.') {
        } else if (n == 2 && s[0] == '.' && s[1] == '.') {
            while (o > 0 && out[o - 1] != '/') o--;
            if (o > 0) o--;
        } else if (o + n + 2 < sizeof out) {
            out[o++] = '/';
            memcpy(out + o, s, n);
            o += n;
        }
        s += n;
    }
    if (!o) out[o++] = '/';
    out[o] = 0;
    strcpy(p, out);
}

void path_guest_abs(char *out, size_t cap, const char *gpath)
{
    char tmp[1024];
    if (gpath[0] == '/') snprintf(tmp, sizeof tmp, "%s", gpath);
    else snprintf(tmp, sizeof tmp, "%s/%s", g_cwd, gpath);
    norm(tmp);
    snprintf(out, cap, "%s", tmp);
}

void path_host(char *out, size_t cap, const char *gpath)
{
    char abs_[1024];
    path_guest_abs(abs_, sizeof abs_, gpath);
    snprintf(out, cap, "%s%s", rt_root, abs_);
    for (char *q = out; *q; q++)
        if (*q == '/') *q = '\\';
}
