/* nyx_agent.so — preloaded into the Roblox "Main" process.
 *
 * Loaded via LD_PRELOAD from sandbox/launch.sh, so it runs before Roblox maps
 * libroblox.so.  Behaviour:
 *   - in the menu (no placeId in cmdline): stay completely silent
 *   - in a place: print the attach banner, scan libroblox, connect back to the
 *     Nyx UI over a unix socket and serve exec requests
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>

#include "nyx_exec.h"

static int g_sock = -1;

#define MAX_PAYLOAD (4 << 20)

/* Sober hands Roblox a scrubbed environment, so the socket path cannot come
 * from NYX_SOCK there — it is compiled in. */
/* Overridden by the Makefile (-DNYX_DIR_DEFAULT=...).  Only used when the
 * process has no NYX_SOCK in its environment, which is always the case for
 * the Roblox process: Sober re-execs itself with a scrubbed environment. */
#ifndef NYX_DIR_DEFAULT
#define NYX_DIR_DEFAULT ".var/app/org.vinegarhq.Sober/nyx"
#endif

/* ------------------------------------------------------------------ */
static void jlog(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    fflush(stderr);
    va_end(ap);
}

static void json_escape(const char *in, char *out, size_t cap)
{
    size_t o = 0;
    for (; *in && o + 8 < cap; in++) {
        unsigned char c = (unsigned char)*in;
        if (c == '"' || c == '\\') { out[o++] = '\\'; out[o++] = (char)c; }
        else if (c == '\n') { out[o++] = '\\'; out[o++] = 'n'; }
        else if (c == '\r') { out[o++] = '\\'; out[o++] = 'r'; }
        else if (c == '\t') { out[o++] = '\\'; out[o++] = 't'; }
        else if (c < 0x20) { o += (size_t)snprintf(out + o, cap - o, "\\u%04x", c); }
        else out[o++] = (char)c;
    }
    out[o] = 0;
}

static int json_unescape(const char *in, size_t len, char *out, size_t cap)
{
    size_t o = 0;
    for (size_t i = 0; i < len && o + 1 < cap; i++) {
        if (in[i] != '\\') { out[o++] = in[i]; continue; }
        if (++i >= len) break;
        switch (in[i]) {
        case 'n': out[o++] = '\n'; break;
        case 'r': out[o++] = '\r'; break;
        case 't': out[o++] = '\t'; break;
        case 'u': {
            char hex[5] = {0};
            for (int k = 0; k < 4 && i + 1 < len; k++) hex[k] = in[++i];
            out[o++] = (char)strtol(hex, NULL, 16);
            break;
        }
        default: out[o++] = in[i];
        }
    }
    out[o] = 0;
    return (int)o;
}

/* find "key":"value" and unescape the value into out */
static int field_str(const char *json, const char *key, char *out, size_t cap)
{
    char needle[64];
    snprintf(needle, sizeof needle, "\"%s\"", key);
    const char *p = strstr(json, needle);
    if (!p) return -1;
    p += strlen(needle);
    while (*p == ' ' || *p == '\t') p++;
    if (*p != ':') return -1;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '"') return -1;
    p++;
    const char *end = p;
    while (*end) {
        if (*end == '\\') { end += 2; continue; }
        if (*end == '"') break;
        end++;
    }
    return json_unescape(p, (size_t)(end - p), out, cap);
}

static void send_json(int fd, const char *kind, const char *body)
{
    char *esc = malloc(strlen(body) * 6 + 64);
    char *buf = malloc(strlen(body) * 6 + 256);
    if (!esc || !buf) { free(esc); free(buf); return; }
    json_escape(body, esc, strlen(body) * 6 + 1);
    int n = snprintf(buf, strlen(body) * 6 + 256,
                     "{\"type\":\"%s\",\"pid\":%d,\"msg\":\"%s\"}\n",
                     kind, (int)getpid(), esc);
    if (send(fd, buf, (size_t)n, MSG_NOSIGNAL) < 0) { /* peer gone */ }
    free(esc);
    free(buf);
}

/* ------------------------------------------------------------------ */
static int dial(void)
{
    const char *path = getenv("NYX_SOCK");
    char fallback[256];
    if (!path || !*path) {
        /* No env in the Roblox process: Sober gives it a scrubbed one, so the
         * socket path is baked in at build time. */
        snprintf(fallback, sizeof fallback, "%s/nyx-exec.sock", NYX_DIR_DEFAULT);
        path = fallback;
    }

    for (int attempt = 0; attempt < 40; attempt++) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        struct sockaddr_un sa = {.sun_family = AF_UNIX};
        strncpy(sa.sun_path, path, sizeof sa.sun_path - 1);
        sa.sun_path[sizeof sa.sun_path - 1] = 0;
        if (connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0) return fd;
        close(fd);
        struct timespec ts = {0, 250 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    return -1;
}

static void *scan_loop(void *arg)
{
    (void)arg;
    for (int i = 0; i < 240; i++) {
        if (nyx_init() == 0 && nyx_libroblox_base()) return NULL;
        struct timespec ts = {0, 500 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    jlog("[Nyx] libroblox.so never appeared in our maps");
    return NULL;
}

static void *serve(void *arg)
{
    (void)arg;

    jlog("");
    jlog("  ███╗   ██╗██╗   ██╗██╗  ██╗");
    jlog("  ████╗  ██║╚██╗ ██╔╝╚██╗██╔╝");
    jlog("  ██╔██╗ ██║ ╚████╔╝  ╚███╔╝ ");
    jlog("  ██║╚██╗██║  ╚██╔╝   ██╔██╗ ");
    jlog("  ██║ ╚████║   ██║   ██╔╝ ██╗");
    jlog("  nyx attach!   (pid %d, place %s)", (int)getpid(), nyx_place_id());
    jlog("");

    pthread_t sc;
    pthread_create(&sc, NULL, scan_loop, NULL);
    pthread_detach(sc);

    for (;;) {
    g_sock = dial();
    if (g_sock < 0) {
        jlog("[Nyx] UI socket not reachable — executor UI is not running");
        return NULL;
    }

    /* announce ourselves: the UI needs pid + place before enabling Execute */
    {
        char msg[512];
        int n = snprintf(msg, sizeof msg,
                         "{\"type\":\"hello\",\"pid\":%d,\"agent\":\"0.1\","
                         "\"in_place\":%s,\"place_id\":\"%s\",\"libroblox\":\"0x%lx\"}\n",
                         (int)getpid(), nyx_place_id()[0] ? "true" : "false",
                         nyx_place_id(), nyx_libroblox_base());
        if (send(g_sock, msg, (size_t)n, MSG_NOSIGNAL) < 0)
            jlog("[Nyx] hello failed");
    }
    jlog("[Nyx] linked to executor UI");

    char *line = malloc(MAX_PAYLOAD);
    size_t used = 0;

    int fd = g_sock;
    while (1) {
        ssize_t r = recv(fd, line + used, MAX_PAYLOAD - used - 1, 0);
        if (r <= 0) break;
        used += (size_t)r;
        line[used] = 0;

        char *nl;
        while ((nl = memchr(line, '\n', used))) {
            *nl = 0;
            size_t consumed = (size_t)(nl - line) + 1;

            char kind[32] = {0};
            char *code = malloc(MAX_PAYLOAD);
            int is_exec = code && field_str(line, "type", kind, sizeof kind) > 0 &&
                          strcmp(kind, "exec") == 0;
            if (is_exec && field_str(line, "code", code, MAX_PAYLOAD) >= 0) {
                char *result = nyx_execute(code);
                jlog("[Nyx] result: %s", result ? result : "(empty)");
                send_json(fd, "result", result ? result : "(empty)");
                free(result);
            }
            free(code);

            memmove(line, line + consumed, used - consumed);
            used -= consumed;
            line[used] = 0;
        }
    }
    close(fd);
    g_sock = -1;
    jlog("[Nyx] socket dropped — reconnecting");
    struct timespec ts = {0, 1000 * 1000 * 1000};
    nanosleep(&ts, NULL);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
static pthread_once_t g_boot_once = PTHREAD_ONCE_INIT;

static void boot(void)
{
    pthread_t th;
    pthread_create(&th, NULL, serve, NULL);
    pthread_detach(th);
}

__attribute__((constructor(101)))
static void nyx_boot(void)
{
    /* diagnostics only: NYX_DEBUG=1 proves the library is really loaded */
    if (getenv("NYX_DEBUG")) {
        const char *sock = getenv("NYX_SOCK");
        char path[512];
        if (sock && *sock) {
            snprintf(path, sizeof path, "%s", sock);
            char *slash = strrchr(path, '/');
            if (slash) { strcpy(slash + 1, "boot.log"); }
            else snprintf(path, sizeof path, "/tmp/nyx-boot.log");
        } else snprintf(path, sizeof path, "/tmp/nyx-boot.log");
        FILE *f = fopen(path, "a");
        if (f) {
            fprintf(f, "boot pid=%d place='%s' maps=%s\n", (int)getpid(),
                    nyx_place_id(), nyx_libroblox_base() ? "yes" : "no");
            fclose(f);
        }
    }
    if (getenv("NYX_DEBUG"))
        jlog("[Nyx] agent loaded pid=%d place='%s'", (int)getpid(), nyx_place_id());

    /* menu -> stay invisible, this is a hard requirement */
    if (!nyx_place_id()[0]) return;
    pthread_once(&g_boot_once, boot);
}
