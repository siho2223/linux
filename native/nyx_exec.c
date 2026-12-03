/* nyx_exec.c — Luau execution core for the Sober/Android Roblox client.
 *
 * The client ships libroblox.so stripped: no luau_* symbols survive, only JNI
 * exports.  So every entry point has to be recovered by pattern scan against a
 * known Roblox build.  tools/scan_luau.py dumps the candidates; paste the
 * confirmed file offsets into k_sigs[] below and they get resolved to runtime
 * addresses here.
 *
 * Pipeline of a real executor (what this file implements step by step):
 *   1. base()           -> libroblox.so load address
 *   2. scan()           -> luau_load / lua_newthread / lua_pcall
 *   3. state()          -> the *game* lua_State (not a fresh one: a fresh VM
 *                          cannot touch DataModel)
 *   4. push sandbox env -> instance tables, getgenv, hookfunction stub
 *   5. luau_load + pcall on that state
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "nyx_exec.h"

/* ------------------------------------------------------------------ */
/* build-pinned signatures.  offset = RVA inside libroblox.so          */
/* ------------------------------------------------------------------ */
typedef struct {
    const char *name;
    const char *pattern;   /* "48 89 ?? 24 ?? ..." hex with ?? wildcards */
    unsigned long rva;     /* 0 until pinned for this Roblox build        */
    void *addr;
} sig_t;

static sig_t k_sigs[] = {
    /* luau_load(L, chunkname, data, size, env) */
    {"luau_load",  "48 89 5C 24 ?? 48 89 6C 24 ?? 48 89 74 24 ?? 57 41 56 41 57 48 83 EC ??", 0, 0},
    /* lua_newthread(L) */
    {"lua_newthread", "48 89 5C 24 ?? 55 56 57 41 54 41 55 41 56 41 57 48 83 EC ??", 0, 0},
    /* lua_pcall(L, nargs, nresults, errfunc) */
    {"lua_pcall",   "48 83 EC ?? 48 8B 44 24 ?? 48 85 C0 74 ?? 48 8B 08", 0, 0},
    /* lua_getfield / index of the globals table */
    {"lua_getfield", "48 89 5C 24 ?? 57 48 83 EC ?? 48 8B D9 48 8B FA", 0, 0},
    {NULL, NULL, 0, 0},
};

static unsigned long g_base;
static int g_scanned;

static void nyx_log(const char *fmt, ...);

unsigned long nyx_libroblox_base(void) { return g_base; }

/* libroblox.so is mapped straight out of base.apk, so /proc/self/maps has no
 * .so name for it — the apk path is the only hint.  Take the largest
 * executable mapping set that belongs to it. */
static unsigned long base(void)
{
    FILE *f = fopen("/proc/self/maps", "r");
    char line[1024];
    unsigned long best = 0, best_size = 0;

    if (!f) return 0;
    while (fgets(line, sizeof line, f)) {
        if (!strstr(line, "base.apk")) continue;
        unsigned long lo = 0, hi = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) != 3) continue;
        if (perms[2] != 'x') continue;
        if (hi - lo > best_size) { best = lo; best_size = hi - lo; }
    }
    fclose(f);
    return best;
}

static void *resolve(const sig_t *s)
{
    unsigned char pat[64], mask[64];
    int n = 0;
    const char *p = s->pattern;

    while (*p && n < 64) {
        if (*p == ' ') { p++; continue; }
        if (p[0] == '?' && p[1] == '?') { pat[n] = 0; mask[n] = 0; n++; p += 2; }
        else {
            unsigned v;
            if (sscanf(p, "%2x", &v) != 1) break;
            pat[n] = (unsigned char)v; mask[n] = 0xFF; n++; p += 2;
        }
    }
    if (!n) return NULL;

    /* scan the executable segment only: 128 MB is not worth walking twice */
    unsigned long start = g_base, end = g_base + ((unsigned long)128 << 20);
    unsigned char *m = (unsigned char *)start;

    for (unsigned long i = 0; i + n < (end - start); i++) {
        int ok = 1;
        for (int j = 0; j < n; j++)
            if (mask[j] && m[i + j] != pat[j]) { ok = 0; break; }
        if (ok) return (void *)(start + i);
    }
    return NULL;
}

int nyx_init(void)
{
    g_base = base();
    if (!g_base) return -1;
    for (sig_t *s = k_sigs; s->name; s++) {
        if (s->rva && !s->addr) s->addr = (void *)(g_base + s->rva);
        else if (!s->addr)       s->addr = resolve(s);
    }
    g_scanned = 1;
    nyx_log("[Nyx] libroblox base 0x%lx", g_base);
    for (sig_t *s = k_sigs; s->name; s++)
        nyx_log("[Nyx] %-12s -> %s", s->name,
                s->addr ? "found" : "unresolved");
    return 0;
}

/* ------------------------------------------------------------------ */
/* the one hard part: grabbing the game state                          */
/* ------------------------------------------------------------------ */
/* A freshly created lua_State has no DataModel, so it can print but cannot
 * touch `game`.  The real state is reached by walking from any live Luau
 * object: every Instance carries a pointer back to the owning lua_State in
 * its lua-proxy table.  That walk is version-pinned (struct layout changes
 * between builds), so it stays behind this single hook. */
static void *game_state(void)
{
    return NULL; /* pinned per Roblox version */
}

char *nyx_execute(const char *code)
{
    char *out;
    if (!g_scanned && nyx_init() != 0) {
        asprintf(&out, "libroblox.so is not mapped yet — are we still in the menu?");
        return out;
    }
    void *L = game_state();
    if (!L) {
        asprintf(&out,
                 "Luau core not pinned for Roblox %s.\n"
                 "Run tools/scan_luau.py against the installed libroblox.so, "
                 "fill k_sigs[] .rva, then implement game_state().",
                 "2.748");
        return out;
    }
    unsigned long load = (unsigned long)k_sigs[0].addr;
    unsigned long thread = (unsigned long)k_sigs[1].addr;
    if (!load || !thread) {
        asprintf(&out, "luau_load / lua_newthread unresolved");
        return out;
    }
    /* NOTE: calling convention + error handling lands here once the RVAs are
     * confirmed; shape is:
     *   lua_State *co = lua_newthread(L);
     *   if (luau_load(co, "=nyx", code, strlen(code), 0) == 0)
     *       lua_pcall(co, 0, 0, 0);
     */
    asprintf(&out, "exec path reached but the call is stubbed (%zu bytes of source)",
             strlen(code));
    return out;
}

const char *nyx_place_id(void)
{
    static char id[24];
    static int done;
    if (done) return id;
    done = 1;
    FILE *f = fopen("/proc/self/cmdline", "rb");
    if (!f) return id;
    char buf[64 << 10];
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    for (int i = 0; i < (int)n; i++) if (!buf[i]) buf[i] = ' ';
    const char *p = strstr(buf, "placeId:");
    if (!p) p = strstr(buf, "placeId%3D");
    if (p) {
        size_t k = 0;
        for (const char *q = p + 8; *q && k < sizeof id - 1; q++) {
            if (*q < '0' || *q > '9') break;
            id[k++] = *q;
        }
        id[k] = 0;
    }
    return id;
}

#include <stdarg.h>
static void nyx_log(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fputs("[Nyx] ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    fflush(stderr);
    va_end(ap);
}
