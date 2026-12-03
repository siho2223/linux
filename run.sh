#!/usr/bin/env bash
# Host-side launcher: builds the agent, installs it into the Sober sandbox and
# starts Roblox through the preload wrapper.  The UI is started separately
# (./run.sh ui  or  ./run.sh  which does both).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SANDBOX_HOME="$HOME/.var/app/org.vinegarhq.Sober"
NYX_INSIDE="$SANDBOX_HOME/nyx"
APP_ID="org.vinegarhq.Sober"

build() {
    make -s -C "$HERE/native" || exit 1
}

install_agent() {
    mkdir -p "$NYX_INSIDE"
    cp -f "$HERE/sandbox/libnyx_agent.so" "$NYX_INSIDE/libnyx_agent.so"
    cp -f "$HERE/sandbox/launch.sh" "$NYX_INSIDE/launch.sh"
    chmod +x "$NYX_INSIDE/launch.sh"
    echo "[nyx] agent installed -> $NYX_INSIDE"
}

# ---------------------------------------------------------------------------
# Injection is armed only through a flatpak env override.  Leaving that armed
# means every normal launch of Sober would load our library, which is exactly
# what we do NOT want for account safety.  So `kill` always disarms it.
disable_inject() {
    local had
    had=$(inject_state)
    flatpak override --user \
        --unset-env=LD_PRELOAD \
        --unset-env=NYX_SOCK \
        --unset-env=NYX_DEBUG \
        --unset-env=NYX_LAUNCH_TEST \
        "$APP_ID" >/dev/null 2>&1 || true

    # flatpak leaves empty `LD_PRELOAD=` lines behind; drop the file when the
    # only thing left in it is that residue, so Sober sees a pristine config.
    local ov="$HOME/.local/share/flatpak/overrides/$APP_ID"
    if [ -f "$ov" ]; then
        local junk
        junk=$(grep -vE '^\s*(#.*)?$' "$ov" \
               | grep -vE '^\[(Application|Context|Environment)\]$' \
               | grep -vE '^(unset-environment=.*|LD_PRELOAD=$|NYX_SOCK=$|NYX_DEBUG=$|NYX_LAUNCH_TEST=$)' \
               || true)
        [ -z "$junk" ] && rm -f "$ov"
    fi

    # and undo the APK splice: the original is kept as split_config.x86_64.apk.nyxorig
    if [ -x "$HERE/tools/patch_apk_lib.py" ] || [ -f "$HERE/tools/patch_apk_lib.py" ]; then
        python3 "$HERE/tools/patch_apk_init.py" revert 2>/dev/null || true
    fi
    rm -f "$NYX_INSIDE/nyx.so" "$NYX_INSIDE/nyx.so.orig"

    if [ "$had" = "armed" ]; then
        echo "[nyx] injection disabled (LD_PRELOAD override removed)"
    else
        echo "[nyx] injection already off"
    fi
}

enable_inject() {
    mkdir -p "$NYX_INSIDE"
    flatpak override --user \
        --env="LD_PRELOAD=$NYX_INSIDE/libnyx_agent.so" \
        --env="NYX_SOCK=$NYX_INSIDE/nyx-exec.sock" \
        --env=NYX_DEBUG=1 \
        "$APP_ID"
    echo "[nyx] injection armed -> $NYX_INSIDE/libnyx_agent.so"
}

inject_state() {
    local ov="$HOME/.local/share/flatpak/overrides/$APP_ID"
    if [ -f "$ov" ] && grep -qE '^LD_PRELOAD=.+' "$ov" 2>/dev/null; then
        echo "armed"
    else
        echo "off"
    fi
}

kill_all() {
    local pids
    # disarming first: a relaunch must never pick the library back up
    disable_inject
    pids=$(ps -eo pid=,args= | grep -E 'roblox-player|/app/bin/sober|sober_services|bwrap .*-- sober' | grep -v grep | awk '{print $1}' || true)
    if [ -z "$pids" ]; then
        echo "[nyx] nothing running"
    else
        echo "[nyx] stopping: $(echo $pids | tr '\n' ' ')"
        kill $pids 2>/dev/null || true
        for _ in $(seq 1 20); do
            sleep 0.25
            ps -p $(echo $pids | tr ' ' ',') >/dev/null 2>&1 || break
        done
        pids=$(ps -eo pid=,args= | grep -E 'roblox-player|/app/bin/sober|sober_services|bwrap .*-- sober' | grep -v grep | awk '{print $1}' || true)
        [ -n "$pids" ] && kill -9 $pids 2>/dev/null || true
    fi
    rm -f "$NYX_INSIDE/nyx-exec.sock"
    echo "[nyx] clean"
}

purge_session() {
    kill_all
    rm -rf "$SANDBOX_HOME/data/sober/cookies" \
           "$SANDBOX_HOME/data/sober/appData/LocalStorage" \
           "$SANDBOX_HOME/data/sober/appData/rbx-storage"* \
           "$SANDBOX_HOME/data/sober/appData/rbx-storage.db"*
    echo "[nyx] session data wiped — next launch starts logged out"
}

uninstall_all() {
    echo "[nyx] removing everything"
    kill_all

    # 1. APK back to stock (all three patchers share the same backup name)
    python3 "$HERE/tools/patch_apk_needed.py" revert 2>/dev/null || true
    python3 "$HERE/tools/patch_apk_plt.py" revert 2>/dev/null || true
    python3 "$HERE/tools/patch_apk_init.py" revert 2>/dev/null || true
    python3 "$HERE/tools/patch_apk_lib.py" revert 2>/dev/null || true

    # 2. no preload, no env overrides left
    flatpak override --user --unset-env=LD_PRELOAD --unset-env=NYX_SOCK \
        --unset-env=NYX_DEBUG --unset-env=NYX_LAUNCH_TEST "$APP_ID" >/dev/null 2>&1 || true
    rm -f "$HOME/.local/share/flatpak/overrides/$APP_ID"

    # 3. every copy of the payload, including the leftovers from the old attempt
    rm -rf "$NYX_INSIDE"
    rm -rf "$SANDBOX_HOME/data/sober/.nyx"

    # 4. verify
    local apk="$SANDBOX_HOME/data/sober/packages/x86_64/com.roblox.client"
    echo "[nyx] apk backups left: $(ls "$apk"/*.nyxorig 2>/dev/null | wc -l)"
    echo "[nyx] payloads left:   $(find "$SANDBOX_HOME" -name 'libnyx*' -o -name 'nyx.so' 2>/dev/null | wc -l)"
    echo "[nyx] override:        $(flatpak override --user --show "$APP_ID" 2>/dev/null | grep -c LD_PRELOAD) preload entries"
    echo "[nyx] done. to delete the sources too: rm -rf \"$HERE\" ~/.local/bin/nyx"
}

case "${1:-ui}" in
  kill)    kill_all ;;
  purge)   purge_session ;;
  build)   build ;;
  install) build; install_agent ;;
  enable)  build; install_agent; enable_inject ;;
  apk)     shift
           sub="${1:-status}"; [ $# -gt 0 ] && shift
           python3 "$HERE/tools/patch_apk_init.py" "$sub" "$@" ;;
  disable) disable_inject ;;
  uninstall) uninstall_all ;;
  status)  echo "[nyx] injection: $(inject_state)" ;;
  ui)      exec python3 "$HERE/nyx/ui.py" ;;
  test)    build; install_agent; enable_inject
           flatpak run --command=/bin/sh "$APP_ID" -c \
             "NYX_LAUNCH_TEST=1 exec $NYX_INSIDE/launch.sh" 2>&1 | tail -6 ;;
  launch)  build; install_agent; enable_inject
           shift
           URI="${1:-}"
           if [ -z "$URI" ]; then
               # menu: the agent stays silent on purpose
               flatpak run --command=/bin/sh "$APP_ID" "$NYX_INSIDE/launch.sh"
           else
               flatpak run --command=/bin/sh "$APP_ID" "$NYX_INSIDE/launch.sh" "$URI"
           fi ;;
  *) echo "usage: run.sh [build|install|ui|test|launch [place-uri]|enable|disable|status|kill|purge|uninstall]"; exit 2 ;;
esac
