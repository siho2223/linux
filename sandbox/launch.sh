#!/bin/sh
# Runs *inside* the Sober flatpak sandbox.  Preloads the Nyx agent into the
# Roblox process tree, then hands over to the real launcher.
#
# $HOME here is the sandbox home (~/.var/app/org.vinegarhq.Sober), so the socket lives
# where the host-side UI can reach it.

set -eu

# the sandbox sees the app data dir at its absolute host path, and $HOME is a
# scratch tmpfs, so derive the install dir from how we were invoked
NYX_DIR="$(cd "$(dirname "$0")" && pwd)"
export LD_PRELOAD="$NYX_DIR/libnyx_agent.so"
export NYX_SOCK="$NYX_DIR/nyx-exec.sock"

if [ "${NYX_LAUNCH_TEST:-0}" = "1" ]; then
    echo "inside sandbox: HOME=$HOME"
    echo "LD_PRELOAD=$LD_PRELOAD"
    echo "NYX_SOCK=$NYX_SOCK"
    echo "args: $*"
    exit 0
fi

exec /app/bin/sober "$@"
