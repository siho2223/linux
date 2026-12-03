# nyx-exec

A Roblox Lua executor front-end for Linux that runs through
[Sober](https://vinegarhq.org/Sober/) (Flatpak). GTK3 UI with a dark editor,
tabs, a console pane, and a host-side launcher.

**Status: the UI and the tooling work; the injection does not.** This repository
is published as research notes plus a working front-end, not as a working
executor. See [docs/FINDINGS.md](docs/FINDINGS.md) for the measurements behind
that statement and [Status](#status) for the exact split.

```
nyx-exec/
├── run.sh                  host launcher: build / install / ui / launch / kill
├── nyx/
│   ├── ui.py               GTK3 window
│   └── core.py             unix-socket server + /proc process discovery
├── native/
│   ├── nyx_agent.c         in-process agent (banner, IPC, exec loop)
│   ├── nyx_exec.c          libroblox scan + Luau call core
│   └── Makefile
├── sandbox/launch.sh       wrapper that runs inside the Sober sandbox
└── tools/                  ELF/APK patchers and the offline libroblox scanner
```

## Status

Working, verified against a live client:

- GTK3 UI — tabs, open/save, `Ctrl+Enter`, console pane
- process discovery: finds the Roblox process, reports tracer / dumpable / place
- the agent itself: socket IPC, `hello` / `exec` / `result` round-trip, and a
  banner that only fires inside a place (the menu stays completely silent)
- `run.sh kill` / `purge` / `uninstall` — stop the client, revert the APK,
  drop the flatpak overrides, remove the payload, verify nothing is left
- ELF patchers that work on section-header-less binaries
  (`tools/patch_needed.py`, `tools/patch_apk_*.py`)
- offline `libroblox.so` analyzer (`tools/scan_luau.py`)

Not working — the point of the whole thing:

- **no code execution inside the Roblox process.** Three independent vectors
  were measured and all three are closed on the current Sober build
  (`2.748.1527`): `LD_PRELOAD` never reaches the engine, `ptrace` is already
  taken by Sober itself, and the APK is hash-verified against a remote manifest.
- therefore the Luau core is unpinned: `libroblox.so` is stripped, all 590
  defined symbols are JNI exports, and `luau_load` / `lua_pcall` / the live
  `lua_State` still have to be recovered per build.

## Usage

```sh
./run.sh            # build the agent, install it, start the UI
./run.sh ui         # UI only
./run.sh launch     # Roblox through the wrapper
./run.sh kill       # stop everything and revert every change
./run.sh uninstall  # remove every trace, including the APK backup
```

`run.sh kill` is the important one: it restores the stock APK, removes the
flatpak override file, deletes the payload and stops the client, so a normal
launch afterwards loads nothing of ours.

Note that a plain `flatpak reinstall` does **not** reset a patched APK — the
packages live in `~/.var/app/.../data/sober/packages`, which flatpak does not
touch. `run.sh kill` / `uninstall` is what resets it.

## Tools

```sh
# inject a DT_NEEDED entry into a section-header-less ELF, bumping DT_STRSZ
./tools/patch_needed.py <elf> <soname>

# repack a split APK with a patched libroblox.so (keeps a .nyxorig backup)
./tools/patch_apk_entry.py apply <blob.bin> <function_va_hex>
./tools/patch_apk_entry.py revert

# offline analysis of the engine library
./tools/scan_luau.py elf
./tools/scan_luau.py xref "attempt to index"
./tools/scan_luau.py sig "48 89 5C 24 ?? 48 89 6C 24 ?? 48 89 74 24 ?? 57 41 56"
```

## Requirements

Arch Linux, `flatpak`, `org.vinegarhq.Sober`, GTK3 + PyGObject, `gcc`, `make`,
and `capstone` (`python-capstone`) for the disassembly tools.

The build directory must not live in a path with spaces if you intend to use
`LD_PRELOAD` directly; `run.sh` installs into
`~/.var/app/org.vinegarhq.Sober/nyx/` (no spaces) and works around it.

## License

MIT — see [LICENSE](LICENSE).

Not affiliated with Roblox Corporation. Using third-party clients and executors
violates Roblox's terms and can get an account banned.
