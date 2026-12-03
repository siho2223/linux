# Findings: why injection does not work on Sober

Everything below was measured on a live client, Roblox `2.748.1527`,
Sober Flatpak `org.vinegarhq.Sober`, Arch Linux, kernel with
`/proc/sys/kernel/yama/ptrace_scope = 1`.

Three independent injection vectors were tried. All three are closed. The
measurements are reproducible with the commands shown.

---

## 1. The APK is hash-verified against a remote manifest

### What happens

`~/.var/app/org.vinegarhq.Sober/data/sober/packages/x86_64/com.roblox.client/`
holds `base.apk` (105 833 792 bytes) and `split_config.x86_64.apk`
(54 727 642 bytes). Any modification to `split_config.x86_64.apk` causes Sober
to log

```
info: download: will download resource to file .../split_config.x86_64.apk
```

twice (once per package) and replace both files before the engine starts.

### What was ruled out

| hypothesis | test | result |
|---|---|---|
| mtime check | `touch` the file | no re-download |
| size check | pad the repacked APK with NULs to the exact original size | still re-downloads |
| extra files in the dir | drop a `.nyxorig` backup next to the APK | triggers a re-download |
| filename / inode check | swap via `rename()` from a different inode | still re-downloads |

Content is what matters. Repacking with `zipfile` and preserving every
`ZipInfo` field (compress type, external attrs, date_time) still re-downloads,
so it is a hash of the whole archive, not a zip-structure heuristic.

### The manifest is not local

`https://sober.vinegarhq.org/app` returns only per-build feature flags:

```json
{"s001-1670-x86_64-gnu":{"u":0,"r1":0}, ...}
```

No package hashes. The hash comparison happens server-side or against a
manifest fetched over the same connection, which means it cannot be spoofed
without breaking TLS or the download path itself.

### Blocking the network is fatal, not a bypass

```
ERROR: download: couldn't download resource from: https://sober.vinegarhq.org/app
FATAL: Crash: Failed to fetch remote manifest required for operation.
```

There is no offline mode and no `--skip-verify` flag
(`sober --help` → `Usage: /proc/self/exe [--bootstrap] [launch_uri | config]`).

### Swapping the file after the download

A watcher on `inotify` (`IN_MOVED_TO`) can replace the file in the window
between Sober's download finishing and the engine starting. Measured: Sober
downloads to a temporary path and `rename()`s it into place, so the first
`IN_CLOSE_WRITE` fires on the temp file and the rename lands afterwards and
overwrites the swap. The engine then starts from the clean file. Not viable.

### Conclusion

Patching the APK is dead unless the hash check itself is defeated, and that
lives in the encrypted `sober` binary (see §3).

---

## 2. `LD_PRELOAD` never reaches the engine

### First observation

```
$ flatpak override --user --env=LD_PRELOAD=.../probe.so org.vinegarhq.Sober
$ flatpak run org.vinegarhq.Sober "roblox-player:1+launchmode:play+placeId=..."
```

No output from the probe constructor, even though `ld.so` reports loading it:

```
$ LD_DEBUG=libs LD_PRELOAD=.../probe.so /app/bin/sober --help
 3:  find library=.../probe.so [0]; searching
 3:  file=.../probe.so [0]; needed by /app/bin/sober
```

### The probe was the problem (twice)

1. The first probe wrote its log to `/tmp/...`. Inside the sandbox `/tmp` is a
   private tmpfs, so the log went to the sandbox's tmpfs and vanished.
2. The second probe was mounted `:ro`, so `open()` failed silently.

With both fixed (log under the sandbox-visible home, no `:ro` mount), the probe
writes correctly from `/bin/true`:

```
load  pid=3 comm=true exe=/usr/bin/true memfd=0 libroblox=0
```

and **never** from `sober`:

```
$ LD_PRELOAD=.../probe2.so /bin/true          → PRELOAD-OK
$ LD_PRELOAD=.../probe2.so /app/bin/sober ... → (nothing)
```

### Why

`AT_SECURE` is `0` in both cases, so it is not the setuid path. The answer is
in the binary: `sober` on disk is fully encrypted — entropy `7.96` over the
whole `.text`, and the ELF entry point disassembles as garbage:

```
$ python3 -c "...capstone on e_entry 0x1de900..."
0x1de900: adc dword ptr es:[rbp + 0xbe1f2d9], ebx
0x1de907: out dx, eax
0x1de908: dec eax
```

Only the ELF header and program headers are plaintext. The real code is a
small decryption stub that unpacks itself into `/memfd:sober`, maps it, and
`execve`s from `_start` — before `ld.so` has run any constructors. That is why
the library is loaded but its `init_array` never fires.

`AT_EXECFN` confirms the path: `/app/bin/sober`, and the live process maps

```
562298644000-562298b82000 r-xp 001de000 00:01 3472   /memfd:sober (deleted)
```

### Conclusion

Environment-based injection is closed. Anything that relies on the dynamic
linker running our code is closed with it.

---

## 3. `ptrace` is already taken by Sober

### The test

A host-side injector that `fork`s, `execv`s `/usr/bin/flatpak`, then walks
`/proc` for a descendant mapping an anonymous `r-xp` memfd region:

```c
ptrace(PTRACE_ATTACH, pid, NULL, NULL);   // → -1 EPERM
```

Measured on the live process:

```
$ grep ^TracerPid /proc/$(pgrep -x Main)/status
TracerPid:   13831        # = the `sober` process
```

And from inside the sandbox, `Main` is not even visible — the injector only
sees 5 PIDs in its own namespace:

```
pids visible: 5
self pid: 2
```

so the injector has to be the ancestor of the whole `flatpak` tree. It was, and
`ATTACH` still returned `EPERM`. The reason is `TracerPid`: Sober traces `Main`
itself (that is how it emulates Android syscalls through `libloader.so`), and
Linux allows exactly one tracer per task.

Process tree measured:

```
bwrap (14184) → bwrap (14195) → sober (14196) → Main (14201)   TracerPid=14196
                                  sober (14210)                TracerPid=14196
```

### Why the prior art works and this does not

`deltoid` (`21341414/deltoid`) and similar projects use `flatpak override
--env=LD_PRELOAD=...`, which is exactly vector §2. On this build it does not
reach the engine — the payload's `init_array` never runs, as proven above.
Whatever those projects did on an older Sober build, the current one closes it.

### Conclusion

There is no second tracer slot. Injection would require either disabling
Sober's tracer (needs control of the encrypted binary) or `PTRACE_SEIZE` with
`CAP_SYS_PTRACE` in the host namespace (root, and still one tracer only).

---

## 4. What is left, and what it would cost

The only remaining vector is patching `sober` itself:

- it lives in `/var/lib/flatpak/app/.../files/bin/sober`, root-owned;
- it is packed/encrypted (entropy `7.96`, entry point garbage);
- `flatpak` verifies deployed files against its own metadata, so a modified
  binary is reverted or the app refuses to start.

That is a reverse-engineering project on an obfuscated binary, not a patch.

Separately, even with code running in `Main`, the Luau core is unpinned:

- `libroblox.so` defines 590 symbols, 588 of them JNI;
- the only non-JNI exports are `CrashpadHandlerMain @0x2c8af23` and
  `JNI_OnLoad @0x1fa85ad`;
- `DT_INIT_ARRAY` is all zeros in the file (2355 slots); the real initializers
  live in the compressed `DT_ANDROID_RELA` (tags `0x60000011` = `0x17820`,
  `0x60000012` = `0x209b7a`);
- `luau_load`, `lua_pcall`, `lua_State` and `game_state()` must be recovered by
  signature scan per build — `tools/scan_luau.py` is the start of that.

## 5. Is any of this a ban risk?

No. At rest the system is stock:

- no `flatpak override` entries,
- stock `split_config.x86_64.apk` (`JNI_OnLoad` first byte `0x55`),
- no payload installed,
- nothing preloaded on a normal launch.

Everything the tooling changed is reverted by `run.sh kill` / `uninstall`.
Note that `flatpak reinstall` does **not** reset the packages directory; only
`run.sh uninstall` (or `flatpak uninstall --delete-data`) does.
