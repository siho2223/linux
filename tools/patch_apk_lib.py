#!/usr/bin/env python3
"""Patch libroblox.so inside Sober's APK so it loads the Nyx agent.

Why this way: Sober re-execs itself (`/proc/self/exe`) with a scrubbed
environment, so LD_PRELOAD never reaches the process that actually runs
libroblox.  libroblox.so, however, is unpacked from split_config.x86_64.apk into
a memfd at every launch -- patch the library and there is nothing to inherit.

We add one DT_NEEDED whose name is an absolute path to the agent, placed in the
slack right after DT_STRSZ (so no size growth is needed in most cases).

    ./patch_apk_lib.py status
    ./patch_apk_lib.py apply   /path/to/nyx.so
    ./patch_apk_lib.py revert

The original APK is kept next to it as `split_config.x86_64.apk.nyxorig`, so
`revert` is instant and `kill` stays safe: nothing loads unless applied.
"""
from __future__ import annotations

import os
import shutil
import struct
import sys
import zipfile

APP_HOME = os.path.expanduser("~/.var/app/org.vinegarhq.Sober")
PKG = os.path.join(APP_HOME, "data/sober/packages/x86_64/com.roblox.client")
APK = os.path.join(PKG, "split_config.x86_64.apk")
ORIG = APK + ".nyxorig"
LIB_ENTRY = "lib/x86_64/libroblox.so"

PT_LOAD, PT_DYNAMIC = 1, 2
DT_NULL, DT_NEEDED, DT_STRTAB, DT_STRSZ = 0, 1, 5, 10


def patch_elf(d: bytearray, name: str):
    phoff, = struct.unpack_from("<Q", d, 0x20)
    entsize, num = struct.unpack_from("<HH", d, 0x36)
    ph = []
    for i in range(num):
        o = phoff + i * entsize
        t, flags, off, vaddr, paddr, filesz, memsz, align = struct.unpack_from(
            "<IIQQQQQQ", d, o)
        ph.append(dict(hdr=o, type=t, off=off, vaddr=vaddr,
                       filesz=filesz, memsz=memsz, align=align))

    dyn = next(p for p in ph if p["type"] == PT_DYNAMIC)
    ents = [struct.unpack_from("<qQ", d, dyn["off"] + i)
            for i in range(0, dyn["filesz"], 16)]
    strtab = next(v for t, v in ents if t == DT_STRTAB)
    strsz = next(v for t, v in ents if t == DT_STRSZ)
    free = [i for i, (t, _) in enumerate(ents) if t == DT_NULL]
    if not free:
        raise SystemExit("no spare DT_NULL slot")

    blob = name.encode() + b"\0"
    blob += b"\0" * ((8 - len(blob) % 8) % 8)

    # Put the name in the last PT_LOAD, appended right after its file contents.
    # Everything else in the file is live data, so this is the only region that
    # can be extended without shifting any other segment's offsets.
    seg = max((p for p in ph if p["type"] == PT_LOAD), key=lambda p: p["off"] + p["filesz"])
    target_va = seg["vaddr"] + seg["filesz"]
    str_off = target_va - strtab
    need_end = str_off + len(blob)

    # Splice the blob right at the segment's end.  Anything past it is the
    # section-header trailer, which the runtime loader never reads, so shifting
    # it by 16 bytes is harmless.
    grown = len(blob)
    at = seg["off"] + seg["filesz"]
    d = d[:at] + blob + d[at:]
    seg["filesz"] += grown
    seg["memsz"] = max(seg["memsz"], seg["filesz"])
    struct.pack_into("<Q", d, seg["hdr"] + 32, seg["filesz"])
    struct.pack_into("<Q", d, seg["hdr"] + 40, seg["memsz"])
    for i, (t, _) in enumerate(ents):
        base = dyn["off"] + i * 16
        if t == DT_STRSZ:
            struct.pack_into("<qQ", d, base, DT_STRSZ, need_end)
        elif i == free[-1]:
            struct.pack_into("<qQ", d, base, DT_NEEDED, str_off)
    return str_off, grown


def rebuild(src_apk: str, dst_apk: str, patched: bytes):
    with zipfile.ZipFile(src_apk) as zin, \
         zipfile.ZipFile(dst_apk, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == LIB_ENTRY:
                data = patched
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zi.internal_attr = info.internal_attr
            zi.create_system = info.create_system
            zout.writestr(zi, data)


def cmd_status():
    applied = os.path.exists(ORIG)
    print(f"apk : {APK}")
    print(f"state: {'patched' if applied else 'original'}")
    if applied:
        print(f"orig: {ORIG} ({os.path.getsize(ORIG)/1e6:.1f} MB)")


def cmd_apply(agent: str):
    if not os.path.exists(agent):
        raise SystemExit(f"agent not found: {agent}")
    if not os.path.exists(ORIG):
        shutil.copy2(APK, ORIG)
        print(f"[apk] backup -> {ORIG}")

    with zipfile.ZipFile(ORIG) as z:
        raw = z.read(LIB_ENTRY)
    d = bytearray(raw)
    str_off, grown = patch_elf(d, agent)
    print(f"[apk] {LIB_ENTRY}: DT_NEEDED {agent} (strtab+{str_off:#x}, "
          f"grew {grown} bytes)")

    tmp = APK + ".new"
    rebuild(ORIG, tmp, bytes(d))
    os.replace(tmp, APK)
    print(f"[apk] written {os.path.getsize(APK)/1e6:.1f} MB")


def cmd_revert():
    if not os.path.exists(ORIG):
        print("[apk] nothing to revert")
        return
    shutil.move(ORIG, APK)
    print("[apk] original restored")


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "status"
    if what == "apply":
        cmd_apply(sys.argv[2] if len(sys.argv) > 2 else
                  os.path.join(APP_HOME, "nyx/nyx.so"))
    elif what == "revert":
        cmd_revert()
    else:
        cmd_status()
