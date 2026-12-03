#!/usr/bin/env python3
"""Ship the agent inside the APK and wire it up as a normal NEEDED library.

This is the Android-executor layout: the payload sits next to libroblox.so in
the split APK's lib dir and libroblox lists it by plain soname, so the platform
linker loads it as a dependency -- no environment tricks, no external file.

    ./patch_apk_needed.py apply <lib.so> <soname>
    ./patch_apk_needed.py revert
    ./patch_apk_needed.py status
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
LIB_DIR = "lib/x86_64/"

PT_LOAD, PT_DYNAMIC = 1, 2
DT_NULL, DT_NEEDED, DT_STRTAB, DT_STRSZ = 0, 1, 5, 10


def phdrs(d):
    phoff, = struct.unpack_from("<Q", d, 0x20)
    es, num = struct.unpack_from("<HH", d, 0x36)
    out = []
    for i in range(num):
        o = phoff + i * es
        t, fl, off, va, pa, fs, ms, al = struct.unpack_from("<IIQQQQQQ", d, o)
        out.append(dict(hdr=o, type=t, flags=fl, off=off, vaddr=va,
                        filesz=fs, memsz=ms, align=al))
    return out


def add_needed(d: bytearray, name: str):
    ph = phdrs(d)
    dyn = next(p for p in ph if p["type"] == PT_DYNAMIC)
    ents = [struct.unpack_from("<qQ", d, dyn["off"] + i)
            for i in range(0, dyn["filesz"], 16)]
    strtab = next(v for t, v in ents if t == DT_STRTAB)
    strsz = next(v for t, v in ents if t == DT_STRSZ)
    free = [i for i, (t, _) in enumerate(ents) if t == DT_NULL]
    if not free:
        raise SystemExit("no spare DT_NULL slot")

    seg = max((p for p in ph if p["type"] == PT_LOAD),
              key=lambda p: p["off"] + p["filesz"])
    target_va = seg["vaddr"] + seg["filesz"]
    str_off = target_va - strtab
    blob = name.encode() + b"\0"
    blob += b"\0" * ((8 - len(blob) % 8) % 8)
    need_end = str_off + len(blob)

    at = seg["off"] + seg["filesz"]
    d[at:at] = blob
    seg["filesz"] += len(blob)
    seg["memsz"] = max(seg["memsz"], seg["filesz"])
    struct.pack_into("<Q", d, seg["hdr"] + 32, seg["filesz"])
    struct.pack_into("<Q", d, seg["hdr"] + 40, seg["memsz"])

    for i, (t, _) in enumerate(ents):
        base = dyn["off"] + i * 16
        if t == DT_STRSZ:
            struct.pack_into("<qQ", d, base, DT_STRSZ, need_end)
        elif i == free[-1]:
            struct.pack_into("<qQ", d, base, DT_NEEDED, str_off)
    return str_off


def main():
    what = sys.argv[1] if len(sys.argv) > 1 else "status"
    if what == "status":
        print("state:", "patched" if os.path.exists(ORIG) else "original")
        return
    if what == "revert":
        if os.path.exists(ORIG):
            shutil.move(ORIG, APK)
            print("[apk] original restored")
        else:
            print("[apk] nothing to revert")
        return
    if what != "apply":
        raise SystemExit(__doc__)

    libpath = sys.argv[2]
    soname = sys.argv[3] if len(sys.argv) > 3 else os.path.basename(libpath)
    payload = open(libpath, "rb").read()

    if not os.path.exists(ORIG):
        shutil.copy2(APK, ORIG)
        print(f"[apk] backup -> {ORIG}")

    d = bytearray(zipfile.ZipFile(ORIG).read(LIB_ENTRY))
    str_off = add_needed(d, soname)
    print(f"[apk] libroblox NEEDED {soname!r} at strtab+{str_off:#x}")

    tmp = APK + ".new"
    with zipfile.ZipFile(ORIG) as zin, \
         zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == LIB_ENTRY:
                data = bytes(d)
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zi.create_system = info.create_system
            zout.writestr(zi, data)
        zi = zipfile.ZipInfo(LIB_DIR + soname, date_time=(2024, 1, 1, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = 0o100755 << 16
        zout.writestr(zi, payload)
        print(f"[apk] bundled {LIB_DIR + soname} ({len(payload)} bytes)")

    os.replace(tmp, APK)
    print(f"[apk] written {os.path.getsize(APK)/1e6:.1f} MB")


if __name__ == "__main__":
    main()
