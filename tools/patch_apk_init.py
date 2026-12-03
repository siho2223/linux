#!/usr/bin/env python3
"""Inject a freestanding stub into libroblox.so by hijacking its first ctor.

libloader (Sober's bionic shim) resolves DT_NEEDED only against its own
emulated library set, and it never calls DT_INIT -- but it does walk
DT_INIT_ARRAY, because libroblox's C++ constructors live there.

So: splice a tiny position-independent blob into the tail of the first (R+X)
PT_LOAD, point INIT_ARRAY[0] at it, and let the blob tail-jump to the real
ctor it displaced.  Nothing is skipped.

Blob layout: [8 bytes: original ctor address][code...], so the patcher always
knows where to store the value.

    ./patch_apk_init.py apply <stub.bin>
    ./patch_apk_init.py revert
    ./patch_apk_init.py status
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
DT_NULL, DT_INIT_ARRAY = 0, 25
DT_RELA, DT_RELASZ = 7, 8

DATA = 16  # blob: orig_addend, self_off, then code


def phdrs(d):
    phoff, = struct.unpack_from("<Q", d, 0x20)
    entsize, num = struct.unpack_from("<HH", d, 0x36)
    out = []
    for i in range(num):
        o = phoff + i * entsize
        t, flags, off, vaddr, paddr, filesz, memsz, align = struct.unpack_from(
            "<IIQQQQQQ", d, o)
        out.append(dict(hdr=o, type=t, flags=flags, off=off, vaddr=vaddr,
                        filesz=filesz, memsz=memsz, align=align))
    return out


def va2off(ph, va):
    for p in ph:
        if p["type"] == PT_LOAD and p["vaddr"] <= va < p["vaddr"] + p["filesz"]:
            return p["off"] + (va - p["vaddr"])
    raise SystemExit(f"address {va:#x} is not backed by a segment")


def inject(d: bytearray, blob: bytes):
    ph = phdrs(d)
    dyn = next(p for p in ph if p["type"] == PT_DYNAMIC)
    ents = [struct.unpack_from("<qQ", d, dyn["off"] + i)
            for i in range(0, dyn["filesz"], 16)]

    init_va = next(v for t, v in ents if t == DT_INIT_ARRAY)

    seg = min((p for p in ph if p["type"] == PT_LOAD), key=lambda p: p["vaddr"])
    if not (seg["flags"] & 1):
        raise SystemExit("first PT_LOAD is not executable")

    at = seg["off"] + seg["filesz"]
    code_off = seg["vaddr"] + seg["filesz"] + DATA
    pad = (8 - (len(blob) + DATA) % 8) % 8
    blob = blob + b"\x90" * pad
    grow = len(blob)

    d[at:at] = blob
    for p in ph:
        if p["off"] >= at:
            struct.pack_into("<Q", d, p["hdr"] + 8, p["off"] + grow)
    seg["filesz"] += grow
    seg["memsz"] = max(seg["memsz"], seg["filesz"])
    struct.pack_into("<Q", d, seg["hdr"] + 32, seg["filesz"])
    struct.pack_into("<Q", d, seg["hdr"] + 40, seg["memsz"])

    # fill the blob's two constants: code offset, and the ctor we displaced
    ph2 = phdrs(d)
    dyn2 = next(p for p in ph2 if p["type"] == PT_DYNAMIC)
    ents2 = [struct.unpack_from("<qQ", d, dyn2["off"] + i)
             for i in range(0, dyn2["filesz"], 16)]
    rela = next(v for t, v in ents2 if t == DT_RELA)
    relasz = next(v for t, v in ents2 if t == DT_RELASZ)
    rela_off = va2off(ph2, rela)

    patched = False
    for i in range(0, relasz, 24):
        off, = struct.unpack_from("<Q", d, rela_off + i)
        if off != init_va:
            continue
        addend, = struct.unpack_from("<q", d, rela_off + i + 16)
        struct.pack_into("<Q", d, at, addend)       # orig_addend
        struct.pack_into("<Q", d, at + 8, code_off)  # self_off
        struct.pack_into("<q", d, rela_off + i + 16, code_off)
        patched = True
        break
    if not patched:
        raise SystemExit(f"no R_*_RELATIVE relocation targets {init_va:#x}")

    return code_off, grow


def rebuild(src_apk, dst_apk, patched):
    with zipfile.ZipFile(src_apk) as zin, \
         zipfile.ZipFile(dst_apk, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == LIB_ENTRY:
                data = patched
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zi.create_system = info.create_system
            zout.writestr(zi, data)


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

    blob = open(sys.argv[2], "rb").read()
    if not os.path.exists(ORIG):
        shutil.copy2(APK, ORIG)
        print(f"[apk] backup -> {ORIG}")

    raw = zipfile.ZipFile(ORIG).read(LIB_ENTRY)
    d = bytearray(raw)
    entry, grow = inject(d, blob)
    print(f"[apk] INIT_ARRAY[0] -> {entry:#x} (+{grow} bytes)")
    tmp = APK + ".new"
    rebuild(ORIG, tmp, bytes(d))
    os.replace(tmp, APK)
    print(f"[apk] written {os.path.getsize(APK)/1e6:.1f} MB")


if __name__ == "__main__":
    main()
