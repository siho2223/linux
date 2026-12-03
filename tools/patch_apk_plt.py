#!/usr/bin/env python3
"""Hook an imported function inside libroblox.so by rewriting its PLT stub.

Sober ships static binaries, so LD_PRELOAD never reaches the process that runs
libroblox, and its bionic shim ignores both DT_NEEDED additions and DT_INIT.
What it cannot ignore is the PLT: every imported call goes through a stub that
jumps to a GOT slot.  Rewrite that stub into a relative jump to our blob, and
the blob dlopen()s the agent through libroblox's own dlopen GOT slot before
tail-calling the real function.

    ./patch_apk_plt.py apply <hook.bin> [symbol]
    ./patch_apk_plt.py revert
    ./patch_apk_plt.py status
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
DT_STRTAB, DT_SYMTAB, DT_SYMENT = 5, 6, 11
DT_JMPREL, DT_PLTRELSZ = 23, 2
STUB_LEN = 16


def load(d):
    phoff, = struct.unpack_from("<Q", d, 0x20)
    es, num = struct.unpack_from("<HH", d, 0x36)
    ph = []
    for i in range(num):
        o = phoff + i * es
        t, fl, off, va, pa, fs, ms, al = struct.unpack_from("<IIQQQQQQ", d, o)
        ph.append(dict(hdr=o, type=t, flags=fl, off=off, vaddr=va,
                       filesz=fs, memsz=ms, align=al))
    dyn = next(p for p in ph if p["type"] == PT_DYNAMIC)
    ent = {}
    for i in range(0, dyn["filesz"], 16):
        tag, val = struct.unpack_from("<qQ", d, dyn["off"] + i)
        ent.setdefault(tag, val)
    return ph, dyn, ent


def va2off(ph, va):
    for p in ph:
        if p["type"] == PT_LOAD and p["vaddr"] <= va < p["vaddr"] + p["filesz"]:
            return p["off"] + (va - p["vaddr"])
    raise SystemExit(f"{va:#x} not mapped")


def sym_index(d, ph, ent, want):
    st = va2off(ph, ent[DT_STRTAB])
    sy = va2off(ph, ent[DT_SYMTAB])
    es = ent[DT_SYMENT]
    for i in range(4096):
        nm, info, other, shndx, val, size = struct.unpack_from("<IBBHQQ", d, sy + i * es)
        if nm == 0 and val == 0 and size == 0:
            continue
        end = d.index(b"\0", st + nm)
        if d[st + nm:end].decode("latin1") == want:
            return i
    raise SystemExit(f"symbol {want} not found")


def got_for(d, ph, ent, symidx):
    rela = va2off(ph, ent[DT_JMPREL])
    for i in range(0, ent[DT_PLTRELSZ], 24):
        off, info, add = struct.unpack_from("<QQq", d, rela + i)
        if (info >> 32) == symidx:
            return off
    raise SystemExit("no PLT relocation for that symbol")


def find_stub(d, ph, got_va):
    """Scan the executable segment for `jmp qword ptr [rip+disp]` -> got_va."""
    seg = next(p for p in ph if p["type"] == PT_LOAD and (p["flags"] & 1))
    start, end = seg["off"], seg["off"] + seg["filesz"]
    for o in range(start, end - 6):
        if d[o] != 0xFF or d[o + 1] != 0x25:
            continue
        disp, = struct.unpack_from("<i", d, o + 2)
        insn_va = seg["vaddr"] + (o - seg["off"])
        if insn_va + 6 + disp == got_va:
            return insn_va
    raise SystemExit("PLT stub not found")


def inject(d: bytearray, blob: bytes, target: str):
    ph, dyn, ent = load(d)
    sym_t = sym_index(d, ph, ent, target)
    got_t = got_for(d, ph, ent, sym_t)
    sym_d = sym_index(d, ph, ent, "dlopen")
    got_d = got_for(d, ph, ent, sym_d)
    stub_va = find_stub(d, ph, got_t)
    stub_off = va2off(ph, stub_va)

    seg = min((p for p in ph if p["type"] == PT_LOAD), key=lambda p: p["vaddr"])
    if not (seg["flags"] & 1):
        raise SystemExit("first PT_LOAD is not executable")

    at = seg["off"] + seg["filesz"]
    hook_va = seg["vaddr"] + seg["filesz"]
    blob = bytearray(blob)
    struct.pack_into("<Q", blob, 0, hook_va)   # self_off
    struct.pack_into("<Q", blob, 8, got_d)     # dlopen GOT offset
    struct.pack_into("<Q", blob, 16, got_t)    # target GOT offset

    pad = (8 - len(blob) % 8) % 8
    blob += b"\x90" * pad
    grow = len(blob)
    d[at:at] = blob

    for p in ph:
        if p["off"] >= at:
            struct.pack_into("<Q", d, p["hdr"] + 8, p["off"] + grow)
    seg["filesz"] += grow
    seg["memsz"] = max(seg["memsz"], seg["filesz"])
    struct.pack_into("<Q", d, seg["hdr"] + 32, seg["filesz"])
    struct.pack_into("<Q", d, seg["hdr"] + 40, seg["memsz"])

    rel = hook_va - (stub_va + 5)
    patch = b"\xe9" + struct.pack("<i", rel) + b"\x90" * (STUB_LEN - 5)
    d[stub_off:stub_off + STUB_LEN] = patch
    return target, stub_va, hook_va, got_t, got_d, grow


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
    target = sys.argv[3] if len(sys.argv) > 3 else "pthread_create"
    if not os.path.exists(ORIG):
        shutil.copy2(APK, ORIG)
        print(f"[apk] backup -> {ORIG}")

    d = bytearray(zipfile.ZipFile(ORIG).read(LIB_ENTRY))
    t, stub, hook, got_t, got_d, grow = inject(d, blob, target)
    print(f"[apk] {t}: PLT {stub:#x} -> hook {hook:#x} "
          f"(got {got_t:#x}, dlopen {got_d:#x}, +{grow})")
    tmp = APK + ".new"
    rebuild(ORIG, tmp, bytes(d))
    os.replace(tmp, APK)
    print(f"[apk] written {os.path.getsize(APK)/1e6:.1f} MB")


if __name__ == "__main__":
    main()
