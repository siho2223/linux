#!/usr/bin/env python3
"""Hook a function in libroblox.so by rewriting its prologue.

This is the equivalent of the "integrity patch" stage in desktop executors: we
do not ask any loader to help us, we simply make Roblox's own code call into a
blob we spliced into its executable segment.  The blob dlopen()s the agent via
libroblox's own dlopen GOT slot, replays the instructions it displaced, and
returns to the function as if nothing happened.

    ./patch_apk_entry.py apply <blob.bin> <function_va_hex>
    ./patch_apk_entry.py revert
    ./patch_apk_entry.py status
"""
from __future__ import annotations

import os
import shutil
import struct
import sys
import zipfile

import capstone

APP_HOME = os.path.expanduser("~/.var/app/org.vinegarhq.Sober")
PKG = os.path.join(APP_HOME, "data/sober/packages/x86_64/com.roblox.client")
APK = os.path.join(PKG, "split_config.x86_64.apk")
ORIG = APK + ".nyxorig"
LIB_ENTRY = "lib/x86_64/libroblox.so"

PT_LOAD, PT_DYNAMIC = 1, 2
DT_STRTAB, DT_SYMTAB, DT_SYMENT = 5, 6, 11
DT_JMPREL, DT_PLTRELSZ = 23, 2
MARK = b"\xcc" * 12
MIN_PATCH = 5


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
    for i in range(4096):
        nm, info, other, shndx, val, size = struct.unpack_from(
            "<IBBHQQ", d, sy + i * ent[DT_SYMENT])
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


def prefix(d, ph, va):
    """How many whole instructions to displace so the jmp fits."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    off = va2off(ph, va)
    n = 0
    for ins in md.disasm(d[off:off + 24], va):
        if ins.mnemonic in ("call", "jmp", "ret", "jmpq", "callq"):
            raise SystemExit(f"prologue starts with {ins.mnemonic}; pick another function")
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                raise SystemExit("prologue uses rip-relative addressing; unsafe to move")
        n += ins.size
        if n >= MIN_PATCH:
            return n
    raise SystemExit("could not decode prologue")


def inject(d: bytearray, blob: bytes, func_va: int):
    ph, dyn, ent = load(d)
    n = prefix(d, ph, func_va)
    func_off = va2off(ph, func_va)
    displaced = bytes(d[func_off:func_off + n])

    seg = min((p for p in ph if p["type"] == PT_LOAD), key=lambda p: p["vaddr"])
    if not (seg["flags"] & 1):
        raise SystemExit("first PT_LOAD is not executable")
    at = seg["off"] + seg["filesz"]
    hook_va = seg["vaddr"] + seg["filesz"]

    blob = bytearray(blob)
    if blob.count(MARK) != 1:
        raise SystemExit("blob must contain exactly one 12-byte marker")
    blob[blob.index(MARK):blob.index(MARK) + 12] = displaced.ljust(12, b"\x90")
    struct.pack_into("<Q", blob, 0, hook_va)
    struct.pack_into("<Q", blob, 8, got_for(d, ph, ent, sym_index(d, ph, ent, "dlopen")))
    struct.pack_into("<Q", blob, 16, func_va + n)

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

    rel = hook_va - (func_va + MIN_PATCH)
    d[func_off:func_off + n] = (b"\xe9" + struct.pack("<i", rel)).ljust(n, b"\x90")
    return n, func_va, hook_va, displaced, grow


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
    func_va = int(sys.argv[3], 16)
    if not os.path.exists(ORIG):
        shutil.copy2(APK, ORIG)
        print(f"[apk] backup -> {ORIG}")

    d = bytearray(zipfile.ZipFile(ORIG).read(LIB_ENTRY))
    n, func, hook, displaced, grow = inject(d, blob, func_va)
    print(f"[apk] {func:#x}: {n} bytes -> jmp {hook:#x} "
          f"({displaced.hex()}, +{grow})")
    tmp = APK + ".new"
    rebuild(ORIG, tmp, bytes(d))
    os.replace(tmp, APK)
    print(f"[apk] written {os.path.getsize(APK)/1e6:.1f} MB")


if __name__ == "__main__":
    main()
