#!/usr/bin/env python3
"""Offline analysis of the Roblox Android client (libroblox.so).

The client is stripped, so every executor entry point has to be recovered from
the binary.  This helper does the boring part:

    scan_luau.py strings [substr]     list interesting strings + file offsets
    scan_luau.py xref <substr>        find code that references those strings
    scan_luau.py sig "48 89 ?? ..."   wildcard byte search over the image
    scan_luau.py elf                 sections, .text range, size
"""
from __future__ import annotations

import os
import re
import struct
import subprocess
import sys

APK = os.path.expanduser(
    "~/.var/app/org.vinegarhq.Sober/data/sober/packages/x86_64/"
    "com.roblox.client/split_config.x86_64.apk"
)
CACHE = "/tmp/opencode/libloblox.so"

INTERESTING = (
    "luau", "lua_", "luaL_", "attempt to index", "attempt to call",
    "stack overflow", "cannot resume", "RunScript", "ScriptContext",
)


def ensure_so() -> str:
    """Extract libroblox.so from the installed split apk once."""
    if os.path.exists(CACHE):
        return CACHE
    os.makedirs(os.path.dirname(CACHE), exist_ok=True)
    print(f"[scan] extracting from {APK}", file=sys.stderr)
    subprocess.check_call(
        ["unzip", "-o", "-q", APK, "lib/x86_64/libroblox.so", "-d", os.path.dirname(CACHE)]
    )
    src = os.path.join(os.path.dirname(CACHE), "lib/x86_64/libroblox.so")
    os.replace(src, CACHE)
    return CACHE


def sections(path: str):
    out = subprocess.run(
        ["readelf", "-SW", path], capture_output=True, text=True
    ).stdout
    secs = []
    for line in out.splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
        if m:
            name, typ, addr, off, size = m.groups()
            secs.append(dict(name=name, type=typ, addr=int(addr, 16),
                             off=int(off, 16), size=int(size, 16)))
    return secs


class Image:
    def __init__(self, path: str):
        self.path = path
        self.secs = sections(path)
        self.text = next((s for s in self.secs if s["name"] == ".text"), None)
        self.rodata = [s for s in self.secs if s["type"] in ("PROGBITS",) and s["name"] != ".text"]

    def read(self) -> bytes:
        with open(self.path, "rb") as f:
            return f.read()


def cmd_elf(img: Image):
    print(f"file: {img.path}  {os.path.getsize(img.path)/1e6:.1f} MB")
    for s in img.secs[:12]:
        print(f"  {s['name']:<16} addr={s['addr']:#010x} off={s['off']:#010x} size={s['size']:#x}")
    if img.text:
        t = img.text
        print(f".text: vaddr {t['addr']:#x} .. {t['addr']+t['size']:#x}  ({t['size']/1e6:.1f} MB)")


def cmd_strings(img: Image, needle: str = ""):
    data = img.read()
    lo = min(s["off"] for s in img.rodata)
    hi = max(s["off"] + s["size"] for s in img.rodata)
    seen = set()
    for m in re.finditer(rb"[\x20-\x7e]{6,80}", data[lo:hi]):
        s = m.group().decode()
        if needle and needle.lower() not in s.lower():
            continue
        if not needle and not any(k in s for k in INTERESTING):
            continue
        if s in seen:
            continue
        seen.add(s)
        print(f"{lo + m.start():#010x}  {s}")
    print(f"[scan] {len(seen)} strings", file=sys.stderr)


def cmd_xref(img: Image, needle: str):
    """Find code that references a string, directly or through a pointer slot."""
    data = img.read()
    str_vas = {}
    for m in re.finditer(re.escape(needle.encode()), data):
        off = m.start()
        for sec in img.rodata:
            if sec["off"] <= off < sec["off"] + sec["size"]:
                str_vas[sec["addr"] + (off - sec["off"])] = sec["name"]
    if not str_vas:
        print("no such string")
        return
    print(f"{len(str_vas)} string(s) at "
          + ", ".join(f"{va:#x}" for va in str_vas), file=sys.stderr)

    # pointer slots.  PIC code builds its string tables out of R_X86_64_RELATIVE
    # relocations (the slot is zeroed on disk), so the literal search is only a
    # fallback; .rela.dyn is the real source of truth.
    slots = {}
    rela = next((x for x in img.secs if x["name"] == ".rela.dyn"), None)
    if rela:
        blob = data[rela["off"]: rela["off"] + rela["size"]]
        for i in range(0, len(blob) - 24, 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", blob, i)
            if (r_info & 0xFFFFFFFF) == 8 and r_add in str_vas:   # R_X86_64_RELATIVE
                slots[r_off] = r_add
    for sec in img.rodata + [x for x in img.secs if x["name"] == ".data.rel.ro"]:
        blob = data[sec["off"]: sec["off"] + sec["size"]]
        for i in range(0, len(blob) - 8, 8):
            v = struct.unpack_from("<Q", blob, i)[0]
            if v in str_vas:
                slots[sec["addr"] + i] = v
    if slots:
        print(f"{len(slots)} pointer slot(s)", file=sys.stderr)

    targets = set(str_vas) | set(slots)
    t = img.text
    txt = data[t["off"]: t["off"] + t["size"]]
    hits = []
    i = txt.find(b"\x48\x8d")
    while 0 <= i < len(txt) - 7:
        if (txt[i + 2] & 0xC7) == 0x05:
            rel = struct.unpack_from("<i", txt, i + 3)[0]
            rva = t["addr"] + i
            if rva + 7 + rel in targets:
                hits.append((rva, "slot" if rva + 7 + rel in slots else "str"))
        i = txt.find(b"\x48\x8d", i + 1)
    for rva, kind in hits[:40]:
        print(f"  rva {rva:#x}  ({kind})")
    print(f"[scan] {len(hits)} xrefs")


def cmd_sig(img: Image, pattern: str):
    toks = pattern.split()
    pat, mask = [], []
    for t in toks:
        if t in ("??", "?"):
            pat.append(0); mask.append(0)
        else:
            pat.append(int(t, 16)); mask.append(1)
    data = img.read()
    t = img.text
    lo, hi = t["off"], t["off"] + t["size"]
    n = len(pat)
    found = 0
    i = data.find(bytes(pat[0:1]), lo)
    while 0 <= i < hi - n:
        ok = True
        for j in range(n):
            if mask[j] and data[i + j] != pat[j]:
                ok = False
                break
        if ok:
            print(f"  rva {t['addr'] + i - lo:#x}")
            found += 1
        i = data.find(bytes(pat[0:1]), i + 1)
    print(f"[scan] {found} matches")


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    img = Image(ensure_so())
    cmd = argv[1]
    if cmd == "elf":
        cmd_elf(img)
    elif cmd == "strings":
        cmd_strings(img, argv[2] if len(argv) > 2 else "")
    elif cmd == "xref":
        cmd_xref(img, argv[2])
    elif cmd == "sig":
        cmd_sig(img, argv[2])
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
