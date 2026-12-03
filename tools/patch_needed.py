#!/usr/bin/env python3
"""Add a DT_NEEDED entry to a stripped/self-decompressing ELF (no section headers).

patchelf refuses such binaries and LIEF rewrites the segments, which breaks a
packed loader.  This does the minimal, loader-legal edit instead:

  * appends the library name into the slack right after DT_STRSZ inside the
    segment that holds DT_STRTAB (padding, currently unused)
  * grows that PT_LOAD's p_filesz/p_memsz only if the slack is too small
  * raises DT_STRSZ so the new name is inside the string table
  * rewrites one unused DT_NULL slot as DT_NEEDED -> offset of the new name

Missing DT_STRSZ was the reason an earlier attempt made the loader die mute:
the name sat past the end of the table, so ld.so failed to resolve it.

    ./patch_needed.py libloader.so nyx.so libloader.patched.so
"""
from __future__ import annotations

import struct
import sys

PT_LOAD = 1
PT_DYNAMIC = 2
DT_NULL, DT_NEEDED, DT_STRTAB, DT_STRSZ = 0, 1, 5, 10


def phdrs(d):
    phoff, = struct.unpack_from("<Q", d, 0x20)
    entsize, num = struct.unpack_from("<HH", d, 0x36)
    out = []
    for i in range(num):
        o = phoff + i * entsize
        t, flags, off, vaddr, paddr, filesz, memsz, align = struct.unpack_from(
            "<IIQQQQQQ", d, o
        )
        out.append(dict(hdr=o, type=t, flags=flags, off=off, vaddr=vaddr,
                        filesz=filesz, memsz=memsz, align=align))
    return out


def patch(src: str, name: str, dst: str):
    d = bytearray(open(src, "rb").read())
    ph = phdrs(d)
    dyn = next(p for p in ph if p["type"] == PT_DYNAMIC)

    entries = [struct.unpack_from("<qQ", d, dyn["off"] + i)
               for i in range(0, dyn["filesz"], 16)]
    strtab = next(v for t, v in entries if t == DT_STRTAB)
    strsz = next(v for t, v in entries if t == DT_STRSZ)
    free = [i for i, (t, _) in enumerate(entries) if t == DT_NULL]
    if not free:
        raise SystemExit("no spare DT_NULL slot in .dynamic")

    seg = next(p for p in ph if p["type"] == PT_LOAD and p["vaddr"] == strtab)

    blob = name.encode() + b"\0"
    # place the name at the first free offset of the string table, 8-aligned
    str_off = (strsz + 7) & ~7
    need_end = str_off + len(blob) + 1

    if need_end > seg["filesz"]:
        grow = need_end - seg["filesz"]
        grow += (seg["align"] - grow % seg["align"]) % seg["align"]
        if seg["off"] + seg["filesz"] + grow > len(d):
            raise SystemExit("not enough file slack to extend the string segment")
        d[seg["off"] + seg["filesz"]:seg["off"] + seg["filesz"] + grow] = b"\0" * grow
        seg["filesz"] += grow
        seg["memsz"] = max(seg["memsz"], seg["filesz"])
        struct.pack_into("<Q", d, seg["hdr"] + 32, seg["filesz"])
        struct.pack_into("<Q", d, seg["hdr"] + 40, seg["memsz"])

    d[seg["off"] + str_off: seg["off"] + str_off + len(blob)] = blob

    for i, (t, _) in enumerate(entries):
        base = dyn["off"] + i * 16
        if t == DT_STRSZ:
            struct.pack_into("<qQ", d, base, DT_STRSZ, need_end)
        elif i == free[-1]:
            struct.pack_into("<qQ", d, base, DT_NEEDED, str_off)

    open(dst, "wb").write(d)
    print(f"{dst}: DT_NEEDED {name!r} at strtab+{str_off:#x}, DT_STRSZ -> {need_end:#x}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    patch(sys.argv[1], sys.argv[2], sys.argv[3])
