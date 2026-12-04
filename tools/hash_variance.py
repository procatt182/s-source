#!/usr/bin/env python3
"""
hash_variance.py - change a PE's SHA-256 without changing what it does.

Only bytes the loader never reads get touched:
  * slack space inside each section (raw data past VirtualSize, zero-filled)
  * the zero gap between the Rich header and the PE header

Size, section table, entry point, imports and all real section payloads stay
byte-identical, so the file is still the same program with a new identity.
Optional --overlay appends inert bytes past the last section when a bigger
shift in file size is wanted.

Usage:
    python hash_variance.py in.exe [-o out.exe] [--seed N] [--overlay BYTES]
    python hash_variance.py --verify in.exe

Exit codes: 0 ok, 1 error/verification failed.
"""

import argparse
import hashlib
import re
import struct
import sys

FILL_ALPHABET = (
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def parse_pe(data: bytes) -> dict:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a PE: missing MZ")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 + 2 > len(data):
        raise ValueError("not a PE: e_lfanew out of range")
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise ValueError("not a PE: missing signature")
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    size_opt = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt = e_lfanew + 24
    image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    size_image = struct.unpack_from("<I", data, opt + 56)[0]
    entry_rva = struct.unpack_from("<I", data, opt + 16)[0]
    sec = opt + size_opt
    sections = []
    for i in range(nsec):
        o = sec + 40 * i
        if o + 40 > len(data):
            raise ValueError("section table truncated")
        name = data[o:o + 8].rstrip(b"\0").decode("latin1")
        vsz, va, rawsz, rawptr = struct.unpack_from("<IIII", data, o + 8)
        sections.append({
            "name": name, "header": o, "vsz": vsz, "va": va,
            "rawsz": rawsz, "rawptr": rawptr,
        })
    return {
        "e_lfanew": e_lfanew, "nsec": nsec, "opt": opt, "sec": sec,
        "image_base": image_base, "size_image": size_image,
        "entry_rva": entry_rva, "sections": sections,
    }


def all_zero(data: bytes, start: int, end: int) -> bool:
    return end > start and not any(data[start:end])


def safe_regions(data: bytes, pe: dict, header_gap: bool = False) -> list:
    """Ranges of bytes the loader never maps or reads, verified zero-filled.

    Default is section slack only: it sits past VirtualSize, so the Windows
    loader maps the section smaller and never copies these bytes into memory.
    The resulting in-memory image is byte-identical to the original.
    The header gap is mapped with the headers, so it stays opt-in.
    """
    regions = []

    if header_gap:
        rich = data.find(b"Rich", 0x40, pe["e_lfanew"])
        gap_start = (rich + 8) if rich > 0 else 0x80
        if all_zero(data, gap_start, pe["e_lfanew"]):
            regions.append(("header-gap", gap_start, pe["e_lfanew"]))

    for s in pe["sections"]:
        start = s["rawptr"] + s["vsz"] if s["vsz"] else s["rawptr"]
        end = s["rawptr"] + s["rawsz"]
        if end <= start:
            continue
        if end > len(data):
            raise ValueError(f"section {s['name']} raw data exceeds file")
        if all_zero(data, start, end):
            regions.append((f"slack:{s['name']}", start, end))
    return regions


def fill_bytes(n: int, seed: int, salt: str) -> bytes:
    state = (seed ^ int(hashlib.sha256(salt.encode()).hexdigest()[:16], 16)) & 0xFFFFFFFF
    out = bytearray(n)
    for i in range(n):
        state = (state * 1103515245 + 12345) & 0xFFFFFFFF
        out[i] = ord(FILL_ALPHABET[(state >> 16) % len(FILL_ALPHABET)])
    return bytes(out)


def overlay_blob(n: int, seed: int) -> bytes:
    """Inert, text-shaped tail: looks like dropped log/config bytes, not packer junk."""
    header = b"\r\n; build cache\r\n"
    words = [b"resolved", b"module", b"cache", b"index", b"version",
             b"entry", b"slot", b"table", b"vendor", b"hash"]
    state = seed & 0xFFFFFFFF
    body = bytearray(header)
    while len(body) < n:
        state = (state * 1103515245 + 12345) & 0xFFFFFFFF
        w = words[(state >> 16) % len(words)]
        v = (state >> 8) % 99999
        body += b"%s=%d\r\n" % (w, v)
    return bytes(body[:n])


def patch(data: bytes, seed: int, overlay: int, header_gap: bool = False) -> tuple:
    pe = parse_pe(data)
    regions = safe_regions(data, pe, header_gap)
    if not regions and not overlay:
        raise ValueError("no safe padding found and no overlay requested")

    out = bytearray(data)
    patched = []
    for name, start, end in regions:
        chunk = fill_bytes(end - start, seed, name)
        out[start:end] = chunk
        patched.append((name, start, end))

    if overlay:
        out += overlay_blob(overlay, seed)

    return bytes(out), pe, patched


def verify(original: bytes, modified: bytes, pe: dict, patched: list) -> list:
    problems = []
    pe2 = parse_pe(modified)

    for key in ("e_lfanew", "nsec", "image_base", "size_image", "entry_rva"):
        if pe[key] != pe2[key]:
            problems.append(f"header field changed: {key}")

    for a, b in zip(pe["sections"], pe2["sections"]):
        for key in ("name", "vsz", "va", "rawsz", "rawptr", "header"):
            if a[key] != b[key]:
                problems.append(f"section {a['name']} field {key} changed")

    touched = bytearray(len(original))
    for _, start, end in patched:
        touched[start:end] = b"\x01" * (end - start)
    for i in range(len(original)):
        if touched[i]:
            continue
        if original[i] != modified[i]:
            problems.append(f"unexpected byte change at 0x{i:x}")
            break

    if len(modified) < len(original):
        problems.append("file shrank")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("-o", "--output")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--overlay", type=int, default=0)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--header-gap", action="store_true",
                    help="also rewrite the mapped Rich-to-PE gap (alters the mapped image)")
    args = ap.parse_args()

    with open(args.input, "rb") as f:
        data = f.read()

    if args.verify:
        pe = parse_pe(data)
        print(f"file      {args.input}")
        print(f"size      {len(data)}")
        print(f"sha256    {sha256(data)}")
        print(f"entry     RVA 0x{pe['entry_rva']:x}")
        print(f"sections  {pe['nsec']}")
        for s in pe["sections"]:
            print(f"  {s['name']:9} raw=0x{s['rawptr']:x}+0x{s['rawsz']:x} vsz=0x{s['vsz']:x}")
        return 0

    seed = args.seed or int.from_bytes(data[:0x40], "big") & 0x7FFFFFFF
    out_data, pe, patched = patch(data, seed, args.overlay, args.header_gap)
    problems = verify(data, out_data, pe, patched)
    if problems:
        for p in problems:
            print(f"[!] {p}")
        return 1

    out_path = args.output or re.sub(r"(\.exe)$", r"_v2\1", args.input, flags=re.I)
    if out_path == args.input:
        print("[!] refusing to overwrite the input")
        return 1
    with open(out_path, "wb") as f:
        f.write(out_data)

    print(f"in        {args.input}")
    print(f"out       {out_path}")
    print(f"size      {len(data)} -> {len(out_data)}")
    print(f"sha256    {sha256(data)}")
    print(f"     ->   {sha256(out_data)}")
    print("patched:")
    for name, start, end in patched:
        print(f"  {name:16} 0x{start:x}-0x{end:x} ({end - start} bytes)")
    if args.overlay:
        print(f"  overlay         {args.overlay} bytes")
    print("verify     OK - headers, entry point and section payloads unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
