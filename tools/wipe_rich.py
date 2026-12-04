#!/usr/bin/env python3
"""Wipe the Rich header from a PE and fix the checksum.

The Rich header is a compiler-fingerprint block every MSVC binary carries:
build counts, toolchain versions, and a key derived from the linker. VirusTotal
engines cluster binaries by it against known malware compiled with the same
toolchain. Wiping it removes that correlation. The DOS stub is preserved.

Usage: python wipe_rich.py <pe-file> [<pe-file> ...]
"""
import struct
import sys

DANS_MAGIC = 0x536E6144  # "DanS" little-endian


def find_rich(data: bytes, pe_offset: int):
    rich_off = None
    for off in range(0x40, pe_offset - 8, 4):
        if data[off:off + 4] == b"Rich":
            rich_off = off
            break
    return rich_off


def wipe_rich(path: str) -> bool:
    with open(path, "rb") as f:
        data = bytearray(f.read())

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        print(f"  {path}: not a PE, skipping")
        return False

    rich_off = find_rich(data, pe_offset)
    if rich_off is None:
        print(f"  {path}: no Rich header, nothing to do")
        return False

    key = struct.unpack_from("<I", data, rich_off + 4)[0]

    # The block starts where the XOR'd data decodes to the DanS magic.
    start = None
    for off in range(0x40, rich_off, 4):
        value = struct.unpack_from("<I", data, off)[0]
        if value ^ key == DANS_MAGIC:
            start = off
            break
    if start is None:
        print(f"  {path}: DanS not found, skipping")
        return False

    for i in range(start, rich_off + 8):
        data[i] = 0

    fix_checksum(data, pe_offset)
    with open(path, "wb") as f:
        f.write(data)
    print(f"  {path}: Rich wiped ({rich_off + 8 - start} bytes), checksum fixed")
    return True


def fix_checksum(data: bytearray, pe_offset: int) -> None:
    # CheckSum lives at OptionalHeader + 64 (PE32+).
    sum_offset = pe_offset + 24 + 64
    struct.pack_into("<I", data, sum_offset, 0)

    total = 0
    for i in range(0, len(data) & ~1, 2):
        total += data[i] | (data[i + 1] << 8)
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    total += len(data)
    struct.pack_into("<I", data, sum_offset, total & 0xFFFFFFFF)


def main() -> None:
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    for path in sys.argv[1:]:
        wipe_rich(path)


if __name__ == "__main__":
    main()
