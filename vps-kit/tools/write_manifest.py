#!/usr/bin/env python3
"""
write_manifest.py — emit /srv/payload/manifest.txt for the daily build.

Paths are validated against the plan's regex before writing; the swap is
atomic (tmp file + rename), so no partial manifest is ever visible.
"""

import argparse
import os
import re
import sys

PATH_RE = re.compile(r"^/rbh-[0-9]{8}-[0-9]{4}/[a-z0-9_]+\.(bin|exe|dll)$")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build-id", required=True)
    ap.add_argument("--launch", required=True)
    ap.add_argument("--loot", default=None, help="optional loot collector path")
    ap.add_argument("--orcus", default=None, help="optional orcus client path")
    ap.add_argument("--wsc", default=None, help="optional WSC stand-down dll path")
    ap.add_argument("--out", required=True, help="manifest.txt.tmp path")
    args = ap.parse_args()

    build = args.build_id
    if not re.fullmatch(r"rbh-[0-9]{8}-[0-9]{4}", build):
        raise SystemExit(f"[!] bad build id: {build}")
    if not re.fullmatch(r"[0-9a-f]{14}", args.launch):
        raise SystemExit(f"[!] bad launch token: {args.launch}")

    lines = {
        "build": build,
        "launch": args.launch,
        "stage1": f"/{build}/stage1.bin",
        "stage2": f"/{build}/stage2.bin",
        "host": f"/{build}/host.exe",
        "dll": f"/{build}/payload.dll",
    }
    for k, v in lines.items():
        if k in ("stage1", "stage2", "host", "dll") and not PATH_RE.fullmatch(v):
            raise SystemExit(f"[!] path failed validation: {v}")
    if args.loot:
        if not PATH_RE.fullmatch(args.loot):
            raise SystemExit(f"[!] path failed validation: {args.loot}")
        lines["loot"] = args.loot
    if args.orcus:
        if not PATH_RE.fullmatch(args.orcus):
            raise SystemExit(f"[!] path failed validation: {args.orcus}")
        lines["orcus"] = args.orcus
    if args.wsc:
        if not PATH_RE.fullmatch(args.wsc):
            raise SystemExit(f"[!] path failed validation: {args.wsc}")
        lines["wsc"] = args.wsc

    body = "\n".join(f"{k}={v}" for k, v in lines.items()) + "\n"
    tmp = args.out + ".tmp"
    with open(tmp, "w") as f:
        f.write(body)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, args.out)
    print(f"[+] manifest -> {args.out}")


if __name__ == "__main__":
    main()
