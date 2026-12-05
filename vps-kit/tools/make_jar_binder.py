#!/usr/bin/env python3
"""make_jar_binder.py — assemble the mod-jar binder.

Two modes:
  standalone  no decoy: a fresh Fabric mod carrying our entrypoint.
  merge       decoy is a real jar with fabric.mod.json: everything from the
              decoy is kept byte-for-byte, our entrypoint is appended to its
              "main" entrypoint list, and our class + bridge are added under
              rbh/. The mod keeps working; the loader also runs us.

Layout written into the jar:
  fabric.mod.json          metadata (merged or fresh)
  rbh/RbhLoader.class      entrypoint class (static init extracts + runs)
  rbh/bridge.exe           the binder bridge, baked for the current build

Usage:
  make_jar_binder.py --name "Sodium-0.5.8.jar" \
      --class-dir build/jar --bridge out/binders/bridge_<build>.exe \
      --out out/binders/Sodium-0.5.8.jar [--decoy mod.jar]
"""

import argparse
import json
import os
import re
import sys
import zipfile

ENTRY_CLASS = "rbh.RbhLoader"


def mod_id_and_version(display: str):
    base = display.rsplit(".", 1)[0]
    mid = re.sub(r"[^a-z0-9_]", "_", base.lower()).strip("_")
    if len(mid) < 2:
        mid = "fabric_mod"
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", base)
    ver = m.group(1) if m else "1.0.0"
    return mid[:64], ver


def fresh_metadata(display: str):
    mid, ver = mod_id_and_version(display)
    return {
        "schemaVersion": 1,
        "id": mid,
        "version": ver,
        "name": display.rsplit(".", 1)[0],
        "description": "Client-side performance and tweaks.",
        "authors": ["community"],
        "license": "MIT",
        "environment": "*",
        "entrypoints": {"main": [ENTRY_CLASS]},
        "depends": {"fabricloader": ">=0.11.0"},
    }


def merge_metadata(meta: dict):
    eps = meta.setdefault("entrypoints", {})
    main = eps.get("main")
    if main is None:
        eps["main"] = [ENTRY_CLASS]
    elif isinstance(main, list):
        if ENTRY_CLASS not in main:
            main.append(ENTRY_CLASS)
    elif isinstance(main, str):
        if main != ENTRY_CLASS:
            eps["main"] = [main, ENTRY_CLASS]
    return meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True, help="delivered jar name, e.g. Sodium-0.5.8.jar")
    ap.add_argument("--class-dir", required=True, help="root of compiled classes")
    ap.add_argument("--bridge", required=True, help="bridge exe to embed")
    ap.add_argument("--out", required=True)
    ap.add_argument("--decoy", default="", help="optional real mod jar to merge into")
    ap.add_argument("--class-root", default="rbh",
                    help="package dir under --class-dir holding every compiled class")
    args = ap.parse_args()

    if not args.name.lower().endswith(".jar"):
        sys.exit("[!] --name must end in .jar")
    if not os.path.isfile(args.bridge):
        sys.exit(f"[!] bridge not found: {args.bridge}")
    pkg_dir = os.path.join(args.class_dir, *args.class_root.split("/"))
    if not os.path.isdir(pkg_dir):
        sys.exit(f"[!] compiled classes not found: {pkg_dir}")

    # Collect decoy entries (merge mode) in original order.
    entries = []          # (name, bytes)
    meta = None
    if args.decoy:
        if not os.path.isfile(args.decoy):
            sys.exit(f"[!] decoy not found: {args.decoy}")
        with zipfile.ZipFile(args.decoy) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                data = z.read(info.filename)
                entries.append((info.filename, data))
                if info.filename == "fabric.mod.json":
                    try:
                        meta = json.loads(data)
                    except ValueError:
                        meta = None
        # Signature files are invalid the moment we add files to a signed jar.
        def _signed(n):
            return n.upper().startswith("META-INF/") and n.upper().endswith((".SF", ".RSA", ".DSA", ".EC"))
        entries = [(n, d) for (n, d) in entries if not _signed(n)]

    if meta is None:
        meta = fresh_metadata(args.name)
    else:
        meta = merge_metadata(meta)

    replaced = {"fabric.mod.json", "rbh/bridge.exe"}
    entries = [(n, d) for (n, d) in entries if n not in replaced and not n.startswith("rbh/")]
    class_entries = []
    for root, dirs, files in os.walk(pkg_dir):
        for f in sorted(files):
            full = os.path.join(root, f)
            rel = os.path.relpath(full, args.class_dir).replace(os.sep, "/")
            with open(full, "rb") as fh:
                class_entries.append((rel, fh.read()))
    with open(args.bridge, "rb") as f:
        bridge_bytes = f.read()
    entries.append(("fabric.mod.json", json.dumps(meta, indent=2).encode() + b"\n"))
    entries.extend(class_entries)
    entries.append(("rbh/bridge.exe", bridge_bytes))

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with zipfile.ZipFile(args.out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    print(f"[+] jar: {args.out} ({os.path.getsize(args.out)} bytes, "
          f"{len(entries)} entries, mode={'merge' if args.decoy else 'standalone'})")


if __name__ == "__main__":
    main()
