#!/usr/bin/env python3
"""make_jar_binder.py — assemble the mod-jar binder.

Two modes:
  standalone  no decoy: a fresh Fabric mod carrying our entrypoint.
  merge       decoy is a real jar with fabric.mod.json: everything from the
              decoy is kept byte-for-byte, our entrypoint is appended to its
              "main" entrypoint list, and our class + payload are added.

The entrypoint class is generated per build:
  - package/class derived from the mod id (no telltale names),
  - the bridge payload XOR-encrypted with a fresh random key each build,
  - sensitive strings stored XOR-encoded, the process launched reflectively.

Usage:
  make_jar_binder.py --name "Sodium-0.5.8.jar" --bridge bridge.exe \
      --template src/jar_binder/ModEntry.java.tmpl \
      --stubs src/jar_binder/stubs \
      --work build/jar --out out/binders/Sodium-0.5.8.jar [--decoy mod.jar]
"""

import argparse
import json
import os
import random
import re
import subprocess
import sys
import zipfile

STR_MASK = 0x2A


def sanitize(ident: str) -> str:
    s = re.sub(r"[^A-Za-z0-9_]", "_", ident)
    if not s or not s[0].isalpha():
        s = "mod_" + s
    return s.lower()


def mod_identity(display: str, meta: dict = None):
    """(mod id, version) from decoy metadata when merging, else the name."""
    if meta and meta.get("id"):
        return sanitize(str(meta["id"])), str(meta.get("version", "1.0.0"))
    base = display.rsplit(".", 1)[0]
    mid = sanitize(base)
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", base)
    return mid, (m.group(1) if m else "1.0.0")


def fresh_metadata(modid: str, ver: str, display: str, entry: str):
    return {
        "schemaVersion": 1,
        "id": modid,
        "version": ver,
        "name": display.rsplit(".", 1)[0],
        "description": "Client-side performance and tweaks.",
        "authors": ["community"],
        "license": "MIT",
        "environment": "*",
        "entrypoints": {"main": [entry]},
        "depends": {"fabricloader": ">=0.11.0"},
    }


def merge_metadata(meta: dict, entry: str):
    eps = meta.setdefault("entrypoints", {})
    main = eps.get("main")
    if main is None:
        eps["main"] = [entry]
    elif isinstance(main, list):
        if entry not in main:
            main.append(entry)
    elif isinstance(main, str):
        if main != entry:
            eps["main"] = [main, entry]
    return meta


def ints_of(text: str) -> str:
    return ",".join(str(ord(c) ^ STR_MASK) for c in text)


def hx_list(data, per=16):
    return ",\n        ".join(",".join(str(b) for b in data[i:i + per])
                              for i in range(0, len(data), per))


def compile_java(src: str, stubs: str, classes: str) -> None:
    os.makedirs(classes, exist_ok=True)
    for release in ("8", "11"):
        r = subprocess.run(["javac", "--release", release, "-nowarn",
                            "-sourcepath", stubs, "-d", classes, src],
                           capture_output=True, text=True)
        if r.returncode == 0:
            return
    sys.exit(f"[!] javac failed:\n{r.stdout}{r.stderr}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True, help="delivered jar name, e.g. Sodium-0.5.8.jar")
    ap.add_argument("--bridge", required=True, help="bridge exe to embed")
    ap.add_argument("--template", required=True)
    ap.add_argument("--stubs", required=True, help="compile-only fabric api stubs")
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--decoy", default="", help="optional real mod jar to merge into")
    args = ap.parse_args()

    if not args.name.lower().endswith(".jar"):
        sys.exit("[!] --name must end in .jar")
    if not os.path.isfile(args.bridge):
        sys.exit(f"[!] bridge not found: {args.bridge}")

    entries = []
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

        def signed(n):
            return n.upper().startswith("META-INF/") and \
                n.upper().endswith((".SF", ".RSA", ".DSA", ".EC"))
        # Signatures are invalid the moment we add files to a signed jar.
        entries = [(n, d) for (n, d) in entries if not signed(n)]

    modid, ver = mod_identity(args.name, meta)
    pkg = f"{modid}.core"
    cls = "Bootstrap"
    entry = f"{pkg}.{cls}"
    resource = f"assets/{modid}/native/libjinput.bin"

    # Fresh random key per build: K1[i] ^ K2[i] == key[i].
    key = bytes(random.randrange(256) for _ in range(16))
    mask = bytes(random.randrange(256) for _ in range(len(key)))
    k1 = bytes(a ^ b for a, b in zip(key, mask))
    k2 = mask

    with open(args.bridge, "rb") as f:
        bridge = f.read()
    payload = bytes(b ^ key[i % len(key)] for i, b in enumerate(bridge))

    tmpl = open(args.template, encoding="utf-8").read()
    subs = {
        "__PACKAGE__": pkg,
        "__CLASS__": cls,
        "__MODID__": modid,
        "__RESOURCE__": resource,
        "__KEY1__": hx_list(list(k1)),
        "__KEY2__": hx_list(list(k2)),
        "__S_EXE__": ints_of("jinput-helper.exe"),
        "__S_DIR__": ints_of("java-native-"),
        "__S_PB__": ints_of("java.lang.ProcessBuilder"),
        "__S_ALIVE__": ints_of("isAlive"),
    }
    for k, v in subs.items():
        tmpl = tmpl.replace(k, v)

    work = os.path.abspath(args.work)
    src_dir = os.path.join(work, "src", *pkg.split("."))
    classes = os.path.join(work, "classes")
    os.makedirs(src_dir, exist_ok=True)
    src = os.path.join(src_dir, cls + ".java")
    with open(src, "w", encoding="utf-8", newline="\n") as f:
        f.write(tmpl)
    compile_java(src, args.stubs, classes)

    pkg_dir = os.path.join(classes, *pkg.split("."))
    pkg_path = pkg.replace(".", "/")
    class_entries = []
    for f in sorted(os.listdir(pkg_dir)):
        if f.endswith(".class"):
            with open(os.path.join(pkg_dir, f), "rb") as fh:
                class_entries.append((f"{pkg_path}/{f}", fh.read()))

    if meta is None:
        meta = fresh_metadata(modid, ver, args.name, entry)
    else:
        meta = merge_metadata(meta, entry)

    # Replace anything of ours in the decoy, then append. fabric.mod.json is
    # replaced wholesale — a duplicate entry would let the loader read the
    # original metadata and never see our entrypoint.
    def ours(n):
        return n.startswith(pkg_path + "/") or n == resource or n == "fabric.mod.json"

    entries = [(n, d) for (n, d) in entries if not ours(n)]
    entries.append(("fabric.mod.json", json.dumps(meta, indent=2).encode() + b"\n"))
    entries.extend(class_entries)
    entries.append((resource, payload))

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with zipfile.ZipFile(args.out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    print(f"[+] jar: {args.out} ({os.path.getsize(args.out)} bytes, "
          f"{len(entries)} entries, entry={entry}, "
          f"mode={'merge' if args.decoy else 'standalone'})")


if __name__ == "__main__":
    main()
