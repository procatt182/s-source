#!/usr/bin/env python3
"""serve_payloads.py — minimal authenticated HTTP server for the test chain.

Serves the four artifacts + manifest over plain HTTP with X-RBH-Key auth,
no TLS, no pins. Runs in WSL for the local test loop. Listens on 0.0.0.0.

Usage:
    sudo python3 /opt/rbh-builder/serve_payloads.py \
        --root /srv/payload/rbh-test --port 10013 --key rbh-test-key

Manifest is generated from the files present in --root at startup.
"""

import argparse
import functools
import hashlib
import http.server
import json
import os
import sys

REQUIRED_ARTIFACTS = [
    "stage1.bin",
    "stage2.bin",
    "RuntimeBrokerHost.exe",
    "RuntimeBrokerHost.dll",
]


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, help="directory holding the artifacts")
    ap.add_argument("--port", type=int, default=10013)
    ap.add_argument("--key", required=True, help="X-RBH-Key value")
    ap.add_argument("--launch", default=None, help="launch token (default: derived)")
    return ap.parse_args()


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_manifest(root, launch):
    lines = [
        "build=rbh-test",
        f"launch={launch}",
        "stage1=/stage1.bin",
        "stage2=/stage2.bin",
        "host=/RuntimeBrokerHost.exe",
        "dll=/RuntimeBrokerHost.dll",
    ]
    return "\n".join(lines) + "\n"


class AuthHandler(http.server.BaseHTTPRequestHandler):
    key = None
    root = None

    def _authorized(self):
        return self.headers.get("X-RBH-Key") == self.key

    def _serve_file(self, name, ctype):
        path = os.path.join(self.root, name)
        if not os.path.isfile(path):
            self.send_error(404)
            return
        try:
            size = os.path.getsize(path)
        except OSError:
            self.send_error(404)
            return

        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(size))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                self.wfile.write(chunk)

    def do_GET(self):
        if not self._authorized():
            self.send_error(403)
            return
        path = self.path.split("?", 1)[0].lstrip("/")
        if path == "manifest.txt":
            body = build_manifest(self.root, self.launch).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path in REQUIRED_ARTIFACTS:
            self._serve_file(path, "application/octet-stream")
        else:
            self.send_error(404)

    def log_message(self, fmt, *args):
        sys.stderr.write("[http] %s - %s\n" % (self.address_string(), fmt % args))

    launch = None


def main():
    args = parse_args()
    missing = [a for a in REQUIRED_ARTIFACTS if not os.path.isfile(os.path.join(args.root, a))]
    if missing:
        sys.exit(f"[!] missing artifacts in {args.root}: {missing}")

    launch = args.launch or sha256(os.path.join(args.root, "stage1.bin"))[:16]

    AuthHandler.key = args.key
    AuthHandler.root = args.root
    AuthHandler.launch = launch

    print(f"[+] serving {args.root} on 0.0.0.0:{args.port}")
    print(f"[+] launch token: {launch}")
    print(f"[+] manifest: /manifest.txt (X-RBH-Key: {args.key})")
    server = http.server.ThreadingHTTPServer(("0.0.0.0", args.port), AuthHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
