# RBH VPS Kit — disaster-recovery + daily rotation

One folder, one archive. If the VPS dies: spin up a fresh box, transfer this
kit, `sudo bash setup.sh`, edit two lines on GitHub. Everything else is automatic.

## What YOU do if the VPS dies

1. New box: transfer `rbh-vps-kit.zip`, then:
   ```bash
   python3 -m zipfile -e rbh-vps-kit.zip /opt/rbh-kit
   cd /opt/rbh-kit && sudo bash setup.sh
   ```
   (zip archives carry no exec bit — run it through bash, not `./setup.sh`;
   `unzip` works too if installed: `unzip rbh-vps-kit.zip -d /opt/rbh-kit`)
2. GitHub `vps.txt`: update `base=http://<NEW-IP>:10013` (pull server)
3. Make the keys agree — `config/campaign.conf` `KEY=` must equal the
   GitHub `vps.txt` `key=` (edit the conf before setup, or POST it via
   panel settings) — then `sudo /opt/rbh-builder/tools/rotate.sh` once
   so the artifacts bake the right key
4. GitHub `c2.txt`: update the C2 endpoint if the host changed
5. Done — old implants re-register automatically

## What setup.sh does

1. Installs clang + lld + llvm + python3 + nginx (no MSVC anywhere).
2. Unpacks/downloads the windows-msvc-sysroot (full MSVC headers + static CRT +
   SDK import libs — `comdef.h`, `taskschd.h`, `libcmt.lib` all included).
3. Copies the source tree to `/opt/rbh-builder`.
4. Installs the bundled sliver binary and restores the bundled `~/.sliver`
   state — **old implants keep their session keys** and re-register on their
   next check-in.
5. Writes the nginx site from `config/campaign.conf` (X-RBH-Key + port).
6. Builds the first artifact set with `build.sh` (clang-cl + lld-link), then
   publishes it and writes `manifest.txt`.
7. Enables `rbh-rotate.timer` — daily 03:17 UTC rebuild + publish + prune.

## What rotates daily

- Fresh build ID (`rbh-YYYYMMDD-HHMM`) in its own dir under `/srv/payload/`
- New daily launch token (14 hex chars, fits the baked slot)
- New payload stream key - `shellcode.bin` re-encrypted into a fresh blob object (ChaCha20, masked key material)
- Re-compiled chain (fresh compiler bytes, timestamps, PDB paths)
- The loot collector rides every build (`loot=` manifest line)
- Atomic manifest swap, 48h build prune, 7d loot prune

## What YOU do if the VPS dies

1. New box: `unzip rbh-vps-kit.zip && cd vps-kit && sudo ./setup.sh`
2. GitHub `vps.txt`: update `base=http://<NEW-IP>:10013` (pull server)
3. GitHub `c2.txt`: update the C2 endpoint if the host changed
4. Done — old implants re-register automatically

## Layout

    setup.sh              — full bootstrap (root)
    build.sh              — Linux chain build (clang-cl + lld-link)
    config/campaign.conf  — KEY / BASE_URL / PORT / C2_PORT / PANEL_PASSWORD / GITHUB_PAT
    nginx/rbh.conf        — pull-server config + panel proxy (templated by setup.sh)
    systemd/              — rbh-rotate timer + sliver daemon + rbh-panel units
    tools/                — build + rotation tooling (all python/bash)
    base/                 — shellcode.bin + payload.key + slots.json + collector.exe
    sliver/               — sliver-server binary + ~/.sliver state backup
    panel/                — operator panel (Flask: dashboard, builds, binders, loot)
    src/                  — the chain source (copied by setup.sh)

## Operator panel

`http://<vps>:PORT/panel` — password login (PANEL_PASSWORD; setup.sh generates
one and prints it if the config ships empty).

- Campaign card: build ID, daily launch token (copy), pull URL + key
- One-liner rendered with today's values (copy)
- GitHub values shown live from vps.txt / c2.txt (auto-fill, resolved IPs)
- Settings form: update baked base/key + panel password (applies next rotate)
- Rotate now: full cycle from the browser — new build, token, payload key
- Builds: every published build with per-file downloads
- opcfg: operator .cfg download
- Loot: per-machine collection list — Discord account name (fallback
  hostname), blob counts, decrypt-on-download; ciphertext at rest

## Values you must keep in sync

| value | GitHub file | campaign.conf | baked slot |
|---|---|---|---|
| pull base | `vps.txt` `base=` | `BASE_URL` | `kVpsBaseFallback` |
| pull key | `vps.txt` `key=` | `KEY` | `kPullKeyFallback` |
| C2 endpoint | `c2.txt` | `C2_PORT` (listener side) | — (runtime-resolved) |

## Operator client (the part that answers your "client configs" question)

The operator config pairs with the *server's* keys — it's generated from the
restored state, not shipped as a fixed file:

- `setup.sh` regenerates it on every install: `sliver-server operator -l <ip> -n access -P all`
  → `/root/.sliver/configs/access_<ip>.cfg`
- Point the sliver **client** binary at that config and it connects to the
  server's multiplayer listener (`:31337`) — works from any machine, fresh or
  restored, because the cert/token live in the restored server state.
- Multiplayer is on by default in this build (the daemon binds 31337 with no
  extra flags).
- A pre-generated `sliver/access_127.0.0.1.cfg` is included for local testing;
  on a real VPS use the freshly generated one (it carries the right host).

The client's own state dir (`~/.sliver-client`) is just console history — it
regenerates on first connection and needs no backup.

## Notes

- Plain HTTP everywhere by design — no certificates, nothing to break on a
  server swap. IP changes are GitHub edits.
- `set_strings.py` rewrites the baked slots at fixed byte width and
  round-trip-verifies; a value that doesn't fit the slot aborts the rotation
  rather than corrupting anything.
- The sliver binary is ~288MB (embedded assets). The kit is ~350MB total.
