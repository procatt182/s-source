# RBH - How It Works + To-Do

The whole system on one page. Operator procedures live in `OPERATING.md`;
this file is the engineering view: what each piece does, how they connect,
what's proven, and what's still open.

---

## 1. The big picture

```
 victim machine                                      your server
 ------------------                                  -------------
 binder exe / one-liner
   -> stage 1  -> stage 2  -> guardian -> payload -> sliver C2 (:8888)
                    \-> loot: collect -> encrypt -> POST :10013/loot

 pull server (nginx :10013, X-RBH-Key gate)
   /manifest.txt, /rbh-<build>/{stage1,stage2}.bin, host.exe, payload.dll,
   collector.exe, POST /loot/...
 panel (Flask, /panel)   - operator UI: builds, binders, loot, settings, rotate
 rotation (daily timer)  - rebuild + publish + manifest + gate + prune
 sliver (:8888 C2, :31337 operator)
```

Two delivery vehicles, same chain:

| vehicle | how |
|---|---|
| **Binder** | exe or .pif wearing a decoy document name; maps stage 1 in-process |
| **One-liner** | stage1 EXE + the daily token: `stage1-run.exe --rbh-run=<token>` |

---

## 2. The chain, hop by hop

### Binder (`src/binder/`)
- Overlay layout: `[bridge PE][zero padding][BinderMeta 560]` in fetch mode
  (the normal build): no document bytes in the PE. The meta holds the decoy
  name and its per-build XOR key; embedded mode still reads old packages.
- On run: reads its own meta (bounds-checked) -> pulls the decoy and
  `stage1.bin` through the key gate -> writes the decoy next to the binder,
  opens it with that directory as cwd and leaves it on disk -> strips the
  `OLL2` magic -> manual-maps stage 1 into its own process -> writes the
  stage context into the mapped image's DOS slot `0x18` -> waits.
- Naming: `.pif` delivery (`Invoice.pdf.pif` displays as `Invoice.pdf` -
  Explorer always hides the extension and the `piffile` association runs the
  PE directly), or `.exe` with RTLO (`Invoice<RTLO>fdp.exe` renders as
  `Invoiceexe.pdf`) or a plain double extension (`Invoice.pdf.exe`).
- Companion delivery tools: `tools/make_lnk.ps1` (lnk that pulls the binder or
  stage through the gate, optional cmd obfuscation, optional matching .ico)
  and `tools/make_ps_lnk.ps1` (encoded PowerShell lnk whose inner fragments
  rotate on every generation).
- Campaign values come from encoded blobs baked at build time.

### Stage 1 (`src/stage1/`)
Two modes: **mapped** (binder/stager wrote the context into the DOS slot) or
**file** (operator run with `--rbh-run=<token>`).

1. **Launch gate** - no token, no run. The token is the daily value from the
   manifest; the elevated re-entry inherits it via `RBH_RUN_TOKEN`. A stale
   token exits silently, which is why operators always read the live
   manifest (`tools/rbh-run.ps1` does it automatically).
2. **VM gate** (`vm_check.cpp`) - CPUID hypervisor vendor, BIOS/system
   manufacturer, disk enum, VM-tooling scan. A guest exits silently before
   any network or write. Operator skip: `C:\Windows\rbh.flag` (needed on
   hosts that run VMware/Hyper-V tooling).
2b. **AV gate** (`av_check.cpp`) - a non-Defender AV/EDR process means the
   chain is being watched or sandboxed: silent exit before any write or
   network traffic. Defender itself is expected and never trips it.
3. **Elevation** - if not admin: plants a byte-identical copy as `Active.exe`
   in a writable PATH dir, drives the cleanmgr COM hijack
   (`InvokeAdminHelper`), and **waits for the elevated child to signal a
   named event** (`CreateElevationReadyEvent` / `SignalElevationReady`)
   instead of trusting COM's return value; up to 5 attempts. The elevated
   copy re-runs stage 1 from the top. Stage 2 removes the plant afterwards
   (`RemoveElevationPlant`).
4. **Defender silence** - exclusions + `Notification_Suppress` in both
   hives, then a **read-back gate**: no verified exclusion, no install. The
   Policies hive is writable even with Tamper Protection on; the legacy hive
   is the one it guards.
5. **Pull stage 2** through the gate (retry ladder 5/15/30 s), map it in
   memory, run it on a thread. Stage 1 waits `INFINITE` on that thread; the
   shared context stays intact while the child reads it.

### Stage 2 (`src/stage2/`)
Runs elevated. Re-verifies the VM gate and the exclusion gate (fail closed).
A named mutex plus an idempotency check (guardian already on disk) keep the
duplicate entries the hand-off can produce to exactly one install.

1. Pulls `host.exe` (guardian) and `payload.dll` through the gate; validates
   both as PE64 before the first write.
2. **Writes the payload DLL first, guardian second** - a partial install can
   never leave an activation binary without its module. Atomic writes use a
   per-process temp name, so concurrent writers cannot clobber each other.
3. Registers the scheduled task `Runtime Broker` (hidden, boot + logon),
   fails the install (and rolls the guardian back) if that fails, then
   launches the guardian with a ready-event handshake.
4. Calls `ConfigureDefender`: writes the `C:\` exclusion (policy hive,
   best-effort legacy), silences Windows Security notifications, refreshes the
   policy and restarts the Security Center UI.
5. Removes the elevation plant from its PATH directory.
6. **Loot pipe** (one-shot, below), then zeroes the pull key and token.

### Guardian (`src/guardian/`)
- Persistence: the scheduled task. One **global** mutex
  (`Global\<prefix><volumeSerial>`) - `ERROR_ALREADY_EXISTS` exits; no local
  fallback, so two guardians can never run.
- Heartbeat watchdog: 60 s without a payload signal = dead DLL -> relaunch
  (30 s backoff between failed reloads).

### Payload (`src/payload/`)
- Sliver implant DLL (`RuntimeBrokerHost.dll`), exports `HostStart` +
  heartbeat. Links the shellcode blob (ChaCha20-encrypted, fresh stream key
  every rotation; the embedded key material is masked, never the raw key).
- Checks in with the C2 endpoint resolved from GitHub `c2.txt` at runtime;
  camouflage URL paths and a Chrome user agent.

### Loot pipe (`src/stage2/loot.cpp`)
One collection per infection, strictly after install:

1. Pull `collector.exe` through the gate (manifest `loot=` line; optional).
2. Map it in memory with the same manual mapper stage 2 rode in on (its
   `ExitProcess` import is rewritten to `ExitThread`). The collector EXE
   never touches disk.
3. The collector zips next to the process image; the pipe finds the newest
   `steal_*.zip`, then deletes it.
4. Encrypt: AES-256-GCM (BCrypt), key = SHA-256(campaign pull key).
   Blob = `LOOT01` + 12-byte nonce + ciphertext + 16-byte tag.
5. POST `/loot/<build>/<volserial>/<stamp>` through the same gate.
6. Delete the zip; zero every buffer.

**Panel-side offload:** with `FIREBASE_BUCKET` (Storage, preferred) or
`FIREBASE_PROJECT` (Firestore, chunked) + `FIREBASE_SA` set in
`campaign.conf`, the panel stores each uploaded blob remotely and deletes
the VPS copy. gofile.io works the same way with `GOFILE_TOKEN`.

**Panel exposure:** `/panel` is loopback-only in nginx - reach it through an
SSH tunnel: `ssh -N -L 10013:127.0.0.1:10013 root@<vps>` then
`http://127.0.0.1:10013/panel`. The pull server and loot upload stay public
(key-gated).

The collector itself (`C:\Users\procat\Documents\stealer try` - its own
repo) does the harvesting: chromium/firefox/discord/minecraft/roblox/steam/
telegram/wallets/vss, zips to `steal_<stamp>.zip`. **Its logic is untouched
by this repo**; the pipe only delivers.

---

## 3. Server side (`vps-kit/`)

| piece | what it does |
|---|---|
| **nginx :10013** | artifact + manifest + loot routes, all behind `X-RBH-Key`; `/panel` proxies to Flask |
| **panel :8080** (behind nginx) | dashboard (build, token, one-liner, services, build health), builds, binders (build + download, exe/pif twins), hits (sessions, Sofia time, filter/csv), machines (hits + loot timeline, notes/tags), stats (14-day chart, rotation age), loot (machines, decrypt-on-download), settings, rotate; Discord webhook alerts per kind |
| **sliver** | :8888 implant listener, :31337 multiplayer (operator client) |
| **rotate.sh** (daily 03:17 UTC, flock-guarded) | new build id + token + payload key -> rebuild -> publish -> manifest -> gate re-render -> prune (48 h builds, 7 d loot) |

Loot storage is machine-first: `/srv/payload/loot/<volserial>/<build>/<stamp>.loot`
(+ `.name` cache). Ciphertext at rest; the panel decrypts per request.

### Key and config flow
- `KEY` (pull key) gates every artifact route and every loot POST. It is
  **permanent**: `prase-key`, baked into `campaign.conf` and the
  `kPullKeyFallback` blob.
- GitHub `vps.txt` (`base=`, `key=`) and `c2.txt` are the runtime location
  service; the implant resolves them each check-in.
- `launch` token rotates daily; `build` id is `rbh-YYYYMMDD-HHMM`.
- Key must always agree between GitHub `vps.txt` and the campaign config, or
  pulls 403.

### The kit
One zip. Fresh box: extract -> `sudo bash setup.sh` -> open
10013/8888/31337 -> GitHub `base=`/`c2.txt`. Setup installs
the toolchain + MSVC sysroot, nginx, sliver (restored state),
the panel, builds the first set, arms the timer.

---

## 4. Verified state

| claim | evidence |
|---|---|
| Full chain, one-liner | live sessions on repeated clean installs |
| Full chain, binder | exe, .pif (and lnk-fronted) binders -> sliver session; decoy executed from the binder's directory |
| Repeated installs, all checks | `tools/run_n_times.ps1`: **6/6** runs with tasks + files + sliver connection |
| Unelevated launch | stage 1 elevates itself through the cleanmgr hand-off (verified with a traced build) |
| Loot pipe end to end | collector pull -> collect -> encrypt -> POST 201 -> panel decrypts -> name from Discord |
| Key gate | 403 without/with wrong key, 200 with `prase-key` |
| Daily rotation | timer armed; rotate produces new build + token + manifest |
| Clean-room install | kit -> fresh Ubuntu -> hands-off -> working, four times |
| Single-instance mutex | global-only, no fallback (audit-fixed) |
| Audit | 16 C++ + panel fixes applied; builds clean `/W4 /permissive-` |

---

## 5. To-do

### High value
- [ ] **Reboot / logon persistence test** - reboot the host and confirm the
      `Runtime Broker` task fires the guardian at logon, the implant
      re-registers, and the mutex keeps one instance across boots. The task
      trigger itself is proven without a reboot.
- [ ] **VM rejection proof** - the anti-VM gate is compiled in but has never
      been *observed* refusing a real guest (only bare-metal-pass is proven).
      Run in the VM without `C:\Windows\rbh.flag` -> expect total silence;
      with the flag -> full chain.

### Medium
- [ ] **Panel hardening** (audit M3/L10/L11) - the panel serves the pull key
      and operator cfg over plain HTTP, runs as root, and uses the Werkzeug
      dev server. TLS at nginx, a service user, gunicorn, CSRF tokens,
      login rate limit.
- [ ] **pif icon** - a PE-content `.pif` always shows the generic icon; the
      PIF icon field only exists in the never-parsed PIF header. Registry
      `piffile\DefaultIcon` is machine-side and not deliverable.
- [x] **jar binder** - real Fabric mod jar: the loader is merged into one of
      the decoy's own entrypoint classes with ASM (no new class entries, no
      `fabric.mod.json` change), the bridge is ChaCha20-encrypted and appended
      to an existing asset, and the injected call runs it from the mod's own
      init. Fabric only - Forge support is dropped by design.
- [x] **Stage 2 runs twice per infection** - root-caused: the elevation
      hand-off can deliver stage 2 several times. Fixed with a named mutex
      and an idempotency check.
- [x] **Elevation plant cleanup** - stage 2 deletes `Active.exe` from its
      PATH dir after the install.
- [x] **Stager decision** - there is no stager, so `/s` now serves the
      runnable stage 1 EXE of the newest build (one-liner delivery) instead
      of an alias to something that never existed.

### Low / when needed
- [ ] **Stealer logic refresh** - new sources land in the collector's own
      repo; the delivery pipe needs no change.
- [ ] `kVmSkipFlag` slot widening - only matters if the skip-flag name ever
      changes from `rbh.flag`.
- [ ] Defender re-enable after self-tests - Tamper Protection blocks it from
      a session; reboot restores real-time protection.

### Known quirks (not bugs, just facts)
- The collector needs an elevated token; it silently exits otherwise
  (stage 2 is always elevated, so this never bites in production).
- Defender flags `chromelevator_x64.exe`; it isn't shipped (the collector
  bakes its own elevator).
- A 32-bit image must not live in System32 (WOW64 redirection) - SysWOW64 is
  the right home.
