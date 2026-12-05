# Project layout

## C++ collector

- `src/` — source of record. Edit here.
- `generated/collector.cpp` — generated single-file mirror of `src/*.cpp`.
- `tools/make_monolithic.py` — regenerates the mirror.
- `vendor/` — vendored SQLite amalgamation and miniz (deflate for the archive).
- `build_cpp/` — C++ object files and resource output.
- `dist/collector.exe` — modular build output (windowless: `/SUBSYSTEM:WINDOWS`).
- `dist/collector_mono.exe` — monolithic verification build.
- `dist/tools/chromelevator_x64.exe` — helper copied next to the executable.

## Modules

- `minecraft.cpp` — launcher/client token harvest: vanilla (3 files + DPAPI blob + Credential Manager), Lunar, Prism/PolyMC/MultiMC, GDLauncher + Modrinth (sqlite), TLauncher, Dawn, Laby, badlion `.dat` capture, generic JSON token sweep.
- `telegram.cpp` — bounded tdata copy, session files without the `user_data` cache.
- `steam.cpp` — registry-root discovery, whole `config/` dir plus `ssfn*` machine files.
- `wallets.cpp` — browser extension keyring vaults (leveldb harvest + `wallets.json`), known wallet IDs labeled, generic catch-all.
- `chromium.cpp`, `firefox.cpp`, `discord.cpp`, `roblox.cpp` — browser/cookie/session harvest.
- `extra.cpp` — FileZilla, Exodus, Atomic, Desktop/Downloads `.rdp` grab.

## Output

Archive layout — meta at root, credentials under `accounts/`, everything else
grouped by source:

    summary.json / debug.json / system.json
    accounts/
      discord.json  minecraft.json  roblox.json  wallets.json
    browser/
      <Browser>_<Profile>/{cookies,passwords,cards,tokens,logins,history,autofill,addresses}.json
    extra/
      steam/  telegram/tdata/  minecraft/badlion/  wallets/  filezilla/  exodus/  atomic/  rdp/

The archive contains JSON, no UTF-8 BOM, CRLF line endings, two-space indent,
deflate compression (miniz).

- Table files use `{ "count": N, "rows": [ { ... } ] }`, sorted by key order with natural numeric ordering (`Profile 2` before `Profile 10`). Fields named `count` are emitted as numbers.
- `discord.json` and `roblox.json` use a `count` plus a sorted `tokens` / `cookies` array. All four credential jsons live under `accounts/`.
- `minecraft.json` uses a `count` plus a sorted `accounts` array (`source`, `kind` refresh/access/device, `name`, `uuid`, `expires`, `token`).
- `wallets.json` uses a `count` plus a sorted `wallets` array (`source`, `vault`).
- `debug.json` keeps log lines in chronological order under `lines`.
- `extra/steam/` is a full session copy (config dir + `ssfn*`), `extra/telegram/tdata/` the bounded tdata copy (no `user_data`), `extra/wallets/` the per-extension leveldb material.
- `extra/steam/loginusers.vdf` is a copied source file, left in its original format.

## Python baseline

- `stealer.py` — original Python collector, kept as reference.
- `requirements.txt`, `collector.spec`, `collector_debug.spec` — Python packaging files.

## Archive

- `archive/backups/` — dated source backups from each change.
- `archive/cpp-objects/` — old root-level object files and empty mono object folder.
- `archive/python-build/` — old PyInstaller output and bytecode cache.
- `archive/smoke-zips/` — older smoke-test archives. The newest stays in `dist/`.

## Build

Modular build:

```bat
cmd /c "build.bat < nul"
```

Output: `dist\collector.exe`

Monolithic verification:

```bat
python tools\make_monolithic.py
cmd /c 'call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul && cl /nologo /std:c++17 /W4 /permissive- /utf-8 /O2 /EHsc /c generated\collector.cpp /Fo:build_cpp\mono_check.obj && link /nologo /OUT:dist\collector_mono.exe build_cpp\mono_check.obj build_cpp\sqlite3.obj build_cpp\collector.res advapi32.lib bcrypt.lib ncrypt.lib crypt32.lib ole32.lib oleaut32.lib shell32.lib shlwapi.lib winhttp.lib vssapi.lib'
```

If `src/` and `generated/collector.cpp` ever disagree, `src/` wins. Regenerate the mirror before shipping the mono build.
