# Sliver source patches

Everything here is a drop-in overlay for a sliver source tree (same relative
paths). Verified against upstream master by full-tree comparison; only files
that carry real edits are included (upstream-drifted assets like the wordlists
are deliberately left out).

## 1. Runtime C2 resolver (the chain's location service)

The implant no longer takes its C2 endpoint from the build config alone - it
resolves it from the private GitHub repo at startup, falling back to the baked
value.

    implant/sliver/transports/c2resolver.go        (new)
    implant/sliver/transports/c2resolver_test.go   (new)
    implant/sliver/transports/beacon.go            (beacon takes the resolved URI)
    implant/sliver/transports/session.go           (same for sessions)
    implant/sliver/transports/transports.go        (wiring)
    implant/sliver/runner/runner.go                (beacon loop resolves per iteration)

## 2. Server generation tweaks

    server/generate/binaries.go    (import rename prefix "runc/cgroup" -> "rbx/core")
    server/assets/assets.go        (asset cache version: no git metadata in source
                                    builds, so the cache missed on every start and
                                    re-extracted the Go/Zig toolchains each launch)

## 3. Operator client

    client/command/c2profiles/c2profiles.go   (truncate long path/file lists in display)

## 4. Persistent session rename

The stock `rename` command is memory-only for sessions: `server/rpc/rpc-reconfig.go`
sets `session.Name` on the in-memory object, and the implant re-asserts its baked
name on every registration (`server/handlers/sessions.go`: `session.Name = register.Name`),
so the label is lost on the next check-in. (Beacons persist through `db.RenameBeacon`.)

This patch keeps an operator label keyed by the implant's **stable registration UUID**
(different from the per-connection session ID) in `~/.sliver/session-renames.json`,
applies it at registration, and persists it when the rename RPC fires.

    server/core/session_renames.go   (new - the store)
    server/rpc/rpc-reconfig.go       (Rename: persist the label)
    server/handlers/sessions.go      (registerSessionHandler: apply the label)

## Build (pure Go, no cgo)

    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
      go build -tags "server go_sqlite" -mod=vendor -trimpath -o sliver-server ./server

The kit ships the patched `sliver-server_linux-amd64`. The client needs no
change for the rename - its command already calls the RPC.
