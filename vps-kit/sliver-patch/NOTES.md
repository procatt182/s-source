# Sliver patch: persistent session rename

The stock `rename` command is memory-only for sessions: `server/rpc/rpc-reconfig.go`
sets `session.Name` on the in-memory object, and the implant re-asserts its baked
name on every registration (`server/handlers/sessions.go`: `session.Name = register.Name`),
so the label is lost on the next check-in. (Beacons persist through `db.RenameBeacon`.)

The patch keeps an operator label keyed by the implant's **stable registration UUID**
(different from the per-connection session ID) in `~/.sliver/session-renames.json`,
applies it at registration, and persists it when the rename RPC fires.

Files (drop into a sliver source tree, relative to the repo root):

    server/core/session_renames.go   (new - the store)
    server/rpc/rpc-reconfig.go       (Rename: persist the label)
    server/handlers/sessions.go      (registerSessionHandler: apply the label)

Build (pure Go, no cgo):

    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
      go build -tags "server go_sqlite" -mod=vendor -trimpath -o sliver-server ./server

The kit ships the patched `sliver-server_linux-amd64`. The client needs no change -
its `rename` command already calls the RPC.
