#!/usr/bin/env python3
"""sliver_api.py - minimal sliver gRPC client for the panel console.

Talks to the sliver multiplayer gRPC endpoint (default 127.0.0.1:31337)
using the operator config sliver already keeps in ~/.sliver/configs. Only
two things are exposed: listing sessions, and running one command in a
session (synchronously, output captured).

The protobuf stubs under sliver_gen/ are generated from sliver's own
protobuf/ directory; regenerate them if the sliver version changes.
"""

import glob
import json
import os
import sys
from pathlib import Path

_GEN = Path(__file__).resolve().parent / "sliver_gen"
if _GEN.is_dir() and str(_GEN) not in sys.path:
    sys.path.insert(0, str(_GEN))

try:
    import grpc
    from commonpb import common_pb2
    from sliverpb import sliver_pb2
    from rpcpb import services_pb2_grpc

    AVAILABLE = True
    IMPORT_ERROR = ""
except Exception as exc:  # grpc/protobuf missing on this host
    AVAILABLE = False
    IMPORT_ERROR = str(exc)

CFG_GLOB = os.environ.get("RBH_SLIVER_CFG_GLOB", "/root/.sliver/configs/*.cfg")
DEFAULT_TIMEOUT = 60


class SliverError(Exception):
    pass


_cache = {}


def _config():
    if "cfg" in _cache:
        return _cache["cfg"]
    paths = sorted(glob.glob(CFG_GLOB), key=os.path.getmtime)
    if not paths:
        raise SliverError("no sliver operator config found")
    cfg = json.loads(Path(paths[-1]).read_text())
    for key in ("lhost", "lport", "token", "ca_certificate", "private_key", "certificate"):
        if not cfg.get(key):
            raise SliverError(f"operator config missing {key}")
    _cache["cfg"] = cfg
    return cfg


def _stub():
    if "stub" in _cache:
        return _cache["stub"], _cache["meta"]
    cfg = _config()
    creds = grpc.ssl_channel_credentials(
        root_certificates=cfg["ca_certificate"].encode(),
        private_key=cfg["private_key"].encode(),
        certificate_chain=cfg["certificate"].encode(),
    )
    # The server certificate's peer name is "multiplayer", not the dial IP.
    channel = grpc.secure_channel(
        f"{cfg['lhost']}:{cfg['lport']}", creds,
        options=(("grpc.ssl_target_name_override", "multiplayer"),),
    )
    stub = services_pb2_grpc.SliverRPCStub(channel)
    meta = (("authorization", "Bearer " + cfg["token"]),)
    _cache["stub"], _cache["meta"] = stub, meta
    return stub, meta


def _call(method, req, timeout=DEFAULT_TIMEOUT):
    if not AVAILABLE:
        raise SliverError("sliver gRPC unavailable: " + IMPORT_ERROR)
    stub, meta = _stub()
    try:
        return getattr(stub, method)(req, metadata=meta, timeout=timeout)
    except grpc.RpcError as exc:
        detail = exc.details() if hasattr(exc, "details") else str(exc)
        raise SliverError(detail or "gRPC call failed")


def sessions():
    """Live sessions as plain dicts, newest check-in first."""
    out = []
    for s in _call("GetSessions", common_pb2.Empty(), 15).Sessions:
        out.append({
            "id": s.ID,
            "name": s.Name,
            "hostname": s.Hostname,
            "os": s.OS,
            "arch": s.Arch,
            "username": s.Username,
            "pid": s.PID,
            "remote": s.RemoteAddress,
            "checkin": s.LastCheckin,
        })
    out.sort(key=lambda x: x["checkin"], reverse=True)
    return out


def _resolve(session_id):
    for s in sessions():
        if s["id"] == session_id or s["id"].startswith(session_id):
            return s
    raise SliverError("session not found (maybe it disconnected)")


def execute(session_id, command, timeout=DEFAULT_TIMEOUT):
    """Run one command in a session; returns {stdout, stderr, status, pid}."""
    if not command.strip():
        raise SliverError("empty command")
    s = _resolve(session_id)
    req_common = common_pb2.Request(SessionID=s["id"], Timeout=timeout * 1000)
    if s["os"].lower().startswith("windows"):
        req = sliver_pb2.ExecuteWindowsReq(
            Path="cmd.exe", Args=["/c", command], Output=True,
            HideWindow=True, Request=req_common)
        resp = _call("ExecuteWindows", req, timeout + 10)
    else:
        req = sliver_pb2.ExecuteReq(
            Path="/bin/sh", Args=["-c", command], Output=True, Request=req_common)
        resp = _call("Execute", req, timeout + 10)
    return {
        "stdout": resp.Stdout.decode("utf-8", "replace"),
        "stderr": resp.Stderr.decode("utf-8", "replace"),
        "status": resp.Status,
        "pid": resp.Pid,
    }
