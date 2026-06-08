"""ZARTI control endpoint — lets the ZARTI menu app run server-side bot actions
(restart / logout / login) WITHOUT any tappable-command round-trip in chat.

A tiny authenticated HTTP server runs in a daemon thread inside the bot process
(which lives on the host, so it can SIGTERM itself and call the `claude` CLI).
The ZARTI menu container reaches it via host.docker.internal.

Auth: shared secret = sha256("zarti-ctrl:" + bot_token)[:32]; both sides derive
it from the same token, so there's no extra secret to store.

Wiring: ``ClaudeCodeBot.initialize()`` calls ``start_control_server()``.
"""

import hashlib
import json
import os
import re
import signal
import subprocess
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import structlog

from .oauth_login_service import cancel_session, finish_session, start_session, submit_paste
from .zarti_cli_generate import do_cli_generate

logger = structlog.get_logger()

CLAUDE_BIN = "/Users/jae/.local/bin/claude"
PORT = int(os.environ.get("ZARTI_CONTROL_PORT", "8765"))


def _token() -> str:
    t = os.environ.get("TELEGRAM_BOT_TOKEN")
    if t:
        return t.strip().strip('"').strip("'")
    try:
        with open(os.path.expanduser("~/cc-telegram/.env")) as f:
            for line in f:
                if line.startswith("TELEGRAM_BOT_TOKEN"):
                    return line.split("=", 1)[1].strip().strip('"').strip("'")
    except Exception:
        pass
    return ""


def _secret() -> str:
    return hashlib.sha256(("zarti-ctrl:" + _token()).encode()).hexdigest()[:32]


def _do_logout() -> dict:
    cancel_session("hub")
    try:
        r = subprocess.run([CLAUDE_BIN, "auth", "logout"],
                           capture_output=True, text=True, timeout=30)
        return {"ok": r.returncode == 0, "output": (r.stdout + r.stderr).strip()[:400]}
    except Exception as e:
        return {"ok": False, "output": str(e)}


def _do_login() -> dict:
    """Start OAuth login; keep CLI alive for hub/Telegram redirect paste."""
    return start_session("hub")


def _do_login_callback(body: dict) -> dict:
    """Complete login: ``paste`` = ``code&state=…`` or full localhost callback URL."""
    paste = (body.get("paste") or body.get("redirect") or "").strip()
    if not paste:
        return {"ok": False, "output": "missing paste"}
    result = submit_paste("hub", paste)
    if result.get("ok"):
        final = finish_session("hub", wait_seconds=60)
        result["logged_in"] = final.get("logged_in", result.get("logged_in"))
        result["output"] = final.get("output") or result.get("output")
    return result


def _env_file() -> str:
    """The .env file the bot loads at startup (override with ZARTI_ENV_FILE)."""
    return os.environ.get(
        "ZARTI_ENV_FILE",
        "/Users/jae/Projects/personal/AI/ZARTI/.runtime/.env",
    )


# Model aliases / ids only — guards against writing arbitrary content into .env.
_MODEL_RE = re.compile(r"^[A-Za-z0-9._-]{0,64}$")


def _set_model(body: dict) -> dict:
    """Persist CLAUDE_MODEL in the bot's .env, then restart to apply it.

    An empty model removes the key so the CLI default is used. The actual model
    string is supplied by the caller — no model logic is hardcoded here.
    """
    model = (body.get("model") or "").strip()
    if not _MODEL_RE.match(model):
        return {"ok": False, "error": "invalid model"}

    path = _env_file()
    try:
        lines = []
        if os.path.exists(path):
            with open(path) as f:
                lines = [ln for ln in f.read().splitlines() if not ln.startswith("CLAUDE_MODEL=")]
        if model:
            lines.append(f"CLAUDE_MODEL={model}")
        with open(path, "w") as f:
            f.write("\n".join(lines) + "\n")
    except Exception as e:
        return {"ok": False, "error": f"env write failed: {e}"}

    # Apply to the live process and restart so the change takes effect everywhere.
    if model:
        os.environ["CLAUDE_MODEL"] = model
    else:
        os.environ.pop("CLAUDE_MODEL", None)
    threading.Timer(0.6, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
    return {"ok": True, "model": model, "restarting": True}


def _get_jobs(full_path: str) -> dict:
    import sqlite3 as _sqlite3
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(full_path).query)
    app = (qs.get("app") or [""])[0].strip()
    user_id_str = (qs.get("user_id") or [""])[0].strip()
    limit = min(100, int((qs.get("limit") or ["50"])[0]))

    db_path = os.environ.get("DATABASE_URL", "sqlite:///data/bot.db").replace("sqlite:///", "")
    try:
        with _sqlite3.connect(db_path) as conn:
            conn.row_factory = _sqlite3.Row
            where, params = [], []
            if app:
                where.append("app = ?"); params.append(app)
            if user_id_str:
                where.append("user_id = ?"); params.append(int(user_id_str))
            job_id_str = (qs.get("job_id") or [""])[0].strip()
            if job_id_str:
                where.append("job_id = ?"); params.append(job_id_str)
            sql = "SELECT * FROM generate_jobs"
            if where:
                sql += " WHERE " + " AND ".join(where)
            sql += " ORDER BY created_ts DESC LIMIT ?"
            params.append(limit)
            # Check table exists first
            tbl = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='generate_jobs'").fetchone()
            if not tbl:
                return {"ok": True, "jobs": []}
            rows = conn.execute(sql, params).fetchall()
            return {"ok": True, "jobs": [dict(r) for r in rows]}
    except Exception as e:
        return {"ok": False, "error": str(e), "jobs": []}


class _H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(n))
        except Exception:
            return {}

    def do_GET(self):
        if self.headers.get("X-Zarti-Secret") != _secret():
            return self._send(403, {"ok": False, "error": "forbidden"})
        path = self.path.split("?")[0].rstrip("/").rsplit("/", 1)[-1]
        if path == "jobs":
            return self._send(200, _get_jobs(self.path))
        return self._send(404, {"ok": False, "error": "unknown"})

    def do_POST(self):
        if self.headers.get("X-Zarti-Secret") != _secret():
            return self._send(403, {"ok": False, "error": "forbidden"})
        path = self.path.rstrip("/").rsplit("/", 1)[-1]
        try:
            if path == "cli-generate":
                return self._send(200, do_cli_generate(self._read_json()))
            if path == "restart":
                self._send(200, {"ok": True, "restarting": True})
                threading.Timer(0.6, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
                return
            if path == "logout":
                return self._send(200, _do_logout())
            if path == "login":
                return self._send(200, _do_login())
            if path == "login-callback":
                return self._send(200, _do_login_callback(self._read_json()))
            if path == "set-model":
                return self._send(200, _set_model(self._read_json()))
            return self._send(404, {"ok": False, "error": "unknown action"})
        except Exception as e:
            logger.exception("zarti control error", path=path)
            return self._send(500, {"ok": False, "error": str(e)})

    def log_message(self, *a):
        pass


def start_control_server() -> None:
    try:
        srv = ThreadingHTTPServer(("0.0.0.0", PORT), _H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        logger.info("ZARTI control server started", port=PORT)
    except Exception:
        logger.exception("ZARTI control server failed to start")
