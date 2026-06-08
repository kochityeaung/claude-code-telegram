"""Shared Claude OAuth login (PTY + lsof port + loopback callback).

Used by Telegram ``/login`` and ZARTI hub control API (app.zarti.xyz).
"""

from __future__ import annotations

import os
import pty
import re
import select
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple
from urllib.parse import parse_qs, quote, urlparse

import structlog

logger = structlog.get_logger()

CLAUDE_BIN_DEFAULT = "/Users/jae/.local/bin/claude"
TIMEOUT_URL = 30
TIMEOUT_AUTH = 300

ANSI_RE = re.compile(rb"\x1b\[[0-9;]*[mABCDEFGHJKSTfhilmnprsu]")
OAUTH_AUTHORIZE_RE = re.compile(rb"https://claude\.com/cai/oauth/authorize[^\s\x1b]+")
LOCALHOST_CALLBACK_URL_RE = re.compile(
    r"(?:https?://)?(?:localhost|127\.0\.0\.1):(\d+)(/callback\?[^\s]+)",
    re.IGNORECASE,
)
OAUTH_CODE_STATE_RE = re.compile(
    r"(?:^|[?&])code=([A-Za-z0-9_-]+)&state=([A-Za-z0-9._-]+)"
    r"|^([A-Za-z0-9_-]{20,})&state=([A-Za-z0-9._-]+)\s*$",
    re.IGNORECASE,
)
AUTH_CODE_PARENS_RE = re.compile(
    r"Authentication\s+Code\s*\(([^)]+)\)", re.IGNORECASE
)


@dataclass
class OAuthLoginSession:
    proc: subprocess.Popen
    master_fd: int
    claude_pid: int
    authorize_url: str
    callback_port: Optional[int] = None
    oauth_state: Optional[str] = None
    callback_done: bool = field(default=False)


_sessions: Dict[str, OAuthLoginSession] = {}


def claude_bin_path() -> str:
    return os.environ.get("CLAUDE_CLI_PATH", CLAUDE_BIN_DEFAULT)


def _strip_ansi(buf: bytes) -> bytes:
    return ANSI_RE.sub(b"", buf)


def _find_authorize_url(clean: bytes) -> Optional[str]:
    match = OAUTH_AUTHORIZE_RE.search(clean)
    if not match:
        return None
    return match.group(0).decode("utf-8", errors="replace").rstrip(").,;")


def oauth_state_from_authorize_url(authorize_url: str) -> Optional[str]:
    states = parse_qs(urlparse(authorize_url).query).get("state") or []
    return states[0] if states else None


def discover_callback_port(pid: int, attempts: int = 16, delay: float = 0.25) -> Optional[int]:
    pid_s = str(pid)
    for _ in range(attempts):
        try:
            result = subprocess.run(
                ["lsof", "-nP", f"-p{pid}", "-iTCP", "-sTCP:LISTEN"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    parts = line.split()
                    if len(parts) < 2 or parts[1] != pid_s:
                        continue
                    match = re.search(r"127\.0\.0\.1:(\d+)\s+\(LISTEN\)", line)
                    if match:
                        return int(match.group(1))
        except Exception:
            pass
        time.sleep(delay)
    return None


def build_callback_url(port: int, code: str, state: str) -> str:
    return (
        f"http://127.0.0.1:{port}/callback"
        f"?code={quote(code, safe='')}&state={quote(state, safe='')}"
    )


def parse_localhost_callback_url(text: str) -> Optional[str]:
    m = LOCALHOST_CALLBACK_URL_RE.search(text)
    if not m or "code=" not in m.group(2):
        return None
    return f"http://127.0.0.1:{m.group(1)}{m.group(2)}"


def parse_oauth_code_and_state(text: str) -> Tuple[Optional[str], Optional[str]]:
    m = OAUTH_CODE_STATE_RE.search(text.strip())
    if not m:
        return None, None
    if m.lastindex == 4:
        return m.group(3), m.group(4)
    return m.group(1), m.group(2)


def is_device_flow_code(code: str) -> bool:
    return "#" in code or len(code) > 72


def extract_device_flow_code(text: str) -> Optional[str]:
    if parse_localhost_callback_url(text) or parse_oauth_code_and_state(text)[0]:
        return None
    m = AUTH_CODE_PARENS_RE.search(text)
    if m:
        code = m.group(1).strip()
        return code if is_device_flow_code(code) else None
    stripped = text.strip()
    return stripped if is_device_flow_code(stripped) else None


def resolve_callback_url(text: str, session: OAuthLoginSession) -> Optional[str]:
    full = parse_localhost_callback_url(text)
    if full:
        return full
    code, state = parse_oauth_code_and_state(text)
    if not code or not session.callback_port:
        return None
    state = state or session.oauth_state
    if not state:
        return None
    return build_callback_url(session.callback_port, code, state)


def hit_localhost_callback(callback_url: str) -> Tuple[bool, str]:
    parsed = urlparse(callback_url)
    if parsed.hostname not in ("127.0.0.1", "localhost"):
        return False, "not loopback"
    if "code=" not in (parsed.query or ""):
        return False, "missing code"
    try:
        with urllib.request.urlopen(
            urllib.request.Request(callback_url, method="GET"), timeout=15
        ) as resp:
            body = resp.read().decode("utf-8", errors="replace")[:200]
            return True, f"HTTP {resp.status}: {body or 'ok'}"
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")[:200]
        if 200 <= e.code < 400:
            return True, f"HTTP {e.code}: {body or 'ok'}"
        return False, f"HTTP {e.code}: {body}"
    except Exception as e:
        return False, str(e)


def check_auth_status() -> Tuple[bool, str]:
    claude_bin = claude_bin_path()
    try:
        result = subprocess.run(
            [claude_bin, "auth", "status"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return result.returncode == 0, (result.stdout + result.stderr).strip()
    except Exception as e:
        return False, str(e)


def _spawn_login() -> Tuple[Optional[str], Optional[subprocess.Popen], int]:
    master_fd, slave_fd = pty.openpty()
    proc: Optional[subprocess.Popen] = None
    claude_bin = claude_bin_path()
    try:
        env = os.environ.copy()
        env["BROWSER"] = "/usr/bin/false"
        proc = subprocess.Popen(
            [claude_bin, "auth", "login"],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
            env=env,
        )
        os.close(slave_fd)
        buf = b""
        deadline = time.time() + TIMEOUT_URL
        while time.time() < deadline:
            r, _, _ = select.select([master_fd], [], [], 0.5)
            if r:
                try:
                    buf += os.read(master_fd, 4096)
                except OSError:
                    break
            url = _find_authorize_url(_strip_ansi(buf))
            if url:
                return url, proc, master_fd
            if proc.poll() is not None:
                break
        return None, proc, master_fd
    except Exception:
        try:
            os.close(slave_fd)
        except Exception:
            pass
        if proc:
            proc.terminate()
        try:
            os.close(master_fd)
        except Exception:
            pass
        return None, None, -1


def _cleanup_session(session: OAuthLoginSession) -> None:
    try:
        if session.proc.poll() is None:
            session.proc.terminate()
    except Exception:
        pass
    try:
        os.close(session.master_fd)
    except Exception:
        pass


def _write_device_code(master_fd: int, code: str) -> None:
    os.write(master_fd, (code.strip() + "\n").encode())


def get_session(key: str) -> Optional[OAuthLoginSession]:
    return _sessions.get(key)


def cancel_session(key: str) -> None:
    old = _sessions.pop(key, None)
    if old:
        _cleanup_session(old)


def start_session(key: str) -> dict:
    """Start ``claude auth login``; return authorize URL + PID + callback port."""
    cancel_session(key)
    url, proc, master_fd = _spawn_login()
    if not url or proc is None or master_fd < 0:
        if proc:
            proc.terminate()
        if master_fd >= 0:
            try:
                os.close(master_fd)
            except Exception:
                pass
        return {"ok": False, "output": "Could not start login or capture authorize URL"}

    claude_pid = proc.pid
    port = discover_callback_port(claude_pid)
    oauth_state = oauth_state_from_authorize_url(url)
    _sessions[key] = OAuthLoginSession(
        proc=proc,
        master_fd=master_fd,
        claude_pid=claude_pid,
        authorize_url=url,
        callback_port=port,
        oauth_state=oauth_state,
    )
    logger.info("OAuth login session started", key=key, pid=claude_pid, port=port)
    return {
        "ok": True,
        "url": url,
        "claude_pid": claude_pid,
        "callback_port": port,
        "oauth_state": oauth_state,
    }


def ensure_callback_port(session: OAuthLoginSession) -> Optional[int]:
    if session.callback_port:
        return session.callback_port
    if session.proc.poll() is not None:
        return None
    port = discover_callback_port(session.claude_pid, attempts=8, delay=0.15)
    if port:
        session.callback_port = port
    return port


def submit_paste(key: str, text: str) -> dict:
    """Apply redirect paste (``code&state=`` or full localhost URL) or device code."""
    session = _sessions.get(key)
    if not session:
        return {"ok": False, "output": "No active login — start login first"}

    if session.callback_done:
        return {"ok": False, "output": "Redirect already submitted for this session"}

    paste = text.strip()
    if not paste:
        return {"ok": False, "output": "Empty paste"}

    # OAuth redirect on loopback
    if parse_oauth_code_and_state(paste)[0] or parse_localhost_callback_url(paste):
        port = ensure_callback_port(session)
        if not port:
            return {"ok": False, "output": "Callback port not found — start login again"}

        callback_url = resolve_callback_url(paste, session)
        if not callback_url:
            return {
                "ok": False,
                "output": "Could not parse code and state. Use CODE&state=STATE",
            }

        ok, detail = hit_localhost_callback(callback_url)
        session.callback_done = True
        logged_in, status_out = check_auth_status()
        return {
            "ok": ok,
            "logged_in": logged_in,
            "callback_url": callback_url,
            "detail": detail,
            "output": status_out[:400],
        }

    # Device-flow (phone)
    device_code = extract_device_flow_code(paste)
    if device_code:
        _write_device_code(session.master_fd, device_code)
        session.callback_done = True
        time.sleep(2)
        logged_in, status_out = check_auth_status()
        return {
            "ok": True,
            "logged_in": logged_in,
            "detail": "device code sent to CLI",
            "output": status_out[:400],
        }

    return {
        "ok": False,
        "output": "Unrecognized paste. Use CODE&state=STATE or full localhost callback URL",
    }


def finish_session(key: str, wait_seconds: int = TIMEOUT_AUTH) -> dict:
    """Wait for CLI to exit and return final auth status."""
    session = _sessions.pop(key, None)
    if not session:
        logged_in, status_out = check_auth_status()
        return {"ok": logged_in, "logged_in": logged_in, "output": status_out[:400]}

    try:
        session.proc.wait(timeout=wait_seconds)
    except subprocess.TimeoutExpired:
        session.proc.terminate()
        try:
            session.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    try:
        os.close(session.master_fd)
    except Exception:
        pass

    logged_in, status_out = check_auth_status()
    return {"ok": logged_in, "logged_in": logged_in, "output": status_out[:400]}
