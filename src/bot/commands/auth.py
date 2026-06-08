"""Claude Code OAuth ``/login`` and ``/logout`` for Telegram.

Login flow (this Mac):
  1. Spawn ``claude auth login`` → remember PID
  2. ``lsof -p PID`` → discover ``127.0.0.1:PORT`` callback listener
  3. Send authorize URL; wait for user to paste OAuth ``code`` + ``state``
  4. ``GET http://127.0.0.1:PORT/callback?code=…&state=…`` (same as browser redirect)
  5. Confirm via ``claude auth status``
"""

from __future__ import annotations

import asyncio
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
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Message, Update
from telegram.ext import ContextTypes

from ...security.audit import AuditLogger
from ..utils.html_format import escape_html

logger = structlog.get_logger()

CLAUDE_BIN_DEFAULT = "/Users/jae/.local/bin/claude"
PENDING_KEY = "pending_claude_logins"

TIMEOUT_URL = 30
TIMEOUT_AUTH = 300

ANSI_RE = re.compile(rb"\x1b\[[0-9;]*[mABCDEFGHJKSTfhilmnprsu]")
OAUTH_AUTHORIZE_RE = re.compile(rb"https://claude\.com/cai/oauth/authorize[^\s\x1b]+")
LOCALHOST_CALLBACK_URL_RE = re.compile(
    r"(?:https?://)?(?:localhost|127\.0\.0\.1):(\d+)(/callback\?[^\s]+)",
    re.IGNORECASE,
)
# User paste: "CODE&state=STATE" or "?code=CODE&state=STATE"
OAUTH_CODE_STATE_RE = re.compile(
    r"(?:^|[?&])code=([A-Za-z0-9_-]+)&state=([A-Za-z0-9._-]+)"
    r"|^([A-Za-z0-9_-]{20,})&state=([A-Za-z0-9._-]+)\s*$",
    re.IGNORECASE,
)
AUTH_CODE_PARENS_RE = re.compile(
    r"Authentication\s+Code\s*\(([^)]+)\)", re.IGNORECASE
)


@dataclass
class PendingLogin:
    proc: subprocess.Popen
    master_fd: int
    status_msg: Message
    chat_id: int
    user_id: int
    claude_pid: int
    authorize_url: str
    callback_port: Optional[int] = None
    oauth_state: Optional[str] = None
    callback_done: bool = field(default=False)


def _claude_bin(context: ContextTypes.DEFAULT_TYPE) -> str:
    settings = context.bot_data.get("settings")
    if settings is not None:
        path = getattr(settings, "claude_cli_path", None) or getattr(
            settings, "claude_binary_path", None
        )
        if path:
            return str(path)
    return os.environ.get("CLAUDE_CLI_PATH", CLAUDE_BIN_DEFAULT)


def _pending(context: ContextTypes.DEFAULT_TYPE) -> Dict[int, PendingLogin]:
    return context.bot_data.setdefault(PENDING_KEY, {})


def _strip_ansi(buf: bytes) -> bytes:
    return ANSI_RE.sub(b"", buf)


def _find_authorize_url(clean: bytes) -> Optional[str]:
    match = OAUTH_AUTHORIZE_RE.search(clean)
    if not match:
        return None
    return match.group(0).decode("utf-8", errors="replace").rstrip(").,;")


def _oauth_state_from_authorize_url(authorize_url: str) -> Optional[str]:
    states = parse_qs(urlparse(authorize_url).query).get("state") or []
    return states[0] if states else None


def discover_callback_port(pid: int, attempts: int = 16, delay: float = 0.25) -> Optional[int]:
    """``lsof -p <claude_pid>`` → ``127.0.0.1:PORT (LISTEN)`` for OAuth callback."""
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
    """Parse ``code&state=`` paste (with or without ``code=`` prefix)."""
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


def resolve_callback_url(text: str, pending: PendingLogin) -> Optional[str]:
    """Build loopback callback URL from user paste + discovered port."""
    full = parse_localhost_callback_url(text)
    if full:
        return full
    code, state = parse_oauth_code_and_state(text)
    if not code or not pending.callback_port:
        return None
    state = state or pending.oauth_state
    if not state:
        return None
    return build_callback_url(pending.callback_port, code, state)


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


def _spawn_login(claude_bin: str) -> Tuple[Optional[str], Optional[subprocess.Popen], int]:
    master_fd, slave_fd = pty.openpty()
    proc: Optional[subprocess.Popen] = None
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


def _write_code_to_pty(master_fd: int, code: str) -> None:
    os.write(master_fd, (code.strip() + "\n").encode())


def _cleanup_pending(pending: PendingLogin) -> None:
    try:
        if pending.proc.poll() is None:
            pending.proc.terminate()
    except Exception:
        pass
    try:
        os.close(pending.master_fd)
    except Exception:
        pass


def _check_auth_status(claude_bin: str) -> Tuple[bool, str]:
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


async def _ensure_callback_port(
    pending: PendingLogin, loop: asyncio.AbstractEventLoop
) -> Optional[int]:
    if pending.callback_port:
        return pending.callback_port
    if pending.proc.poll() is not None:
        return None
    port = await loop.run_in_executor(
        None, lambda: discover_callback_port(pending.claude_pid, attempts=8, delay=0.15)
    )
    if port:
        pending.callback_port = port
    return port


def _waiting_for_code_html(pending: PendingLogin) -> str:
    port = pending.callback_port
    if port:
        port_lines = (
            f"<b>Callback port (this Mac):</b> <code>{port}</code>\n"
            f"<b>Redirect target:</b> "
            f"<code>http://127.0.0.1:{port}/callback?code=…&amp;state=…</code>\n"
        )
        paste_hint = (
            "Paste <b>one</b> of these as your next message:\n"
            "• <code>CODE&state=STATE</code> "
            "(copy from the Mac browser address bar after sign-in)\n"
            "• Full URL: "
            f"<code>http://127.0.0.1:{port}/callback?code=…&amp;state=…</code>"
        )
    else:
        port_lines = (
            "<b>Callback port:</b> detecting… "
            "paste your redirect right after you sign in.\n"
        )
        paste_hint = (
            "Paste <b>one</b> of these as your next message:\n"
            "• <code>CODE&state=STATE</code>\n"
            "• Full <code>http://127.0.0.1:PORT/callback?code=…&amp;state=…</code> "
            "from Chrome on this Mac"
        )
    return (
        "🔑 <b>Claude Code Login</b>\n\n"
        "<b>Step 1 — Sign in</b>\n"
        "Open this link and complete OAuth "
        "(use Chrome <b>on this Mac</b> if you can):\n"
        f'<a href="{escape_html(pending.authorize_url)}">Open claude.com authorize</a>\n\n'
        "<b>Step 2 — Paste redirect here</b>\n"
        "After sign-in, the Mac browser shows a "
        "<code>localhost</code> or <code>127.0.0.1</code> URL. "
        "Your phone cannot open that — only this Mac can.\n\n"
        + port_lines
        + "\n"
        + paste_hint
        + "\n\n"
        "The bot will request that redirect on <b>this Mac</b> "
        "(same as the browser) to finish login.\n\n"
        "<b>Using a phone only?</b>\n"
        "If the page shows a long <b>Authentication Code</b> "
        "(often with <code>#</code>), paste that instead — "
        "not the short OAuth <code>code</code> from localhost."
    )


async def _finalize_login(
    context: ContextTypes.DEFAULT_TYPE,
    pending: PendingLogin,
    audit_logger: Optional[AuditLogger],
) -> None:
    loop = asyncio.get_running_loop()
    proc = pending.proc
    master_fd = pending.master_fd

    def _wait():
        try:
            proc.wait(timeout=TIMEOUT_AUTH)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        try:
            os.close(master_fd)
        except Exception:
            pass

    await loop.run_in_executor(None, _wait)
    _pending(context).pop(pending.user_id, None)

    claude_bin = _claude_bin(context)
    success, status_output = await loop.run_in_executor(
        None, lambda: _check_auth_status(claude_bin)
    )
    if success:
        text = (
            "✅ <b>Authentication Successful</b>\n\n"
            f"<code>{escape_html(status_output[:300])}</code>"
        )
        if audit_logger:
            await audit_logger.log_command(pending.user_id, "login", [], True)
    else:
        text = (
            "⚠️ <b>Authentication Incomplete</b>\n\n"
            "Run <code>/login</code> again and paste "
            "<code>code&state=…</code> while the CLI is still running.\n\n"
            f"<code>{escape_html(status_output[:300])}</code>"
        )
        if audit_logger:
            await audit_logger.log_command(pending.user_id, "login", [], False)
    try:
        await pending.status_msg.edit_text(text, parse_mode="HTML")
    except Exception:
        await context.bot.send_message(pending.chat_id, text, parse_mode="HTML")


async def try_consume_auth_code_reply(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> bool:
    """While /login is pending: hit loopback callback or device-flow PTY code."""
    user_id = update.effective_user.id
    pending = _pending(context).get(user_id)
    if not pending or not update.message or not update.message.text:
        return False

    text = update.message.text.strip()
    loop = asyncio.get_running_loop()

    if pending.callback_done:
        await update.message.reply_text(
            "ℹ️ Login already submitted — wait for the result or run <code>/login</code> again.",
            parse_mode="HTML",
        )
        return True

    # --- OAuth redirect: code + state → GET 127.0.0.1:PORT/callback ---
    if parse_oauth_code_and_state(text)[0] or parse_localhost_callback_url(text):
        port = await _ensure_callback_port(pending, loop)
        if not port:
            await update.message.reply_text(
                "⚠️ Could not find callback port for "
                f"<code>claude auth login</code> (PID <code>{pending.claude_pid}</code>). "
                "Run <code>/login</code> again and paste immediately.",
                parse_mode="HTML",
            )
            return True

        callback_url = resolve_callback_url(text, pending)
        if not callback_url:
            await update.message.reply_text(
                "⚠️ Could not parse <code>code</code> and <code>state</code>. "
                "Paste like: <code>AbCd123…&state=XyZ…</code>",
                parse_mode="HTML",
            )
            return True

        ok, detail = await loop.run_in_executor(None, hit_localhost_callback, callback_url)
        pending.callback_done = True
        if ok:
            await update.message.reply_text(
                "✅ <b>Redirect called on this Mac</b>\n\n"
                f"<code>{escape_html(callback_url[:120])}…</code>\n\n"
                f"{escape_html(detail[:200])}",
                parse_mode="HTML",
            )
            logger.info(
                "Claude login callback OK",
                user_id=user_id,
                pid=pending.claude_pid,
                port=port,
                url=callback_url,
            )
        else:
            pending.callback_done = False
            await update.message.reply_text(
                "❌ <b>Redirect failed</b>\n\n"
                f"<code>{escape_html(detail[:300])}</code>",
                parse_mode="HTML",
            )
            logger.warning(
                "Claude login callback failed",
                user_id=user_id,
                pid=pending.claude_pid,
                port=port,
                detail=detail,
            )
        return True

    # --- Device flow (phone): long code → CLI stdin ---
    device_code = extract_device_flow_code(text)
    if not device_code:
        return False

    await loop.run_in_executor(None, _write_code_to_pty, pending.master_fd, device_code)
    pending.callback_done = True
    await update.message.reply_text(
        "📥 <b>Device code sent to CLI</b> — finishing login…",
        parse_mode="HTML",
    )
    logger.info("Claude login device code via Telegram", user_id=user_id, pid=pending.claude_pid)
    return True


async def login_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """/login — spawn CLI, discover PID/port, wait for code paste, hit loopback callback."""
    audit_logger: AuditLogger = context.bot_data.get("audit_logger")
    user_id = update.effective_user.id
    chat_id = update.effective_chat.id
    claude_bin = _claude_bin(context)
    loop = asyncio.get_running_loop()

    old = _pending(context).pop(user_id, None)
    if old:
        _cleanup_pending(old)

    status_msg = await update.message.reply_text(
        "🔑 <b>Starting Claude Code authentication…</b>",
        parse_mode="HTML",
    )

    url, proc, master_fd = await loop.run_in_executor(
        None, lambda: _spawn_login(claude_bin)
    )
    if not url or proc is None or master_fd < 0:
        if proc:
            proc.terminate()
        if master_fd >= 0:
            try:
                os.close(master_fd)
            except Exception:
                pass
        await status_msg.edit_text(
            "❌ <b>Authentication Failed</b>\n\n"
            "Could not start <code>claude auth login</code> or capture authorize URL.",
            parse_mode="HTML",
        )
        if audit_logger:
            await audit_logger.log_command(user_id, "login", [], False)
        return

    claude_pid = proc.pid
    callback_port = await loop.run_in_executor(
        None, lambda: discover_callback_port(claude_pid)
    )
    oauth_state = _oauth_state_from_authorize_url(url)

    pending = PendingLogin(
        proc=proc,
        master_fd=master_fd,
        status_msg=status_msg,
        chat_id=chat_id,
        user_id=user_id,
        claude_pid=claude_pid,
        authorize_url=url,
        callback_port=callback_port,
        oauth_state=oauth_state,
    )
    _pending(context)[user_id] = pending

    keyboard = [[InlineKeyboardButton("🌐 Open authorize link", url=url)]]
    await status_msg.edit_text(
        _waiting_for_code_html(pending),
        parse_mode="HTML",
        reply_markup=InlineKeyboardMarkup(keyboard),
        disable_web_page_preview=True,
    )

    logger.info(
        "Claude login waiting for redirect paste",
        user_id=user_id,
        claude_pid=claude_pid,
        callback_port=callback_port,
        oauth_state=oauth_state,
    )
    asyncio.create_task(_finalize_login(context, pending, audit_logger))


async def logout_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    audit_logger: AuditLogger = context.bot_data.get("audit_logger")
    user_id = update.effective_user.id
    loop = asyncio.get_running_loop()
    claude_bin = _claude_bin(context)

    old = _pending(context).pop(user_id, None)
    if old:
        _cleanup_pending(old)

    status_msg = await update.message.reply_text(
        "🔓 <b>Logging out of Claude Code…</b>",
        parse_mode="HTML",
    )

    def _run_logout():
        try:
            result = subprocess.run(
                [claude_bin, "auth", "logout"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            return (result.returncode == 0, (result.stdout + result.stderr).strip())
        except Exception as e:
            return False, str(e)

    success, output = await loop.run_in_executor(None, _run_logout)
    if success:
        await status_msg.edit_text(
            "✅ <b>Logged Out</b>\n\n"
            "Use /login to sign in again.",
            parse_mode="HTML",
        )
    else:
        await status_msg.edit_text(
            "⚠️ <b>Logout Status Unknown</b>\n\n"
            f"<code>{escape_html(output[:300])}</code>",
            parse_mode="HTML",
        )
    if audit_logger:
        await audit_logger.log_command(user_id, "logout", [], success)
