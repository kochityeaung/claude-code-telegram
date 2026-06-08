"""Generic ASYNC CLI content generator for ZARTI mini-apps (control-server endpoint).

A deliberately *dumb*, app-agnostic runner: it takes a prompt + optional model and
runs the **Claude Code CLI** in print mode (`claude -p`) using the bot's existing
subscription auth (NOT an Anthropic API key).

Because `claude -p` can take 30-90s, this is **fire-and-forget**: the POST returns
immediately with ``{ok: true, accepted: true}`` and the CLI runs on a background
thread. When it finishes, the result is POSTed back to the caller-supplied
``callback_url`` (a mini-app webhook), signed with the same shared secret the
control server uses (``X-Zarti-Secret``). The mini-app owns its prompts AND parses
the result on its side — this endpoint has zero app-specific knowledge.

Runs in a neutral cwd so no project CLAUDE.md / context is pulled into the query.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.request
from typing import Any

import structlog

logger = structlog.get_logger()

CLAUDE_BIN = os.environ.get("CLAUDE_BIN", "/Users/jae/.local/bin/claude")

MAX_PROMPT_CHARS = 8000
MIN_TIMEOUT = 10
MAX_TIMEOUT = 180


def _token() -> str:
    t = os.environ.get("TELEGRAM_BOT_TOKEN")
    return t.strip().strip('"').strip("'") if t else ""


def _secret() -> str:
    return hashlib.sha256(("zarti-ctrl:" + _token()).encode()).hexdigest()[:32]


def _db_path() -> str:
    return os.environ.get("DATABASE_URL", "sqlite:///data/bot.db").replace("sqlite:///", "")


def _ensure_table() -> None:
    """Create generate_jobs table if it doesn't exist."""
    with sqlite3.connect(_db_path()) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS generate_jobs (
                job_id      TEXT PRIMARY KEY,
                app         TEXT NOT NULL,
                user_id     INTEGER,
                prompt      TEXT,
                status      TEXT NOT NULL DEFAULT 'pending',
                error       TEXT,
                created_ts  INTEGER NOT NULL,
                updated_ts  INTEGER NOT NULL
            )
        """)


def _insert_job(job_id: str, app: str, user_id: int | None, prompt: str) -> None:
    _ensure_table()
    now = int(time.time() * 1000)
    with sqlite3.connect(_db_path()) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO generate_jobs (job_id, app, user_id, prompt, status, created_ts, updated_ts) VALUES (?,?,?,?,'pending',?,?)",
            (job_id, app, user_id, prompt, now, now),
        )


def _update_job(job_id: str, status: str, error: str | None = None) -> None:
    now = int(time.time() * 1000)
    try:
        with sqlite3.connect(_db_path()) as conn:
            conn.execute(
                "UPDATE generate_jobs SET status=?, error=?, updated_ts=? WHERE job_id=?",
                (status, error, now, job_id),
            )
    except Exception:
        pass


def _extract_json(text: str) -> Any:
    """Try to extract a JSON value from text that may have surrounding prose or fences."""
    # Direct parse first
    try:
        return json.loads(text)
    except Exception:
        pass
    # Strip markdown code fences
    import re
    stripped = re.sub(r"^```(?:json)?\s*", "", text.strip(), flags=re.IGNORECASE)
    stripped = re.sub(r"\s*```$", "", stripped)
    try:
        return json.loads(stripped)
    except Exception:
        pass
    # Find the outermost JSON object or array within the text
    for start_ch, end_ch in (("{", "}"), ("[", "]")):
        start = text.find(start_ch)
        end = text.rfind(end_ch)
        if start != -1 and end > start:
            try:
                return json.loads(text[start : end + 1])
            except Exception:
                pass
    return text


def _claude_query(prompt: str, model: str = "", timeout: int = 90) -> Any:
    """One-shot Claude query via the CLI (subscription auth). Returns parsed result."""
    cmd = [CLAUDE_BIN, "-p", prompt, "--output-format", "json"]
    if model:
        cmd += ["--model", model]
    r = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=tempfile.gettempdir(),
        env=dict(os.environ),
        stdin=subprocess.DEVNULL,  # else `claude -p` waits ~3s for stdin on every call
    )
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout or "claude cli failed").strip()[:200])
    try:
        text = json.loads(r.stdout).get("result", r.stdout)
    except Exception:
        text = r.stdout
    return _extract_json(text)


def _post_callback(url: str, payload: dict[str, Any]) -> None:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Zarti-Secret": _secret(),
            "User-Agent": "Mozilla/5.0 (compatible; zarti-bot/1.0)",
        },
    )
    try:
        urllib.request.urlopen(req, timeout=15).read()
    except Exception as e:  # noqa: BLE001
        logger.warning("cli-generate callback failed", url=url, error=str(e)[:200])


def _run_job(job_id: str, prompt: str, model: str, timeout: int, callback_url: str, app: str, user_id: int | None) -> None:
    payload: dict[str, Any] = {"job_id": job_id, "app": app}
    if user_id is not None:
        payload["user_id"] = user_id
    try:
        result = _claude_query(prompt, model=model, timeout=timeout)
        payload.update({"ok": True, "result": result})
    except subprocess.TimeoutExpired:
        payload.update({"ok": False, "error": "timeout"})
    except Exception as e:  # noqa: BLE001
        payload.update({"ok": False, "error": str(e)[:200]})
    _update_job(job_id, "done" if payload.get("ok") else "error", payload.get("error"))
    if callback_url:
        _post_callback(callback_url, payload)


def do_cli_generate(body: dict[str, Any]) -> dict[str, Any]:
    """Accept a generation job and run it async. App-agnostic.

    body: { job_id, prompt, model?, timeout?, callback_url, app? }
    Returns immediately; the result is delivered to ``callback_url`` when ready.
    """
    prompt = (body.get("prompt") or "").strip()
    if not prompt:
        return {"ok": False, "error": "empty_prompt"}
    if len(prompt) > MAX_PROMPT_CHARS:
        return {"ok": False, "error": "prompt_too_long"}
    callback_url = (body.get("callback_url") or "").strip()
    if not callback_url.startswith(("http://", "https://")):
        return {"ok": False, "error": "bad_callback_url"}

    job_id = (body.get("job_id") or "").strip()[:64] or "job"
    model = (body.get("model") or "").strip()
    app = (body.get("app") or "unknown").strip()[:32]
    user_id = body.get("user_id")
    try:
        timeout = int(body.get("timeout") or 90)
    except (TypeError, ValueError):
        timeout = 90
    timeout = max(MIN_TIMEOUT, min(MAX_TIMEOUT, timeout))

    _insert_job(job_id, app, user_id, prompt[:200])
    logger.info("cli-generate accepted", app=app, job_id=job_id, model=model or "default",
                prompt_chars=len(prompt))
    threading.Thread(
        target=_run_job,
        args=(job_id, prompt, model, timeout, callback_url, app, user_id),
        daemon=True,
    ).start()
    return {"ok": True, "accepted": True, "job_id": job_id}
