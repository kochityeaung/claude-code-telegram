"""Call zarti-hub /api/bot/access to validate Telegram user permissions."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass

_FALLBACK_DENIED = (
    "🔒 <b>Access check unavailable</b>\n\n"
    "Could not verify your permissions with the hub.\n"
    "Try again shortly or contact an admin."
)


@dataclass(frozen=True)
class AccessResult:
    allowed: bool
    role: str = "viewer"
    message: str | None = None


@dataclass(frozen=True)
class BotMessage:
    admin: bool
    role: str = "viewer"
    text: str | None = None
    buttons: list[list[dict[str, str]]] | None = None


def api_secret() -> str:
    explicit = os.environ.get("ZARTI_BOT_API_SECRET", "").strip()
    if explicit:
        return explicit
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip().strip('"').strip("'")
    if not token:
        return ""
    return hashlib.sha256(f"zarti-bot:{token}".encode()).hexdigest()[:32]


def hub_api_url() -> str:
    return os.environ.get("HUB_API_URL", "http://127.0.0.1:1030").rstrip("/")


def normalize_command(text: str) -> str | None:
    if not text or not text.startswith("/"):
        return None
    cmd = text.split()[0].lstrip("/")
    cmd = cmd.split("@")[0].lower()
    return cmd or None


def _fetch_access_sync(user_id: int, kind: str, payload: str) -> AccessResult:
    secret = api_secret()
    if not secret:
        return AccessResult(allowed=False, message=_FALLBACK_DENIED)

    url = f"{hub_api_url()}/api/bot/access"
    body = json.dumps(
        {"userId": user_id, "kind": kind, "payload": payload}
    ).encode()
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Zarti-Secret": secret,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
            return AccessResult(
                allowed=bool(data.get("allowed")),
                role=str(data.get("role", "viewer")),
                message=data.get("message"),
            )
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return AccessResult(
                allowed=False,
                message=(
                    "🔒 <b>Access check failed</b>\n\n"
                    "Bot/hub API secret mismatch. Contact an admin."
                ),
            )
        return AccessResult(allowed=False, message=_FALLBACK_DENIED)
    except Exception:
        return AccessResult(allowed=False, message=_FALLBACK_DENIED)


async def check_access(user_id: int, kind: str, payload: str = "") -> AccessResult:
    return await asyncio.to_thread(_fetch_access_sync, user_id, kind, payload)


def _hub_post_sync(path: str, body: dict) -> dict | None:
    secret = api_secret()
    if not secret:
        return None
    url = f"{hub_api_url()}{path}"
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Zarti-Secret": secret,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return json.loads(resp.read().decode())
    except Exception:
        return None


async def fetch_bot_message(
    user_id: int,
    kind: str,
    *,
    name: str = "",
    username: str = "",
) -> BotMessage | None:
    data = await asyncio.to_thread(
        _hub_post_sync,
        "/api/bot/message",
        {
            "userId": user_id,
            "kind": kind,
            "name": name,
            "username": username,
        },
    )
    if not data:
        return None
    buttons = data.get("buttons")
    return BotMessage(
        admin=bool(data.get("admin")),
        role=str(data.get("role", "viewer")),
        text=data.get("text"),
        buttons=buttons if isinstance(buttons, list) else None,
    )
