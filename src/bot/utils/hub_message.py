"""Fetch role-aware /start, /status, /help copy from zarti-hub."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update, WebAppInfo

from ...security.hub_access import fetch_bot_message


@dataclass(frozen=True)
class HubReply:
    text: str
    reply_markup: InlineKeyboardMarkup | None = None


def _button(raw: dict[str, str]) -> InlineKeyboardButton | None:
    text = raw.get("text")
    if not text:
        return None
    if web_app_url := raw.get("webAppUrl"):
        return InlineKeyboardButton(text, web_app=WebAppInfo(url=web_app_url))
    if url := raw.get("url"):
        return InlineKeyboardButton(text, url=url)
    return None


def _keyboard(buttons: list[list[dict[str, str]]] | None) -> InlineKeyboardMarkup | None:
    if not buttons:
        return None
    rows = [[btn for b in row if (btn := _button(b))] for row in buttons]
    rows = [r for r in rows if r]
    return InlineKeyboardMarkup(rows) if rows else None


async def hub_guest_reply(
    update: Update,
    kind: str,
    *,
    username: str | None = None,
) -> HubReply | None:
    """Return hub-authored copy for viewer/user, or None so admin handlers run."""
    user = update.effective_user
    if not user:
        return None

    msg = await fetch_bot_message(
        user.id,
        kind,
        name=user.first_name or "",
        username=username or user.username or "",
    )
    if msg is None or msg.admin or not msg.text:
        return None

    return HubReply(text=msg.text, reply_markup=_keyboard(msg.buttons))


async def maybe_reply_hub_guest(
    update: Update,
    kind: str,
) -> bool:
    """Reply with hub guest copy when applicable. Returns True if handled."""
    reply = await hub_guest_reply(update, kind)
    if not reply or not update.effective_message:
        return False
    await update.effective_message.reply_text(
        reply.text,
        parse_mode="HTML",
        reply_markup=reply.reply_markup,
        disable_web_page_preview=True,
    )
    return True
