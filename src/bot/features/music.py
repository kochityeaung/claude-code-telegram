"""Native /music player for the cc-telegram bot.

Registers /music (group=-4, raises ApplicationHandlerStop so the bot's
"unknown command -> Claude" passthrough never fires) + inline-button callbacks
that download audio via yt-dlp and send it directly — NO Claude calls.

Install: copy to <venv>/.../src/bot/features/music.py and add to
core.py CoreBot.initialize() after _register_handlers():
    from .features.music import register_music
    register_music(self.app)
"""

import asyncio
import json
import os
import random
import re

import structlog
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (
    Application,
    ApplicationHandlerStop,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
)

logger = structlog.get_logger()

CACHE = os.path.expanduser("~/projects/personal/Tools/tg-playlist/cache")
YTDLP = "/opt/homebrew/bin/yt-dlp"
ENV = {**os.environ, "PATH": "/opt/homebrew/bin:/usr/bin:/bin"}
PAGE_SIZE = 8

# Catalog: index-addressed to keep callback_data short (<64 bytes)
CATALOG = [
    ("Justin Bieber", ["Ghost", "Peaches", "Sorry", "Love Yourself", "STAY", "Holy"]),
    ("Post Malone", ["Circles", "Sunflower", "Rockstar", "Congratulations", "I Like You"]),
    ("Khalid", ["Location", "Talk", "Better", "Young Dumb and Broke"]),
    ("Chris Brown", ["Under the Influence", "No Guidance", "Go Crazy", "Forever", "Loyal"]),
]

# Flat song index: (artist_idx, song_idx, artist, title)
SONGS = [
    (ai, si, artist, title)
    for ai, (artist, songs) in enumerate(CATALOG)
    for si, title in enumerate(songs)
]


CATALOG_FILE = os.path.expanduser("~/projects/personal/Tools/tg-playlist/catalog.json")


def _load_catalog() -> None:
    """Reload the song catalog from JSON on every invocation (live-editable)."""
    global CATALOG, SONGS
    try:
        data = json.load(open(CATALOG_FILE))
        cat = [(a, list(songs)) for a, songs in data if songs]
        if cat:
            CATALOG = cat
            SONGS = [(ai, si, a, t) for ai, (a, ss) in enumerate(CATALOG) for si, t in enumerate(ss)]
    except Exception:
        pass


def _btn(text: str, data: str) -> InlineKeyboardButton:
    return InlineKeyboardButton(text, callback_data=data)


def _songs_menu(page: int = 0) -> InlineKeyboardMarkup:
    total_pages = max(1, (len(SONGS) + PAGE_SIZE - 1) // PAGE_SIZE)
    page = max(0, min(page, total_pages - 1))
    rows = []
    for idx in range(page * PAGE_SIZE, min((page + 1) * PAGE_SIZE, len(SONGS))):
        ai, si, artist, title = SONGS[idx]
        rows.append([_btn(f"▶️ {title} — {artist}", f"music:p:{ai}:{si}")])
    nav = []
    if page > 0:
        nav.append(_btn("◀️ Prev", f"music:pg:{page - 1}"))
    nav.append(_btn(f"{page + 1}/{total_pages}", "music:noop"))
    if page < total_pages - 1:
        nav.append(_btn("Next ▶️", f"music:pg:{page + 1}"))
    rows.append(nav)
    rows.append([_btn("🎤 By Artist", "music:artists"), _btn("🎲 Surprise", "music:rand")])
    rows.append([_btn("❌ Close", "music:close")])
    return InlineKeyboardMarkup(rows)


def _artists_menu() -> InlineKeyboardMarkup:
    rows = [[_btn(f"🎤 {artist}", f"music:a:{ai}")] for ai, (artist, _) in enumerate(CATALOG)]
    rows.append([_btn("⬅️ All Songs", "music:pg:0")])
    return InlineKeyboardMarkup(rows)


def _artist_menu(ai: int) -> InlineKeyboardMarkup:
    artist, songs = CATALOG[ai]
    rows = [[_btn(f"▶️ {s}", f"music:p:{ai}:{si}")] for si, s in enumerate(songs)]
    rows.append([_btn("⬅️ Artists", "music:artists"), _btn("🎵 All Songs", "music:pg:0")])
    return InlineKeyboardMarkup(rows)


async def _download(query: str) -> str | None:
    os.makedirs(CACHE, exist_ok=True)
    key = re.sub(r"[^A-Za-z0-9]", "", query)
    path = os.path.join(CACHE, key + ".mp3")
    if os.path.exists(path):
        return path
    proc = await asyncio.create_subprocess_exec(
        YTDLP, "-q", "--no-warnings", "-x", "--audio-format", "mp3",
        "--audio-quality", "5", "-o", path, f"ytsearch1:{query} official audio",
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL, env=ENV,
    )
    await proc.wait()
    return path if os.path.exists(path) else None


async def _send_song(update: Update, context: ContextTypes.DEFAULT_TYPE, artist: str, title: str) -> None:
    chat_id = update.effective_chat.id
    cached = os.path.exists(os.path.join(CACHE, re.sub(r"[^A-Za-z0-9]", "", f"{artist} {title}".strip()) + ".mp3"))
    note = None
    if not cached:
        note = await context.bot.send_message(chat_id, f"🎧 Loading “{title}”… (a few seconds)")
    await context.bot.send_chat_action(chat_id, "upload_voice")
    path = await _download(f"{artist} {title}".strip())
    if note:
        try:
            await context.bot.delete_message(chat_id, note.message_id)
        except Exception:
            pass
    if not path:
        await context.bot.send_message(chat_id, f"❌ Couldn't fetch “{title}”.")
        return
    with open(path, "rb") as f:
        await context.bot.send_audio(chat_id, audio=f, title=title, performer=artist or None)


async def music_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """/music [song] — menu, or play a song directly."""
    _load_catalog()
    args = " ".join(context.args) if context.args else ""
    if args:
        await _send_song(update, context, "", args)
    else:
        await update.message.reply_text("🎵 Songs — tap to play:", reply_markup=_songs_menu(0))
    # Refresh the command menu on every invocation so /music always stays listed
    # (the bot resets its command list on restart).
    try:
        from telegram import BotCommand
        cur = list(await context.bot.get_my_commands())
        if not any(getattr(c, "command", None) == "music" for c in cur):
            await context.bot.set_my_commands(cur + [BotCommand("music", "🎵 Music player / play a song")])
    except Exception:
        logger.exception("music menu refresh failed")
    raise ApplicationHandlerStop


async def music_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    _load_catalog()
    q = update.callback_query
    data = q.data or ""
    try:
        if data == "music:noop":
            await q.answer()
        elif data.startswith("music:pg:"):
            page = int(data.split(":")[2])
            await q.answer()
            await q.edit_message_text("🎵 Songs — tap to play:", reply_markup=_songs_menu(page))
        elif data == "music:artists":
            await q.answer()
            await q.edit_message_text("🎤 Artists — pick one:", reply_markup=_artists_menu())
        elif data == "music:close":
            await q.answer("Closed")
            await q.edit_message_text("🎵 Music closed. Send /music anytime.")
        elif data.startswith("music:a:"):
            ai = int(data.split(":")[2])
            await q.answer()
            await q.edit_message_text(f"🎤 {CATALOG[ai][0]} — pick a song:", reply_markup=_artist_menu(ai))
        elif data == "music:rand":
            ai = random.randrange(len(CATALOG))
            si = random.randrange(len(CATALOG[ai][1]))
            artist, title = CATALOG[ai][0], CATALOG[ai][1][si]
            await q.answer(f"🎲 {title}")
            await _send_song(update, context, artist, title)
        elif data.startswith("music:p:"):
            _, _, ai, si = data.split(":")
            artist, title = CATALOG[int(ai)][0], CATALOG[int(ai)][1][int(si)]
            await q.answer(f"⬇️ {title}…")
            await _send_song(update, context, artist, title)
        else:
            await q.answer()
    except Exception:
        logger.exception("music callback failed", data=data)
        try:
            await q.answer("Error")
        except Exception:
            pass


async def _ensure_menu_command(app: Application) -> None:
    """Re-add /music to the Telegram command menu after the bot sets its own list."""
    await asyncio.sleep(3)
    try:
        from telegram import BotCommand
        cur = list(await app.bot.get_my_commands())
        if not any(getattr(c, "command", None) == "music" for c in cur):
            await app.bot.set_my_commands(cur + [BotCommand("music", "🎵 Music player / play a song")])
            logger.info("Added /music to command menu")
    except Exception:
        logger.exception("failed to add /music to command menu")


def register_music(app: Application) -> None:
    app.add_handler(CommandHandler("music", music_command), group=-4)
    app.add_handler(CallbackQueryHandler(music_callback, pattern=r"^music:"))
    try:
        asyncio.get_running_loop().create_task(_ensure_menu_command(app))
    except RuntimeError:
        pass
    logger.info("Music player registered (/music)")
