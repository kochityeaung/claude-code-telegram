"""Role middleware — validates access via zarti-hub /api/bot/access."""

from typing import Any, Callable, Dict

import structlog

from ...security.hub_access import AccessResult, check_access, normalize_command

logger = structlog.get_logger()

_DEFAULT_DENIED = (
    "🔒 <b>Access denied</b>\n\n"
    "You do not have permission for this action.\n"
    "Contact an admin if you need more access."
)


async def _reply_denied(event: Any, result: AccessResult) -> None:
    text = result.message or _DEFAULT_DENIED
    query = getattr(event, "callback_query", None)
    if query:
        await query.answer()
        try:
            await query.edit_message_text(text, parse_mode="HTML")
        except Exception:
            if query.message:
                await query.message.reply_text(text, parse_mode="HTML")
        return

    message = event.effective_message
    if message:
        await message.reply_text(text, parse_mode="HTML")


async def role_middleware(
    handler: Callable, event: Any, data: Dict[str, Any]
) -> Any:
    """Ask the hub to enforce users.db roles before handlers run."""
    user_id = event.effective_user.id if event.effective_user else None
    if not user_id:
        return await handler(event, data)

    query = getattr(event, "callback_query", None)
    if query and query.data:
        result = await check_access(user_id, "callback", query.data)
        if not result.allowed:
            logger.info(
                "Callback denied",
                user_id=user_id,
                callback=query.data,
                role=result.role,
            )
            await _reply_denied(event, result)
            return
        return await handler(event, data)

    message = event.effective_message
    if not message:
        return await handler(event, data)

    text = message.text or message.caption or ""
    cmd = normalize_command(text) if text.startswith("/") else None

    if cmd:
        result = await check_access(user_id, "command", cmd)
        if not result.allowed:
            logger.info(
                "Command denied",
                user_id=user_id,
                command=cmd,
                role=result.role,
            )
            await _reply_denied(event, result)
            return
        return await handler(event, data)

    # Plain text / uploads / voice → Claude CLI
    result = await check_access(user_id, "claude")
    if not result.allowed:
        logger.info("Claude access denied", user_id=user_id, role=result.role)
        await _reply_denied(event, result)
        return

    return await handler(event, data)
