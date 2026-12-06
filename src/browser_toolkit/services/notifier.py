"""Discord and Telegram alert dispatcher for website monitor events."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from browser_toolkit.config import AppConfig
from browser_toolkit.services.specs import mask_secrets


@dataclass(frozen=True, slots=True)
class AlertDeliveryResult:
    """Result summary for sending change/failure alerts."""

    discord_sent: bool = False
    telegram_sent: bool = False
    errors: tuple[str, ...] = ()


def format_monitor_alert(
    *,
    suite_name: str,
    target_id: str,
    target_name: str,
    url: str,
    status: str,
    detail: str,
    diff_excerpt: str | None = None,
    secrets: frozenset[str] = frozenset(),
) -> str:
    """Format a concise, secret-masked notification message."""
    lines = [
        f"[browser-toolkit] Monitor '{suite_name}' -> {status.upper()}",
        f"Target: {target_name} ({target_id})",
        f"URL: {url}",
        f"Detail: {detail}",
    ]
    if diff_excerpt:
        trimmed = diff_excerpt[:1200]
        lines.append("Diff:")
        lines.append(trimmed)
    return mask_secrets("\n".join(lines), secrets)


async def send_alert_message(
    config: AppConfig,
    message: str,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> AlertDeliveryResult:
    """Send an alert message to configured Discord webhook and/or Telegram chat."""
    discord_sent = False
    telegram_sent = False
    errors: list[str] = []

    has_discord = bool(config.discord_webhook_url)
    has_telegram = bool(config.telegram_bot_token and config.telegram_chat_id)
    if not has_discord and not has_telegram:
        return AlertDeliveryResult()

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=10.0)
    try:
        if config.discord_webhook_url:
            try:
                resp = await client.post(
                    config.discord_webhook_url,
                    json={"content": message[:1950]},
                )
                resp.raise_for_status()
                discord_sent = True
            except Exception as exc:
                errors.append(f"Discord webhook failed: {exc}")

        if config.telegram_bot_token and config.telegram_chat_id:
            telegram_url = f"https://api.telegram.org/bot{config.telegram_bot_token}/sendMessage"
            payload: dict[str, Any] = {
                "chat_id": config.telegram_chat_id,
                "text": message[:4000],
                "disable_web_page_preview": True,
            }
            try:
                resp = await client.post(telegram_url, json=payload)
                resp.raise_for_status()
                telegram_sent = True
            except Exception as exc:
                # Never leak bot token in error messages.
                safe_err = str(exc).replace(config.telegram_bot_token, "***")
                errors.append(f"Telegram alert failed: {safe_err}")
    finally:
        if owns_client:
            await client.aclose()

    return AlertDeliveryResult(
        discord_sent=discord_sent,
        telegram_sent=telegram_sent,
        errors=tuple(errors),
    )
