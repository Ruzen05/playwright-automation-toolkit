"""Typed application configuration loaded from environment variables and `.env`."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from dotenv import dotenv_values

BrowserEngine = Literal["chromium", "firefox", "webkit"]
VALID_BROWSER_ENGINES: tuple[BrowserEngine, ...] = ("chromium", "firefox", "webkit")


class ConfigError(ValueError):
    """Raised when configuration values are invalid."""


def _parse_bool(raw: str | None, default: bool, name: str) -> bool:
    """Parse a boolean configuration value from common truthy/falsy strings."""
    if raw is None or raw.strip() == "":
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"Invalid boolean for {name}: {raw!r}")


def _parse_positive_int(raw: str | None, default: int, name: str) -> int:
    """Parse a positive integer configuration value."""
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"Invalid integer for {name}: {raw!r}") from exc
    if value <= 0:
        raise ConfigError(f"{name} must be greater than 0, got {value}")
    return value


def _clean_optional_str(raw: str | None) -> str | None:
    """Normalize blank strings to None."""
    if raw is None:
        return None
    stripped = raw.strip()
    return stripped or None


@dataclass(slots=True)
class AppConfig:
    """Runtime settings for browser automation, storage, security, and alerts."""

    database_path: Path = Path("data/browser_toolkit.db")
    downloads_dir: Path = Path("data/downloads")
    screenshots_dir: Path = Path("data/screenshots")
    headless: bool = True
    default_timeout_ms: int = 15000
    browser_engine: BrowserEngine = "chromium"
    allow_private_urls: bool = False
    discord_webhook_url: str | None = None
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = None

    def __post_init__(self) -> None:
        self.database_path = Path(self.database_path)
        self.downloads_dir = Path(self.downloads_dir)
        self.screenshots_dir = Path(self.screenshots_dir)
        if self.browser_engine not in VALID_BROWSER_ENGINES:
            allowed = ", ".join(VALID_BROWSER_ENGINES)
            raise ConfigError(
                f"Unsupported BROWSER_ENGINE {self.browser_engine!r}; expected one of: {allowed}"
            )
        if self.default_timeout_ms <= 0:
            raise ConfigError(f"DEFAULT_TIMEOUT_MS must be positive, got {self.default_timeout_ms}")

    @classmethod
    def from_env(
        cls,
        env_file: Path | str | None = Path(".env"),
        environ: Mapping[str, str] | None = None,
    ) -> AppConfig:
        """Load typed configuration from `.env` (if present) and environment variables.

        Process environment variables take precedence over `.env` entries.
        """
        merged: dict[str, str] = {}
        if env_file is not None:
            env_path = Path(env_file)
            if env_path.is_file():
                for key, value in dotenv_values(env_path).items():
                    if value is not None:
                        merged[key] = value

        source = os.environ if environ is None else environ
        for key, value in source.items():
            merged[key] = value

        engine_raw = (merged.get("BROWSER_ENGINE") or "chromium").strip().lower()
        if engine_raw not in VALID_BROWSER_ENGINES:
            allowed = ", ".join(VALID_BROWSER_ENGINES)
            raise ConfigError(
                f"Unsupported BROWSER_ENGINE {engine_raw!r}; expected one of: {allowed}"
            )

        return cls(
            database_path=Path(merged.get("DATABASE_PATH") or "data/browser_toolkit.db"),
            downloads_dir=Path(merged.get("DOWNLOADS_DIR") or "data/downloads"),
            screenshots_dir=Path(merged.get("SCREENSHOTS_DIR") or "data/screenshots"),
            headless=_parse_bool(merged.get("HEADLESS"), True, "HEADLESS"),
            default_timeout_ms=_parse_positive_int(
                merged.get("DEFAULT_TIMEOUT_MS"), 15000, "DEFAULT_TIMEOUT_MS"
            ),
            browser_engine=engine_raw,  # type: ignore[arg-type]
            allow_private_urls=_parse_bool(
                merged.get("ALLOW_PRIVATE_URLS"), False, "ALLOW_PRIVATE_URLS"
            ),
            discord_webhook_url=_clean_optional_str(merged.get("DISCORD_WEBHOOK_URL")),
            telegram_bot_token=_clean_optional_str(merged.get("TELEGRAM_BOT_TOKEN")),
            telegram_chat_id=_clean_optional_str(merged.get("TELEGRAM_CHAT_ID")),
        )

    def ensure_directories(self) -> None:
        """Create configured storage directories if they do not exist."""
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.downloads_dir.mkdir(parents=True, exist_ok=True)
        self.screenshots_dir.mkdir(parents=True, exist_ok=True)
