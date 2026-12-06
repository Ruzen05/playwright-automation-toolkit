"""Playwright browser lifecycle management and safe filesystem path resolution."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from playwright.async_api import async_playwright

from browser_toolkit.config import AppConfig
from browser_toolkit.services.specs import UnsafeUrlError, validate_target_url

_UNSAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9._-]+")


class PathSafetyError(ValueError):
    """Raised when a path escapes its configured sandbox directory."""


def sanitize_filename(raw_name: str, fallback: str = "artifact") -> str:
    """Return a single safe filename without directory separators or traversal."""
    base = Path(raw_name.replace("\\", "/")).name.strip()
    cleaned = _UNSAFE_FILENAME_CHARS.sub("_", base).strip("._")
    if not cleaned:
        return fallback
    return cleaned


def resolve_safe_path(base_dir: Path, target: str | Path, *, default_name: str) -> Path:
    """Resolve `target` strictly inside `base_dir`, preventing path traversal."""
    resolved_base = base_dir.resolve()
    resolved_base.mkdir(parents=True, exist_ok=True)

    raw_str = str(target).strip()
    if not raw_str:
        candidate = resolved_base / sanitize_filename(default_name)
    else:
        raw_path = Path(raw_str)
        if raw_path.is_absolute():
            candidate = raw_path.resolve()
        else:
            candidate = (resolved_base / raw_path).resolve()

    try:
        candidate.relative_to(resolved_base)
    except ValueError as exc:
        raise PathSafetyError(
            f"Refusing path {str(target)!r} outside allowed directory {str(resolved_base)!r}."
        ) from exc

    candidate.parent.mkdir(parents=True, exist_ok=True)
    return candidate


@asynccontextmanager
async def open_browser_page(
    config: AppConfig,
    *,
    headless_override: bool | None = None,
) -> AsyncIterator[Any]:
    """Launch the configured Playwright engine and yield an isolated `Page`."""
    headless = config.headless if headless_override is None else headless_override

    async with async_playwright() as pw:
        launcher = getattr(pw, config.browser_engine)
        browser = await launcher.launch(headless=headless)
        context = await browser.new_context(accept_downloads=True)
        context.set_default_timeout(config.default_timeout_ms)

        if not config.allow_private_urls:

            async def _ssrf_guard(route: Any) -> None:
                req = route.request
                if req.resource_type == "document":
                    try:
                        validate_target_url(req.url, allow_private_urls=False, resolve_dns=False)
                    except UnsafeUrlError:
                        await route.abort("blockedbyclient")
                        return
                await route.continue_()

            await context.route("**/*", _ssrf_guard)

        page = await context.new_page()
        try:
            yield page
        finally:
            await context.close()
            await browser.close()
