"""Shared pytest fixtures for `browser_toolkit` tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from browser_toolkit.config import AppConfig


@pytest.fixture
def tmp_config(tmp_path: Path) -> AppConfig:
    """Create an isolated `AppConfig` backed by temporary directories."""
    cfg = AppConfig(
        database_path=tmp_path / "data" / "test.db",
        downloads_dir=tmp_path / "data" / "downloads",
        screenshots_dir=tmp_path / "data" / "screenshots",
        headless=True,
        default_timeout_ms=5000,
        browser_engine="chromium",
        allow_private_urls=False,
    )
    cfg.ensure_directories()
    return cfg
