"""Tests for report downloader runner: extension allowlist, SHA-256, zero-byte, manifest."""

from __future__ import annotations

import hashlib
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from browser_toolkit.config import AppConfig
from browser_toolkit.db import Database
from browser_toolkit.services.report_downloader import run_download_workflow
from browser_toolkit.services.specs import parse_download_spec


class FakeDownload:
    """In-memory Playwright `Download` test double."""

    def __init__(self, suggested_filename: str, payload: bytes) -> None:
        self.suggested_filename = suggested_filename
        self._payload = payload

    async def save_as(self, path: str) -> None:
        Path(path).write_bytes(self._payload)


class FakeDownloadInfo:
    def __init__(self, download: FakeDownload) -> None:
        self._download = download

    @property
    async def value(self) -> FakeDownload:
        return self._download


class FakeDownloadPage:
    """In-memory Playwright `Page` supporting `expect_download`."""

    def __init__(self, download: FakeDownload) -> None:
        self._download = download
        self.url = "about:blank"
        self.clicks: list[str] = []

    async def goto(self, url: str, **kwargs: Any) -> None:
        self.url = url

    async def fill(self, selector: str, value: str, **kwargs: Any) -> None:
        return None

    async def select_option(self, selector: str, value: str, **kwargs: Any) -> None:
        return None

    async def click(self, selector: str, **kwargs: Any) -> None:
        self.clicks.append(selector)

    async def wait_for_selector(self, selector: str, **kwargs: Any) -> None:
        return None

    @asynccontextmanager
    async def expect_download(self, **kwargs: Any) -> AsyncIterator[FakeDownloadInfo]:
        yield FakeDownloadInfo(self._download)


async def test_report_downloader_saves_manifest_and_sha256(tmp_config: AppConfig) -> None:
    csv_bytes = b"date,revenue\n2026-11,42000\n"
    expected_sha = hashlib.sha256(csv_bytes).hexdigest()

    spec = parse_download_spec(
        {
            "kind": "download",
            "name": "monthly-csv",
            "allowed_extensions": [".csv", ".pdf"],
            "filename_prefix": "nov",
            "steps": [
                {"action": "goto", "url": "https://portal.example.com/login"},
                {"action": "fill", "selector": "#user", "value": "${PORTAL_USER}"},
                {"action": "expect_download", "selector": "#export-btn"},
            ],
        },
        environ={"PORTAL_USER": "finance-bot"},
    )

    page = FakeDownloadPage(FakeDownload("../../2026_report.csv", csv_bytes))
    async with Database(tmp_config.database_path) as db:
        first = await run_download_workflow(spec, tmp_config, db, page=page)
        second = await run_download_workflow(spec, tmp_config, db, page=page)
        runs = await db.get_runs(limit=10, workflow_type="download")

    assert first.status == "ok"
    assert len(first.artifacts) == 1
    artifact = first.artifacts[0]
    assert artifact.filename == "nov_2026_report.csv"
    assert artifact.size_bytes == len(csv_bytes)
    assert artifact.sha256 == expected_sha
    assert Path(artifact.path).parent == tmp_config.downloads_dir.resolve()

    # Second run with overwrite=False creates a distinct suffixed file.
    assert second.status == "ok"
    assert second.artifacts[0].filename == "nov_2026_report_1.csv"

    manifest = tmp_config.downloads_dir / "manifest.json"
    assert manifest.is_file()
    entries = json.loads(manifest.read_text(encoding="utf-8"))
    assert len(entries) == 2
    assert entries[0]["sha256"] == expected_sha
    assert len(runs) == 2
    assert runs[0].status == "ok"


async def test_report_downloader_rejects_disallowed_extension_and_zero_byte(
    tmp_config: AppConfig,
) -> None:
    spec = parse_download_spec(
        {
            "kind": "download",
            "name": "strict-csv",
            "allowed_extensions": [".csv"],
            "steps": [
                {"action": "goto", "url": "https://portal.example.com/reports"},
                {"action": "expect_download", "selector": "#export-btn"},
            ],
        }
    )

    bad_ext_page = FakeDownloadPage(FakeDownload("payload.exe", b"MZ-binary"))
    async with Database(tmp_config.database_path) as db:
        bad_ext_res = await run_download_workflow(spec, tmp_config, db, page=bad_ext_page)
        zero_page = FakeDownloadPage(FakeDownload("empty.csv", b""))
        zero_res = await run_download_workflow(spec, tmp_config, db, page=zero_page)

    assert bad_ext_res.status == "failed"
    assert "disallowed extension" in (bad_ext_res.error or "")
    assert not (tmp_config.downloads_dir / "payload.exe").exists()

    assert zero_res.status == "failed"
    assert "Zero-byte download rejected" in (zero_res.error or "")
    assert not (tmp_config.downloads_dir / "empty.csv").exists()
