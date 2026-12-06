"""Tests for website monitor: httpx MockTransport, diffs, SLA, SQLite, browser, alerts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
from typer.testing import CliRunner

from browser_toolkit.cli import app
from browser_toolkit.config import AppConfig
from browser_toolkit.db import Database
from browser_toolkit.services.monitor import run_monitor
from browser_toolkit.services.specs import parse_monitor_spec


class FakeGotoResponse:
    def __init__(self, status: int) -> None:
        self.status = status


class FakeMonitorPage:
    """In-memory Playwright `Page` for browser-mode monitor tests."""

    def __init__(self, texts: list[str]) -> None:
        self._texts = iter(texts)
        self.url = "about:blank"
        self.screenshots: list[str] = []

    async def goto(self, url: str, **kwargs: Any) -> FakeGotoResponse:
        self.url = url
        return FakeGotoResponse(200)

    async def evaluate(self, script: str, arg: Any = None) -> str:
        return next(self._texts)

    async def screenshot(self, *, path: str, full_page: bool = False) -> None:
        Path(path).write_bytes(b"monitor-shot")
        self.screenshots.append(path)


async def test_monitor_http_baseline_unchanged_changed_failure_and_alerts(
    tmp_config: AppConfig,
) -> None:
    tmp_config.discord_webhook_url = "https://discord.example/api/webhooks/123"
    tmp_config.telegram_bot_token = "bot-secret-token"
    tmp_config.telegram_chat_id = "99999"

    html_v1 = """
    <html><body>
      <main>
        <h1>Service Status</h1>
        <p>All systems operational.</p>
        <span class="clock">10:00:00</span>
      </main>
    </body></html>
    """
    html_v1_clock_tick = html_v1.replace("10:00:00", "10:05:00")
    html_v2 = html_v1.replace("All systems operational.", "Degraded API latency observed.")

    phase = {"step": 0}
    captured_webhooks: list[tuple[str, dict[str, Any]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if url_str.startswith("https://discord.example") or "api.telegram.org" in url_str:
            captured_webhooks.append((url_str, json.loads(request.content.decode("utf-8"))))
            return httpx.Response(200, json={"ok": True})

        step = phase["step"]
        if step == 0:
            return httpx.Response(200, text=html_v1, headers={"content-type": "text/html"})
        if step == 1:
            return httpx.Response(
                200, text=html_v1_clock_tick, headers={"content-type": "text/html"}
            )
        if step == 2:
            return httpx.Response(200, text=html_v2, headers={"content-type": "text/html"})
        if step == 3:
            return httpx.Response(503, text="Service Unavailable")
        return httpx.Response(200, text=html_v2, headers={"content-type": "text/html"})

    spec = parse_monitor_spec(
        {
            "name": "status-suite",
            "notify": True,
            "targets": [
                {
                    "id": "status",
                    "name": "Status Page",
                    "url": "https://status.example.com",
                    "selector": "main",
                    "ignore_selectors": [".clock"],
                    "expected_text": "Service Status",
                }
            ],
        }
    )

    transport = httpx.MockTransport(handler)
    async with (
        httpx.AsyncClient(transport=transport) as client,
        Database(tmp_config.database_path) as db,
    ):
        # 1. Baseline
        res0 = await run_monitor(spec, tmp_config, db, http_client=client)
        assert res0.results[0].status == "ok"
        assert res0.results[0].changed is False
        assert res0.alerts_sent == 0

        # 2. Clock ignored -> still unchanged
        phase["step"] = 1
        res1 = await run_monitor(spec, tmp_config, db, http_client=client)
        assert res1.results[0].status == "ok"
        assert res1.results[0].changed is False

        # 3. Content changed -> unified diff + Discord & Telegram notifications
        phase["step"] = 2
        res2 = await run_monitor(spec, tmp_config, db, http_client=client)
        assert res2.results[0].status == "changed"
        assert res2.results[0].changed is True
        assert res2.results[0].diff_excerpt is not None
        assert "-All systems operational." in res2.results[0].diff_excerpt
        assert "+Degraded API latency observed." in res2.results[0].diff_excerpt
        assert res2.alerts_sent == 1
        assert len(captured_webhooks) == 2

        # 4. Outage -> failed, consecutive_failures == 1, preserves baseline hash
        phase["step"] = 3
        res3 = await run_monitor(spec, tmp_config, db, http_client=client)
        assert res3.results[0].status == "failed"
        assert res3.results[0].consecutive_failures == 1
        snap_during_outage = await db.get_snapshot("status")
        assert snap_during_outage is not None
        assert snap_during_outage.last_content_hash == res2.results[0].content_hash
        assert snap_during_outage.consecutive_failures == 1

        # 5. Recovery -> unchanged against pre-outage hash, consecutive_failures reset to 0
        phase["step"] = 4
        res4 = await run_monitor(spec, tmp_config, db, http_client=client)
        assert res4.results[0].status == "ok"
        assert res4.results[0].consecutive_failures == 0

        runs = await db.get_runs(limit=10, workflow_type="monitor")
        assert len(runs) == 5


async def test_monitor_expected_text_and_sla_breach(tmp_config: AppConfig) -> None:
    import asyncio

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/b":
            await asyncio.sleep(0.04)
        return httpx.Response(200, text="<html><body>Hello world</body></html>")

    spec = parse_monitor_spec(
        {
            "name": "sla-and-text",
            "targets": [
                {
                    "id": "missing-text",
                    "url": "https://example.com/a",
                    "expected_text": "Guaranteed Phrase",
                },
                {
                    "id": "slow-site",
                    "url": "https://example.com/b",
                    "sla_ms": 10,
                },
            ],
        }
    )

    transport = httpx.MockTransport(handler)
    async with (
        httpx.AsyncClient(transport=transport) as client,
        Database(tmp_config.database_path) as db,
    ):
        suite = await run_monitor(spec, tmp_config, db, http_client=client)

    assert suite.has_failures is True
    assert suite.results[0].status == "failed"
    assert "Guaranteed Phrase" in suite.results[0].detail
    assert suite.results[1].status == "failed"
    assert suite.results[1].sla_breached is True
    assert "SLA breached" in suite.results[1].detail


async def test_monitor_browser_mode_captures_change_screenshot(tmp_config: AppConfig) -> None:
    spec = parse_monitor_spec(
        {
            "name": "spa-monitor",
            "targets": [
                {
                    "id": "spa-app",
                    "url": "https://spa.example.com",
                    "use_browser": True,
                    "selector": "#app",
                    "ignore_selectors": [".ad"],
                    "screenshot_on_change": True,
                }
            ],
        }
    )
    fake_page = FakeMonitorPage(["Release v1.0", "Release v1.1"])

    async with Database(tmp_config.database_path) as db:
        first = await run_monitor(spec, tmp_config, db, page=fake_page)
        second = await run_monitor(spec, tmp_config, db, page=fake_page)

    assert first.results[0].status == "ok"
    assert first.results[0].mode == "browser"
    assert second.results[0].status == "changed"
    assert second.results[0].screenshot_path is not None
    assert second.results[0].screenshot_path.is_file()


def test_cli_validate_all_samples(tmp_path: Path, monkeypatch: Any) -> None:
    runner = CliRunner()
    samples_dir = Path(__file__).resolve().parents[1] / "samples"
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "cli.db"))
    monkeypatch.setenv("REPORT_PORTAL_USER", "demo-user")
    monkeypatch.setenv("REPORT_PORTAL_PASS", "demo-pass")

    for sample_name in ("contact_form.yaml", "monthly_report_download.yaml", "site_monitors.yaml"):
        res = runner.invoke(app, ["validate", str(samples_dir / sample_name)])
        assert res.exit_code == 0, f"{sample_name}: {res.output}"
