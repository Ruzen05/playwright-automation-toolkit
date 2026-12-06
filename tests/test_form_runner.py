"""Tests for form automation runner, secret masking, SQLite persistence, and CLI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from browser_toolkit.cli import app
from browser_toolkit.config import AppConfig
from browser_toolkit.db import Database
from browser_toolkit.services.form_runner import run_form_workflow
from browser_toolkit.services.specs import parse_form_spec


class FakePage:
    """In-memory async Playwright `Page` test double."""

    def __init__(self, *, text_by_selector: dict[str, str] | None = None) -> None:
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []
        self.url: str = "about:blank"
        self._text_by_selector = text_by_selector or {}

    async def goto(self, url: str, **kwargs: Any) -> None:
        self.url = url
        self.calls.append(("goto", (url,), kwargs))

    async def fill(self, selector: str, value: str, **kwargs: Any) -> None:
        self.calls.append(("fill", (selector, value), kwargs))

    async def select_option(self, selector: str, value: str, **kwargs: Any) -> None:
        self.calls.append(("select_option", (selector, value), kwargs))

    async def check(self, selector: str, **kwargs: Any) -> None:
        self.calls.append(("check", (selector,), kwargs))

    async def uncheck(self, selector: str, **kwargs: Any) -> None:
        self.calls.append(("uncheck", (selector,), kwargs))

    async def click(self, selector: str, **kwargs: Any) -> None:
        self.calls.append(("click", (selector,), kwargs))

    async def wait_for_selector(self, selector: str, **kwargs: Any) -> None:
        self.calls.append(("wait_for_selector", (selector,), kwargs))

    async def text_content(self, selector: str, **kwargs: Any) -> str | None:
        self.calls.append(("text_content", (selector,), kwargs))
        return self._text_by_selector.get(selector)

    async def screenshot(self, *, path: str, full_page: bool = False) -> None:
        self.calls.append(("screenshot", (path,), {"full_page": full_page}))
        Path(path).write_bytes(b"fake-png-bytes")


async def test_form_runner_executes_all_actions_and_masks_secrets(tmp_config: AppConfig) -> None:
    secret_pw = "SuperSecretPassword99!"
    spec = parse_form_spec(
        {
            "kind": "form",
            "name": "signup-flow",
            "steps": [
                {"action": "goto", "url": "https://example.com/signup"},
                {"action": "fill", "selector": "#email", "value": "user@example.com"},
                {"action": "fill", "selector": "#password", "value": "${SIGNUP_PASS}"},
                {"action": "select", "selector": "#plan", "value": "pro"},
                {"action": "check", "selector": "#terms"},
                {"action": "uncheck", "selector": "#newsletter"},
                {"action": "click", "selector": "#submit"},
                {"action": "wait_for", "selector": "#welcome"},
                {"action": "assert_text", "selector": "#welcome", "text": "Account created"},
                {"action": "screenshot", "path": "done.png", "full_page": True},
            ],
        },
        environ={"SIGNUP_PASS": secret_pw},
    )
    fake_page = FakePage(text_by_selector={"#welcome": "Account created successfully"})

    async with Database(tmp_config.database_path) as db:
        result = await run_form_workflow(spec, tmp_config, db, page=fake_page)
        runs = await db.get_runs(limit=10)

    assert result.status == "ok"
    assert result.steps_executed == 10
    assert result.error is None
    assert (tmp_config.screenshots_dir / "done.png").is_file()

    # Ensure secret was sent to page.fill, but never leaked in logs or SQLite.
    assert ("fill", ("#password", secret_pw), {"timeout": 5000}) in fake_page.calls
    for entry in result.step_logs:
        assert secret_pw not in entry.detail
        assert secret_pw not in entry.target
    assert "***" in result.step_logs[2].detail

    assert len(runs) == 1
    assert runs[0].workflow_type == "form"
    assert runs[0].status == "ok"
    assert secret_pw not in runs[0].detail


async def test_form_runner_assertion_failure_masks_secret_and_blocks_traversal(
    tmp_config: AppConfig,
) -> None:
    secret_val = "SecretAssertionLeak"
    spec = parse_form_spec(
        {
            "kind": "form",
            "name": "failing-form",
            "steps": [
                {"action": "goto", "url": "https://example.com/form"},
                {"action": "fill", "selector": "#token", "value": "${API_TOKEN}"},
                {"action": "assert_text", "selector": "#msg", "text": "Confirmed"},
            ],
        },
        environ={"API_TOKEN": secret_val},
    )
    fake_page = FakePage(text_by_selector={"#msg": f"Rejected token {secret_val}"})

    async with Database(tmp_config.database_path) as db:
        result = await run_form_workflow(spec, tmp_config, db, page=fake_page)
        runs = await db.get_runs(limit=5)

    assert result.status == "failed"
    assert result.error is not None
    assert secret_val not in result.error
    assert "***" in result.error
    assert runs[0].status == "failed"
    assert secret_val not in runs[0].detail

    # Screenshot path escaping SCREENSHOTS_DIR must fail safely.
    bad_shot_spec = parse_form_spec(
        {
            "kind": "form",
            "name": "bad-shot",
            "steps": [{"action": "screenshot", "path": "../../outside.png"}],
        }
    )
    bad_result = await run_form_workflow(bad_shot_spec, tmp_config, page=fake_page)
    assert bad_result.status == "failed"
    assert "outside allowed directory" in (bad_result.error or "")


def test_cli_validate_and_history(tmp_path: Path, monkeypatch: Any) -> None:
    runner = CliRunner()
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "cli.db"))
    monkeypatch.setenv("DOWNLOADS_DIR", str(tmp_path / "dl"))
    monkeypatch.setenv("SCREENSHOTS_DIR", str(tmp_path / "shots"))

    sample = Path(__file__).resolve().parents[1] / "samples" / "contact_form.yaml"
    res = runner.invoke(app, ["validate", str(sample)])
    assert res.exit_code == 0, res.output
    assert "Valid Spec" in res.output

    hist_res = runner.invoke(app, ["history", "--limit", "5"])
    assert hist_res.exit_code == 0, hist_res.output
    assert "Automation Run History" in hist_res.output
