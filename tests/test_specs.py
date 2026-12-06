"""Tests for YAML/JSON workflow specs, `${ENV_VAR}` interpolation, SSRF, and AppConfig."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from browser_toolkit.config import AppConfig, ConfigError
from browser_toolkit.services.specs import (
    DownloadWorkflowSpec,
    FormWorkflowSpec,
    MissingEnvVarError,
    MonitorConfigSpec,
    SpecValidationError,
    UnsafeUrlError,
    load_workflow_spec,
    mask_secrets,
    parse_download_spec,
    parse_form_spec,
    parse_monitor_spec,
    validate_target_url,
)


def test_app_config_from_env_and_dotenv(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                f"DATABASE_PATH={tmp_path / 'db.sqlite'}",
                "HEADLESS=false",
                "DEFAULT_TIMEOUT_MS=9000",
                "BROWSER_ENGINE=firefox",
                "ALLOW_PRIVATE_URLS=true",
                "DISCORD_WEBHOOK_URL=https://discord.example/hook",
            ]
        ),
        encoding="utf-8",
    )
    cfg = AppConfig.from_env(
        env_file=env_file,
        environ={"DEFAULT_TIMEOUT_MS": "12000"},
    )
    assert cfg.database_path == tmp_path / "db.sqlite"
    assert cfg.headless is False
    assert cfg.default_timeout_ms == 12000
    assert cfg.browser_engine == "firefox"
    assert cfg.allow_private_urls is True
    assert cfg.discord_webhook_url == "https://discord.example/hook"


def test_app_config_rejects_invalid_engine() -> None:
    with pytest.raises(ConfigError, match="BROWSER_ENGINE"):
        AppConfig.from_env(env_file=None, environ={"BROWSER_ENGINE": "safari"})


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "ftp://example.com/file.csv",
        "http://localhost:8000/login",
        "https://sub.localhost/admin",
        "http://printer.local/status",
        "http://127.0.0.1:8080/health",
        "http://[::1]:8000/",
        "http://10.0.0.42/internal",
        "http://172.16.5.4/metrics",
        "http://192.168.1.10/export",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.64.1.2/cgnat",
        "http://[::ffff:127.0.0.1]/mapped",
    ],
)
def test_ssrf_blocks_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(UnsafeUrlError):
        validate_target_url(bad_url, allow_private_urls=False, resolve_dns=False)


def test_ssrf_allows_public_and_override_private_urls() -> None:
    assert validate_target_url("https://example.com/contact", resolve_dns=False).startswith(
        "https://"
    )
    assert (
        validate_target_url(
            "http://127.0.0.1:8080/test",
            allow_private_urls=True,
            resolve_dns=False,
        )
        == "http://127.0.0.1:8080/test"
    )


def test_env_secret_interpolation_and_missing_error() -> None:
    raw = {
        "kind": "form",
        "name": "login-form",
        "steps": [
            {"action": "goto", "url": "https://example.com/login"},
            {"action": "fill", "selector": "#user", "value": "${PORTAL_USER}"},
            {"action": "fill", "selector": "#pass", "value": "${PORTAL_PASS}"},
        ],
    }
    with pytest.raises(MissingEnvVarError, match="PORTAL_PASS"):
        parse_form_spec(raw, environ={"PORTAL_USER": "alice"})

    spec = parse_form_spec(raw, environ={"PORTAL_USER": "alice", "PORTAL_PASS": "s3cr3t!"})
    assert isinstance(spec, FormWorkflowSpec)
    assert spec.steps[1].value == "alice"
    assert spec.steps[1].secret is True
    assert spec.steps[2].value == "s3cr3t!"
    assert "s3cr3t!" in spec.secrets

    masked = mask_secrets("Error filling s3cr3t! for user alice", spec.secrets)
    assert "s3cr3t!" not in masked
    assert "alice" not in masked
    assert "***" in masked


def test_json_and_autodetect_download_and_monitor_specs(tmp_path: Path) -> None:
    dl_file = tmp_path / "dl.json"
    dl_file.write_text(
        json.dumps(
            {
                "name": "export-csv",
                "allowed_extensions": ["csv", ".pdf"],
                "steps": [
                    {"action": "goto", "url": "https://example.com/reports"},
                    {"action": "expect_download", "selector": "#export"},
                ],
            }
        ),
        encoding="utf-8",
    )
    dl_spec = load_workflow_spec(dl_file)
    assert isinstance(dl_spec, DownloadWorkflowSpec)
    assert dl_spec.allowed_extensions == (".csv", ".pdf")

    mon_spec = parse_monitor_spec(
        {
            "name": "suite",
            "targets": [
                {
                    "id": "home",
                    "url": "https://example.com",
                    "ignore_selectors": [".clock"],
                    "sla_ms": 1500,
                }
            ],
        }
    )
    assert isinstance(mon_spec, MonitorConfigSpec)
    assert mon_spec.targets[0].ignore_selectors == (".clock",)


def test_download_spec_requires_expect_download() -> None:
    with pytest.raises(SpecValidationError, match="expect_download"):
        parse_download_spec(
            {
                "name": "bad-dl",
                "steps": [{"action": "goto", "url": "https://example.com"}],
            }
        )
