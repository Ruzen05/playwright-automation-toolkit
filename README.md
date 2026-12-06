# Playwright Automation Toolkit (`browser_toolkit`)

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Playwright](https://img.shields.io/badge/playwright-1.49%2B-2EAD33.svg)](https://playwright.dev/python/)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

A production-grade Python CLI and automation engine for **declarative browser form workflows**, **verified report downloads**, and **HTTP / JS-rendered website monitoring** backed by async SQLite (`WAL`), SSRF guardrails, secret masking, and Discord/Telegram alerts.

---

## Architecture

```mermaid
flowchart LR
    CLI["Typer + Rich CLI<br/>(fill / download / monitor / history / validate)"]
    Specs["Spec Validator &amp; Guard<br/>(${ENV_VAR} interpolation + SSRF check)"]
    Config["AppConfig (.env)"]

    CLI --> Specs
    CLI --> Config

    Specs --> FormRunner["Form Runner<br/>(goto, fill, select, check,<br/>click, wait_for, assert_text, screenshot)"]
    Specs --> Downloader["Report Downloader<br/>(extension allowlist, path sandbox,<br/>zero-byte guard, SHA-256 manifest)"]
    Specs --> Monitor["Website Monitor<br/>(httpx + Playwright DOM,<br/>SHA-256 diff, SLA checks)"]

    FormRunner --> Browser["Playwright Browser Session"]
    Downloader --> Browser
    Monitor -->|"use_browser=true"| Browser
    Monitor -->|"fast HTTP"| HTTPX["httpx AsyncClient"]

    FormRunner --> DB[("Async SQLite (WAL)<br/>automation_runs")]
    Downloader --> DB
    Monitor --> DB
    Monitor --> Snapshots[("SQLite<br/>monitor_snapshots")]
    Monitor -->|"--notify"| Alerts["Discord / Telegram<br/>Webhooks"]
```

---

## Key Features

- **Declarative YAML/JSON Specs**: Define multi-step browser workflows and monitoring suites with strict schema validation.
- **Secret-Safe `${ENV_VAR}` Interpolation**: Resolves credentials from environment variables at load time, raises clear errors when required variables are missing, and masks resolved secret values (`***`) across step logs, error messages, alerts, and SQLite records.
- **SSRF Protection (`validate_target_url`)**: Rejects non-HTTP(S) schemes, `localhost`, `.local`/`.internal` domains, private/loopback/link-local/CGNAT IPs, and cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`) unless `ALLOW_PRIVATE_URLS=true` is explicitly configured.
- **Form Automation Runner**: Supports `goto`, `fill`, `select`, `check`, `uncheck`, `click`, `wait_for`, `assert_text`, and sandboxed `screenshot` steps.
- **Verified Report Downloader**: Enforces an extension allowlist, sanitizes filenames inside `DOWNLOADS_DIR`, rejects zero-byte exports, computes SHA-256 checksums, and appends records to `manifest.json`.
- **Hybrid Website Monitor**: Runs fast `httpx` checks or full Playwright JS-rendered DOM extraction with CSS `selector` scoping, `ignore_selectors` filtering, `expected_text` assertions, `sla_ms` latency thresholds, normalized SHA-256 unified diffs, optional change screenshots, and Discord/Telegram notifications.
- **Async SQLite Audit Trail**: Uses `WAL` mode, `foreign_keys=ON`, serialized write locking, and versioned SQL migrations (`001_initial.sql`).

---

## Quickstart

### 1. Install Dependencies & Playwright Browser

```bash
uv sync --python 3.12
uv run playwright install chromium
```

### 2. Configure Environment

```bash
cp .env.example .env
```

Environment variables supported by `AppConfig`:

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_PATH` | `data/browser_toolkit.db` | SQLite database file path |
| `DOWNLOADS_DIR` | `data/downloads` | Sandboxed directory for downloaded reports and `manifest.json` |
| `SCREENSHOTS_DIR` | `data/screenshots` | Sandboxed directory for workflow & monitor screenshots |
| `HEADLESS` | `true` | Run browsers headless (`true`) or headed (`false`) |
| `DEFAULT_TIMEOUT_MS` | `15000` | Default Playwright/HTTP timeout in milliseconds |
| `BROWSER_ENGINE` | `chromium` | Playwright engine (`chromium`, `firefox`, or `webkit`) |
| `ALLOW_PRIVATE_URLS` | `false` | Allow localhost/private IP targets when testing locally |
| `DISCORD_WEBHOOK_URL` | *(empty)* | Optional Discord webhook URL for `--notify` |
| `TELEGRAM_BOT_TOKEN` | *(empty)* | Optional Telegram Bot API token for `--notify` |
| `TELEGRAM_CHAT_ID` | *(empty)* | Optional Telegram chat ID for `--notify` |

---

## CLI Usage

```bash
# Validate any YAML/JSON spec (schema, ${ENV_VAR} placeholders, SSRF URL rules)
uv run browser-toolkit validate samples/contact_form.yaml

# Run a declarative form workflow (--headed overrides HEADLESS=true)
uv run browser-toolkit fill samples/contact_form.yaml --headless

# Run a report export workflow and write SHA-256 manifest
uv run browser-toolkit download samples/monthly_report_download.yaml

# Run website monitors (fast HTTP by default, or force Playwright DOM + alerts)
uv run browser-toolkit monitor samples/site_monitors.yaml
uv run browser-toolkit monitor samples/site_monitors.yaml --use-browser --notify

# Inspect SQLite run history
uv run browser-toolkit history --limit 20
uv run browser-toolkit history --type monitor --limit 10

# Or invoke as a Python module
uv run python -m browser_toolkit --help
```

---

## YAML Schema Reference

### Form Workflow (`kind: form`)

```yaml
kind: form
name: contact-form-submission
description: Fill and submit a customer inquiry form.
steps:
  - action: goto
    url: https://httpbin.org/forms/post
  - action: fill
    selector: input[name="custname"]
    value: Ada Lovelace
    secret: false # automatically true whenever ${ENV_VAR} is used
  - action: select
    selector: select[name="country"]
    value: US
  - action: check
    selector: input[name="size"][value="medium"]
  - action: uncheck
    selector: input[name="opt_out"]
  - action: click
    selector: button[type="submit"]
  - action: wait_for
    selector: pre
    timeout_ms: 10000
  - action: assert_text
    selector: pre
    text: Ada Lovelace
  - action: screenshot
    path: contact_form_filled.png
    full_page: true
```

### Report Download Workflow (`kind: download`)

```yaml
kind: download
name: monthly-finance-report
allowed_extensions: [".csv", ".xlsx", ".pdf"]
filename_prefix: monthly_report
overwrite: false
steps:
  - action: goto
    url: https://portal.example.com/login
  - action: fill
    selector: "#username"
    value: "${REPORT_PORTAL_USER}"
  - action: fill
    selector: "#password"
    value: "${REPORT_PORTAL_PASS}"
    secret: true
  - action: click
    selector: button[type="submit"]
  - action: expect_download
    selector: "#export-csv-btn"
```

### Website Monitor Config (`kind: monitor`)

```yaml
kind: monitor
name: production-endpoints
notify: false
targets:
  - id: example-home
    name: Example Homepage
    url: https://example.com
    method: GET # GET or HEAD
    headers:
      Accept: text/html
    selector: main, body
    expected_text: Example Domain
    ignore_selectors:
      - ".timestamp"
      - "#live-clock"
    sla_ms: 3000
    timeout_ms: 10000
    use_browser: false
    screenshot_on_change: false
```

---

## Docker Usage

The `Dockerfile` builds on Microsoft's official `mcr.microsoft.com/playwright/python:v1.50.0-noble` image with Chromium and system libraries pre-installed:

```bash
docker compose build
docker compose run --rm browser-toolkit validate samples/contact_form.yaml
docker compose run --rm browser-toolkit monitor samples/site_monitors.yaml
```

---

## Development & Testing

All unit and integration tests run offline without downloading browser binaries by testing spec validation, secret masking, SSRF protections, mocked Playwright `Page`/`Download` objects, `httpx.MockTransport` HTTP diffing, and SQLite snapshots:

```bash
uv run ruff format --check .
uv run ruff check .
uv run pytest -v
```

---

## License

MIT License — Copyright (c) 2026 [Ruzen05](LICENSE).
