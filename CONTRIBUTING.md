# Contributing to Playwright Automation Toolkit

Thank you for contributing! Please follow these guidelines to keep the repository clean, secure, and well-tested.

## Development Setup

```bash
uv sync --python 3.12
uv run playwright install chromium
```

## Code Quality Checks

Run formatting, linting, and tests before opening a pull request:

```bash
uv run ruff format .
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```

## Security & Design Rules

- Never log, persist, or echo resolved `${ENV_VAR}` secret values.
- Keep `validate_target_url` SSRF protections intact and respect `ALLOW_PRIVATE_URLS`.
- Keep all file writes sandboxed inside configured `DOWNLOADS_DIR` or `SCREENSHOTS_DIR`.
- Unit and integration tests must run fast offline using mocked Playwright objects and `httpx.MockTransport` without requiring browser binary downloads in CI.
