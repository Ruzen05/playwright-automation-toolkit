# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-06

### Added
- Initial release of `playwright-automation-toolkit` (`browser_toolkit`).
- Typed `AppConfig` loaded from `.env` and environment variables.
- Async SQLite persistence (`WAL` mode, serialized write lock, `schema_migrations`, `automation_runs`, `monitor_snapshots`).
- Declarative YAML/JSON spec parser with `${ENV_VAR}` secret interpolation, secret masking, and SSRF URL validation.
- Form automation runner (`fill`, `select`, `check`, `uncheck`, `click`, `wait_for`, `assert_text`, `screenshot`).
- Report downloader runner with extension allowlists, safe destination paths, zero-byte rejection, SHA-256 checksums, and JSON download manifest.
- Website monitor supporting fast HTTP checks and Playwright JS-rendered DOM extraction, normalized SHA-256 diffing, unified text diffs, SLA threshold checks, and Discord/Telegram alerts.
- Typer + Rich CLI (`fill`, `download`, `monitor`, `history`, `validate`).
- Docker / Compose setup, sample YAML workflows, GitHub Actions CI, and unit/integration test suite.
