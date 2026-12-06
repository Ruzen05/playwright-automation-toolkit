"""Report download automation runner with extension allowlist, SHA-256, and manifest."""

from __future__ import annotations

import hashlib
import json
import logging
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from browser_toolkit.config import AppConfig
from browser_toolkit.db import Database, RunStatus
from browser_toolkit.services.browser import open_browser_page, resolve_safe_path, sanitize_filename
from browser_toolkit.services.form_runner import (
    StepLogEntry,
    WorkflowExecutionError,
    execute_browser_step,
)
from browser_toolkit.services.specs import DownloadWorkflowSpec, mask_secrets

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class DownloadArtifact:
    """Verified downloaded report metadata stored in the download manifest."""

    workflow_name: str
    filename: str
    path: str
    size_bytes: int
    sha256: str
    downloaded_at: str


@dataclass(frozen=True, slots=True)
class DownloadRunResult:
    """Outcome summary returned by `run_download_workflow`."""

    workflow_name: str
    status: RunStatus
    duration_ms: int
    steps_executed: int
    step_logs: tuple[StepLogEntry, ...]
    artifacts: tuple[DownloadArtifact, ...] = ()
    manifest_path: Path | None = None
    error: str | None = None


def _compute_sha256(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _select_destination(
    downloads_dir: Path,
    *,
    suggested_filename: str,
    prefix: str,
    overwrite: bool,
) -> Path:
    clean_name = sanitize_filename(suggested_filename, fallback="report.bin")
    if prefix:
        clean_prefix = sanitize_filename(prefix, fallback="")
        if clean_prefix:
            clean_name = f"{clean_prefix}_{clean_name}"

    dest = resolve_safe_path(downloads_dir, clean_name, default_name="report.bin")
    if overwrite or not dest.exists():
        return dest

    stem = dest.stem
    suffix = dest.suffix
    counter = 1
    while True:
        candidate = resolve_safe_path(
            downloads_dir, f"{stem}_{counter}{suffix}", default_name=clean_name
        )
        if not candidate.exists():
            return candidate
        counter += 1


def _append_manifest(downloads_dir: Path, artifacts: list[DownloadArtifact]) -> Path:
    manifest_path = resolve_safe_path(downloads_dir, "manifest.json", default_name="manifest.json")
    existing: list[dict[str, Any]] = []
    if manifest_path.is_file():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                existing = loaded
        except json.JSONDecodeError:
            existing = []

    existing.extend(asdict(item) for item in artifacts)
    manifest_path.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    return manifest_path


async def _execute_download_step(
    page: Any,
    *,
    selector: str,
    timeout: int,
    step_index: int,
    spec: DownloadWorkflowSpec,
    config: AppConfig,
) -> tuple[StepLogEntry, DownloadArtifact]:
    async with page.expect_download(timeout=timeout) as download_info:
        await page.click(selector, timeout=timeout)
    download = await download_info.value

    suggested = getattr(download, "suggested_filename", "") or "report.bin"
    safe_name = sanitize_filename(suggested, fallback="report.bin")
    ext = Path(safe_name).suffix.lower()
    if ext not in spec.allowed_extensions:
        allowed_str = ", ".join(spec.allowed_extensions)
        raise WorkflowExecutionError(
            f"Blocked download '{safe_name}' with disallowed extension {ext!r}; "
            f"allowed: {allowed_str}"
        )

    dest_path = _select_destination(
        config.downloads_dir,
        suggested_filename=safe_name,
        prefix=spec.filename_prefix,
        overwrite=spec.overwrite,
    )
    await download.save_as(str(dest_path))

    if not dest_path.is_file():
        raise WorkflowExecutionError(f"Download failed to write destination file: {dest_path}")

    size_bytes = dest_path.stat().st_size
    if size_bytes == 0:
        dest_path.unlink(missing_ok=True)
        raise WorkflowExecutionError(f"Zero-byte download rejected and removed: {dest_path.name}")

    checksum = _compute_sha256(dest_path)
    artifact = DownloadArtifact(
        workflow_name=spec.name,
        filename=dest_path.name,
        path=str(dest_path),
        size_bytes=size_bytes,
        sha256=checksum,
        downloaded_at=datetime.now(UTC).isoformat(),
    )
    logger.info(
        "Step %d [expect_download] saved %s (%d bytes, sha256=%s)",
        step_index,
        dest_path.name,
        size_bytes,
        checksum[:12],
    )
    entry = StepLogEntry(
        step_index,
        "expect_download",
        selector,
        f"Downloaded {dest_path.name} ({size_bytes} bytes, sha256={checksum[:12]}...)",
    )
    return entry, artifact


async def run_download_workflow(
    spec: DownloadWorkflowSpec,
    config: AppConfig,
    db: Database | None = None,
    *,
    headless: bool | None = None,
    page: Any = None,
) -> DownloadRunResult:
    """Execute a `DownloadWorkflowSpec`, verify downloads, and update manifest + DB."""
    config.ensure_directories()
    started = time.perf_counter()
    step_logs: list[StepLogEntry] = []
    screenshot_paths: list[Path] = []
    artifacts: list[DownloadArtifact] = []
    manifest_path: Path | None = None
    status: RunStatus = "ok"
    error_message: str | None = None

    async def _run_on_page(target_page: Any) -> None:
        for idx, step in enumerate(spec.steps, start=1):
            if step.action == "expect_download":
                assert step.selector is not None
                entry, artifact = await _execute_download_step(
                    target_page,
                    selector=step.selector,
                    timeout=step.timeout_ms or config.default_timeout_ms,
                    step_index=idx,
                    spec=spec,
                    config=config,
                )
                step_logs.append(entry)
                artifacts.append(artifact)
            else:
                entry = await execute_browser_step(
                    target_page,
                    step,
                    step_index=idx,
                    workflow_name=spec.name,
                    config=config,
                    secrets=spec.secrets,
                    screenshot_paths=screenshot_paths,
                )
                step_logs.append(entry)

    try:
        if page is not None:
            await _run_on_page(page)
        else:
            async with open_browser_page(config, headless_override=headless) as live_page:
                await _run_on_page(live_page)

        if artifacts:
            manifest_path = _append_manifest(config.downloads_dir, artifacts)
    except Exception as exc:
        status = "failed"
        error_message = mask_secrets(str(exc), spec.secrets)
        logger.error("Download workflow '%s' failed: %s", spec.name, error_message)

    duration_ms = int((time.perf_counter() - started) * 1000)
    primary_artifact = artifacts[-1].path if artifacts else None
    if error_message is None:
        detail = f"Downloaded {len(artifacts)} artifact(s) across {len(step_logs)} steps"
    else:
        detail = f"Failed after {len(step_logs)}/{len(spec.steps)} steps: {error_message}"

    if db is not None:
        await db.record_run(
            workflow_type="download",
            workflow_name=spec.name,
            status=status,
            duration_ms=duration_ms,
            detail=mask_secrets(detail, spec.secrets),
            artifact_path=primary_artifact,
        )

    return DownloadRunResult(
        workflow_name=spec.name,
        status=status,
        duration_ms=duration_ms,
        steps_executed=len(step_logs),
        step_logs=tuple(step_logs),
        artifacts=tuple(artifacts),
        manifest_path=manifest_path,
        error=error_message,
    )
