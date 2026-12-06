"""Declarative browser form-filling workflow runner with secret masking."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from browser_toolkit.config import AppConfig
from browser_toolkit.db import Database, RunStatus
from browser_toolkit.services.browser import open_browser_page, resolve_safe_path, sanitize_filename
from browser_toolkit.services.specs import (
    FormStep,
    FormWorkflowSpec,
    mask_secrets,
    validate_target_url,
)

logger = logging.getLogger(__name__)


class WorkflowExecutionError(RuntimeError):
    """Raised when a declarative browser workflow step fails."""


@dataclass(frozen=True, slots=True)
class StepLogEntry:
    """Sanitized execution log entry for a single workflow step."""

    index: int
    action: str
    target: str
    detail: str


@dataclass(frozen=True, slots=True)
class FormRunResult:
    """Outcome summary returned by `run_form_workflow`."""

    workflow_name: str
    status: RunStatus
    duration_ms: int
    steps_executed: int
    step_logs: tuple[StepLogEntry, ...]
    screenshot_paths: tuple[Path, ...] = ()
    error: str | None = None


async def execute_browser_step(
    page: Any,
    step: FormStep,
    *,
    step_index: int,
    workflow_name: str,
    config: AppConfig,
    secrets: frozenset[str],
    screenshot_paths: list[Path],
) -> StepLogEntry:
    """Execute one non-download browser step and return a secret-masked log entry."""
    timeout = step.timeout_ms or config.default_timeout_ms
    action = step.action

    if action == "goto":
        assert step.url is not None
        safe_url = validate_target_url(step.url, allow_private_urls=config.allow_private_urls)
        await page.goto(safe_url, timeout=timeout)
        current_url = getattr(page, "url", None)
        if isinstance(current_url, str) and current_url.startswith(("http://", "https://")):
            validate_target_url(
                current_url, allow_private_urls=config.allow_private_urls, resolve_dns=False
            )
        masked_url = mask_secrets(safe_url, secrets)
        logger.info("Step %d [goto] %s", step_index, masked_url)
        return StepLogEntry(step_index, action, masked_url, f"Navigated to {masked_url}")

    if action == "fill":
        assert step.selector is not None and step.value is not None
        await page.fill(step.selector, step.value, timeout=timeout)
        shown = "***" if step.secret else mask_secrets(step.value, secrets)
        logger.info("Step %d [fill] %s = %s", step_index, step.selector, shown)
        return StepLogEntry(step_index, action, step.selector, f"Filled {step.selector} ({shown})")

    if action == "select":
        assert step.selector is not None and step.value is not None
        await page.select_option(step.selector, step.value, timeout=timeout)
        shown = "***" if step.secret else mask_secrets(step.value, secrets)
        logger.info("Step %d [select] %s = %s", step_index, step.selector, shown)
        return StepLogEntry(
            step_index, action, step.selector, f"Selected {shown} in {step.selector}"
        )

    if action == "check":
        assert step.selector is not None
        await page.check(step.selector, timeout=timeout)
        logger.info("Step %d [check] %s", step_index, step.selector)
        return StepLogEntry(step_index, action, step.selector, f"Checked {step.selector}")

    if action == "uncheck":
        assert step.selector is not None
        await page.uncheck(step.selector, timeout=timeout)
        logger.info("Step %d [uncheck] %s", step_index, step.selector)
        return StepLogEntry(step_index, action, step.selector, f"Unchecked {step.selector}")

    if action == "click":
        assert step.selector is not None
        await page.click(step.selector, timeout=timeout)
        logger.info("Step %d [click] %s", step_index, step.selector)
        return StepLogEntry(step_index, action, step.selector, f"Clicked {step.selector}")

    if action == "wait_for":
        assert step.selector is not None
        await page.wait_for_selector(step.selector, timeout=timeout)
        logger.info("Step %d [wait_for] %s", step_index, step.selector)
        return StepLogEntry(step_index, action, step.selector, f"Waited for {step.selector}")

    if action == "assert_text":
        assert step.selector is not None and step.text is not None
        actual = await page.text_content(step.selector, timeout=timeout)
        actual_text = actual if isinstance(actual, str) else ""
        if step.text not in actual_text:
            expected_masked = mask_secrets(step.text, secrets)
            actual_masked = mask_secrets(actual_text[:200], secrets)
            raise WorkflowExecutionError(
                f"Assertion failed at step {step_index} ({step.selector}): "
                f"expected {expected_masked!r}, got {actual_masked!r}"
            )
        masked_text = mask_secrets(step.text, secrets)
        logger.info("Step %d [assert_text] %s contains %r", step_index, step.selector, masked_text)
        return StepLogEntry(
            step_index, action, step.selector, f"Verified text {masked_text!r} in {step.selector}"
        )

    if action == "screenshot":
        default_file = f"{sanitize_filename(workflow_name)}_step_{step_index}.png"
        dest = resolve_safe_path(
            config.screenshots_dir,
            step.path or default_file,
            default_name=default_file,
        )
        await page.screenshot(path=str(dest), full_page=step.full_page)
        screenshot_paths.append(dest)
        logger.info("Step %d [screenshot] saved %s", step_index, dest)
        return StepLogEntry(step_index, action, str(dest), f"Saved screenshot to {dest.name}")

    raise WorkflowExecutionError(f"Unsupported form action {action!r} at step {step_index}.")


async def run_form_workflow(
    spec: FormWorkflowSpec,
    config: AppConfig,
    db: Database | None = None,
    *,
    headless: bool | None = None,
    page: Any = None,
) -> FormRunResult:
    """Execute a validated `FormWorkflowSpec` and optionally record the run in SQLite."""
    config.ensure_directories()
    started = time.perf_counter()
    step_logs: list[StepLogEntry] = []
    screenshot_paths: list[Path] = []
    status: RunStatus = "ok"
    error_message: str | None = None

    try:
        if page is not None:
            for idx, step in enumerate(spec.steps, start=1):
                entry = await execute_browser_step(
                    page,
                    step,
                    step_index=idx,
                    workflow_name=spec.name,
                    config=config,
                    secrets=spec.secrets,
                    screenshot_paths=screenshot_paths,
                )
                step_logs.append(entry)
        else:
            async with open_browser_page(config, headless_override=headless) as live_page:
                for idx, step in enumerate(spec.steps, start=1):
                    entry = await execute_browser_step(
                        live_page,
                        step,
                        step_index=idx,
                        workflow_name=spec.name,
                        config=config,
                        secrets=spec.secrets,
                        screenshot_paths=screenshot_paths,
                    )
                    step_logs.append(entry)
    except Exception as exc:
        status = "failed"
        error_message = mask_secrets(str(exc), spec.secrets)
        logger.error("Form workflow '%s' failed: %s", spec.name, error_message)

    duration_ms = int((time.perf_counter() - started) * 1000)
    artifact = str(screenshot_paths[-1]) if screenshot_paths else None
    detail = (
        f"Executed {len(step_logs)}/{len(spec.steps)} steps"
        if error_message is None
        else f"Failed after {len(step_logs)}/{len(spec.steps)} steps: {error_message}"
    )

    if db is not None:
        await db.record_run(
            workflow_type="form",
            workflow_name=spec.name,
            status=status,
            duration_ms=duration_ms,
            detail=mask_secrets(detail, spec.secrets),
            artifact_path=artifact,
        )

    return FormRunResult(
        workflow_name=spec.name,
        status=status,
        duration_ms=duration_ms,
        steps_executed=len(step_logs),
        step_logs=tuple(step_logs),
        screenshot_paths=tuple(screenshot_paths),
        error=error_message,
    )
