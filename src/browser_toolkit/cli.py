"""Typer + Rich command-line interface for `browser_toolkit`."""

from __future__ import annotations

import asyncio
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from browser_toolkit.config import AppConfig, ConfigError
from browser_toolkit.db import Database, WorkflowType
from browser_toolkit.services.form_runner import run_form_workflow
from browser_toolkit.services.monitor import run_monitor
from browser_toolkit.services.report_downloader import run_download_workflow
from browser_toolkit.services.specs import (
    DownloadWorkflowSpec,
    FormWorkflowSpec,
    MonitorConfigSpec,
    SpecValidationError,
    load_workflow_spec,
)

app = typer.Typer(
    name="browser-toolkit",
    help="Playwright browser automation, report downloading, and website monitoring CLI.",
    no_args_is_help=True,
    rich_markup_mode="rich",
)
console = Console()
err_console = Console(stderr=True)


def _load_config() -> AppConfig:
    try:
        return AppConfig.from_env()
    except ConfigError as exc:
        err_console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


def _status_badge(status: str) -> str:
    if status == "ok":
        return "[green]OK[/green]"
    if status == "changed":
        return "[yellow]CHANGED[/yellow]"
    return "[red]FAILED[/red]"


@app.command()
def validate(
    workflow: Path = typer.Argument(..., help="Path to YAML or JSON workflow/monitor spec."),
) -> None:
    """Validate a workflow or monitor spec (schema, `${ENV_VAR}` placeholders, SSRF URLs)."""
    config = _load_config()
    try:
        spec = load_workflow_spec(workflow, allow_private_urls=config.allow_private_urls)
    except SpecValidationError as exc:
        err_console.print(f"[red]Validation failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if isinstance(spec, FormWorkflowSpec):
        summary = f"Kind: form\nName: {spec.name}\nSteps: {len(spec.steps)}"
    elif isinstance(spec, DownloadWorkflowSpec):
        exts = ", ".join(spec.allowed_extensions)
        summary = (
            f"Kind: download\nName: {spec.name}\n"
            f"Steps: {len(spec.steps)}\nAllowed extensions: {exts}"
        )
    else:
        summary = f"Kind: monitor\nSuite: {spec.name}\nTargets: {len(spec.targets)}"

    console.print(Panel(summary, title=f"Valid Spec: {workflow.name}", border_style="green"))


@app.command()
def fill(
    workflow: Path = typer.Argument(..., help="Path to a form workflow YAML/JSON file."),
    headless: bool | None = typer.Option(
        None,
        "--headless/--headed",
        help="Override HEADLESS setting from environment.",
    ),
) -> None:
    """Execute a declarative form-filling workflow."""
    config = _load_config()
    try:
        spec = load_workflow_spec(
            workflow,
            expected_kind="form",
            allow_private_urls=config.allow_private_urls,
        )
    except SpecValidationError as exc:
        err_console.print(f"[red]Invalid form workflow:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    assert isinstance(spec, FormWorkflowSpec)

    async def _run() -> int:
        async with Database(config.database_path) as db:
            result = await run_form_workflow(spec, config, db, headless=headless)
        table = Table(title=f"Form Workflow: {result.workflow_name}")
        table.add_column("Step", justify="right", style="cyan")
        table.add_column("Action", style="magenta")
        table.add_column("Detail")
        for entry in result.step_logs:
            table.add_row(str(entry.index), entry.action, entry.detail)
        console.print(table)
        console.print(
            f"Status: {_status_badge(result.status)} | "
            f"Steps: {result.steps_executed}/{len(spec.steps)} | "
            f"Duration: {result.duration_ms}ms"
        )
        if result.error:
            err_console.print(f"[red]Error:[/red] {result.error}")
            return 1
        return 0

    exit_code = asyncio.run(_run())
    if exit_code != 0:
        raise typer.Exit(code=exit_code)


@app.command()
def download(
    workflow: Path = typer.Argument(..., help="Path to a download workflow YAML/JSON file."),
    headless: bool | None = typer.Option(
        None,
        "--headless/--headed",
        help="Override HEADLESS setting from environment.",
    ),
) -> None:
    """Execute a report download workflow and record SHA-256 manifest."""
    config = _load_config()
    try:
        spec = load_workflow_spec(
            workflow,
            expected_kind="download",
            allow_private_urls=config.allow_private_urls,
        )
    except SpecValidationError as exc:
        err_console.print(f"[red]Invalid download workflow:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    assert isinstance(spec, DownloadWorkflowSpec)

    async def _run() -> int:
        async with Database(config.database_path) as db:
            result = await run_download_workflow(spec, config, db, headless=headless)
        table = Table(title=f"Download Workflow: {result.workflow_name}")
        table.add_column("Filename", style="cyan")
        table.add_column("Bytes", justify="right")
        table.add_column("SHA-256", style="green")
        for artifact in result.artifacts:
            table.add_row(artifact.filename, str(artifact.size_bytes), artifact.sha256[:16] + "...")
        if result.artifacts:
            console.print(table)
        console.print(
            f"Status: {_status_badge(result.status)} | "
            f"Artifacts: {len(result.artifacts)} | "
            f"Duration: {result.duration_ms}ms"
        )
        if result.manifest_path:
            console.print(f"Manifest: [dim]{result.manifest_path}[/dim]")
        if result.error:
            err_console.print(f"[red]Error:[/red] {result.error}")
            return 1
        return 0

    exit_code = asyncio.run(_run())
    if exit_code != 0:
        raise typer.Exit(code=exit_code)


@app.command()
def monitor(
    config_file: Path = typer.Argument(..., help="Path to a monitor YAML/JSON config file."),
    use_browser: bool = typer.Option(
        False,
        "--use-browser",
        help="Force Playwright JS-rendered checks for all targets.",
    ),
    notify: bool = typer.Option(
        False,
        "--notify",
        help="Send Discord/Telegram alerts on content changes or failures.",
    ),
) -> None:
    """Run HTTP or browser-rendered website monitoring checks and diff snapshots."""
    config = _load_config()
    try:
        spec = load_workflow_spec(
            config_file,
            expected_kind="monitor",
            allow_private_urls=config.allow_private_urls,
        )
    except SpecValidationError as exc:
        err_console.print(f"[red]Invalid monitor config:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    assert isinstance(spec, MonitorConfigSpec)

    async def _run() -> int:
        async with Database(config.database_path) as db:
            suite = await run_monitor(
                spec,
                config,
                db,
                use_browser=use_browser,
                notify=True if notify else None,
            )

        table = Table(title=f"Website Monitor: {suite.suite_name}")
        table.add_column("Target", style="cyan")
        table.add_column("Mode", style="magenta")
        table.add_column("Status")
        table.add_column("Code", justify="right")
        table.add_column("Latency", justify="right")
        table.add_column("Detail")

        for item in suite.results:
            table.add_row(
                item.target_id,
                item.mode,
                _status_badge(item.status),
                str(item.status_code or "-"),
                f"{item.duration_ms}ms",
                item.detail,
            )
            if item.diff_excerpt:
                console.print(
                    Panel(item.diff_excerpt, title=f"Diff: {item.target_id}", border_style="yellow")
                )

        console.print(table)
        if suite.alerts_sent:
            console.print(f"Alerts dispatched: [green]{suite.alerts_sent}[/green]")
        for alert_err in suite.alert_errors:
            err_console.print(f"[yellow]Alert warning:[/yellow] {alert_err}")
        return 1 if suite.has_failures else 0

    exit_code = asyncio.run(_run())
    if exit_code != 0:
        raise typer.Exit(code=exit_code)


@app.command()
def history(
    limit: int = typer.Option(20, "--limit", min=1, max=500, help="Maximum rows to display."),
    workflow_type: str | None = typer.Option(
        None,
        "--type",
        help="Filter by workflow type: form, download, or monitor.",
    ),
) -> None:
    """Display recent automation runs stored in SQLite."""
    config = _load_config()
    parsed_type: WorkflowType | None = None
    if workflow_type is not None:
        normalized = workflow_type.strip().lower()
        if normalized not in {"form", "download", "monitor"}:
            err_console.print(
                "[red]Invalid --type; expected 'form', 'download', or 'monitor'.[/red]"
            )
            raise typer.Exit(code=1)
        parsed_type = normalized  # type: ignore[assignment]

    async def _load() -> list[object]:
        async with Database(config.database_path) as db:
            return list(await db.get_runs(limit=limit, workflow_type=parsed_type))

    runs = asyncio.run(_load())
    table = Table(title=f"Automation Run History (latest {limit})")
    table.add_column("ID", justify="right", style="dim")
    table.add_column("Type", style="cyan")
    table.add_column("Workflow", style="magenta")
    table.add_column("Status")
    table.add_column("Duration", justify="right")
    table.add_column("Detail")
    table.add_column("Ran At", style="dim")

    for run in runs:
        table.add_row(
            str(run.id),  # type: ignore[attr-defined]
            run.workflow_type,  # type: ignore[attr-defined]
            run.workflow_name,  # type: ignore[attr-defined]
            _status_badge(run.status),  # type: ignore[attr-defined]
            f"{run.duration_ms}ms",  # type: ignore[attr-defined]
            run.detail,  # type: ignore[attr-defined]
            run.ran_at,  # type: ignore[attr-defined]
        )

    console.print(table)
