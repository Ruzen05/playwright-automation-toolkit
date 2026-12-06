"""Website monitor supporting fast HTTP checks, Playwright DOM extraction, and diff alerts."""

from __future__ import annotations

import difflib
import hashlib
import logging
import re
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx

from browser_toolkit.config import AppConfig
from browser_toolkit.db import Database, MonitorSnapshotRecord, RunStatus
from browser_toolkit.services.browser import open_browser_page, resolve_safe_path, sanitize_filename
from browser_toolkit.services.notifier import (
    AlertDeliveryResult,
    format_monitor_alert,
    send_alert_message,
)
from browser_toolkit.services.specs import (
    MonitorConfigSpec,
    MonitorTargetSpec,
    mask_secrets,
    validate_target_url,
)

logger = logging.getLogger(__name__)

_WHITESPACE_RUN = re.compile(r"[ \t\r\f\v]+")
_EXCERPT_MAX_CHARS = 8000


@dataclass(frozen=True, slots=True)
class _SelectorPart:
    tag: str | None
    elem_id: str | None
    classes: frozenset[str]


def _parse_simple_selector(selector: str) -> list[_SelectorPart]:
    """Parse simple comma-separated CSS selectors (`tag`, `.class`, `#id`, `tag.class#id`)."""
    parts: list[_SelectorPart] = []
    for raw_item in selector.split(","):
        token = raw_item.strip()
        if not token:
            continue
        # Only use the rightmost simple selector if combinators are present in HTML fallback.
        token = token.split()[-1].strip()
        tag: str | None = None
        elem_id: str | None = None
        classes: set[str] = set()

        match = re.match(r"^([A-Za-z0-9_-]+)?(.*)$", token)
        if match:
            tag = match.group(1).lower() if match.group(1) else None
            rest = match.group(2)
            for mod in re.finditer(r"([#.])([A-Za-z0-9_-]+)", rest):
                if mod.group(1) == "#":
                    elem_id = mod.group(2)
                else:
                    classes.add(mod.group(2))
        parts.append(_SelectorPart(tag=tag, elem_id=elem_id, classes=frozenset(classes)))
    return parts


def _matches_any_selector(
    tag: str, attrs_dict: dict[str, str | None], selectors: list[_SelectorPart]
) -> bool:
    elem_id = (attrs_dict.get("id") or "").strip()
    class_attr = attrs_dict.get("class") or ""
    elem_classes = set(class_attr.split())

    for sel in selectors:
        if sel.tag is not None and sel.tag != tag:
            continue
        if sel.elem_id is not None and sel.elem_id != elem_id:
            continue
        if sel.classes and not sel.classes.issubset(elem_classes):
            continue
        return True
    return False


class _HtmlTextExtractor(HTMLParser):
    """Lightweight stdlib HTML-to-text extractor with selector scoping and ignores."""

    _SKIP_TAGS = frozenset({"script", "style", "noscript", "template", "svg"})
    _BLOCK_TAGS = frozenset(
        {
            "p",
            "div",
            "section",
            "article",
            "header",
            "footer",
            "main",
            "li",
            "tr",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "br",
        }
    )

    def __init__(
        self,
        *,
        include_selector: str | None = None,
        ignore_selectors: tuple[str, ...] = (),
    ) -> None:
        super().__init__(convert_charrefs=True)
        self._include = _parse_simple_selector(include_selector) if include_selector else []
        self._ignores: list[_SelectorPart] = []
        for ign in ignore_selectors:
            self._ignores.extend(_parse_simple_selector(ign))

        self._skip_depth = 0
        self._ignore_depth = 0
        self._include_depth = 0 if self._include else 1
        self._stack: list[tuple[str, bool, bool, bool]] = []
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attrs_dict = dict(attrs)
        entered_skip = tag_l in self._SKIP_TAGS
        entered_ignore = bool(
            self._ignores and _matches_any_selector(tag_l, attrs_dict, self._ignores)
        )
        entered_include = bool(
            self._include
            and self._include_depth == 0
            and _matches_any_selector(tag_l, attrs_dict, self._include)
        )

        if entered_skip:
            self._skip_depth += 1
        if entered_ignore:
            self._ignore_depth += 1
        if entered_include:
            self._include_depth = 1
        elif self._include and self._include_depth > 0:
            self._include_depth += 1

        self._stack.append((tag_l, entered_skip, entered_ignore, entered_include))
        if tag_l in self._BLOCK_TAGS and self._is_collecting():
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in self._BLOCK_TAGS and self._is_collecting():
            self._chunks.append("\n")
        if not self._stack:
            return
        _, left_skip, left_ignore, _ = self._stack.pop()
        if left_skip:
            self._skip_depth = max(0, self._skip_depth - 1)
        if left_ignore:
            self._ignore_depth = max(0, self._ignore_depth - 1)
        if self._include and self._include_depth > 0:
            self._include_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._is_collecting():
            self._chunks.append(data)

    def _is_collecting(self) -> bool:
        return self._skip_depth == 0 and self._ignore_depth == 0 and self._include_depth > 0

    def get_text(self) -> str:
        return "".join(self._chunks)


def normalize_text(raw: str) -> str:
    """Normalize extracted text into clean, line-preserving canonical lines."""
    lines: list[str] = []
    for raw_line in raw.splitlines():
        collapsed = _WHITESPACE_RUN.sub(" ", raw_line).strip()
        if collapsed:
            lines.append(collapsed)
    return "\n".join(lines)


def extract_html_text(
    body: str,
    *,
    content_type: str = "text/html",
    selector: str | None = None,
    ignore_selectors: tuple[str, ...] = (),
) -> str:
    """Extract and normalize text from HTML (or raw text/JSON responses)."""
    if "html" in content_type.lower():
        extractor = _HtmlTextExtractor(
            include_selector=selector,
            ignore_selectors=ignore_selectors,
        )
        extractor.feed(body)
        extractor.close()
        return normalize_text(extractor.get_text())
    return normalize_text(body)


def compute_content_hash(normalized_text: str) -> str:
    """Compute SHA-256 hex digest for normalized page text."""
    return hashlib.sha256(normalized_text.encode("utf-8")).hexdigest()


def compute_content_diff(previous_text: str, current_text: str, *, max_lines: int = 24) -> str:
    """Produce a concise unified diff snippet between previous and current text."""
    prev_lines = previous_text.splitlines()
    curr_lines = current_text.splitlines()
    diff_lines = list(
        difflib.unified_diff(
            prev_lines,
            curr_lines,
            fromfile="previous",
            tofile="current",
            lineterm="",
            n=2,
        )
    )
    if len(diff_lines) > max_lines:
        omitted = len(diff_lines) - max_lines
        diff_lines = [*diff_lines[:max_lines], f"... ({omitted} more diff line(s))"]
    return "\n".join(diff_lines)


@dataclass(frozen=True, slots=True)
class MonitorTargetResult:
    """Check outcome for a single monitored target."""

    target_id: str
    target_name: str
    url: str
    status: RunStatus
    mode: str
    status_code: int | None
    duration_ms: int
    content_hash: str | None = None
    changed: bool = False
    sla_breached: bool = False
    consecutive_failures: int = 0
    detail: str = ""
    diff_excerpt: str | None = None
    screenshot_path: Path | None = None


@dataclass(frozen=True, slots=True)
class MonitorSuiteResult:
    """Aggregated outcome across all targets in a `MonitorConfigSpec`."""

    suite_name: str
    results: tuple[MonitorTargetResult, ...]
    alerts_sent: int = 0
    alert_errors: tuple[str, ...] = ()

    @property
    def has_failures(self) -> bool:
        return any(item.status == "failed" for item in self.results)

    @property
    def has_changes(self) -> bool:
        return any(item.status == "changed" for item in self.results)


async def _fetch_via_http(
    target: MonitorTargetSpec,
    *,
    client: httpx.AsyncClient,
    config: AppConfig,
) -> tuple[int, str, int]:
    safe_url = validate_target_url(target.url, allow_private_urls=config.allow_private_urls)
    timeout_s = (target.timeout_ms or config.default_timeout_ms) / 1000.0
    started = time.perf_counter()
    response = await client.request(
        target.method,
        safe_url,
        headers=target.headers,
        timeout=timeout_s,
    )
    duration_ms = int((time.perf_counter() - started) * 1000)

    final_url = str(response.url)
    if final_url.startswith(("http://", "https://")):
        validate_target_url(
            final_url, allow_private_urls=config.allow_private_urls, resolve_dns=False
        )

    if target.method == "HEAD":
        normalized = f"HTTP {response.status_code}"
    else:
        content_type = response.headers.get("content-type", "text/html")
        normalized = extract_html_text(
            response.text,
            content_type=content_type,
            selector=target.selector,
            ignore_selectors=target.ignore_selectors,
        )
    return response.status_code, normalized, duration_ms


async def _fetch_via_browser(
    target: MonitorTargetSpec,
    *,
    page: Any,
    config: AppConfig,
) -> tuple[int, str, int]:
    safe_url = validate_target_url(target.url, allow_private_urls=config.allow_private_urls)
    timeout = target.timeout_ms or config.default_timeout_ms
    started = time.perf_counter()
    response = await page.goto(safe_url, timeout=timeout)
    status_code = (
        int(response.status) if response is not None and hasattr(response, "status") else 200
    )

    current_url = getattr(page, "url", None)
    if isinstance(current_url, str) and current_url.startswith(("http://", "https://")):
        validate_target_url(
            current_url, allow_private_urls=config.allow_private_urls, resolve_dns=False
        )

    raw_text = await page.evaluate(
        """({ selector, ignoreSelectors }) => {
            for (const ign of ignoreSelectors || []) {
                document.querySelectorAll(ign).forEach((el) => el.remove());
            }
            const root = selector ? document.querySelector(selector) : document.body;
            if (!root) {
                return null;
            }
            return root.innerText || root.textContent || "";
        }""",
        {"selector": target.selector, "ignoreSelectors": list(target.ignore_selectors)},
    )
    duration_ms = int((time.perf_counter() - started) * 1000)

    if raw_text is None:
        raise RuntimeError(f"Selector {target.selector!r} was not found on rendered page.")
    return status_code, normalize_text(str(raw_text)), duration_ms


async def _check_single_target(
    target: MonitorTargetSpec,
    *,
    config: AppConfig,
    db: Database | None,
    use_browser_override: bool,
    http_client: httpx.AsyncClient,
    browser_page: Any,
    secrets: frozenset[str],
) -> MonitorTargetResult:
    use_browser = use_browser_override or target.use_browser
    mode = "browser" if use_browser else "http"
    previous: MonitorSnapshotRecord | None = (
        await db.get_snapshot(target.id) if db is not None else None
    )

    status_code: int | None = None
    duration_ms = 0
    screenshot_path: Path | None = None
    diff_excerpt: str | None = None

    try:
        if use_browser:
            if browser_page is not None:
                status_code, normalized_text, duration_ms = await _fetch_via_browser(
                    target, page=browser_page, config=config
                )
            else:
                async with open_browser_page(config) as live_page:
                    status_code, normalized_text, duration_ms = await _fetch_via_browser(
                        target, page=live_page, config=config
                    )
                    # Capture screenshot while live_page is still open if needed later.
                    if (
                        target.screenshot_on_change
                        and status_code < 400
                        and previous is not None
                        and previous.last_content_hash is not None
                        and compute_content_hash(normalized_text) != previous.last_content_hash
                    ):
                        shot_name = f"monitor_{sanitize_filename(target.id)}_change.png"
                        screenshot_path = resolve_safe_path(
                            config.screenshots_dir, shot_name, default_name=shot_name
                        )
                        await live_page.screenshot(path=str(screenshot_path), full_page=True)
        else:
            status_code, normalized_text, duration_ms = await _fetch_via_http(
                target, client=http_client, config=config
            )

        if status_code >= 400:
            raise RuntimeError(f"HTTP status {status_code}")

        if target.expected_text and target.expected_text not in normalized_text:
            raise RuntimeError(
                f"Expected text {mask_secrets(target.expected_text, secrets)!r} not found"
            )

        sla_breached = target.sla_ms is not None and duration_ms > target.sla_ms
        if sla_breached:
            assert target.sla_ms is not None
            failures = (previous.consecutive_failures if previous else 0) + 1
            detail = f"SLA breached: {duration_ms}ms > {target.sla_ms}ms (HTTP {status_code})"
            if db is not None:
                await db.upsert_snapshot(
                    target_id=target.id,
                    url=target.url,
                    last_status_code=status_code,
                    last_content_hash=previous.last_content_hash if previous else None,
                    last_text_excerpt=previous.last_text_excerpt if previous else None,
                    consecutive_failures=failures,
                )
            return MonitorTargetResult(
                target_id=target.id,
                target_name=target.name,
                url=target.url,
                status="failed",
                mode=mode,
                status_code=status_code,
                duration_ms=duration_ms,
                sla_breached=True,
                consecutive_failures=failures,
                detail=detail,
            )

        content_hash = compute_content_hash(normalized_text)
        excerpt = normalized_text[:_EXCERPT_MAX_CHARS]

        if previous is None or previous.last_content_hash is None:
            status: RunStatus = "ok"
            changed = False
            detail = f"Baseline recorded (HTTP {status_code}, {duration_ms}ms)"
        elif previous.last_content_hash == content_hash:
            status = "ok"
            changed = False
            detail = f"Unchanged (HTTP {status_code}, {duration_ms}ms)"
        else:
            status = "changed"
            changed = True
            diff_excerpt = compute_content_diff(previous.last_text_excerpt or "", excerpt)
            detail = f"Content changed (HTTP {status_code}, {duration_ms}ms)"
            if use_browser and browser_page is not None and target.screenshot_on_change:
                shot_name = f"monitor_{sanitize_filename(target.id)}_change.png"
                screenshot_path = resolve_safe_path(
                    config.screenshots_dir, shot_name, default_name=shot_name
                )
                await browser_page.screenshot(path=str(screenshot_path), full_page=True)

        if db is not None:
            await db.upsert_snapshot(
                target_id=target.id,
                url=target.url,
                last_status_code=status_code,
                last_content_hash=content_hash,
                last_text_excerpt=excerpt,
                consecutive_failures=0,
            )

        return MonitorTargetResult(
            target_id=target.id,
            target_name=target.name,
            url=target.url,
            status=status,
            mode=mode,
            status_code=status_code,
            duration_ms=duration_ms,
            content_hash=content_hash,
            changed=changed,
            consecutive_failures=0,
            detail=detail,
            diff_excerpt=diff_excerpt,
            screenshot_path=screenshot_path,
        )
    except Exception as exc:
        failures = (previous.consecutive_failures if previous else 0) + 1
        err_msg = mask_secrets(str(exc), secrets)
        if db is not None:
            await db.upsert_snapshot(
                target_id=target.id,
                url=target.url,
                last_status_code=status_code,
                last_content_hash=previous.last_content_hash if previous else None,
                last_text_excerpt=previous.last_text_excerpt if previous else None,
                consecutive_failures=failures,
            )
        return MonitorTargetResult(
            target_id=target.id,
            target_name=target.name,
            url=target.url,
            status="failed",
            mode=mode,
            status_code=status_code,
            duration_ms=duration_ms,
            consecutive_failures=failures,
            detail=f"Check failed (attempt #{failures}): {err_msg}",
        )


async def run_monitor(
    spec: MonitorConfigSpec,
    config: AppConfig,
    db: Database | None = None,
    *,
    use_browser: bool = False,
    notify: bool | None = None,
    http_client: httpx.AsyncClient | None = None,
    page: Any = None,
) -> MonitorSuiteResult:
    """Execute all monitor targets, persist snapshots/runs, and dispatch alerts."""
    config.ensure_directories()
    should_notify = spec.notify if notify is None else notify

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(follow_redirects=True)
    results: list[MonitorTargetResult] = []
    alerts_sent = 0
    alert_errors: list[str] = []

    try:
        for target in spec.targets:
            result = await _check_single_target(
                target,
                config=config,
                db=db,
                use_browser_override=use_browser,
                http_client=client,
                browser_page=page,
                secrets=spec.secrets,
            )
            results.append(result)

            if db is not None:
                await db.record_run(
                    workflow_type="monitor",
                    workflow_name=f"{spec.name}:{target.id}",
                    status=result.status,
                    duration_ms=result.duration_ms,
                    detail=mask_secrets(result.detail, spec.secrets),
                    artifact_path=str(result.screenshot_path) if result.screenshot_path else None,
                )

            if should_notify and result.status in {"changed", "failed"}:
                alert_text = format_monitor_alert(
                    suite_name=spec.name,
                    target_id=result.target_id,
                    target_name=result.target_name,
                    url=result.url,
                    status=result.status,
                    detail=result.detail,
                    diff_excerpt=result.diff_excerpt,
                    secrets=spec.secrets,
                )
                delivery: AlertDeliveryResult = await send_alert_message(
                    config, alert_text, http_client=client
                )
                if delivery.discord_sent or delivery.telegram_sent:
                    alerts_sent += 1
                alert_errors.extend(delivery.errors)
    finally:
        if owns_client:
            await client.aclose()

    return MonitorSuiteResult(
        suite_name=spec.name,
        results=tuple(results),
        alerts_sent=alerts_sent,
        alert_errors=tuple(alert_errors),
    )
