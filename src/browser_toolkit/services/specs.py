"""Declarative workflow spec parser, validator, secret interpolator, and SSRF guard."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import yaml

ENV_VAR_PATTERN = re.compile(r"\$\{([^}]*)\}")
VALID_ENV_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
VALID_TARGET_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

FORM_ACTIONS: frozenset[str] = frozenset(
    {
        "goto",
        "fill",
        "select",
        "check",
        "uncheck",
        "click",
        "wait_for",
        "assert_text",
        "screenshot",
    }
)
DOWNLOAD_ACTIONS: frozenset[str] = FORM_ACTIONS | {"expect_download"}
DEFAULT_ALLOWED_EXTENSIONS: tuple[str, ...] = (".csv", ".xlsx", ".pdf", ".json", ".zip")

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)
_BLOCKED_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
)
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_METADATA_IPS: frozenset[str] = frozenset({"169.254.169.254", "100.100.100.200", "fd00:ec2::254"})

WorkflowKind = Literal["form", "download", "monitor"]


class SpecValidationError(ValueError):
    """Raised when a workflow or monitor specification is malformed or unsafe."""


class MissingEnvVarError(SpecValidationError):
    """Raised when a `${ENV_VAR}` placeholder references an unset environment variable."""


class UnsafeUrlError(SpecValidationError):
    """Raised when a target URL violates SSRF or scheme safety policies."""


def mask_secrets(text: str, secrets: Iterable[str]) -> str:
    """Replace any resolved secret values inside `text` with `***`."""
    if not text:
        return text
    masked = text
    unique_secrets = sorted({s for s in secrets if s}, key=len, reverse=True)
    for secret in unique_secrets:
        masked = masked.replace(secret, "***")
    return masked


def _is_disallowed_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP address belongs to loopback, private, link-local, or reserved space."""
    if str(addr) in _METADATA_IPS:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return _is_disallowed_ip(addr.ipv4_mapped)
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    return isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK


def validate_target_url(
    url: str,
    *,
    allow_private_urls: bool = False,
    resolve_dns: bool = True,
) -> str:
    """Validate URL scheme and block local, private, or cloud-metadata SSRF targets."""
    if not isinstance(url, str) or not url.strip():
        raise UnsafeUrlError("Target URL must be a non-empty string.")
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise UnsafeUrlError(
            f"Unsupported URL scheme {parsed.scheme!r} in {cleaned!r}; only http/https are allowed."
        )

    hostname = parsed.hostname
    if not hostname:
        raise UnsafeUrlError(f"URL {cleaned!r} is missing a valid hostname.")

    if allow_private_urls:
        return cleaned

    host_lower = hostname.lower().rstrip(".")
    if host_lower in _BLOCKED_HOSTNAMES or any(
        host_lower.endswith(suffix) for suffix in _BLOCKED_SUFFIXES
    ):
        raise UnsafeUrlError(
            f"Blocked local/internal hostname {hostname!r} "
            "(set ALLOW_PRIVATE_URLS=true to override)."
        )

    try:
        literal_ip = ipaddress.ip_address(host_lower)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_disallowed_ip(literal_ip):
            raise UnsafeUrlError(
                f"Blocked private/reserved IP address {hostname!r} "
                "(set ALLOW_PRIVATE_URLS=true to override)."
            )
        return cleaned

    if resolve_dns:
        try:
            addr_info = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        except OSError:
            # Offline environments or non-existent test domains should still pass static spec
            # validation unless they match blocked hostnames or literal private IPs.
            addr_info = []
        for entry in addr_info:
            sockaddr = entry[4]
            if not sockaddr:
                continue
            resolved_host = str(sockaddr[0]).split("%", 1)[0]
            try:
                resolved_ip = ipaddress.ip_address(resolved_host)
            except ValueError:
                continue
            if _is_disallowed_ip(resolved_ip):
                raise UnsafeUrlError(
                    f"Hostname {hostname!r} resolved to blocked private/reserved IP "
                    f"{resolved_host!r} (set ALLOW_PRIVATE_URLS=true to override)."
                )

    return cleaned


def interpolate_env_string(
    value: str,
    *,
    environ: Mapping[str, str] | None = None,
    context: str = "spec",
) -> tuple[str, bool, set[str]]:
    """Interpolate `${ENV_VAR}` placeholders safely without leaking secrets in errors.

    Returns `(resolved_string, used_env_var, resolved_secret_values)`.
    """
    env = os.environ if environ is None else environ
    used_env = False
    secrets: set[str] = set()

    def _replace(match: re.Match[str]) -> str:
        nonlocal used_env
        var_name = match.group(1)
        if not VALID_ENV_NAME_PATTERN.match(var_name):
            raise SpecValidationError(
                f"Invalid environment variable placeholder ${{{var_name}}} in {context}."
            )
        if var_name not in env or env[var_name] == "":
            raise MissingEnvVarError(
                f"Missing required environment variable '{var_name}' referenced in {context}."
            )
        used_env = True
        resolved = env[var_name]
        secrets.add(resolved)
        return resolved

    rendered = ENV_VAR_PATTERN.sub(_replace, value)
    return rendered, used_env, secrets


@dataclass(frozen=True, slots=True)
class FormStep:
    """Single declarative browser step for form or download workflows."""

    action: str
    url: str | None = None
    selector: str | None = None
    value: str | None = None
    text: str | None = None
    path: str | None = None
    timeout_ms: int | None = None
    secret: bool = False
    full_page: bool = False


@dataclass(frozen=True, slots=True)
class FormWorkflowSpec:
    """Validated declarative form automation specification."""

    name: str
    steps: tuple[FormStep, ...]
    description: str = ""
    secrets: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True, slots=True)
class DownloadWorkflowSpec:
    """Validated declarative report-download automation specification."""

    name: str
    steps: tuple[FormStep, ...]
    description: str = ""
    allowed_extensions: tuple[str, ...] = DEFAULT_ALLOWED_EXTENSIONS
    filename_prefix: str = ""
    overwrite: bool = False
    secrets: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True, slots=True)
class MonitorTargetSpec:
    """Single website monitoring target configuration."""

    id: str
    name: str
    url: str
    method: Literal["GET", "HEAD"] = "GET"
    headers: dict[str, str] = field(default_factory=dict)
    use_browser: bool = False
    selector: str | None = None
    expected_text: str | None = None
    ignore_selectors: tuple[str, ...] = ()
    screenshot_on_change: bool = False
    sla_ms: int | None = None
    timeout_ms: int | None = None


@dataclass(frozen=True, slots=True)
class MonitorConfigSpec:
    """Validated monitor configuration covering one or more targets."""

    name: str
    targets: tuple[MonitorTargetSpec, ...]
    notify: bool = False
    secrets: frozenset[str] = field(default_factory=frozenset)


WorkflowSpec = FormWorkflowSpec | DownloadWorkflowSpec | MonitorConfigSpec


def _require_mapping(raw: Any, context: str) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise SpecValidationError(f"Expected mapping object for {context}.")
    return dict(raw)


def _require_non_empty_str(
    mapping: Mapping[str, Any],
    key: str,
    context: str,
    *,
    environ: Mapping[str, str] | None = None,
    secrets_out: set[str] | None = None,
) -> tuple[str, bool]:
    val = mapping.get(key)
    if not isinstance(val, str) or not val.strip():
        raise SpecValidationError(f"Missing or invalid non-empty string '{key}' in {context}.")
    rendered, used_env, secrets = interpolate_env_string(
        val.strip(), environ=environ, context=f"{context}.{key}"
    )
    if secrets_out is not None:
        secrets_out.update(secrets)
    return rendered, used_env


def _optional_str(
    mapping: Mapping[str, Any],
    key: str,
    context: str,
    *,
    environ: Mapping[str, str] | None = None,
    secrets_out: set[str] | None = None,
    allow_empty: bool = False,
) -> tuple[str | None, bool]:
    if key not in mapping or mapping[key] is None:
        return None, False
    val = mapping[key]
    if not isinstance(val, str):
        raise SpecValidationError(f"Field '{key}' in {context} must be a string.")
    if not allow_empty and not val.strip():
        raise SpecValidationError(f"Field '{key}' in {context} cannot be blank.")
    rendered, used_env, secrets = interpolate_env_string(
        val, environ=environ, context=f"{context}.{key}"
    )
    if secrets_out is not None:
        secrets_out.update(secrets)
    return rendered, used_env


def _optional_positive_int(mapping: Mapping[str, Any], key: str, context: str) -> int | None:
    if key not in mapping or mapping[key] is None:
        return None
    val = mapping[key]
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise SpecValidationError(f"Field '{key}' in {context} must be a positive integer.")
    return val


def _parse_steps(
    raw_steps: Any,
    *,
    allowed_actions: frozenset[str],
    allow_private_urls: bool,
    environ: Mapping[str, str] | None,
    secrets_out: set[str],
) -> tuple[FormStep, ...]:
    if not isinstance(raw_steps, list) or not raw_steps:
        raise SpecValidationError("Workflow 'steps' must be a non-empty list.")

    parsed_steps: list[FormStep] = []
    for index, item in enumerate(raw_steps, start=1):
        ctx = f"steps[{index}]"
        step_map = _require_mapping(item, ctx)
        action_raw = step_map.get("action")
        if not isinstance(action_raw, str) or action_raw.strip() not in allowed_actions:
            valid_list = ", ".join(sorted(allowed_actions))
            raise SpecValidationError(
                f"Invalid action {action_raw!r} in {ctx}; expected one of: {valid_list}"
            )
        action = action_raw.strip()

        timeout_ms = _optional_positive_int(step_map, "timeout_ms", ctx)
        explicit_secret = bool(step_map.get("secret", False))
        full_page = bool(step_map.get("full_page", False))

        url: str | None = None
        selector: str | None = None
        value: str | None = None
        text: str | None = None
        path: str | None = None
        used_env_in_value = False

        if action == "goto":
            url_raw, _ = _require_non_empty_str(
                step_map, "url", ctx, environ=environ, secrets_out=secrets_out
            )
            url = validate_target_url(url_raw, allow_private_urls=allow_private_urls)
        elif action == "fill":
            selector, _ = _require_non_empty_str(
                step_map, "selector", ctx, environ=environ, secrets_out=secrets_out
            )
            if "value" not in step_map or step_map["value"] is None:
                raise SpecValidationError(f"Missing required 'value' for fill in {ctx}.")
            value_raw = step_map["value"]
            if not isinstance(value_raw, str):
                value_raw = str(value_raw)
            value, used_env_in_value, val_secrets = interpolate_env_string(
                value_raw, environ=environ, context=f"{ctx}.value"
            )
            secrets_out.update(val_secrets)
        elif action == "select":
            selector, _ = _require_non_empty_str(
                step_map, "selector", ctx, environ=environ, secrets_out=secrets_out
            )
            value, used_env_in_value = _require_non_empty_str(
                step_map, "value", ctx, environ=environ, secrets_out=secrets_out
            )
        elif action in {"check", "uncheck", "click", "wait_for", "expect_download"}:
            selector, _ = _require_non_empty_str(
                step_map, "selector", ctx, environ=environ, secrets_out=secrets_out
            )
        elif action == "assert_text":
            selector, _ = _require_non_empty_str(
                step_map, "selector", ctx, environ=environ, secrets_out=secrets_out
            )
            text, used_env_in_value = _require_non_empty_str(
                step_map, "text", ctx, environ=environ, secrets_out=secrets_out
            )
        elif action == "screenshot":
            path, _ = _optional_str(step_map, "path", ctx, environ=environ, secrets_out=secrets_out)

        is_secret = explicit_secret or used_env_in_value
        if explicit_secret and value:
            secrets_out.add(value)

        parsed_steps.append(
            FormStep(
                action=action,
                url=url,
                selector=selector,
                value=value,
                text=text,
                path=path,
                timeout_ms=timeout_ms,
                secret=is_secret,
                full_page=full_page,
            )
        )

    return tuple(parsed_steps)


def detect_workflow_kind(raw: Mapping[str, Any]) -> WorkflowKind:
    """Infer or read the workflow kind (`form`, `download`, or `monitor`)."""
    kind_raw = raw.get("kind")
    if kind_raw is not None:
        if not isinstance(kind_raw, str) or kind_raw.strip().lower() not in {
            "form",
            "download",
            "monitor",
        }:
            raise SpecValidationError(
                f"Invalid workflow kind {kind_raw!r}; expected 'form', 'download', or 'monitor'."
            )
        return kind_raw.strip().lower()  # type: ignore[return-value]

    if "targets" in raw:
        return "monitor"
    steps = raw.get("steps")
    if isinstance(steps, list) and any(
        isinstance(step, Mapping) and step.get("action") == "expect_download" for step in steps
    ):
        return "download"
    if "steps" in raw:
        return "form"
    raise SpecValidationError(
        "Could not determine workflow kind; set 'kind' to 'form', 'download', or 'monitor'."
    )


def parse_form_spec(
    raw: Mapping[str, Any],
    *,
    allow_private_urls: bool = False,
    environ: Mapping[str, str] | None = None,
) -> FormWorkflowSpec:
    """Validate and construct a `FormWorkflowSpec` from a parsed YAML/JSON mapping."""
    secrets: set[str] = set()
    name, _ = _require_non_empty_str(raw, "name", "workflow", environ=environ, secrets_out=secrets)
    description, _ = _optional_str(
        raw, "description", "workflow", environ=environ, secrets_out=secrets, allow_empty=True
    )
    steps = _parse_steps(
        raw.get("steps"),
        allowed_actions=FORM_ACTIONS,
        allow_private_urls=allow_private_urls,
        environ=environ,
        secrets_out=secrets,
    )
    return FormWorkflowSpec(
        name=name,
        description=description or "",
        steps=steps,
        secrets=frozenset(secrets),
    )


def parse_download_spec(
    raw: Mapping[str, Any],
    *,
    allow_private_urls: bool = False,
    environ: Mapping[str, str] | None = None,
) -> DownloadWorkflowSpec:
    """Validate and construct a `DownloadWorkflowSpec` from a parsed YAML/JSON mapping."""
    secrets: set[str] = set()
    name, _ = _require_non_empty_str(raw, "name", "workflow", environ=environ, secrets_out=secrets)
    description, _ = _optional_str(
        raw, "description", "workflow", environ=environ, secrets_out=secrets, allow_empty=True
    )

    ext_raw = raw.get("allowed_extensions", list(DEFAULT_ALLOWED_EXTENSIONS))
    if not isinstance(ext_raw, list) or not ext_raw:
        raise SpecValidationError("'allowed_extensions' must be a non-empty list of extensions.")
    normalized_exts: list[str] = []
    for item in ext_raw:
        if not isinstance(item, str) or not item.strip():
            raise SpecValidationError(f"Invalid extension entry {item!r} in 'allowed_extensions'.")
        ext = item.strip().lower()
        if not ext.startswith("."):
            ext = f".{ext}"
        normalized_exts.append(ext)

    filename_prefix, _ = _optional_str(
        raw, "filename_prefix", "workflow", environ=environ, secrets_out=secrets, allow_empty=True
    )
    overwrite = bool(raw.get("overwrite", False))

    steps = _parse_steps(
        raw.get("steps"),
        allowed_actions=DOWNLOAD_ACTIONS,
        allow_private_urls=allow_private_urls,
        environ=environ,
        secrets_out=secrets,
    )
    if not any(step.action == "expect_download" for step in steps):
        raise SpecValidationError(
            "Download workflow must include at least one 'expect_download' step."
        )

    return DownloadWorkflowSpec(
        name=name,
        description=description or "",
        steps=steps,
        allowed_extensions=tuple(dict.fromkeys(normalized_exts)),
        filename_prefix=filename_prefix or "",
        overwrite=overwrite,
        secrets=frozenset(secrets),
    )


def parse_monitor_spec(
    raw: Mapping[str, Any],
    *,
    allow_private_urls: bool = False,
    environ: Mapping[str, str] | None = None,
) -> MonitorConfigSpec:
    """Validate and construct a `MonitorConfigSpec` from a parsed YAML/JSON mapping."""
    secrets: set[str] = set()
    name_opt, _ = _optional_str(raw, "name", "monitor", environ=environ, secrets_out=secrets)
    name = name_opt or "site-monitor"
    notify = bool(raw.get("notify", False))

    raw_targets = raw.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise SpecValidationError("Monitor config 'targets' must be a non-empty list.")

    seen_ids: set[str] = set()
    targets: list[MonitorTargetSpec] = []
    for index, item in enumerate(raw_targets, start=1):
        ctx = f"targets[{index}]"
        t_map = _require_mapping(item, ctx)
        target_id, _ = _require_non_empty_str(
            t_map, "id", ctx, environ=environ, secrets_out=secrets
        )
        if not VALID_TARGET_ID_PATTERN.match(target_id):
            raise SpecValidationError(
                f"Invalid target id {target_id!r} in {ctx}; use alphanumeric, '.', '_', or '-'."
            )
        if target_id in seen_ids:
            raise SpecValidationError(f"Duplicate target id {target_id!r} in monitor config.")
        seen_ids.add(target_id)

        target_name, _ = _optional_str(t_map, "name", ctx, environ=environ, secrets_out=secrets)
        url_raw, _ = _require_non_empty_str(t_map, "url", ctx, environ=environ, secrets_out=secrets)
        url = validate_target_url(url_raw, allow_private_urls=allow_private_urls)

        method_raw = str(t_map.get("method", "GET")).strip().upper()
        if method_raw not in {"GET", "HEAD"}:
            raise SpecValidationError(
                f"Invalid HTTP method {method_raw!r} in {ctx}; expected 'GET' or 'HEAD'."
            )

        raw_headers = t_map.get("headers") or {}
        if not isinstance(raw_headers, Mapping):
            raise SpecValidationError(f"'headers' in {ctx} must be a mapping.")
        headers: dict[str, str] = {}
        for h_key, h_val in raw_headers.items():
            rendered, _, val_secrets = interpolate_env_string(
                str(h_val), environ=environ, context=f"{ctx}.headers.{h_key}"
            )
            secrets.update(val_secrets)
            headers[str(h_key)] = rendered

        selector, _ = _optional_str(t_map, "selector", ctx, environ=environ, secrets_out=secrets)
        expected_text, _ = _optional_str(
            t_map, "expected_text", ctx, environ=environ, secrets_out=secrets
        )

        ignore_raw = t_map.get("ignore_selectors") or []
        if not isinstance(ignore_raw, list) or not all(isinstance(s, str) for s in ignore_raw):
            raise SpecValidationError(f"'ignore_selectors' in {ctx} must be a list of strings.")

        targets.append(
            MonitorTargetSpec(
                id=target_id,
                name=target_name or target_id,
                url=url,
                method=method_raw,  # type: ignore[arg-type]
                headers=headers,
                use_browser=bool(t_map.get("use_browser", False)),
                selector=selector,
                expected_text=expected_text,
                ignore_selectors=tuple(s.strip() for s in ignore_raw if s.strip()),
                screenshot_on_change=bool(t_map.get("screenshot_on_change", False)),
                sla_ms=_optional_positive_int(t_map, "sla_ms", ctx),
                timeout_ms=_optional_positive_int(t_map, "timeout_ms", ctx),
            )
        )

    return MonitorConfigSpec(
        name=name,
        targets=tuple(targets),
        notify=notify,
        secrets=frozenset(secrets),
    )


def load_raw_spec(path: Path | str) -> dict[str, Any]:
    """Read and parse a YAML or JSON workflow file into a dictionary."""
    spec_path = Path(path)
    if not spec_path.is_file():
        raise SpecValidationError(f"Workflow spec file not found: {spec_path}")
    content = spec_path.read_text(encoding="utf-8")
    try:
        if spec_path.suffix.lower() == ".json":
            loaded = json.loads(content)
        else:
            loaded = yaml.safe_load(content)
    except (yaml.YAMLError, json.JSONDecodeError) as exc:
        raise SpecValidationError(f"Failed to parse spec file {spec_path}: {exc}") from exc
    return _require_mapping(loaded, str(spec_path))


def load_workflow_spec(
    path: Path | str,
    *,
    expected_kind: WorkflowKind | None = None,
    allow_private_urls: bool = False,
    environ: Mapping[str, str] | None = None,
) -> WorkflowSpec:
    """Load, validate, and interpolate a workflow or monitor specification file."""
    raw = load_raw_spec(path)
    kind = detect_workflow_kind(raw)
    if expected_kind is not None and kind != expected_kind:
        raise SpecValidationError(
            f"Expected a '{expected_kind}' specification in {path}, found '{kind}'."
        )
    if kind == "form":
        return parse_form_spec(raw, allow_private_urls=allow_private_urls, environ=environ)
    if kind == "download":
        return parse_download_spec(raw, allow_private_urls=allow_private_urls, environ=environ)
    return parse_monitor_spec(raw, allow_private_urls=allow_private_urls, environ=environ)
