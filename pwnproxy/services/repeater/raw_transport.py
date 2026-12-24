"""Raw HTTP/1.1 wire plumbing for the Repeater (change ``raw-wire-transport``, lote C).

Pure helpers shared by :class:`~pwnproxy.services.repeater.engine.RepeaterEngine`
and the REST layer: target parsing (absolute request line, ``Host`` header or
explicit ``url``), the :class:`~pwnproxy.shared.wire.models.RawWireRequest`
build, the ``dry_run`` plan and the redacted evidence serialisation. It also
hosts the REST contract models (``RepeaterSendRequest``/``RepeaterSendResponse``)
so the router module stays within the repo's 300-line budget.

Everything that leaves the process — the API payload and the TaskStore
evidence — passes through :func:`~pwnproxy.shared.wire.redaction.redact_wire`
first (design D5). The in-memory ``RawWireResponse`` an operator reads during
a probe is never redacted here.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from pwnproxy.services.repeater.parser import parse_raw_request
from pwnproxy.shared.wire import (
    RawWirePairResult,
    RawWireRequest,
    RawWireResponse,
    RawWireTarget,
    redact_wire,
)
from pwnproxy.shared.wire.models import DEFAULT_PORTS

#: Cap for the redacted raw text shipped in a task config or a dry-run preview.
PREVIEW_LIMIT = 2000

ScopeChecker = Callable[[str], bool]


# --- REST contract models ----------------------------------------------------
# Imported by transport/rest/repeater.py (kept here for its 300-line budget).
# The request covers BOTH wire modes: every raw field is additive and the
# pre-change payload keeps behaving exactly as before (design D6).

class RepeaterSendRequest(BaseModel):
    raw_request: str
    tab_id: int | None = None
    # --- raw wire transport (change ``raw-wire-transport``, lote C) ---
    # Every field below is additive: the pre-change payload keeps behaving
    # exactly as before (design D6).
    wire_mode: Literal["standard", "raw_http1"] = "standard"
    #: Absolute target for ``raw_http1``; when absent the target comes from
    #: the absolute-form request line or the ``Host`` header.
    url: str | None = None
    #: ``standard`` only: let the declared Content-Length travel as written
    #: (default drops it so httpx recomputes it, per ``8a1d503``).
    keep_content_length: bool = False
    pause_offset: int | None = None
    pause_ms: int = 0
    detect_early_response: bool = False
    abort_on_early_response: bool = True
    follow_up_raw_request: str | None = None
    #: Validate the byte plan WITHOUT sending anything.
    dry_run: bool = False


class RepeaterSendResponse(BaseModel):
    task_id: str | None = None
    status_code: int | None = None
    headers: dict = Field(default_factory=dict)
    body_preview: str = ""
    timing_ms: float | None = None
    wire_mode: str = "standard"
    dry_run: bool = False
    # --- raw_http1 evidence (redacted at the wire boundary, design D5) ---
    ttfb_ms: float | None = None
    total_ms: float | None = None
    early_response_detected: bool | None = None
    timed_out_stage: str | None = None
    protocol: str | None = None
    bytes_written: int | None = None
    follow_up: dict | None = None
    connection_reused: bool | None = None
    # --- dry_run plan (only with dry_run=true) ---
    target_url: str | None = None
    byte_length: int | None = None
    pause_offset: int | None = None
    pause_ms: int = 0
    detect_early_response: bool = False
    abort_on_early_response: bool = True
    has_follow_up: bool = False
    redacted_preview: str | None = None


def _header(headers: dict, name: str) -> str:
    """Case-insensitive header lookup (HTTP header names are case-insensitive)."""
    for key, val in headers.items():
        if key.lower() == name.lower():
            return val or ""
    return ""


def _target_from_url(url: str) -> RawWireTarget:
    """Build a target from an absolute URL; ``ValueError`` when malformed."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"invalid target URL: {url!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid port in target URL: {url!r}") from exc
    return RawWireTarget(parsed.scheme, parsed.hostname, port or DEFAULT_PORTS[parsed.scheme])


def parse_raw_target(raw_request: str, url: str | None = None) -> RawWireTarget:
    """Resolve the probe target from ``url`` or from the raw request itself.

    Precedence: an explicit ``url`` wins; otherwise an absolute-form request
    line (``GET https://host/p HTTP/1.1``); otherwise the ``Host`` header with
    the default ``http`` scheme. A raw request whose line is malformed or that
    carries neither absolute form nor ``Host`` raises ``ValueError`` — the REST
    layer answers ``400`` for it.
    """
    if url is not None and url.strip():
        return _target_from_url(url.strip())
    parsed = parse_raw_request(raw_request)
    if parsed.get("url"):
        return _target_from_url(parsed["url"])
    host_header = _header(parsed.get("headers", {}), "host").strip()
    if not host_header:
        raise ValueError(
            "cannot determine the target: the request line has no absolute-form "
            "target and no Host header is present"
        )
    netloc = host_header.split("/")[0].strip()
    host, colon, port_text = netloc.rpartition(":")
    port: int | None = None
    if colon and host:
        try:
            port = int(port_text)
        except ValueError as exc:
            raise ValueError(f"invalid port in Host header: {host_header!r}") from exc
    else:
        host = netloc
    if not host:
        raise ValueError(f"invalid Host header: {host_header!r}")
    return RawWireTarget("http", host, port or DEFAULT_PORTS["http"])


def build_raw_request(
    raw_text: str,
    *,
    pause_offset: int | None = None,
    pause_ms: int = 0,
    detect_early_response: bool = False,
    abort_on_early_response: bool = True,
) -> RawWireRequest:
    """Wrap the exact UTF-8 bytes of *raw_text* in a :class:`RawWireRequest`.

    The bytes reach the socket untouched: no header rewriting, no length
    recomputation (design D6). The pause/canary knobs implement the early
    response CL.0 check (design D4).
    """
    return RawWireRequest(
        raw_bytes=raw_text.encode("utf-8"),
        pause_offset=pause_offset,
        pause_ms=pause_ms,
        detect_early_response=detect_early_response,
        abort_on_early_response=abort_on_early_response,
    )


def validate_raw_payload(
    raw_request: str,
    follow_up_raw_request: str | None,
    url: str | None,
    *,
    pause_offset: int | None,
    pause_ms: int,
    detect_early_response: bool,
    abort_on_early_response: bool,
) -> tuple[RawWireTarget, RawWireRequest, RawWireRequest | None]:
    """Validate a raw payload and build target + first (+ follow-up) requests.

    Raises ``ValueError`` on a malformed request line, an unresolvable target
    or a malformed follow-up request — the REST layer answers ``400``.
    """
    target = parse_raw_target(raw_request, url)
    first = build_raw_request(
        raw_request,
        pause_offset=pause_offset,
        pause_ms=pause_ms,
        detect_early_response=detect_early_response,
        abort_on_early_response=abort_on_early_response,
    )
    follow_up: RawWireRequest | None = None
    if follow_up_raw_request is not None and follow_up_raw_request.strip():
        parse_raw_request(follow_up_raw_request)  # shape check; ValueError -> 400
        follow_up = build_raw_request(follow_up_raw_request)
    return target, first, follow_up


def redacted_request_text(request: RawWireRequest, limit: int = PREVIEW_LIMIT) -> str:
    """The request's head with secrets masked, as text (design D5)."""
    redacted = redact_wire(request)
    text = redacted.raw_bytes.decode("utf-8", "replace")
    if len(text) > limit:
        return text[:limit] + "..."
    return text


def dry_run_plan(
    target: RawWireTarget,
    first: RawWireRequest,
    follow_up: RawWireRequest | None,
) -> dict:
    """The validated plan a ``dry_run=True`` call returns WITHOUT sending."""
    return {
        "target_url": target.url,
        "byte_length": len(first.raw_bytes),
        "pause_offset": first.pause_offset,
        "pause_ms": first.pause_ms,
        "detect_early_response": first.detect_early_response,
        "abort_on_early_response": first.abort_on_early_response,
        "has_follow_up": follow_up is not None,
        "redacted_preview": redacted_request_text(first),
    }


def single_evidence(response: RawWireResponse) -> dict:
    """Redacted evidence dict for one raw exchange (API + TaskStore shape)."""
    redacted = redact_wire(response)
    return {
        "status_code": redacted.status_code,
        "headers": dict(redacted.raw_headers),
        "body": redacted.body.decode("utf-8", "replace"),
        "ttfb_ms": round(redacted.ttfb_ms, 1),
        "total_ms": round(redacted.total_ms, 1),
        "early_response_detected": redacted.early_response_detected,
        "timed_out_stage": redacted.timed_out_stage,
        "protocol": redacted.protocol,
        "bytes_written": redacted.bytes_written,
    }


def pair_evidence(pair: RawWirePairResult) -> dict:
    """Redacted evidence dict for a keep-alive pair (first + follow-up)."""
    return {
        **single_evidence(pair.first),
        "follow_up": single_evidence(pair.second),
        "connection_reused": pair.connection_reused,
    }


def session_scope_checker(scope: object) -> ScopeChecker:
    """``is_in_scope`` of the live session scope, or allow-all when unavailable.

    Production always carries a real ``ScopeConfig``; without one (unit tests,
    a session-manager stand-in) the manual Repeater send keeps today's ungated
    behaviour instead of refusing everything. The client's own gate runs on the
    same checker, so the ``409`` wording stays single-sourced.
    """
    is_in_scope = getattr(scope, "is_in_scope", None)
    if callable(is_in_scope):
        return is_in_scope
    return lambda url: True


def raw_response_fields(evidence: dict) -> dict:
    """Map the redacted evidence dict to ``RepeaterSendResponse`` fields.

    ``evidence`` already passed through ``redact_wire`` (design D5); this only
    reshapes it for the API answer — the TaskStore persists the same dict.
    """
    body_text = evidence.get("body", "")
    return {
        "status_code": evidence.get("status_code"),
        "headers": evidence.get("headers", {}),
        "body_preview": body_text[:500] + ("..." if len(body_text) > 500 else ""),
        "timing_ms": evidence.get("total_ms", 0.0),
        "wire_mode": "raw_http1",
        "ttfb_ms": evidence.get("ttfb_ms"),
        "total_ms": evidence.get("total_ms"),
        "early_response_detected": evidence.get("early_response_detected"),
        "timed_out_stage": evidence.get("timed_out_stage"),
        "protocol": evidence.get("protocol"),
        "bytes_written": evidence.get("bytes_written"),
        "follow_up": evidence.get("follow_up"),
        "connection_reused": evidence.get("connection_reused"),
    }


def failed_evidence(error: str) -> dict:
    """The completed-task evidence persisted when a raw probe fails."""
    return {"status_code": 0, "headers": {}, "body": "", "error": error}