import ipaddress
import json
import logging
import socket
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from pwnproxy.plugins.core.catalog import PluginRecord
from pwnproxy.plugins.core.config import ActivationConfigError
from pwnproxy.plugins.core.loader import (
    PluginLoader,
    PluginNotFoundError,
    PluginUnavailableError,
)
from pwnproxy.services.session.host_judgment import (
    judge_host_header,
    resolve_dns_domain,
)
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.target_policy import TARGET_OUT_OF_SCOPE
from pwnproxy.shared.api_token import SCOPE_AGENT
from pwnproxy.shared.scan.evasion import EvasionLevel
from pwnproxy.shared.scan.stage import MANUAL_SCAN_DEPTHS
from pwnproxy.transport.rest.auth import WWW_AUTHENTICATE
from pwnproxy.transport.rest.crawler import (
    _raise_target_blocked,
    _target_policy_scope,
)
from pwnproxy.transport.rest.scope_gate import SCOPE_GATE_RESPONSES

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["plugins"])


class BurpImportRequest(BaseModel):
    config: str


class PluginsListResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    plugins: list[dict[str, Any]] = Field(default_factory=list)
    error: str | None = None


class PluginToggleResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: str | None = None
    name: str | None = None


class ScanLaunchResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    scan_id: str | None = None
    task_id: str | None = None
    status: str | None = None


class ScanPollResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: str | None = None
    url: str | None = None
    findings_count: int = 0
    findings: list[dict[str, Any]] = Field(default_factory=list)
    coverage: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class BurpImportResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: str | None = None
    imported: int = 0
    include_count: int | None = None
    exclude_count: int | None = None
    skipped: list[str] = Field(default_factory=list)
    detail: str | None = None


def _plugin_payload(loader: PluginLoader, record: PluginRecord) -> dict[str, Any]:
    """Render one catalog record as a ``GET /plugins`` entry.

    Obligatory fields (always present): ``name``, ``source``, ``package``,
    ``version``, ``enabled``, ``error``. Optional ones (``category``,
    ``description``, ``author``, ``consumes``, ``produces``) come from the
    metadata the *catalog* captured at discovery, so they are also available for
    a plugin that is disabled (and therefore never instantiated); ``loaded`` says
    whether the process has it loaded right now.

    The record's metadata is preferred over the live plugin's on purpose: it is
    the normalized copy (``category`` filled in from the class default), while
    the instance shares the raw class attribute and would report an empty
    category.

    ``enabled`` is the *effective* state: an installed package is off until the
    user turns it on, and a plugin whose discovery/``on_load`` failed reports
    ``false`` even when the configuration says otherwise — reporting it as
    enabled would promise scanning that is not happening.
    """
    metadata = record.metadata
    plugin = loader.get_plugin(record.name)
    payload: dict[str, Any] = {
        "name": record.name,
        "source": record.source,
        "package": record.package,
        "version": record.version,
        "enabled": loader.plugin_enabled(record.name),
        "error": record.error,
        "loaded": plugin is not None,
    }
    if metadata is not None:
        payload.update({
            "category": metadata.category,
            "description": metadata.description,
            "author": metadata.author,
            "consumes": list(metadata.consumes),
            "produces": list(metadata.produces),
        })
    return payload


@router.get(
    "/plugins",
    response_model=PluginsListResponse,
    summary="List every plugin in the catalog (built-in and installed)",
)
async def list_plugins(request: Request):
    """List every plugin in the catalog, disabled and broken ones included.

    Never fails because of a plugin: a broken package shows up with its
    ``error``. Order is stable (built-ins first, then ``name`` ascending) so
    clients do not sort. Without a loader the answer is an empty list plus the
    reason, still ``200``.
    """
    loader: PluginLoader | None = getattr(request.app.state, "plugin_loader", None)
    if loader is None:
        return {"plugins": [], "error": "plugin_loader not available"}
    return {"plugins": [_plugin_payload(loader, record) for record in loader.catalog()], "error": None}


@router.post(
    "/plugins/{name}/toggle",
    response_model=PluginToggleResponse,
    summary="Enable or disable a plugin (machine-wide, persisted)",
    responses={
        404: {"description": "The name is not in the plugin catalog"},
        409: {"description": "The plugin exists but cannot run (broken or failing on_load)"},
        500: {"description": "The config file cannot be written; in-memory state unchanged"},
        503: {"description": "No plugin loader in this process"},
    },
)
async def toggle_plugin(name: str, request: Request):
    """Enable or disable a plugin and persist the decision.

    ``404`` when the name is not in the catalog, ``409`` when it exists but
    cannot run (broken package or failing ``on_load``), ``500`` when the config
    cannot be written (the in-memory state is left untouched). The session is
    never marked as modified: activation is a machine-level setting.
    """
    loader: PluginLoader | None = getattr(request.app.state, "plugin_loader", None)
    if loader is None:
        raise HTTPException(status_code=503, detail="plugin_loader not available")
    try:
        status = await loader.toggle(name)
    except PluginNotFoundError:
        raise HTTPException(status_code=404, detail=f"plugin '{name}' not found") from None
    except PluginUnavailableError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except ActivationConfigError as exc:
        raise HTTPException(status_code=500, detail=f"could not persist plugin state: {exc}") from None
    return {"status": status, "name": name}


#: Link-local range (``169.254.0.0/16``) where cloud metadata services
#: (AWS/GCP/Azure IMDS) answer. An ``agent`` token — the MCP's, driven by
#: an LLM — must never be able to aim a scan at it: that would be SSRF
#: toward cloud credentials whenever the process runs somewhere with
#: access to that range. A ``full`` token (a person, via CLI/Web UI) is
#: unrestricted: scanning there is their conscious decision.
_LINK_LOCAL_NETWORK = ipaddress.ip_network("169.254.0.0/16")

#: ``403`` detail of the agent-token link-local refusal below. Specific
#: (not the generic scope body of ``require_scope``) because an ``agent``
#: token *may* use this route — only this target class is refused, and
#: the client needs to know why and what token would be allowed.
AGENT_LINK_LOCAL_SCAN_DETAIL = (
    "Scanning a target in the link-local range 169.254.0.0/16 requires a "
    "token of scope 'full'; agent tokens must not reach cloud metadata services."
)


def _scope_of(request: Request) -> str | None:
    """Token scope published by the auth middleware (``None`` fails closed)."""
    return getattr(request.state, "scope", None)


def is_agent_scope(request: Request) -> bool:
    """Whether the request carries an ``agent`` token (the only strict scope)."""
    return _scope_of(request) == SCOPE_AGENT


def _host_values(headers: dict[str, str] | None) -> list[str]:
    """Every value of a ``Host`` header in *headers*, whatever its casing.

    JSON keys are arbitrary strings: ``host``, ``Host`` and ``HOST`` are three
    distinct keys. Each one is a value the request could carry, so all of
    them are returned (insertion order); an empty or whitespace-only value is
    kept out — it names no host to judge.
    """
    if not headers:
        return []
    return [
        value
        for key, value in headers.items()
        if key.lower() == "host" and isinstance(value, str) and value.strip()
    ]


def _dns_domain() -> str:
    """Domain of the running DNS callback server, or the default fallback.

    Without a live server no DNS canary can be minted (``POST /oob/canary``
    answers ``503``), so the default only feeds the comparison of the ``Host``
    judgment — it must never raise here for a missing server. The single
    source is :func:`~pwnproxy.services.session.host_judgment.resolve_dns_domain`;
    this name stays because several modules import it.
    """
    return resolve_dns_domain()


def enforce_scan_scope(
    request: Request, url: str, headers: dict[str, str] | None
) -> None:
    """Refuse a scan whose target or ``Host`` header violates the scope, or return.

    Only applies when the auth middleware resolved the token's scope to
    ``agent`` (:data:`~pwnproxy.shared.api_token.SCOPE_AGENT`), the same rule
    as :func:`_enforce_agent_link_local_target`: ``full`` tokens (and requests
    with no published scope, e.g. direct calls in tests) keep historical
    behaviour.

    An ``agent`` token passes the same strict target-policy gate as the rest
    of the jobs: the ordinary verdict on *url*, then the ``Host`` verdict of
    :func:`~pwnproxy.services.session.host_judgment.judge_host_header`.

    *headers* keys are matched case-insensitively: ``host``, ``Host``,
    ``HOST`` all name the same request header, and when several of them are
    present **every** value is judged (the first refusal wins, naming the
    value that failed) — judging one would leave the others on the wire.

    Args:
        request: FastAPI request (reads ``session_manager`` / ``hook_bus``).
        url: The scan's target URL.
        headers: Headers the scan will send (any casing of ``Host``), or
            ``None``.

    Raises:
        HTTPException: ``409`` when the global gate is closed (or the live
            scope cannot be read), ``422`` when the URL or any ``Host`` value
            is out of scope, both with the shared ``TargetBlockedDetail``.
    """
    if _scope_of(request) != SCOPE_AGENT:
        return
    scope: ScopeConfig | None = _target_policy_scope(request)
    if scope is None:
        logger.warning("scan refused: session scope unavailable")
        _raise_target_blocked(request, "scan", "scope_off", [])
        return
    host_values = _host_values(headers)
    for host_header in host_values or [None]:
        reason = judge_host_header(scope, url, host_header, _dns_domain())
        if reason is None:
            continue
        blocked: list[str] = []
        if reason == TARGET_OUT_OF_SCOPE:
            blocked = _offending_url(scope, url, host_header)
        _raise_target_blocked(request, "scan", reason, blocked)


def _offending_url(scope: ScopeConfig, url: str, host_header: str | None) -> list[str]:
    """Which URL a ``422`` names: the ``Host`` as its own URL, else the target.

    The shared ``TargetBlockedDetail`` lists the offending URL. When the
    refusal came from the ``Host`` verdict (the target itself is in scope),
    the ``Host`` judged as ``<scheme>://<Host><path>`` is what the client must
    fix, so that is what is listed.
    """
    if host_header and host_header.strip() and scope.target_blocked_reason(url) is None:
        return [f"{urlparse(url).scheme}://{host_header.strip()}{urlparse(url).path}"]
    return [url]


def _target_host(url: str) -> str | None:
    """Host part of a scan ``url``, with or without a scheme.

    ``urlparse`` gives the hostname for the usual ``scheme://host`` form
    (userinfo and port included); a bare ``host[:port][/path]`` target has
    no hostname there, so it is taken apart by hand.
    """
    parsed = urlparse(url.strip())
    if parsed.hostname:
        return parsed.hostname
    bare = url.strip().split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    bare = bare.rpartition("@")[2]
    if bare.startswith("["):
        closing = bare.find("]")
        return bare[1:closing] if closing > 0 else None
    return bare.split(":", 1)[0].strip() or None


def _is_link_local_address(value: str) -> bool:
    """Whether ``value`` is an IPv4 address in ``169.254.0.0/16``.

    An IPv4-mapped IPv6 address (``::ffff:169.254.169.254``) counts as its
    mapped IPv4 address. A value that does not parse as an IP is not
    link-local here — the DNS path in :func:`_target_is_link_local` gets
    its chance to resolve it.
    """
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return isinstance(address, ipaddress.IPv4Address) and address in _LINK_LOCAL_NETWORK


def _target_is_link_local(url: str) -> bool:
    """Whether ``url``'s host is, literally or after DNS, in ``169.254.0.0/16``.

    A literal IP is compared directly, without DNS. A hostname is resolved
    once with :func:`socket.getaddrinfo` and *every* returned address is
    checked, so a name that resolves into the range (or merely has one
    address there) is caught too. A resolution failure proves nothing
    about the range and returns ``False``: the scan proceeds and surfaces
    its own resolution error downstream, as it always has.
    """
    host = _target_host(url)
    if not host:
        return False
    if _is_link_local_address(host):
        return True
    try:
        addresses = socket.getaddrinfo(host, None)
    except (OSError, UnicodeError):
        return False
    for _family, _type, _proto, _canonname, sockaddr in addresses:
        if sockaddr and _is_link_local_address(str(sockaddr[0])):
            return True
    return False


def _enforce_agent_link_local_target(request: Request, url: str) -> None:
    """Refuse an ``agent``-token scan of a link-local target, before anything runs.

    Only applies when the auth middleware resolved the token's scope to
    ``agent`` (:data:`~pwnproxy.shared.api_token.SCOPE_AGENT`); ``full``
    tokens (and requests with no published scope, e.g. direct calls in
    tests) are unrestricted. This is a pre-launch check: it runs before
    the task row exists and does not pin the resolution the scanner later
    performs.

    Raises:
        HTTPException: ``403`` with :data:`AGENT_LINK_LOCAL_SCAN_DETAIL`
            and the same ``WWW-Authenticate`` challenge as the auth layer.
    """
    if _scope_of(request) != SCOPE_AGENT:
        return
    if _target_is_link_local(url):
        raise HTTPException(
            status_code=403,
            detail=AGENT_LINK_LOCAL_SCAN_DETAIL,
            headers={"WWW-Authenticate": WWW_AUTHENTICATE},
        )


@router.post(
    "/scan",
    response_model=ScanLaunchResponse,
    responses={
        **SCOPE_GATE_RESPONSES,
        403: {
            "description": (
                "An agent-scope token asked to scan a target in the "
                "link-local range 169.254.0.0/16 (literal or DNS-resolved)"
            )
        },
    },
)
async def launch_scan(
    url: str,
    request: Request,
    scanners: str = "",
    detection_depth: str = "fast",
    evasion_level: str = "none",
    cookies: str = "",
    headers: str = "",
    method: str = "GET",
    body: str = "",
    content_type: str = "",
):
    """Launch a scan task against ``url``.

    ``detection_depth`` is validated against :data:`MANUAL_SCAN_DEPTHS`
    (``fast``, ``standard``, ``deep``, ``hunt``) and ``evasion_level``
    (:class:`EvasionLevel`) **before** the task is created: an unknown value
    answers ``400`` with the exact list of valid values instead of launching a
    task that would fail later inside the runner. ``hunt`` is the manual mode
    without a time ceiling (every wave runs, no per-flow/per-point budget).
    ``headers`` must be a JSON object whose values are strings (JSON keys
    always are): valid JSON that is not an object answers ``400`` with
    ``"headers must be a valid JSON object"``, and a non-string value answers
    ``400`` with ``"each headers value must be a string"`` — both before
    creating the task. Omitted parameters keep their defaults (``fast`` and
    ``none``).

    With a token of scope ``agent``, a target in the link-local range
    ``169.254.0.0/16`` — written as a literal IP or as a domain that
    resolves there — is refused ``403`` (see
    :data:`AGENT_LINK_LOCAL_SCAN_DETAIL`) before any task exists, so the
    scan loader is never built and no traffic is sent. A ``full`` token is
    unrestricted.

    Any token other than ``full`` also passes the strict target-policy gate
    (see :func:`enforce_scan_scope`): the target and the ``Host`` header go
    through the live session scope and are refused ``409``/``422`` with
    ``TargetBlockedDetail`` before any task row exists. A ``Host`` that is a
    live OOB DNS canary (``<token>.<dns domain>`` minted via
    ``POST /api/v1/oob/canary``) is allowed. A ``full`` token stays exempt.

    An ``agent`` token's task carries the server-set ``enforce_scope`` mark in
    its config: the runner then judges every redirect hop against the live
    scope and stops before the first one out of scope (task 0.2).
    """
    _enforce_agent_link_local_target(request, url)

    mgr = getattr(request.app.state, "session_manager", None)
    store = mgr.task_store if mgr is not None else getattr(request.app.state, "task_store", None)
    if store is None:
        raise HTTPException(status_code=503, detail="Task store not available")
    session_name = mgr.active_name if mgr else ""

    if detection_depth not in MANUAL_SCAN_DEPTHS:
        raise HTTPException(
            status_code=400,
            detail=f"detection_depth must be one of: {', '.join(MANUAL_SCAN_DEPTHS)}",
        )
    valid_levels = [level.value for level in EvasionLevel]
    if evasion_level not in valid_levels:
        raise HTTPException(
            status_code=400,
            detail=f"evasion_level must be one of: {', '.join(valid_levels)}",
        )

    config: dict[str, Any] = {
        "url": url,
        "scanners": scanners,
        "detection_depth": detection_depth,
        "evasion_level": evasion_level,
        "method": method,
    }
    if body:
        config["body"] = body
    if content_type:
        config["content_type"] = content_type
    if session_name:
        config["session_name"] = session_name
    parsed_headers: dict[str, str] | None = None
    if cookies:
        config["cookies"] = cookies
    if headers:
        try:
            parsed_headers = json.loads(headers)
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="headers must be a valid JSON object") from None
        if not isinstance(parsed_headers, dict):
            raise HTTPException(status_code=400, detail="headers must be a valid JSON object")
        if not all(isinstance(value, str) for value in parsed_headers.values()):
            raise HTTPException(status_code=400, detail="each headers value must be a string")
        config["headers"] = parsed_headers
    # Scope gate last, before the task row: the refusal must know the parsed
    # Host header and must leave no row behind.
    enforce_scan_scope(request, url, parsed_headers)
    if is_agent_scope(request):
        # The mark that makes the runner judge every redirect hop. Set only
        # here (and in ``create_task``), never from a client value.
        config["enforce_scope"] = True
    task_id = await store.create("scan", config, session_name=session_name)

    from pwnproxy.transport.rest.tasks import _launch_task_runner
    coro = _launch_task_runner("scan", config, task_id, store, request)
    store.track(task_id, coro)

    hook_bus = request.app.state.hook_bus
    if hook_bus:
        hook_bus.publish("scan.started", {
            "task_id": task_id,
            "scanners": scanners,
            "target": url,
            "session_id": session_name,
            "timestamp": datetime.now(UTC).isoformat(),
        })
    return {"scan_id": task_id, "task_id": task_id, "status": "running"}


@router.get("/scan/{scan_id}", response_model=ScanPollResponse)
async def poll_scan(scan_id: str, request: Request):
    from pwnproxy.transport.rest.tasks import get_task_store
    store = get_task_store(request)
    task = await store.get(scan_id)
    if task is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")
    return {
        "status": task["status"],
        "url": task["config"].get("url", ""),
        "findings_count": len(task["result"].get("findings", [])) if task["result"] else 0,
        "findings": task["result"].get("findings", []) if task["result"] else [],
        "coverage": (task.get("result") or {}).get("coverage") or {},
        "error": task["error"],
    }


@router.get("/export/{scan_id}")
async def export_scan(scan_id: str, request: Request, format: str = "json"):
    from pwnproxy.plugins.core.base import Finding
    from pwnproxy.services.findings.engine import ExportEngine
    from pwnproxy.transport.rest.tasks import get_task_store

    store = get_task_store(request)
    task = await store.get(scan_id)
    if task is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")
    if task.get("status") != "completed":
        raise HTTPException(status_code=400, detail=f"Scan is {task.get('status')}, not completed")

    findings = []
    for d in (task.get("result") or {}).get("findings", []):
        f = Finding(
            scanner=d["scanner"], url=d["url"], method=d["method"],
            param_name=d.get("param_name", ""), param_location=d.get("param_location", ""),
            technique=d.get("technique", ""), severity=d.get("severity", "medium"),
            confidence=d.get("confidence", "tentative"), payload=d.get("payload", ""),
            evidence=d.get("evidence"),
        )
        findings.append(f)

    engine = ExportEngine(
        findings,
        target_url=(task.get("config") or {}).get("url", ""),
        coverage=(task.get("result") or {}).get("coverage"),
    )

    content_type_map = {"json": "application/json", "sarif": "application/json", "html": "text/html", "pdf": "application/pdf"}
    from fastapi.responses import Response

    if format == "pdf":
        pdf = engine.to_pdf()
        if pdf is None or not pdf.endswith(".pdf"):
            return Response(content=engine.to_html(), media_type="text/html")
        return Response(content=Path(pdf).read_bytes(), media_type="application/pdf")

    body = engine.write(format)
    return Response(content=body, media_type=content_type_map.get(format, "text/plain"))


@router.post("/import/burp", response_model=BurpImportResponse)
async def import_burp(request: Request, body: BurpImportRequest):
    try:
        data = json.loads(body.config)
    except json.JSONDecodeError as e:
        raise HTTPException(status_code=400, detail=f"Invalid JSON: {e}") from e

    from pwnproxy.services.session.burp_import import BurpScopeError, parse_burp_scope

    try:
        raw = parse_burp_scope(data)
    except BurpScopeError as e:
        # An exclude that cannot be converted is fatal: importing without it
        # would allow forbidden hosts, so the session scope stays untouched.
        raise HTTPException(status_code=422, detail=str(e)) from e
    if raw is None:
        return {"status": "ok", "imported": 0, "detail": "No scope found"}

    in_scope = [r for r in raw.get("include", []) if r]
    out_scope = [r for r in raw.get("exclude", []) if r]
    skipped = list(raw.get("skipped", []))

    manager = getattr(request.app.state, "session_manager", None)
    if manager:
        await manager.update_scope(
            {"in_scope": in_scope, "out_of_scope": out_scope, "enabled": True}
        )
        from pwnproxy.transport.rest.session import push_scope
        await push_scope(request)

    detail = f"Skipped {len(skipped)} unreadable include rule(s): " + "; ".join(skipped) if skipped else None
    return {
        "status": "ok",
        "imported": len(in_scope) + len(out_scope),
        "include_count": len(in_scope),
        "exclude_count": len(out_scope),
        "skipped": skipped,
        "detail": detail,
    }
