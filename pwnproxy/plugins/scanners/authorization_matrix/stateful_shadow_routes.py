"""``probe_shadow_routes``: BFLA over endpoints the session never sent.

The cartographer maps routes its JavaScript reveals but the session never
requested ("shadow" endpoints). This probe replays each of them with **safe
methods only** (GET/HEAD/OPTIONS) through the matrix's replayer, with every
identity that declares the host plus the anonymous one — and only towards a
host at least one authenticated identity declares (design D4: anonymous plays
where an authenticated identity has staked a claim; a credential never travels
to an undeclared host). A route the map marks ``UNKNOWN`` without body keys is
the browser's implicit ``GET`` (``fetch(url)`` with no options) and is probed as
such; one that carries body keys keeps its unknown method and is left alone.

A route is confirmed when it answers ``2xx`` with a non-HTML body — a
``text/html`` 200 is the SPA's login shell, which answers everything and proves
nothing — and either:

* the **anonymous** identity reached it (vertical broken function-level
  authorization); or
* an authenticated identity reached it on a route the map rates ``high`` or
  carries sink tags for.

An authenticated identity reaching a medium route without sink tags is its own
business, not a finding. Both confirmed cases carry ``severity="high"`` and
``confidence="confirmed"``: the replay is real, the status is 2xx and the body
is not the shell. At most one finding per route; the evidence names the first
identity that confirmed (anonymous first, it plays first).

The evidence carries host, path, method, status and labels only, and the
action's summary carries counts, hosts and names only. ``response_data``
carries the full serialized response (status, headers and body, like every
other scanner's findings) so triage can inspect the real body; credentials in
it are redacted downstream (``redact_response_data()``) before an AI-assisted
report uses it.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from typing import Any

import httpx

from pwnproxy.plugins.core.session_reader import SessionReader
from pwnproxy.plugins.scanners.authorization_matrix import messages_stateful as messages
from pwnproxy.plugins.scanners.authorization_matrix import stateful_scope
from pwnproxy.plugins.scanners.authorization_matrix import stateful_sender as sender
from pwnproxy.plugins.scanners.authorization_matrix.findings import SCANNER_NAME
from pwnproxy.plugins.scanners.authorization_matrix.hosts import host_key
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.scoping import scoped_identities
from pwnproxy.shared.scan import urls
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.replayer import RequestReplayer, serialize_response

#: Methods the probe may send: nothing that mutates, ever (design D4).
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: Technique the core stores in ``Finding.technique``.
TECHNIQUE = "shadow-route-bfla"

#: A path segment that stands for an object id (``:id``, ``{id}``, ``:userId``...).
_PLACEHOLDER = re.compile(r"^(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$")

#: An observed segment is only reused when it is a safe path token.
_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9_-]+$")

#: Id used for a placeholder no observed flow fills (the probe still goes out).
FALLBACK_ID = "1"

#: Version of the ``extra["pro"]`` schema of this action's findings.
PRO_SCHEMA_VERSION = 1


def _effective_method(endpoint: Any) -> str:
    """The method the probe sends for ``endpoint``.

    The cartographer marks the calls whose JavaScript gave no options
    (``fetch('/api/x')``) as ``UNKNOWN``: in the browser those are implicit
    ``GET``s, so the probe sends ``GET`` — unless the map saw a body, in which
    case the method is genuinely unknown and the route is left alone (a body on
    an option-less fetch would make it a mutation, and mutations never go out).
    """
    method = (endpoint.method or "").upper()
    if method in ("", "UNKNOWN") and not endpoint.body_keys:
        return "GET"
    return method


def _is_placeholder(segment: str) -> bool:
    """Whether a template segment stands for an object identifier."""
    return bool(_PLACEHOLDER.match(segment))


def _resolve_path(template: str, flows: Sequence[Any]) -> str:
    """Fill the template's placeholders with ids observed on the host (or ``1``).

    Args:
        template: Mapped path template (``/api/orders/{id}``).
        flows: Recent flows of the endpoint's host, most recent first.

    Returns:
        The concrete path: every placeholder replaced by the segment the observed
        flows carry at the same position when it is a safe token, ``"1"`` otherwise.
    """
    segments = template.split("/")
    resolved: list[str] = []
    for index, segment in enumerate(segments):
        if _is_placeholder(segment):
            resolved.append(_observed_segment(segments, index, flows) or FALLBACK_ID)
        else:
            resolved.append(segment)
    return "/".join(resolved) or "/"


def _observed_segment(template: Sequence[str], index: int, flows: Sequence[Any]) -> str | None:
    """The segment ``flows`` carry at ``index`` when the shapes line up."""
    for flow in flows:
        parts = urls.path_of(flow.url).split("/")
        if len(parts) != len(template):
            continue
        candidate = parts[index]
        if candidate and _SAFE_SEGMENT.match(candidate) and not _is_placeholder(candidate):
            return candidate
    return None


def _is_html(response: httpx.Response) -> bool:
    """Whether the response is the SPA shell (a 200 HTML page proves nothing)."""
    content_type = (response.headers.get("content-type") or "").lower()
    if "text/html" in content_type:
        return True
    head = response.content[:64].lstrip().lower()
    return head.startswith(b"<!doctype html") or head.startswith(b"<html")


def _build_finding(
    *,
    endpoint: Any,
    url: str,
    path: str,
    response: httpx.Response,
    identity: TestIdentity,
) -> Finding:
    """The finding of one confirmed shadow route (labels and statuses in the
    evidence; the full serialized response in ``response_data``)."""
    method = _effective_method(endpoint)
    return Finding(
        scanner=SCANNER_NAME,
        url=url,
        method=method,
        param_name=urls.object_identifier(path) or "",
        param_location="path",
        technique=TECHNIQUE,
        severity="high",
        confidence="confirmed",
        payload="",
        evidence=messages.shadow_route_evidence(
            host=endpoint.host,
            path=path,
            method=method,
            status=response.status_code,
            label=identity.label,
        ),
        extra={
            "pro": {
                "schema": PRO_SCHEMA_VERSION,
                "action": "probe_shadow_routes",
                "technique": TECHNIQUE,
                "endpoint": f"{endpoint.host}{path}",
                "route_risk": endpoint.risk,
                "sink_tags": list(endpoint.sink_tags),
                "required_gates": list(endpoint.required_gates),
                "reached_by": identity.label,
                "anonymous": identity.is_anonymous,
                "status": response.status_code,
            },
            "dedup_key": f"stateful:shadow-route:{endpoint.host}{path}",
        },
        request_data={"method": method, "url": url, "headers": {}, "body": None},
        response_data=serialize_response(response),
    )


async def probe_shadow_routes(
    reader: SessionReader,
    identities: Sequence[TestIdentity],
    replayer: RequestReplayer,
    emit: Callable[[Finding], bool],
    *,
    host: str = "",
    risk: str = "all",
    max_routes: int = 25,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Probe the shadow endpoints of the map and report the ones that answer open.

    Args:
        reader: The core's session window (``PluginContext.session_reader``).
        identities: Every stored identity, anonymous one included.
        replayer: The session's replayer; the only way a request leaves.
        emit: Publishes a finding (``PwnPlugin.emit_finding``); its return value is
            carried in the summary as ``findings_emitted``.
        host: Restrict the probe to one host (empty probes every mapped host).
        risk: ``all``/``high``/``medium``; anything but ``all`` filters the map.
        max_routes: Largest number of shadow routes to probe (the schema caps it).
        dry_run: Plan only: compute what would be sent and send nothing.

    Returns:
        ``{"dry_run": True, "planned_routes", "planned_requests", "hosts"}`` or
        ``{"dry_run": False, "routes_probed", "requests_sent", "findings_emitted",
        "skipped_out_of_scope"}`` plus ``"scope_blocked"`` (``{reason: count}`` of
        the requests the live scope refused, judged right before each send) when
        any was refused, and ``"scope_off": True`` when the scope is off. Counts,
        hosts and names only.
    """
    endpoints = await reader.list_endpoints(
        kind="shadow",
        host=host or None,
        risk=None if risk == "all" else risk,
    )
    safe = [endpoint for endpoint in endpoints if _effective_method(endpoint) in SAFE_METHODS]
    safe = safe[: max(1, max_routes)]

    scope = stateful_scope.ScopeLedger(reader)
    planned_routes = 0
    planned_requests = 0
    routes_probed = 0
    requests_sent = 0
    findings_emitted = 0
    skipped_out_of_scope = 0
    hosts: list[str] = []

    for endpoint in safe:
        flows = await reader.list_recent_flows(host=endpoint.host, limit=50)
        parsed = urls.parse(flows[0].url) if flows else None
        if parsed is None or not flows:
            # No observed flow: the scheme and the port of the host are unknown, so
            # no URL can be built. The route counts as out of scope (nothing sent).
            skipped_out_of_scope += 1
            continue
        base = f"{parsed.scheme}://{urls.netloc_of(flows[0].url)}"
        path = _resolve_path(endpoint.path_template, flows)
        url = f"{base}{path if path.startswith('/') else '/' + path}"
        attackers = scoped_identities(identities, host_key(url))
        if not [identity for identity in attackers if not identity.is_anonymous]:
            # The sacred rule: anonymous plays only where an authenticated identity
            # declares the host. No claim, no probe.
            skipped_out_of_scope += 1
            continue
        method = _effective_method(endpoint)
        points = [sender.point_for_url(url, method, identity) for identity in attackers]
        if dry_run:
            # The plan is judged with the same live verdict a send would get, so a
            # dry run reports the requests the scope would refuse, by reason.
            planned = sum(1 for point in points if scope.counted(scope.refusal(point)))
            planned_requests += planned
            if not planned:
                continue
        if endpoint.host not in hosts:
            hosts.append(endpoint.host)
        if dry_run:
            planned_routes += 1
            continue

        routes_probed += 1
        confirmed: tuple[TestIdentity, httpx.Response] | None = None
        refused_any = False
        for point in points:
            # Right before the send: the scope in force decides, with any token.
            if not scope.counted(scope.refusal(point)):
                refused_any = True
                continue
            identity = point.identity
            if identity is None:  # pragma: no cover - point_for_url always binds the identity
                continue
            response = await sender.send(replayer, point)
            requests_sent += 1
            if response is None or not 200 <= response.status_code < 300 or _is_html(response):
                continue
            privileged = endpoint.risk == "high" or bool(endpoint.sink_tags)
            if confirmed is None and (identity.is_anonymous or privileged):
                confirmed = (identity, response)
            # An authenticated identity on a medium route without sink tags is its
            # own business: counted as probed, never a finding.

        # Any refused request leaves the endpoint's sequence incomplete: a finding
        # is never emitted from what was not (or could not be) sent.
        if confirmed is not None and not refused_any:
            identity, response = confirmed
            if emit(_build_finding(endpoint=endpoint, url=url, path=path, response=response, identity=identity)):
                findings_emitted += 1

    if dry_run:
        return {
            "dry_run": True,
            "planned_routes": planned_routes,
            "planned_requests": planned_requests,
            "hosts": sorted(hosts),
            **scope.scope_fields(),
        }
    return {
        "dry_run": False,
        "routes_probed": routes_probed,
        "requests_sent": requests_sent,
        "findings_emitted": findings_emitted,
        "skipped_out_of_scope": skipped_out_of_scope,
        **scope.scope_fields(),
    }
