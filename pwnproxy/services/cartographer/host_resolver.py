"""Deterministic post-cache host resolution chain (design D6).

Pure module: applies the ordered host chain AFTER the bundle cache, over
endpoints whose ``source_asset`` was already re-linked by the service to the
current occurrence. The first source with a host wins:

1. ``literal`` / ``config`` — internal bundle facts already published by the
   slicer; the existing host is normalized and its ``host_source`` kept.
2. ``page`` — origin of the page that loaded the asset. The index is
   ``{(hostname, path) -> GET flows}`` keyed by the asset URL in
   ``source_asset`` (``CatalogFlow`` keeps no URL). From the flows of that
   tuple the ones whose page is ``in_scope`` win and inside that group the
   newest ``flow_id``; with none ``in_scope``, the newest flow with valid
   evidence. ``Origin`` beats ``Referer``. Evidence is rejected when it is a
   non-web scheme (``chrome-extension://``, ``null``), a malformed host, or
   the asset's own host while that host is neither ``in_scope`` nor
   ``related``. Chunks without a direct flow inherit through the manifest
   ``from_asset`` chain with a cycle guard.
3. ``asset`` — hostname of ``source_asset`` ONLY when the tentative
   host-level category is ``in_scope``, ``related`` or ``out_of_scope`` (a
   third-party CDN leaves the host empty; an excluded host is published and
   hidden as ``out_of_scope``).
4. Unknown: ``host == ""``, ``host_source == ""`` (category ``unknown``).

Only ``host[:port]`` values are read from the traffic catalog: cookies and
``Authorization`` are never touched here. Every persisted host goes through
:func:`normalize_host` (lowercase, no ``user@``/scheme/path, only the default
port of the scheme dropped; any other ``:port`` is preserved).
"""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import replace
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit

from pwnproxy.services.cartographer.classification import (
    ClassificationContext,
    build_classification_context,
    classify_endpoint,
    is_malformed_host,
    normalize_host,
)
from pwnproxy.services.cartographer.schemas import EndpointCategory, EndpointEntry, HostSource

#: Schemes that denote a web origin for ``Origin``/``Referer``/asset URLs.
_WEB_SCHEMES = frozenset({"http", "https", "ws", "wss"})

#: Host-level tentative categories that allow publishing the asset host (step 4).
_ASSET_HOST_CATEGORIES: frozenset[str] = frozenset({"in_scope", "related", "out_of_scope"})

#: Categories that make an ``Origin``/``Referer`` equal to the asset host count (step 3).
_ASSET_PAGE_HOST_CATEGORIES: frozenset[str] = frozenset({"in_scope", "related"})


# ── Generic field access (dataclasses or dicts) ──────────────────────────────


def _field(obj: Any, name: str, default: Any = "") -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _flow_id(flow: Any) -> int:
    try:
        return int(_field(flow, "flow_id", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _is_get_flow(flow: Any) -> bool:
    return str(_field(flow, "method", "") or "").strip().upper() == "GET"


# ── Host helpers ─────────────────────────────────────────────────────────────


@lru_cache(maxsize=8192)
def _hostname(host: str) -> str:
    """Hostname (port stripped) of a raw or normalized ``host[:port]``."""
    normalized = normalize_host(host)
    if ":" in normalized and not normalized.startswith("["):
        return normalized.rsplit(":", 1)[0]
    return normalized


def _host_category(host: str, context: ClassificationContext | None) -> EndpointCategory:
    """Host-level category of *host* (root path so path rules never decide)."""
    if context is None:
        return "unknown"
    return classify_endpoint(host, "/", "", context)


@lru_cache(maxsize=8192)
def _normalized_evidence_host(raw: str) -> str:
    """Normalized host of an ``Origin``/``Referer`` value, or ``""`` when unusable."""
    text = (raw or "").strip()
    if not text:
        return ""
    if "://" in text:
        scheme = text.split("://", 1)[0].strip().lower()
        if scheme not in _WEB_SCHEMES:
            return ""
    host = normalize_host(text)
    if not host or is_malformed_host(host):
        return ""
    return host


# ── Asset URL helpers ────────────────────────────────────────────────────────


@lru_cache(maxsize=16384)
def _asset_key(url: str) -> str:
    """Comparable key for an asset URL: lowercase authority, no query/fragment."""
    text = (url or "").strip()
    if not text:
        return ""
    parts = urlsplit(text)
    scheme = (parts.scheme or "").lower()
    netloc = (parts.netloc or "").lower()
    path = parts.path or "/"
    if scheme:
        return f"{scheme}://{netloc}{path}"
    if netloc:
        return f"//{netloc}{path}"
    return parts.path


@lru_cache(maxsize=16384)
def _parse_asset_key(key: str) -> tuple[str, str]:
    """``(hostname, path)`` of an asset key; hostname is ``""`` for relative paths."""
    parts = urlsplit(key)
    return (parts.hostname or "").lower(), (parts.path or "/")


@lru_cache(maxsize=8192)
def _asset_host_from_source(asset_url: str) -> str:
    """Persisted host form of a ``source_asset`` URL, or ``""`` when it is not one."""
    text = (asset_url or "").strip()
    if not text:
        return ""
    parts = urlsplit(text)
    scheme = (parts.scheme or "").lower()
    if scheme and scheme not in _WEB_SCHEMES:
        return ""
    if not parts.hostname:
        return ""
    return normalize_host(text)


# ── Page index (step 3) ──────────────────────────────────────────────────────


def build_page_index(traffic_catalog: Any | None) -> dict[tuple[str, str], list[Any]]:
    """Index the catalog's GET flows by their ``(hostname, path)``."""
    index: dict[tuple[str, str], list[Any]] = {}
    flows = getattr(traffic_catalog, "flows", None) or ()
    for flow in flows:
        if not _is_get_flow(flow):
            continue
        host = _hostname(str(_field(flow, "host", "") or ""))
        if not host or is_malformed_host(host):
            continue
        path = str(_field(flow, "path", "/") or "/")
        index.setdefault((host, path), []).append(flow)
    return index


def _build_parent_map(chunk_manifest: Sequence[Any] | None) -> dict[str, tuple[str, ...]]:
    """``from_asset`` ancestry per chunk asset key (D6 chunk chain)."""
    parents: dict[str, list[str]] = {}
    for entry in chunk_manifest or ():
        child = _asset_key(str(_field(entry, "chunk_url", "") or ""))
        parent = _asset_key(str(_field(entry, "from_asset", "") or ""))
        if not child or not parent or child == parent:
            continue
        known = parents.setdefault(child, [])
        if parent not in known:
            known.append(parent)
    return {child: tuple(values) for child, values in parents.items()}


def _flow_page_evidence(
    flow: Any,
    asset_hostname: str,
    asset_counts_as_page: bool,
    context: ClassificationContext | None,
) -> tuple[str, bool]:
    """``(page_host, page_in_scope)`` for one flow, or ``("", False)``."""
    for field_name in ("origin_host", "referer_host"):
        host = _normalized_evidence_host(str(_field(flow, field_name, "") or ""))
        if not host:
            continue
        if not asset_counts_as_page and _hostname(host) == asset_hostname:
            continue
        return host, _host_category(host, context) == "in_scope"
    return "", False


def _page_host_from_flows(
    flows: Sequence[Any],
    asset_hostname: str,
    asset_counts_as_page: bool,
    context: ClassificationContext | None,
) -> str:
    newest_any: tuple[int, str] | None = None
    newest_in_scope: tuple[int, str] | None = None
    for flow in flows:
        host, in_scope = _flow_page_evidence(flow, asset_hostname, asset_counts_as_page, context)
        if not host:
            continue
        flow_id = _flow_id(flow)
        if newest_any is None or flow_id > newest_any[0]:
            newest_any = (flow_id, host)
        if in_scope and (newest_in_scope is None or flow_id > newest_in_scope[0]):
            newest_in_scope = (flow_id, host)
    chosen = newest_in_scope or newest_any
    return chosen[1] if chosen else ""


def _resolve_page_chain(
    asset_url: str,
    page_index: Mapping[tuple[str, str], Sequence[Any]],
    parent_map: Mapping[str, Sequence[str]],
    context: ClassificationContext | None,
    cache: dict[str, tuple[str, HostSource]] | None = None,
) -> tuple[str, HostSource]:
    """Walk the asset and its ``from_asset`` ancestors for page evidence."""
    start = _asset_key(asset_url)
    if not start:
        return "", ""
    if cache is not None:
        cached = cache.get(start)
        if cached is not None:
            return cached
    result = _walk_page_chain(start, page_index, parent_map, context)
    if cache is not None:
        cache[start] = result
    return result


def _walk_page_chain(
    start: str,
    page_index: Mapping[tuple[str, str], Sequence[Any]],
    parent_map: Mapping[str, Sequence[str]],
    context: ClassificationContext | None,
) -> tuple[str, HostSource]:
    visited = {start}
    queue: deque[str] = deque([start])
    while queue:
        current = queue.popleft()
        hostname, path = _parse_asset_key(current)
        if hostname and not is_malformed_host(hostname):
            flows = page_index.get((hostname, path))
            if flows:
                asset_counts = _host_category(hostname, context) in _ASSET_PAGE_HOST_CATEGORIES
                page_host = _page_host_from_flows(flows, hostname, asset_counts, context)
                if page_host:
                    return page_host, "page"
        for parent in parent_map.get(current, ()):
            if parent not in visited:
                visited.add(parent)
                queue.append(parent)
    return "", ""


# ── Endpoint stages ──────────────────────────────────────────────────────────


def _resolve_page_endpoint(
    endpoint: EndpointEntry,
    page_index: Mapping[tuple[str, str], Sequence[Any]],
    parent_map: Mapping[str, Sequence[str]],
    context: ClassificationContext | None,
    page_cache: dict[str, tuple[str, HostSource]] | None = None,
) -> EndpointEntry:
    current_host = (getattr(endpoint, "host", "") or "").strip()
    if current_host:
        normalized = normalize_host(current_host)
        if normalized != endpoint.host:
            return replace(endpoint, host=normalized)
        return endpoint
    page_host, source = _resolve_page_chain(
        getattr(endpoint, "source_asset", "") or "",
        page_index,
        parent_map,
        context,
        page_cache,
    )
    if page_host:
        return replace(endpoint, host=page_host, host_source=source)
    if endpoint.host_source:
        return replace(endpoint, host_source="")
    return endpoint


def _resolve_asset_endpoint(
    endpoint: EndpointEntry,
    context: ClassificationContext | None,
) -> EndpointEntry:
    if (getattr(endpoint, "host", "") or "").strip():
        return endpoint
    if context is None:
        return endpoint
    asset_host = _asset_host_from_source(getattr(endpoint, "source_asset", "") or "")
    if not asset_host:
        return endpoint
    if _host_category(asset_host, context) not in _ASSET_HOST_CATEGORIES:
        return endpoint
    return replace(endpoint, host=asset_host, host_source="asset")


# ── Public API ───────────────────────────────────────────────────────────────


def resolve_page_hosts(
    endpoints: Sequence[EndpointEntry],
    *,
    traffic_catalog: Any | None = None,
    chunk_manifest: Sequence[Any] | None = None,
    context: ClassificationContext | None = None,
    scope_config: Any | None = None,
) -> list[EndpointEntry]:
    """Apply D6 steps 1-3: keep ``literal``/``config`` hosts, resolve ``page``.

    Returns new endpoints; the input sequence is never mutated. Without a
    ``context`` but with ``scope_config`` a classification context is built
    from the scope, the traffic catalog and the given endpoints (used only for
    the ``in_scope`` page preference and the self-host exclusion).
    """
    page_context = context
    if page_context is None and scope_config is not None:
        page_context = build_classification_context(scope_config, traffic_catalog, endpoints)
    page_index = build_page_index(traffic_catalog)
    parent_map = _build_parent_map(chunk_manifest)
    page_cache: dict[str, tuple[str, HostSource]] = {}
    return [
        _resolve_page_endpoint(entry, page_index, parent_map, page_context, page_cache)
        for entry in endpoints
    ]


def resolve_asset_hosts(
    endpoints: Sequence[EndpointEntry],
    *,
    context: ClassificationContext | None = None,
) -> list[EndpointEntry]:
    """Apply D6 step 4 (``asset`` host) to endpoints that still have no host."""
    return [_resolve_asset_endpoint(entry, context) for entry in endpoints]


def resolve_hosts(
    endpoints: Sequence[EndpointEntry],
    *,
    traffic_catalog: Any | None = None,
    chunk_manifest: Sequence[Any] | None = None,
    context: ClassificationContext | None = None,
    scope_config: Any | None = None,
) -> list[EndpointEntry]:
    """Apply the full D6 chain (steps 1-5) as one pure function."""
    resolved = resolve_page_hosts(
        endpoints,
        traffic_catalog=traffic_catalog,
        chunk_manifest=chunk_manifest,
        context=context,
        scope_config=scope_config,
    )
    asset_context = context
    if asset_context is None:
        asset_context = build_classification_context(scope_config, traffic_catalog, resolved)
    return resolve_asset_hosts(resolved, context=asset_context)


__all__ = [
    "build_page_index",
    "resolve_asset_hosts",
    "resolve_hosts",
    "resolve_page_hosts",
]
