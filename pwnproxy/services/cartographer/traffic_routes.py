"""Run rules turning ALL traffic and ALL JS mentions into route rows (D20, J3b).

Pure module (no SQLAlchemy, no database, no network) and NOTHING calls it yet:
J3c wires the run to these rules. What lives here, per the D20 contract:

- **Groups**: traffic flows grouped by ``(authority, normalized path,
  operation_key, method)`` — the method counts now (today ``compute_traffic_diff``
  ignores it); an empty method groups as ``UNKNOWN``, like a mention without
  one. An ``OPTIONS`` group absorbs no mention and confirms nothing:
  if the same route on the same host has another method —whatever the
  operation, the ``/graphql`` preflight carries no body— it produces no row;
  otherwise ONE row whose evidence is forced ``inconclusive``. ``HEAD`` gets
  no special treatment.
- **Repeated block page**: the same ``authority``, status and body fingerprint
  on >= :data:`MIN_BLOCK_PAGE_ROUTES` distinct normalized paths (every method
  except ``OPTIONS``, counting also the rows the JS mentions and the requests
  a page made — those only escape the label). The fingerprint itself is the
  sha256 computed in ``traffic_diff`` (never the body).
- **Matching**: mentions become ``RoutePattern``s (strict host for
  ``literal``/``config``/unknown-source, ``other_hosts`` for ``page``/
  ``asset``/empty) and the groups become ``ConcreteRoute``s whose ``confirmed``
  flag is the group's evidence computed WITHOUT the JS mentions (what a page
  asked already counts). ONE function computes it both here and for each
  row; ``match_routes`` decides who joins whom (most-specific-wins, method,
  evidence tiers). On joining, the evidence is recomputed WITH the JS
  exemption: a repeat-block 403 on a route the JS mentions (or a page asked)
  is own evidence and the row comes out ``blocked``.
- **Rows**: one row per surviving group (field NAMES are the union of its
  flows' request/query keys and its mentions' sanitized keys, ordered by
  levels then alphabetically and capped at :data:`MAX_NAMES_PER_ROW`, never
  values; ``source_asset``/``bundle_offset``/``slice_snippet`` of the FIRST
  joined mention by ``(source_asset, bundle_offset)``; ``host_source`` empty —
  seen in traffic) plus
  one row per mention that joined no group (the ``_compute_shadow`` shape with
  ``evidence="none"``, ``in_js=True``, the method normalized like groups do —
  ``UNKNOWN`` when empty; duplicates kept, the view merges them).
  Traffic rows first sorted by host, path, operation and method; then the
  mentions in input order. Same input, same output.
- **Cap**: :data:`MAX_TRAFFIC_ROWS` counts ONLY what can be trimmed — rows
  neither in the JS nor blocked-confirmed never spend a slot. Trim priority:
  confirmed first, then page-requested, then highest ``hit_count``, then host,
  path, operation and method. What does not fit is counted in ``dropped``;
  nothing is cut silently.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Literal

from pwnproxy.services.cartographer.route_evidence import evidence_from_statuses
from pwnproxy.services.cartographer.route_match import (
    ConcreteRoute,
    RoutePattern,
    match_routes,
)
from pwnproxy.services.cartographer.schemas import EndpointEntry, RiskLevel
from pwnproxy.services.cartographer.traffic_diff import (
    CatalogFlow,
    TrafficCatalog,
    normalize_path_template,
    sanitize_field_key,
)

#: Rows a run keeps for what is NOT in the JS and not blocked-confirmed.
MAX_TRAFFIC_ROWS = 10_000

#: Distinct normalized paths sharing authority+status+fingerprint before the
#: page counts as a repeated block page.
MIN_BLOCK_PAGE_ROUTES = 10

#: Field names kept per row (request bodies and queries; never values).
MAX_NAMES_PER_ROW = 100

#: Type of a route row (D20 kind table; ``EndpointKind`` stays untouched —
#: J3c merges the vocabularies).
RouteKind = Literal["shadow", "blocked", "observed"]

#: Type of a route row's evidence (5 values; ``EndpointEvidence`` stays
#: untouched until J3c).
RouteEvidence = Literal["confirmed", "generic_block", "not_found", "inconclusive", "none"]


@dataclass
class RouteRow:
    """One row of the run: an ``EndpointEntry`` shape (minus ``category``)
    plus ``evidence`` and ``in_js``. The category is decided later (view)."""

    kind: RouteKind
    method: str
    host: str
    path_template: str
    operation_key: str = ""
    source_asset: str = ""
    risk: RiskLevel = "medium"
    body_keys: list[str] = field(default_factory=list)
    query_keys: list[str] = field(default_factory=list)
    required_gates: list[str] = field(default_factory=list)
    sink_tags: list[str] = field(default_factory=list)
    observed_statuses: list[int] = field(default_factory=list)
    hit_count: int = 0
    slice_snippet: str = ""
    semantic_notes: str = ""
    host_source: str = ""
    bundle_offset: int = -1
    evidence: RouteEvidence = "none"
    in_js: bool = False


@dataclass
class TrafficRoutes:
    """Output of :func:`build_traffic_routes`: the rows and what the cap cut."""

    rows: list[RouteRow] = field(default_factory=list)
    dropped: int = 0


@lru_cache(maxsize=65536)
def _cached_sanitize_key(key: str) -> str | None:
    """Memoized :func:`~pwnproxy.services.cartographer.traffic_diff.sanitize_field_key`.

    Pure function; field names repeat across thousands of rows of one run, so
    caching the verdict keeps the name union linear in practice.
    """
    return sanitize_field_key(key)


def _sanitize_list(raw_names: Sequence[str]) -> list[str]:
    """Same output as ``traffic_diff._sanitize_keys``, through the cache."""
    sanitized: list[str] = []
    seen: set[str] = set()
    for key in raw_names:
        cleaned = _cached_sanitize_key(key)
        if cleaned is not None and cleaned not in seen:
            seen.add(cleaned)
            sanitized.append(cleaned)
    return sanitized


def _row_names(raw_names: Sequence[str]) -> list[str]:
    """Sanitized request names ordered by levels (dots) then alphabetically.

    Capped at :data:`MAX_NAMES_PER_ROW`; names only, never values.
    """
    names = set(_sanitize_list(raw_names))
    ordered = sorted(names, key=lambda name: (name.count("."), name))
    return ordered[:MAX_NAMES_PER_ROW]


def _base_risk(kind: RouteKind, access_varies: bool) -> RiskLevel:
    """Base risk of a kind (D20 table): ``observed`` rises to medium when the
    route sometimes answers 401/403 and sometimes succeeds (access_varies)."""
    if kind == "shadow":
        return "medium"
    if kind == "blocked":
        return "high"
    return "medium" if access_varies else "low"


def build_traffic_routes(
    catalog: TrafficCatalog,
    mentions: Sequence[EndpointEntry],
    *,
    max_rows: int = MAX_TRAFFIC_ROWS,
) -> TrafficRoutes:
    """Turn ALL catalog traffic and ALL JS mentions into route rows (D20).

    Args:
        catalog: the run's traffic catalog (flows carry ``authority``,
            ``page_requested`` and ``block_page``).
        mentions: the ``EndpointEntry``s the JS produced, host already
            resolved (``host_source`` decides the matcher's host branch).
        max_rows: cap over the rows that CAN be trimmed (see module docstring).

    Returns:
        :class:`TrafficRoutes` with the rows (traffic first, sorted by host,
        path, operation and method; then the mentions in input order) and the
        count of rows the cap dropped.
    """
    flows = catalog.flows

    # ── Groups by (authority, normalized path, operation_key, method) ────────
    groups: dict[tuple[str, str, str, str], list[CatalogFlow]] = {}
    for flow in flows:
        key = (
            flow.authority,
            normalize_path_template(flow.path),
            flow.operation_key,
            (flow.method or "").strip().upper() or "UNKNOWN",
        )
        groups.setdefault(key, []).append(flow)

    # Routes that exist under another method absorb their OPTIONS groups
    # (whatever the operation: the /graphql preflight carries no body).
    sibling_auth_paths = {(key[0], key[1]) for key in groups if key[3] != "OPTIONS"}

    # ── Repeated block pages: distinct normalized paths per fingerprint ──────
    fingerprint_paths: dict[tuple[str, int, str], set[str]] = {}
    for flow in flows:
        if not flow.block_page or flow.status_code is None or (flow.method or "").strip().upper() == "OPTIONS":
            continue
        key = (flow.authority, flow.status_code, flow.block_page)
        fingerprint_paths.setdefault(key, set()).add(normalize_path_template(flow.path))
    repeated_fingerprints = {key for key, paths in fingerprint_paths.items() if len(paths) >= MIN_BLOCK_PAGE_ROUTES}

    def _is_block_response(flow: CatalogFlow) -> bool:
        """Whether the flow answered with a REPEATED block page."""
        if flow.status_code is None or not flow.block_page:
            return False
        return (flow.authority, flow.status_code, flow.block_page) in repeated_fingerprints

    def _route_evidence(group_flows: Sequence[CatalogFlow], in_js: bool) -> RouteEvidence:
        """The group's D20 evidence — the ONE function both sites use.

        ``in_js`` toggles the JS-mention exemption; page-requested flows
        ALWAYS exempt themselves: a 403 HTML body on a route a browser page
        asked is own evidence, so a group of nothing but repeated blocks a
        page visited comes out ``confirmed`` (and the matcher may join it).
        Repeated block pages set aside otherwise. Never ``"none"`` for a
        traffic row: it was asked, silence is open.
        """
        exempt = in_js or any(flow.page_requested for flow in group_flows)
        pool: list[int] = []
        has_block = False
        for flow in group_flows:
            flagged = _is_block_response(flow)
            has_block = has_block or flagged
            if flow.status_code is None or (flagged and not exempt):
                continue
            pool.append(flow.status_code)
        derived = evidence_from_statuses(pool)
        if derived == "confirmed":
            return "confirmed"
        if has_block and not exempt:
            return "generic_block"
        return "inconclusive" if derived == "none" else derived

    # ── Groups -> matcher routes (evidence WITHOUT the JS mentions) ──────────
    group_keys = list(groups.keys())
    concrete_routes: list[ConcreteRoute] = []
    group_statuses: list[list[int]] = []
    for key in group_keys:
        group_flows = groups[key]
        concrete_routes.append(
            ConcreteRoute(
                host=key[0],
                path_template=key[1],
                method=key[3],
                operation_key=key[2],
                confirmed=_route_evidence(group_flows, False) == "confirmed",
            )
        )
        group_statuses.append(sorted({flow.status_code for flow in group_flows if flow.status_code is not None}))

    # ── Mentions -> patterns, then THE matcher ───────────────────────────────
    patterns: list[RoutePattern] = []
    for entry in mentions:
        if entry.host:
            hosts: tuple[str, ...] = (entry.host,)
            # literal / config / host with no known source: strict, port
            # included; page/asset mentions also try confirmed foreign hosts.
            other_hosts = entry.host_source in ("page", "asset")
        else:
            # Empty host: no own hosts, foreign ones only when confirmed.
            hosts = ()
            other_hosts = True
        patterns.append(
            RoutePattern(
                path_template=entry.path_template,
                method=(entry.method or "").strip().upper() or "UNKNOWN",
                operation_key=entry.operation_key,
                hosts=hosts,
                other_hosts=other_hosts,
            )
        )
    matches = match_routes(patterns, concrete_routes)

    joined_by_group: dict[int, list[int]] = {index: [] for index in range(len(group_keys))}
    matched_mentions: set[int] = set()
    for mention_index, route_indices in enumerate(matches):
        if route_indices:
            matched_mentions.add(mention_index)
            for route_index in route_indices:
                joined_by_group[route_index].append(mention_index)

    # ── One row per surviving group ──────────────────────────────────────────
    # Each record keeps its trim rank ALONGSIDE its row: sorting can never
    # cross indices (a rank that describes another row trims the wrong ones).
    traffic_records: list[tuple[tuple[int, int, int, str, str, str, str], RouteRow]] = []
    for route_index, key in enumerate(group_keys):
        authority, normalized_path, operation_key, method = key
        if method == "OPTIONS" and (authority, normalized_path) in sibling_auth_paths:
            continue  # absorbed: another method serves this route
        group_flows = groups[key]
        mention_indices = joined_by_group[route_index]
        in_js = bool(mention_indices)
        page_requested = any(flow.page_requested for flow in group_flows)
        statuses = group_statuses[route_index]

        # Evidence WITH the JS exemption — the SAME function the matcher used
        # with ``in_js=False`` (what a page asked already counted there too).
        evidence: RouteEvidence = "inconclusive" if method == "OPTIONS" else _route_evidence(group_flows, in_js)

        has_auth_block = any(status in (401, 403) for status in statuses)
        has_success = any(status < 400 for status in statuses)
        if in_js and evidence != "confirmed":
            kind: RouteKind = "shadow"
        elif has_auth_block and not has_success:
            kind = "blocked"
        else:
            kind = "observed"
        access_varies = kind == "observed" and has_auth_block and has_success

        # First joined mention BY (source_asset, bundle_offset) (D20) feeds
        # asset/offset/snippet.
        first = None
        if mention_indices:
            first = min(
                (mentions[index] for index in mention_indices),
                key=lambda entry: (entry.source_asset, entry.bundle_offset),
            )
        raw_body_names: list[str] = []
        raw_query_names: list[str] = []
        gates: set[str] = set()
        tags: set[str] = set()
        for entry in (mentions[index] for index in mention_indices):
            raw_body_names.extend(entry.body_keys)
            raw_query_names.extend(entry.query_keys)
            gates.update(entry.required_gates)
            tags.update(entry.sink_tags)
        for flow in group_flows:
            raw_body_names.extend(flow.request_schema.keys())
            raw_query_names.extend(flow.query_keys)

        traffic_records.append(
            (
                (
                    0 if evidence == "confirmed" else 1,
                    0 if page_requested else 1,
                    -len(group_flows),
                    authority,
                    normalized_path,
                    operation_key,
                    method,
                ),
                RouteRow(
                    kind=kind,
                    method=method,
                    host=authority,
                    path_template=normalized_path,
                    operation_key=operation_key,
                    source_asset=first.source_asset if first else "",
                    risk=_base_risk(kind, access_varies),
                    body_keys=_row_names(raw_body_names),
                    query_keys=_row_names(raw_query_names),
                    required_gates=sorted(gates),
                    sink_tags=sorted(tags),
                    observed_statuses=statuses,
                    hit_count=len(group_flows),
                    slice_snippet=first.slice_snippet if first else "",
                    semantic_notes="",
                    host_source="",
                    bundle_offset=first.bundle_offset if first else -1,
                    evidence=evidence,
                    in_js=in_js,
                ),
            )
        )

    # Output order: host, path, operation, method — ranks travel with rows.
    traffic_records.sort(
        key=lambda record: (
            record[1].host,
            record[1].path_template,
            record[1].operation_key,
            record[1].method,
        )
    )

    # ── Cap: only what can be trimmed spends a slot ──────────────────────────
    # The ranked positions beyond the budget are dropped; membership is a SET,
    # never a linear scan per row. Protected rows (in the JS, or blocked AND
    # confirmed) always survive whatever the budget says.
    budget = max(max_rows, 0)
    excess_positions = sorted(
        (
            position
            for position, (_, row) in enumerate(traffic_records)
            if not (row.in_js or (row.kind == "blocked" and row.evidence == "confirmed"))
        ),
        key=lambda position: traffic_records[position][0],
    )[budget:]
    removed = set(excess_positions)
    dropped = len(excess_positions)

    rows: list[RouteRow] = [row for position, (_, row) in enumerate(traffic_records) if position not in removed]

    # ── One row per mention that joined no group (the _compute_shadow shape) ─
    for mention_index, entry in enumerate(mentions):
        if mention_index in matched_mentions:
            continue
        rows.append(
            RouteRow(
                kind="shadow",
                method=(entry.method or "").strip().upper() or "UNKNOWN",
                host=entry.host,
                path_template=entry.path_template,
                operation_key=entry.operation_key,
                source_asset=entry.source_asset,
                risk=entry.risk,
                body_keys=_sanitize_list(entry.body_keys),
                query_keys=_sanitize_list(entry.query_keys),
                required_gates=list(entry.required_gates),
                sink_tags=list(entry.sink_tags),
                observed_statuses=list(entry.observed_statuses),
                hit_count=entry.hit_count,
                slice_snippet=entry.slice_snippet,
                semantic_notes=entry.semantic_notes,
                host_source=entry.host_source,
                bundle_offset=entry.bundle_offset,
                evidence="none",
                in_js=True,
            )
        )
    return TrafficRoutes(rows=rows, dropped=dropped)
