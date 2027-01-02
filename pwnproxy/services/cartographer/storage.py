"""SQLite persistence for the JS application cartographer.

Ten tables per session database (``cartographer.db`` next to ``traffic.db``):

- ``cartographer_runs``            — one row per run (lifecycle + counters).
- ``cartographer_endpoints``       — discovered HTTP endpoints of a run.
- ``cartographer_ghost_fields``    — unsent / blind-write entity fields.
- ``cartographer_chunks``          — lazy-chunk & source-map manifest entries.
- ``cartographer_websockets``      — WebSocket routes of a run.
- ``cartographer_boundaries``      — trust-boundary crossings of a run.
- ``cartographer_bundle_cache``    — parsed-bundle cache keyed by SHA-256.
- ``cartographer_slice_llm_cache`` — LLM slice annotations keyed by SHA-1.
- ``cartographer_discards``        — branch discards (audit log, additive).
- ``cartographer_node_labels``     — LLM labels per tree branch.

Patterns follow :mod:`pwnproxy.services.crawler.storage`: dedicated
metadata (never shares ``Base.metadata``), ``PRAGMA journal_mode=WAL`` on
creation and an **additive** ``PRAGMA table_info`` pass that adds missing
columns to pre-existing databases instead of recreating them.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, get_args

from sqlalchemy import Boolean, Index, Integer, String, Text, and_, func, insert, or_, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.sql import text

from pwnproxy.services.cartographer.classification import is_targetable_host
from pwnproxy.services.cartographer.discards import (
    LIVE_STATUSES,
    DiscardSet,
    LiveDiscard,
    count_new_discarded,
    place_rows,
)
from pwnproxy.services.cartographer.merge import (
    MergeRecord,
    group_inferred_hosts,
    is_current_analysis_rules,
    is_older_rules,
    merge_boundaries,
    merge_chunks,
    merge_endpoints,
    merge_ghost_fields,
    merge_websockets,
    record_identity,
    with_candidate_hosts,
)
from pwnproxy.services.cartographer.merge_sections import (
    endpoint_sort_key,
    is_visible_category,
    signal_frequencies,
)
from pwnproxy.services.cartographer.route_evidence import (
    access_varies,
    apply_fused_verdict,
    apply_view_evidence,
    confirmed_or_in_js,
    evidence_from_statuses,
    in_js_from_data,
)
from pwnproxy.services.cartographer.run_merge import merge_session_rows
from pwnproxy.services.cartographer.schemas import (
    HIDDEN_CATEGORIES,
    LLM_PROMPT_VERSION,
    NODE_LABEL_PROMPT_VERSION,
    SLICER_VERSION,
    BoundaryEntry,
    CartographerRunSummary,
    ChunkManifestEntry,
    EndpointCategory,
    EndpointEntry,
    EndpointKind,
    GhostFieldEntry,
    NodeLabel,
    WebSocketRouteEntry,
)
from pwnproxy.services.cartographer.tested_view import (
    ProbeOverlay,
    resolve_tested_overlay,
)
from pwnproxy.services.cartographer.traffic_diff import normalize_stored_path_template
from pwnproxy.services.cartographer.tree import (
    LEVEL_CATEGORY,
    LEVEL_HOST,
    LEVEL_PATH,
    NodeNotFound,
    NodeRef,
    build_tree_level,
    canonical_segments,
    chunk_loaded_from_map,
    empty_node_level,
    empty_tree_envelope,
    filter_rows_for_node,
    node_trail,
    parse_node_id,
)
from pwnproxy.services.cartographer.view_cache import (
    EndpointKey,
    EndpointView,
    bump_generation,
    cache_generation,
    engine_build_lock,
    get_cached_view,
    make_view_key,
    put_cached_view,
)

logger = logging.getLogger(__name__)

#: Sections accepted by :meth:`CartographerStorage.get_map`.
MAP_SECTIONS = ("all", "summary", "endpoints", "ghost_fields", "chunks", "websockets", "boundaries")

#: The eight view categories, in the frozen vocabulary order:
#: every ``category_counts`` map carries exactly these keys.
_ALL_CATEGORIES: tuple[str, ...] = tuple(get_args(EndpointCategory))

#: The view kinds, in vocabulary order: every ``kind_counts`` map carries
#: exactly these keys (built from ``schemas`` so a new kind adds itself).
_ALL_KINDS: tuple[str, ...] = tuple(get_args(EndpointKind))

#: Row ids per primary-key snippet lookup batch (SQLite bind limits).
_SNIPPET_ID_CHUNK = 500

#: Hosts per node-label read batch (SQLite bind limits, same order as the
#: snippet chunk): a category read with dozens of hosts stays ONE query.
_NODE_LABEL_HOST_CHUNK = 500

#: Bulk-write batch size (Core inserts and the rewrite run in batches of
#: 500 parameter sets: tens of thousands of rows never cross the event loop
#: in one piece — the stall budget keeps every stall under 100 ms).
_INSERT_BATCH = 500

#: Row-read batch for the first-run search inside ``save_run``: materializing
#: every historic row of a session in the event loop at once stalled it for
#: ~100 ms; each batch is folded in a worker thread instead.
_READ_BATCH = 2000

#: Write-back: always writes ``category``; fills ``host`` ONLY when the
#: stored host is empty, and writes ``host_source`` only when it filled (a row
#: that already had a host keeps its host AND its host_source). Never deletes
#: rows and never rewrites any other column (the snippet is not touched). The
#: WHERE guard skips rows whose row is already identical (SQLite rewrites the
#: whole row — snippet included — on every UPDATE it doesn't skip).
_WRITE_BACK_SQL = text(
    """
    UPDATE cartographer_endpoints
    SET category = :category,
        host = CASE WHEN host = '' THEN :host ELSE host END,
        host_source = CASE
            WHEN host = '' AND :host <> '' THEN :host_source
            ELSE host_source
        END
    WHERE id = :row_id
      AND (category <> :category OR (host = '' AND :host <> ''))
    """
)


@dataclass(frozen=True)
class SessionEndpointRow:
    """One persisted endpoint row of a session (read side of the write-back).

    The entry never carries ``slice_snippet`` (the light read does not load
    the column): the write-back only resolves host and classifies, it never
    rewrites snippets.
    """

    row_id: int
    run_id: str
    entry: EndpointEntry


@dataclass(frozen=True)
class EndpointRewrite:
    """Write-back instruction for one persisted endpoint row.

    ``save_run`` applies it in the SAME transaction as the new run: it writes
    ``category`` on every row, fills ``host`` only if the stored host is empty
    (and only then writes ``host_source``). :class:`CartographerStorage`
    enforces those guards in SQL, so a rewrite that computes a different host
    for a row that already has one never changes it.
    """

    row_id: int
    category: str
    host: str = ""
    host_source: str = ""


class CartographerBase(DeclarativeBase):
    """Dedicated metadata so cartographer tables never leak into traffic.db."""


# ── ORM ──────────────────────────────────────────────────────────────────────


class RunORM(CartographerBase):
    __tablename__ = "cartographer_runs"

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(120), index=True, default="")
    status: Mapped[str] = mapped_column(String(20), default="running")
    llm_status: Mapped[str] = mapped_column(String(20), default="skipped")
    llm_note: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[str] = mapped_column(String(40), default="")
    finished_at: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    bundles_scanned: Mapped[int] = mapped_column(Integer, default=0)
    bundles_from_cache: Mapped[int] = mapped_column(Integer, default=0)
    bundles_truncated: Mapped[int] = mapped_column(Integer, default=0)
    static_assets_fetched: Mapped[int] = mapped_column(Integer, default=0)
    slices_total: Mapped[int] = mapped_column(Integer, default=0)
    #: Semantic-pass counters (additive columns; legacy rows read ``0``).
    slices_per_asset_capped: Mapped[int] = mapped_column(Integer, default=0)
    link_table_slices_demoted: Mapped[int] = mapped_column(Integer, default=0)
    shadow_endpoints_count: Mapped[int] = mapped_column(Integer, default=0)
    blocked_endpoints_count: Mapped[int] = mapped_column(Integer, default=0)
    unsent_ghost_fields_count: Mapped[int] = mapped_column(Integer, default=0)
    blind_write_fields_count: Mapped[int] = mapped_column(Integer, default=0)
    lazy_chunks_hidden_count: Mapped[int] = mapped_column(Integer, default=0)
    websockets_count: Mapped[int] = mapped_column(Integer, default=0)
    high_risk_boundaries_count: Mapped[int] = mapped_column(Integer, default=0)
    #: View-rules version (``""`` in legacy rows; additive column).
    rules_version: Mapped[str] = mapped_column(Text, default="")
    #: Run totals (additive columns, NULL in old-format runs — a run whose
    #: ``observed_endpoints_count`` is NULL writes NULL in the three endpoint
    #: run-total columns too; readers decide the view path by this field).
    observed_endpoints_count: Mapped[int | None] = mapped_column(
        Integer, nullable=True, default=None
    )
    unconfirmed_endpoints_count: Mapped[int | None] = mapped_column(
        Integer, nullable=True, default=None
    )
    traffic_rows_dropped: Mapped[int | None] = mapped_column(
        Integer, nullable=True, default=None
    )


class EndpointORM(CartographerBase):
    __tablename__ = "cartographer_endpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(64), index=True)
    kind: Mapped[str] = mapped_column(String(20), default="shadow")
    method: Mapped[str] = mapped_column(String(10), default="GET")
    host: Mapped[str] = mapped_column(String(255), default="")
    path_template: Mapped[str] = mapped_column(Text, default="")
    operation_key: Mapped[str] = mapped_column(String(255), default="")
    source_asset: Mapped[str] = mapped_column(Text, default="")
    risk: Mapped[str] = mapped_column(String(10), default="medium")
    body_keys: Mapped[str] = mapped_column(Text, default="[]")
    query_keys: Mapped[str] = mapped_column(Text, default="[]")
    required_gates: Mapped[str] = mapped_column(Text, default="[]")
    sink_tags: Mapped[str] = mapped_column(Text, default="[]")
    observed_statuses: Mapped[str] = mapped_column(Text, default="[]")
    hit_count: Mapped[int] = mapped_column(Integer, default=0)
    slice_snippet: Mapped[str] = mapped_column(Text, default="")
    semantic_notes: Mapped[str] = mapped_column(Text, default="")
    #: View classification and host provenance (additive columns; a
    #: legacy row gets ``unknown`` / ``""``), plus the anchor position.
    category: Mapped[str] = mapped_column(String(20), default="unknown")
    host_source: Mapped[str] = mapped_column(String(20), default="")
    bundle_offset: Mapped[int] = mapped_column(Integer, default=-1)
    #: Evidence trio (additive columns; NULL in old-format rows). Note
    #: ``in_js`` is THREE-state in SQL: ``IS NULL`` (old format / unknown),
    #: ``= 1`` and ``= 0`` are different cases — NULL is not False.
    #: ``first_run_id`` answers "was this row on the map when the branch was
    #: discarded?"; it is never published by ``/map`` nor ``/tree``.
    evidence: Mapped[str | None] = mapped_column(String(20), nullable=True, default=None)
    in_js: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=None)
    first_run_id: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)


class GhostFieldORM(CartographerBase):
    __tablename__ = "cartographer_ghost_fields"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(64), index=True)
    direction: Mapped[str] = mapped_column(String(30), default="unsent_entity_field")
    entity_family: Mapped[str] = mapped_column(String(120), default="")
    write_method: Mapped[str] = mapped_column(String(10), default="POST")
    write_host: Mapped[str] = mapped_column(String(255), default="")
    write_path_template: Mapped[str] = mapped_column(Text, default="")
    read_host: Mapped[str] = mapped_column(String(255), default="")
    read_path_template: Mapped[str] = mapped_column(Text, default="")
    field_key: Mapped[str] = mapped_column(String(120), default="")
    operation_key: Mapped[str] = mapped_column(String(255), default="")
    inferred_value_type: Mapped[str] = mapped_column(String(20), default="unknown")
    classification: Mapped[str] = mapped_column(String(10), default="medium")
    sample_write_flow_id: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    sample_read_flow_id: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)


class ChunkORM(CartographerBase):
    __tablename__ = "cartographer_chunks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(64), index=True)
    chunk_url: Mapped[str] = mapped_column(Text)
    from_asset: Mapped[str] = mapped_column(Text, default="")
    chunk_label: Mapped[str] = mapped_column(String(160), default="")
    priority_score: Mapped[int] = mapped_column(Integer, default=0)
    loaded_in_traffic: Mapped[bool] = mapped_column(Boolean, default=False)
    fetched: Mapped[bool] = mapped_column(Boolean, default=False)
    truncated_in_traffic: Mapped[bool] = mapped_column(Boolean, default=False)
    sourcemap_status: Mapped[str] = mapped_column(String(20), default="none")


class WebsocketORM(CartographerBase):
    __tablename__ = "cartographer_websockets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(64), index=True)
    scheme: Mapped[str] = mapped_column(String(5), default="wss")
    url_template: Mapped[str] = mapped_column(Text, default="")
    source_asset: Mapped[str] = mapped_column(Text, default="")
    inband_actions: Mapped[str] = mapped_column(Text, default="[]")
    auth_mode: Mapped[str] = mapped_column(String(40), default="")
    slice_snippet: Mapped[str] = mapped_column(Text, default="")


class BoundaryORM(CartographerBase):
    __tablename__ = "cartographer_boundaries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(64), index=True)
    boundary_type: Mapped[str] = mapped_column(String(40), default="postmessage")
    source_asset: Mapped[str] = mapped_column(Text, default="")
    offset: Mapped[int] = mapped_column(Integer, default=0)
    callback_name: Mapped[str] = mapped_column(String(160), default="")
    callback_resolved_hops: Mapped[int] = mapped_column(Integer, default=0)
    war_exposed: Mapped[bool] = mapped_column(Boolean, default=False)
    checks_origin: Mapped[bool] = mapped_column(Boolean, default=False)
    forwards_to_ipc: Mapped[bool] = mapped_column(Boolean, default=False)
    nullable_strict_equality_risk: Mapped[bool] = mapped_column(Boolean, default=False)
    risk: Mapped[str] = mapped_column(String(10), default="medium")
    slice_snippet: Mapped[str] = mapped_column(Text, default="")
    semantic_notes: Mapped[str] = mapped_column(Text, default="")


class BundleCacheORM(CartographerBase):
    __tablename__ = "cartographer_bundle_cache"

    bundle_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    slicer_version: Mapped[str] = mapped_column(String(20), primary_key=True)
    parsed_json: Mapped[str] = mapped_column(Text, default="{}")
    updated_at: Mapped[str] = mapped_column(String(40), default="")


class SliceLLMCacheORM(CartographerBase):
    __tablename__ = "cartographer_slice_llm_cache"

    slice_sha1: Mapped[str] = mapped_column(String(40), primary_key=True)
    prompt_version: Mapped[str] = mapped_column(String(20), primary_key=True)
    model_id: Mapped[str] = mapped_column(String(120), primary_key=True)
    annotation_json: Mapped[str] = mapped_column(Text, default="{}")
    updated_at: Mapped[str] = mapped_column(String(40), default="")


class NodeLabelORM(CartographerBase):
    """LLM labels per tree branch of a host.

    The composite key ``(host, path_prefix, prompt_version, model_id)``
    deliberately carries NO ``category``: a branch's category can change
    between runs while what the routes do (the label's meaning) does not, so
    a category-free key maximizes cache reuse. ``path_prefix`` is the exact
    canonical prefix the tree publishes (``""`` for the host node).
    """

    __tablename__ = "cartographer_node_labels"

    host: Mapped[str] = mapped_column(String(255), primary_key=True)
    path_prefix: Mapped[str] = mapped_column(Text, primary_key=True)
    prompt_version: Mapped[str] = mapped_column(String(20), primary_key=True)
    model_id: Mapped[str] = mapped_column(String(120), primary_key=True)
    label: Mapped[str] = mapped_column(Text, default="")
    rationale: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    created_at: Mapped[str] = mapped_column(String(40), default="")


class DiscardORM(CartographerBase):
    """Branch discards of a session: append-only audit rows.

    No row is ever deleted. A partial unique index keeps at most one live
    discard (``proposed``/``active``) per ``(host, path_prefix)`` key, so two
    concurrent creations collide in the database (``IntegrityError`` -> 409
    in the API) instead of racing on a prior ``SELECT``.
    """

    __tablename__ = "cartographer_discards"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host: Mapped[str] = mapped_column(String(255), default="")
    path_prefix: Mapped[str] = mapped_column(Text, default="")
    reason: Mapped[str] = mapped_column(String(40), default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="proposed")
    created_by: Mapped[str] = mapped_column(String(10), default="agent")
    decided_by: Mapped[str | None] = mapped_column(String(10), nullable=True, default=None)
    created_at: Mapped[str] = mapped_column(String(40), default="")
    decided_at: Mapped[str | None] = mapped_column(String(40), nullable=True, default=None)
    decided_run_id: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
    rows_at_decision: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)

    __table_args__ = (
        Index(
            "uq_cartographer_discards_live_key",
            "host",
            "path_prefix",
            unique=True,
            sqlite_where=text("status IN ('proposed', 'active')"),
        ),
    )


#: Endpoint columns read by the map view: everything EXCEPT ``slice_snippet``
#: (snippets are ~3 KB per row in real sessions and are only fetched for the
#: rows of the returned page).
_LIGHT_ENDPOINT_COLUMNS = (
    EndpointORM.id,
    EndpointORM.run_id,
    EndpointORM.kind,
    EndpointORM.method,
    EndpointORM.host,
    EndpointORM.path_template,
    EndpointORM.operation_key,
    EndpointORM.source_asset,
    EndpointORM.risk,
    EndpointORM.body_keys,
    EndpointORM.query_keys,
    EndpointORM.required_gates,
    EndpointORM.sink_tags,
    EndpointORM.observed_statuses,
    EndpointORM.hit_count,
    EndpointORM.semantic_notes,
    EndpointORM.category,
    EndpointORM.host_source,
    EndpointORM.bundle_offset,
    EndpointORM.evidence,
    EndpointORM.in_js,
    EndpointORM.first_run_id,
)

#: Field names of ``_LIGHT_ENDPOINT_COLUMNS`` in the same order: the light read
#: materializes each row as a plain tuple in the event loop and rebuilds the
#: merge dicts inside ``asyncio.to_thread`` (no SQLAlchemy object crosses
#: threads).
_LIGHT_ROW_FIELDS = (
    "id",
    "run_id",
    "kind",
    "method",
    "host",
    "path_template",
    "operation_key",
    "source_asset",
    "risk",
    "body_keys",
    "query_keys",
    "required_gates",
    "sink_tags",
    "observed_statuses",
    "hit_count",
    "semantic_notes",
    "category",
    "host_source",
    "bundle_offset",
    "evidence",
    "in_js",
    "first_run_id",
)

#: Ghost-field and chunk columns read with the view: the connection
#: evidence travels inside the cached ``EndpointView``, read once per build as
#: plain tuples that are merged in the worker thread.
_LIGHT_GHOST_COLUMNS = (
    GhostFieldORM.id,
    GhostFieldORM.run_id,
    GhostFieldORM.direction,
    GhostFieldORM.entity_family,
    GhostFieldORM.write_method,
    GhostFieldORM.write_host,
    GhostFieldORM.write_path_template,
    GhostFieldORM.read_host,
    GhostFieldORM.read_path_template,
    GhostFieldORM.field_key,
    GhostFieldORM.operation_key,
    GhostFieldORM.inferred_value_type,
    GhostFieldORM.classification,
    GhostFieldORM.sample_write_flow_id,
    GhostFieldORM.sample_read_flow_id,
)

#: Field names of ``_LIGHT_GHOST_COLUMNS`` in the same order.
_LIGHT_GHOST_FIELDS = (
    "id",
    "run_id",
    "direction",
    "entity_family",
    "write_method",
    "write_host",
    "write_path_template",
    "read_host",
    "read_path_template",
    "field_key",
    "operation_key",
    "inferred_value_type",
    "classification",
    "sample_write_flow_id",
    "sample_read_flow_id",
)

_LIGHT_CHUNK_COLUMNS = (
    ChunkORM.id,
    ChunkORM.run_id,
    ChunkORM.chunk_url,
    ChunkORM.from_asset,
    ChunkORM.chunk_label,
    ChunkORM.priority_score,
    ChunkORM.loaded_in_traffic,
    ChunkORM.fetched,
    ChunkORM.truncated_in_traffic,
    ChunkORM.sourcemap_status,
)

#: Field names of ``_LIGHT_CHUNK_COLUMNS`` in the same order.
_LIGHT_CHUNK_FIELDS = (
    "id",
    "run_id",
    "chunk_url",
    "from_asset",
    "chunk_label",
    "priority_score",
    "loaded_in_traffic",
    "fetched",
    "truncated_in_traffic",
    "sourcemap_status",
)


#: Every cartographer table, in creation order.
_ALL_TABLES = (
    RunORM.__table__,
    EndpointORM.__table__,
    GhostFieldORM.__table__,
    ChunkORM.__table__,
    WebsocketORM.__table__,
    BoundaryORM.__table__,
    BundleCacheORM.__table__,
    SliceLLMCacheORM.__table__,
    DiscardORM.__table__,
    NodeLabelORM.__table__,
)


def _column_ddl(column) -> str:
    """DDL fragment used by the additive migration (``ALTER TABLE ADD COLUMN``).

    SQLite cannot add a PRIMARY KEY column after the fact, so PK columns are
    never emitted here (an old database always kept its keys).
    """
    if isinstance(column.type, Boolean):
        base = "BOOLEAN"
        null_clause = "" if column.nullable else " NOT NULL"
        default = " DEFAULT 0" if not column.nullable else ""
        return f"{base}{null_clause}{default}".strip()
    if isinstance(column.type, Integer):
        base = "INTEGER"
        if column.nullable:
            return base
        value = column.default.arg if column.default is not None else 0
        return f"{base} NOT NULL DEFAULT {value}"
    # String / Text family.
    base = "TEXT"
    if column.nullable:
        return base
    value = column.default.arg if column.default is not None else ""
    if isinstance(value, str):
        return f"{base} NOT NULL DEFAULT '{value}'"
    return f"{base} NOT NULL DEFAULT ''"


def _load_json_list(raw: Any) -> list:
    """Deserialize a JSON text column defensively (bad blob -> empty list)."""
    if not raw or raw == "[]":
        return []
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _current_node_label_model_id() -> str:
    """``model_id`` the tree read keys node labels by: the CURRENT one.

    Resolved with the SAME rule the labeling pass uses — the config's
    providers, its fallback chain and :func:`...semantic.resolve_model_id` —
    but WITHOUT building an LLM client: the read only needs the configured
    model id, and constructing a client opens an ``httpx`` client (and loads
    its TLS trust store) on every read for nothing. The read path must stay
    cheap whatever the config says. Local imports on purpose: ``semantic``
    imports this module, so a top-level import would cycle. Never raises —
    any config problem falls back to ``"default"`` and the tree simply reads
    without labels.
    """
    try:
        from pwnproxy.ai.llm.config import load_llm_config
        from pwnproxy.ai.llm.providers import build_providers, resolve_chain
        from pwnproxy.services.cartographer.semantic import resolve_model_id

        settings = load_llm_config()
        settings.validate_providers()
        providers = build_providers(settings)
        chain = resolve_chain(settings)
        # The same shape ``resolve_model_id`` reads off a client: the provider
        # registry (in registry order) and the chain that answers first.
        stand_in = SimpleNamespace(_providers=providers, _chain=chain)
        return resolve_model_id(stand_in, "")  # type: ignore[arg-type]
    except Exception:  # malformed config, broken provider registry: read anyway
        logger.debug("node-label model resolution failed; keying by 'default'", exc_info=True)
        return "default"


@dataclass(frozen=True)
class _RunSelection:
    """Runs of one map/tree read, oldest first."""

    run_rows: list[RunORM]
    ordinals: dict[str, int]
    run_ids: list[str]


@dataclass(frozen=True)
class DiscardView:
    """Everything the discard counters need from ONE read.

    ``view`` is the cached endpoint view over every run of the session (all
    categories, no request filters), ``ordinals`` maps each run id to its
    ordinal in ``_select_runs`` order (oldest first) and ``latest_run_id`` is
    the newest run — the ``decided_run_id`` a fresh decision stores.
    """

    view: EndpointView
    ordinals: Mapping[str, int]
    latest_run_id: str


async def _select_runs(
    session: AsyncSession,
    *,
    run_id: str | None,
    session_id: str | None,
) -> _RunSelection | None:
    """Runs to read: an explicit ``run_id`` or every run of the session.

    ONE function decides this for ``get_map`` and ``get_tree``. Returns
    ``None`` when there is nothing to read (unknown ``run_id`` or no run at
    all); every section coalesces over the returned runs, oldest first.

    ``session_id`` is **informational only** and never filters: each session
    has its own ``cartographer.db``, so every run inside it belongs to that
    session whatever name the row carries. Renaming a session leaves the old
    name in its rows, and a read that filtered by it would answer an empty
    map — the history would look deleted.
    """
    if run_id is not None:
        anchor = await session.get(RunORM, run_id)
        if anchor is None:
            return None
        run_rows = [anchor]
    else:
        query = select(RunORM).order_by(RunORM.started_at, RunORM.run_id)
        run_rows = list((await session.execute(query)).scalars().all())
    if not run_rows:
        return None
    ordinals = {row.run_id: index for index, row in enumerate(run_rows)}
    run_ids = [row.run_id for row in run_rows]
    return _RunSelection(run_rows=run_rows, ordinals=ordinals, run_ids=run_ids)


# ── Storage ──────────────────────────────────────────────────────────────────


class CartographerStorage:
    """Async repository over a session's ``cartographer.db``.

    One instance per engine; all methods are coroutines. Writes happen in
    single transactions (``save_run`` inserts the run row and every child
    entry atomically), reads never mutate.
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine
        self._factory = async_sessionmaker(engine, expire_on_commit=False)

    @property
    def engine(self) -> AsyncEngine:
        """The async engine this repository reads and writes."""
        return self._engine

    # -- schema ---------------------------------------------------------------

    async def create_table(self) -> None:
        """Create every cartographer table (idempotent), enable WAL and run
        the additive migration for pre-existing tables missing columns."""
        async with self._engine.begin() as conn:
            await conn.run_sync(
                lambda sync_conn: CartographerBase.metadata.create_all(sync_conn, checkfirst=True)
            )
        # WAL: the worker writes while the API process reads. Best effort.
        try:
            async with self._engine.begin() as conn:
                await conn.execute(text("PRAGMA journal_mode=WAL"))
        except Exception:  # pragma: no cover - platform dependent
            logger.debug("could not enable WAL on cartographer db", exc_info=True)
        if await self._additive_migration():
            # A migration rewrites existing rows' values (new column defaults):
            # any cached view built before it is stale.
            bump_generation(self._engine)

    async def _additive_migration(self) -> int:
        """Add columns missing from pre-existing tables (never recreates them).

        Returns:
            How many columns were added (0 when the schema was already current).
        """
        added = 0
        async with self._engine.begin() as conn:
            for table in _ALL_TABLES:
                result = await conn.execute(
                    text(f"SELECT name FROM pragma_table_info('{table.name}')")
                )
                existing = {row[0] for row in result.fetchall()}
                if not existing:
                    continue  # table was just created complete
                wanted = {column.name: column for column in table.columns}
                for name, column in wanted.items():
                    if name in existing or column.primary_key:
                        continue
                    ddl = _column_ddl(column)
                    await conn.execute(text(f"ALTER TABLE {table.name} ADD COLUMN {name} {ddl}"))
                    added += 1
                    logger.info("Migrated %s table: added %s column", table.name, name)
        return added

    # -- write ------------------------------------------------------------------

    async def save_run(
        self,
        summary: CartographerRunSummary,
        *,
        endpoints: Sequence[EndpointEntry] = (),
        ghost_fields: Sequence[GhostFieldEntry] = (),
        chunks: Sequence[ChunkManifestEntry] = (),
        websockets: Sequence[WebSocketRouteEntry] = (),
        boundaries: Sequence[BoundaryEntry] = (),
        endpoint_rewrites: Sequence[EndpointRewrite] = (),
    ) -> None:
        """Persist a run and all of its entries in ONE atomic transaction.

        ``endpoint_rewrites`` is the write-back computed by the service
        over every persisted endpoint row of the session; it runs inside the
        same transaction (a failure rolls back the run and the write-back
        together) and never deletes rows or rewrites anything but ``category``,
        and ``host``/``host_source`` when the stored host is empty.
        """
        # ``summary.to_dict()`` carries at most one key the table has no
        # column for: ``static_assets_skipped`` (the strict-harvest count,
        # present only for a strict run and kept in the task result, not in
        # the database — no migration). Every other key IS a column.
        run_data = summary.to_dict()
        run_data.pop("static_assets_skipped", None)
        run_row = RunORM(**run_data)
        # An old-format run (null observed count) stores NULL in the three
        # evidence columns even though ``EndpointEntry`` defaults them.
        new_format = summary.observed_endpoints_count is not None
        prepared = (
            await asyncio.to_thread(
                _prepare_endpoint_rows, summary.run_id, endpoints, new_format=new_format
            )
            if endpoints
            else []
        )
        async with self._factory() as session:
            async with session.begin():
                # FIRST WRITE of the transaction: SQLite opens the transaction
                # and takes the write lock WITH it, so the rewrite and the
                # first-run search below all run inside. Everything preparable
                # was prepared before this point (worker thread).
                session.add(run_row)
                await session.flush()
                for entry in ghost_fields:
                    data = entry.to_dict()
                    session.add(
                        GhostFieldORM(
                            run_id=summary.run_id,
                            direction=data["direction"],
                            entity_family=data["entity_family"],
                            write_method=data["write_method"],
                            write_host=data["write_host"],
                            write_path_template=data["write_path_template"],
                            read_host=data["read_host"],
                            read_path_template=data["read_path_template"],
                            field_key=data["field_key"],
                            operation_key=data["operation_key"],
                            inferred_value_type=data["inferred_value_type"],
                            classification=data["classification"],
                            sample_write_flow_id=data["sample_write_flow_id"],
                            sample_read_flow_id=data["sample_read_flow_id"],
                        )
                    )
                for entry in chunks:
                    data = entry.to_dict()
                    session.add(
                        ChunkORM(
                            run_id=summary.run_id,
                            chunk_url=data["chunk_url"],
                            from_asset=data["from_asset"],
                            chunk_label=data["chunk_label"],
                            priority_score=data["priority_score"],
                            loaded_in_traffic=data["loaded_in_traffic"],
                            fetched=data["fetched"],
                            truncated_in_traffic=data["truncated_in_traffic"],
                            sourcemap_status=data["sourcemap_status"],
                        )
                    )
                for entry in websockets:
                    data = entry.to_dict()
                    session.add(
                        WebsocketORM(
                            run_id=summary.run_id,
                            scheme=data["scheme"],
                            url_template=data["url_template"],
                            source_asset=data["source_asset"],
                            inband_actions=json.dumps(data["inband_actions"]),
                            auth_mode=data["auth_mode"],
                            slice_snippet=data["slice_snippet"],
                        )
                    )
                for entry in boundaries:
                    data = entry.to_dict()
                    session.add(
                        BoundaryORM(
                            run_id=summary.run_id,
                            boundary_type=data["boundary_type"],
                            source_asset=data["source_asset"],
                            offset=data["offset"],
                            callback_name=data["callback_name"],
                            callback_resolved_hops=data["callback_resolved_hops"],
                            war_exposed=data["war_exposed"],
                            checks_origin=data["checks_origin"],
                            forwards_to_ipc=data["forwards_to_ipc"],
                            nullable_strict_equality_risk=data["nullable_strict_equality_risk"],
                            risk=data["risk"],
                            slice_snippet=data["slice_snippet"],
                            semantic_notes=data["semantic_notes"],
                        )
                    )
                if endpoint_rewrites:
                    rewrites = [
                        {
                            "row_id": rewrite.row_id,
                            "category": rewrite.category,
                            "host": rewrite.host,
                            "host_source": rewrite.host_source,
                        }
                        for rewrite in endpoint_rewrites
                    ]
                    # The rewrite goes in batches too (same stall budget).
                    for start in range(0, len(rewrites), _INSERT_BATCH):
                        await session.execute(
                            _WRITE_BACK_SQL, rewrites[start : start + _INSERT_BATCH]
                        )
                # Order inside the transaction: run row -> rewrite ->
                # first-run search (it must see the hosts the rewrite filled)
                # -> endpoint rows. Rows are inserted with Core in batches, in
                # the order received.
                if prepared and new_format:
                    await self._assign_first_run_ids(session, summary, prepared)
                if prepared:
                    statement = insert(EndpointORM)
                    params_only = [params for params, _, _ in prepared]
                    for start in range(0, len(params_only), _INSERT_BATCH):
                        await session.execute(statement, params_only[start : start + _INSERT_BATCH])
        # New run rows and the write-back (which rewrites rows of older
        # runs in the same transaction) both invalidate every cached view of
        # this engine.
        bump_generation(self._engine)

    async def _assign_first_run_ids(
        self,
        session: AsyncSession,
        summary: CartographerRunSummary,
        prepared: list[tuple[dict[str, Any], tuple[str, str, str, str], bool]],
    ) -> None:
        """Fill ``first_run_id`` of the qualified rows of a NEW-format run.

        Runs INSIDE the save transaction, AFTER the write-back (which can
        fill the host of a previous run's key — the search must see it). P is
        the run before this one in ``_select_runs`` order (the view's order);
        the just-inserted run row is excluded by id so it never reads itself
        as P.

        - P new-format: inherit the ``first_run_id`` of its row with the same
          view key (several rows of the run sharing the key: the oldest one);
          with no row or a null value, fall back to P's ``shadow`` row with
          the same path and another method (a JS-only mention whose method
          was corrected — GET -> POST — keeps its origin so a discard does
          not read the route as new), else this run.
        - P old-format (or no earlier run at all): the OLDEST run of the
          session where the key was confirmed or in the JS, derived
          over ONE pass of the historic rows (never a query per key), with the
          same shadow-path fallback; with no hit, this run.

        Rows that are neither confirmed nor in the JS keep NULL (an image
        that only ever answered 404 carries no origin: without this rule it
        would surface as new in every run). Keys are the view's, with the
        path collapsed, on BOTH sides.
        """
        own_run_id = summary.run_id
        qualified = [(params, key) for params, key, qualifies in prepared if qualifies]
        if not qualified:
            return
        # Every earlier run of THIS database: one database per session, so the
        # stored session name is history (a rename leaves the old name in the
        # rows) and never a filter — filtering by it would make the run after
        # a rename inherit nothing from the runs before it.
        earlier = (
            await session.execute(
                select(RunORM.run_id, RunORM.observed_endpoints_count)
                .where(RunORM.run_id != own_run_id)
                .order_by(RunORM.started_at, RunORM.run_id)
            )
        ).all()
        if earlier and earlier[-1].observed_endpoints_count is not None:
            run_order = [row.run_id for row in earlier]
            previous_cols = (
                EndpointORM.id,
                EndpointORM.method,
                EndpointORM.host,
                EndpointORM.path_template,
                EndpointORM.operation_key,
                EndpointORM.first_run_id,
                EndpointORM.kind,
            )
            # Batched read: materializing every row of P in the loop at once
            # stalled it for ~100 ms; each batch is folded in a worker thread
            # and only the small partial maps cross back.
            key_map: dict[tuple[str, str, str, str], tuple[tuple[int, int], str]] = {}
            shadow_path_map: dict[tuple[str, str, str], tuple[tuple[int, int], str]] = {}
            last_id = 0
            while True:
                batch = (
                    await session.execute(
                        select(*previous_cols)
                        .where(
                            EndpointORM.run_id == earlier[-1].run_id,
                            EndpointORM.id > last_id,
                        )
                        .order_by(EndpointORM.id)
                        .limit(_READ_BATCH)
                    )
                ).all()
                if not batch:
                    break
                last_id = batch[-1].id
                partial, partial_shadows = await asyncio.to_thread(
                    _previous_run_key_batch, batch, run_order
                )
                for key, candidate in partial.items():
                    current = key_map.get(key)
                    if current is None or candidate < current:
                        key_map[key] = candidate
                for path_key, candidate in partial_shadows.items():
                    current = shadow_path_map.get(path_key)
                    if current is None or candidate < current:
                        shadow_path_map[path_key] = candidate
            for params, key in qualified:
                found = key_map.get(key)
                if found is None:
                    # GET -> POST correction (rules 2.1): a JS-only mention of P
                    # under the same path but another method keeps its origin —
                    # the route was there before, and a discard covers a path
                    # prefix, so the corrected route must not read as new.
                    found = shadow_path_map.get(key[1:])
                inherited = found[1] if found is not None else None
                params["first_run_id"] = inherited if inherited is not None else own_run_id
            return
        earlier_ids = [row.run_id for row in earlier]
        history_cols = (
            EndpointORM.id,
            EndpointORM.run_id,
            EndpointORM.kind,
            EndpointORM.source_asset,
            EndpointORM.observed_statuses,
            EndpointORM.method,
            EndpointORM.host,
            EndpointORM.path_template,
            EndpointORM.operation_key,
        )
        # Same batched read for the old-P walk: one pass over the historic
        # rows, but never tens of thousands of Row objects assembled in the
        # event loop at once.
        rank = {run_id: index for index, run_id in enumerate(earlier_ids)}
        earliest_index: dict[tuple[str, str, str, str], int] = {}
        shadow_earliest_index: dict[tuple[str, str, str], int] = {}
        last_id = 0
        while earlier_ids:
            batch = (
                await session.execute(
                    select(*history_cols)
                    .where(
                        EndpointORM.run_id.in_(earlier_ids),
                        EndpointORM.id > last_id,
                    )
                    .order_by(EndpointORM.id)
                    .limit(_READ_BATCH)
                )
            ).all()
            if not batch:
                break
            last_id = batch[-1].id
            partial, partial_shadows = await asyncio.to_thread(
                _signal_batch_fold, batch, rank
            )
            for key, index in partial.items():
                current = earliest_index.get(key)
                if current is None or index < current:
                    earliest_index[key] = index
            for path_key, index in partial_shadows.items():
                current = shadow_earliest_index.get(path_key)
                if current is None or index < current:
                    shadow_earliest_index[path_key] = index
        earliest = {
            key: earlier_ids[index] for key, index in earliest_index.items()
        }
        shadow_earliest = {
            path_key: earlier_ids[index] for path_key, index in shadow_earliest_index.items()
        }
        for params, key in qualified:
            origin = earliest.get(key)
            if origin is None:
                origin = shadow_earliest.get(key[1:])
            params["first_run_id"] = origin if origin is not None else own_run_id

    # -- caches ---------------------------------------------------------------

    async def get_cached_bundle(self, bundle_sha256: str, slicer_version: str = SLICER_VERSION) -> dict[str, Any] | None:
        """Parsed-bundle cache lookup; ``None`` on miss or corrupt blob."""
        async with self._factory() as session:
            row = await session.get(BundleCacheORM, (bundle_sha256, slicer_version))
            if row is None:
                return None
            try:
                payload = json.loads(row.parsed_json)
            except (TypeError, ValueError):
                return None
            return payload if isinstance(payload, dict) else None

    async def put_cached_bundle(self, bundle_sha256: str, payload: dict[str, Any], slicer_version: str = SLICER_VERSION) -> None:
        """Store (or replace) a parsed bundle under ``(sha256, slicer_version)``."""
        now = _utc_now_iso()
        async with self._factory() as session:
            async with session.begin():
                row = await session.get(BundleCacheORM, (bundle_sha256, slicer_version))
                if row is None:
                    session.add(
                        BundleCacheORM(
                            bundle_sha256=bundle_sha256,
                            slicer_version=slicer_version,
                            parsed_json=json.dumps(payload),
                            updated_at=now,
                        )
                    )
                else:
                    row.parsed_json = json.dumps(payload)
                    row.updated_at = now

    async def get_cached_slice_annotation(
        self, slice_sha1: str, model_id: str, prompt_version: str = LLM_PROMPT_VERSION
    ) -> dict[str, Any] | None:
        """LLM annotation lookup keyed by ``(slice, prompt version, model)``."""
        async with self._factory() as session:
            row = await session.get(SliceLLMCacheORM, (slice_sha1, prompt_version, model_id))
            if row is None:
                return None
            try:
                payload = json.loads(row.annotation_json)
            except (TypeError, ValueError):
                return None
            return payload if isinstance(payload, dict) else None

    async def put_cached_slice_annotation(
        self, slice_sha1: str, model_id: str, annotation: dict[str, Any], prompt_version: str = LLM_PROMPT_VERSION
    ) -> None:
        """Store (or replace) one slice annotation."""
        now = _utc_now_iso()
        async with self._factory() as session:
            async with session.begin():
                row = await session.get(SliceLLMCacheORM, (slice_sha1, prompt_version, model_id))
                if row is None:
                    session.add(
                        SliceLLMCacheORM(
                            slice_sha1=slice_sha1,
                            prompt_version=prompt_version,
                            model_id=model_id,
                            annotation_json=json.dumps(annotation),
                            updated_at=now,
                        )
                    )
                else:
                    row.annotation_json = json.dumps(annotation)
                    row.updated_at = now

    async def get_cached_node_labels(
        self,
        host: str,
        model_id: str,
        prompt_version: str = NODE_LABEL_PROMPT_VERSION,
    ) -> dict[str, NodeLabel]:
        """Every cached LLM label of one host, indexed by ``path_prefix``.

        One bulk query per host: the tree read calls this once per host per
        request — never once per node — and looks each branch up with an
        exact ``dict.get(path_prefix)``. An unknown host/model generation
        simply answers ``{}``: reads never trigger a live LLM call.
        """
        labels = await self.get_cached_node_labels_bulk(
            [host], model_id, prompt_version
        )
        return labels.get(host, {})

    async def get_cached_node_labels_bulk(
        self,
        hosts: Sequence[str],
        model_id: str,
        prompt_version: str = NODE_LABEL_PROMPT_VERSION,
    ) -> dict[str, dict[str, NodeLabel]]:
        """Cached LLM labels of MANY hosts, in as few queries as the host list allows.

        The tree read opens a category level holding dozens of hosts: one
        query per host would make the read's cost grow with the number of
        hosts (forty round trips for a forty-host category). The hosts are
        read in batches of :data:`_NODE_LABEL_HOST_CHUNK` over one session,
        so a category read is ONE query for any realistic host count. Hosts
        with no label are simply absent from the result; an unknown model or
        prompt version answers ``{}`` (reads never trigger a live LLM call).
        """
        unique = list(dict.fromkeys(hosts))
        if not unique:
            return {}
        async with self._factory() as session:
            result: dict[str, dict[str, NodeLabel]] = {}
            for start in range(0, len(unique), _NODE_LABEL_HOST_CHUNK):
                chunk = unique[start : start + _NODE_LABEL_HOST_CHUNK]
                query = select(NodeLabelORM).where(
                    NodeLabelORM.host.in_(chunk),
                    NodeLabelORM.prompt_version == prompt_version,
                    NodeLabelORM.model_id == model_id,
                )
                rows = (await session.execute(query)).scalars().all()
                for row in rows:
                    result.setdefault(row.host, {})[row.path_prefix] = NodeLabel(
                        path_prefix=row.path_prefix,
                        label=row.label,
                        rationale=row.rationale,
                    )
            return result

    async def put_node_labels(
        self,
        host: str,
        model_id: str,
        labels: Sequence[NodeLabel],
        prompt_version: str = NODE_LABEL_PROMPT_VERSION,
    ) -> None:
        """Upsert one host's whole label batch in a single transaction.

        Rows that already exist keep their key (and their ``created_at``);
        their ``label``/``rationale`` are replaced. Nothing is ever deleted —
        labels of other hosts (or of other prefixes of this host) survive
        untouched, so the cache only grows.
        """
        if not labels:
            return
        now = _utc_now_iso()
        async with self._factory() as session:
            async with session.begin():
                for item in labels:
                    row = await session.get(
                        NodeLabelORM, (host, item.path_prefix, prompt_version, model_id)
                    )
                    if row is None:
                        session.add(
                            NodeLabelORM(
                                host=host,
                                path_prefix=item.path_prefix,
                                prompt_version=prompt_version,
                                model_id=model_id,
                                label=item.label,
                                rationale=item.rationale,
                                created_at=now,
                            )
                        )
                    else:
                        row.label = item.label
                        row.rationale = item.rationale

    async def _node_labels_for(
        self, node_ref: NodeRef | None, ordered_rows: Sequence[MergeRecord]
    ) -> dict[str, dict[str, str]]:
        """LLM labels for ONE tree read: ONE batched cached read for its hosts.

        The root reads none (category nodes never carry a label); a category
        level reads every host present in its rows; a host/path level reads
        its single opened host. The hosts are read together
        (:meth:`get_cached_node_labels_bulk`) so a category level costs one
        query whatever the number of hosts. Best-effort by contract: any
        failure (label table missing on an old database, unresolvable model)
        answers ``{}`` so the tree is served with every ``llm_label`` at
        ``None`` instead of failing the read — reads never make a live LLM
        call.
        """
        try:
            if node_ref is None:
                return {}
            if node_ref.level == LEVEL_CATEGORY:
                hosts = sorted({str(record.data.get("host") or "") for record in ordered_rows})
            else:
                hosts = [node_ref.host]
            model_id = _current_node_label_model_id()
            cached_by_host = await self.get_cached_node_labels_bulk(hosts, model_id)
            labels: dict[str, dict[str, str]] = {}
            for host, cached in cached_by_host.items():
                kept = {prefix: item.label for prefix, item in cached.items() if item.label}
                if kept:
                    labels[host] = kept
            return labels
        except Exception:
            logger.debug(
                "node labels unavailable for this read; serving tree without llm_label",
                exc_info=True,
            )
            return {}

    # -- reads ------------------------------------------------------------------

    async def get_latest_run(self, session_id: str | None = None) -> CartographerRunSummary | None:
        """Most recently started run (``session_id``: informational, never filters).

        One database per session: every run inside it belongs to that session
        whatever name the row carries, and filtering by the stored name would
        empty the map of a session renamed before this process started.
        """
        async with self._factory() as session:
            query = select(RunORM).order_by(RunORM.started_at.desc())
            rows = (await session.execute(query)).scalars().all()
            if not rows:
                return None
            return _row_to_summary(rows[0])

    async def has_completed_run(self) -> bool:
        """Whether ANY run of this session reached ``completed``.

        One read-only existence check (never the latest row only): a session
        whose last pass ``failed`` still has the map an earlier ``completed``
        pass produced, so the caller can tell "no map at all" from "the map
        is the previous one".
        """
        async with self._factory() as session:
            found = await session.scalar(
                select(RunORM.run_id).where(RunORM.status == "completed").limit(1)
            )
        return found is not None

    async def read_session_endpoints(
        self, *, session_id: str | None = None
    ) -> list[SessionEndpointRow]:
        """Every persisted endpoint row of a session, without its snippet.

        Read side of the write-back: the service resolves hosts and
        classifies these rows with the context of the new run and hands
        the resulting :class:`EndpointRewrite` list back to :meth:`save_run`,
        which applies it in the same transaction. ``slice_snippet`` is never
        loaded (the entry carries the default ``""``): the write-back never
        rewrites snippets.

        Only rows whose ``in_js`` is NULL or true are read: those are the only
        old rows the fused view still uses (traffic rows without the mark are
        withdrawn), so the rewrite skips the rest. In SQL the three states
        stay distinct — ``IS NULL`` (old format / unknown), ``= 1`` and
        ``= 0``; NULL is not False. The row objects are built in a worker
        thread (a real session carries up to 39,000 of them).

        ``session_id`` is **informational only** and never filters: one
        database per session, every row inside it belongs to that session
        whatever name the row carries (a rename leaves the old name in).
        """
        async with self._factory() as session:
            query = select(*_LIGHT_ENDPOINT_COLUMNS).join(
                RunORM, RunORM.run_id == EndpointORM.run_id
            )
            query = query.where(
                or_(EndpointORM.in_js.is_(None), EndpointORM.in_js == 1)
            )
            query = query.order_by(EndpointORM.id)
            rows = (await session.execute(query)).all()
            return await asyncio.to_thread(_assemble_session_rows, rows)

    async def get_map(
        self,
        *,
        section: str = "all",
        risk: str | None = None,
        kind: str | None = None,
        host: str | None = None,
        category: str | None = None,
        include_hidden: bool = False,
        include_discarded: bool = False,
        exclude_kinds: AbstractSet[str] | None = None,
        limit: int = 100,
        offset: int = 0,
        run_id: str | None = None,
        session_id: str | None = None,
        tested: bool | None = None,
    ) -> dict[str, Any]:
        """Read-side projection: summary of one run plus COALESCED sections.

        Without an explicit ``run_id`` the list sections fuse every run of the
        session by stable entity keys (latest non-empty wins, collections
        union — see :mod:`pwnproxy.services.cartographer.merge`), so re-running
        any phase never hides previously stored annotations; when more than one
        run contributes, the additive envelope key ``merged_run_ids`` lists
        them oldest-first. ``summary`` always describes the latest run.

        Endpoint view, in this order: persisted classification →
        normal merge over the UNION of every run → grouping of inferred-host
        duplicates (skipped for an explicit ``run_id``, which is raw history)
        → ``can_target`` computed per row from its final host (view-only, never
        persisted) → ``category``/``include_hidden`` filter → host/kind/risk filter →
        sort order (rarity computed over the visible, already grouped set) →
        ``limit``/``offset``. ``category_counts`` carries the eight category
        counts of the endpoint section after grouping, respecting host (by
        host or ``candidate_hosts``), kind and risk, and ignoring ``category``,
        ``include_hidden``, ``limit`` and ``offset``; ``kind_counts`` is the
        same request without ``kind`` (respecting risk, host, category,
        hidden and discarded; both are ``None`` with an existing run and a
        ``section`` that does not include ``endpoints``: no data, not a false
        zero). Endpoint snippets are fetched only for the
        returned page (by primary key, from the rows the light read already
        identified).

        Args:
            section: ``"all"`` or exactly one of the other
                :data:`MAP_SECTIONS`; anything else raises ``ValueError``.
            risk: Filter applied to ``endpoints.risk``,
                ``ghost_fields.classification`` and ``boundaries.risk``.
            kind: Filter applied to ``endpoints.kind`` only.
            host: Filter applied to ``endpoints.host`` (it also matches any
                element of ``candidate_hosts``), ``ghost_fields.write_host``/
                ``read_host`` and the hostname of every ``chunks``/
                ``websockets`` URL.
            category: Explicit endpoint category (one of the eight); an
                explicit category wins over ``include_hidden``.
            include_hidden: When false (default), hidden categories are
                excluded from the returned endpoint rows (counted in
                ``category_counts``, never deleted).
            include_discarded: When false (default), rows and ghost fields
                covered by an active discard are excluded from the returned
                lists (counted in ``discarded_count`` /
                ``discarded_ghost_fields_count``, never deleted). Turning it
                on never moves a row: placement is the same in both modes.
            exclude_kinds: INTERNAL kind-exclusion set applied before the
                page is cut (plugin readers keep leads behind thousands of
                normal rows). Neither REST nor MCP publishes it and
                it changes neither counter: ``kind_counts`` ignores it.
            tested: When ``true``/``false``, keep only the rows that did /
                did not receive an answered probe (the published ``tested``
                signal); omitted keeps every row, each carrying its own
                ``tested`` value. It filters like any other row filter (the
                counters respect it) and never changes the order;
                ``tested_count`` always describes the request WITHOUT it.
            limit/offset: Pagination applied to each list section, after
                filtering.
            run_id: Explicit run anchored view (no coalescing, no grouping);
                an unknown id yields the empty envelope (``has_run: False``),
                never an error.
            session_id: Restricts the runs considered for the coalesced view.

        Returns:
            Envelope dict; ``has_run`` is ``False`` when there is no run at
            all (or the requested one does not exist), in which case every
            other field is empty/``None`` and ``category_counts`` has all
            eight counters at zero (``kind_counts`` its kind counters at
            zero); with a run and no ``endpoints`` section, both are ``None``.
        """
        if section not in MAP_SECTIONS:
            raise ValueError(f"Unknown cartographer section: {section!r}")
        empty_envelope: dict[str, Any] = {
            "has_run": False,
            "run_id": None,
            "summary": None,
            "endpoints": [],
            "ghost_fields": [],
            "chunks": [],
            "websockets": [],
            "boundaries": [],
            "category_counts": _zero_category_counts(),
            # no run -> the kind counters are 0, like ``category_counts``.
            "kind_counts": _zero_kind_counts(),
            # no run -> the three counters are 0, like ``category_counts``.
            "discarded_count": 0,
            "discarded_new_count": 0,
            "discarded_ghost_fields_count": 0,
            # No run -> nothing was ever read: the tested trio is ``null``
            # (no data), never a false zero.
            "tested_count": None,
            "tested_since": None,
            "tested_truncated": None,
        }
        async with self._factory() as session:
            # Captured BEFORE the run set is read: a write landing while this
            # read runs must never leave a view cached under the newer
            # generation (see :mod:`...cartographer.view_cache`).
            generation = cache_generation(self._engine)
            # Runs are collected oldest-first by the shared selection helper
            # The summary keeps describing the LATEST run honestly,
            # while every section coalesces across all of them by stable entity
            # keys (monotonicity: a degraded re-run never destroys previously
            # stored data — see :mod:`...cartographer.merge`).
            selection = await _select_runs(
                session, run_id=run_id, session_id=session_id
            )
            if selection is None:
                return empty_envelope
            run_rows = selection.run_rows
            ordinals = selection.ordinals
            run_ids = selection.run_ids
            latest_row = run_rows[-1]

            def include(name: str) -> bool:
                return section == "all" or section == name
            envelope: dict[str, Any] = {
                "has_run": True,
                "run_id": latest_row.run_id,
                "summary": _row_to_summary(latest_row).to_dict() if include("summary") else None,
                "endpoints": [],
                "ghost_fields": [],
                "chunks": [],
                "websockets": [],
                "boundaries": [],
                # ``None`` (no data, not a false zero) unless the endpoint
                # section is part of this read.
                "category_counts": None,
                # ``None`` unless the endpoint section is part of this read.
                "kind_counts": None,
                # ``None`` (no data) unless the matching section is read.
                "discarded_count": None,
                "discarded_new_count": None,
                "discarded_ghost_fields_count": None,
                # Filled only when the endpoints section is part of this read
                # (an explicit ``run_id`` still carries them: what was tested
                # belongs to the session, not to a single run).
                "tested_count": None,
                "tested_since": None,
                "tested_truncated": None,
            }
            if len(run_rows) > 1:
                # Additive provenance of the coalesced view; single-run reads
                # keep the classic envelope shape untouched.
                envelope["merged_run_ids"] = list(run_ids)

            # the discard table is only read when the projection has
            # endpoints or ghost fields (the other sections do not change).
            discards = (
                await self._load_discards(session)
                if include("endpoints") or include("ghost_fields")
                else DiscardSet()
            )

            async def records_for(model, mapper):
                rows = (
                    await session.execute(select(model).where(model.run_id.in_(run_ids)))
                ).scalars().all()
                return [
                    MergeRecord(data=mapper(row), row_id=row.id, run_ordinal=ordinals[row.run_id])
                    for row in rows
                ]

            if include("endpoints"):
                (
                    endpoints,
                    category_counts,
                    kind_counts,
                    discarded_count,
                    discarded_new_count,
                    tested_total,
                    tested_overlay,
                ) = await self._read_endpoints(
                    session,
                    run_rows=run_rows,
                    ordinals=ordinals,
                    run_ids=run_ids,
                    explicit_run_id=run_id,
                    generation=generation,
                    risk=risk,
                    kind=kind,
                    host=host,
                    category=category,
                    include_hidden=include_hidden,
                    include_discarded=include_discarded,
                    exclude_kinds=exclude_kinds,
                    limit=limit,
                    offset=offset,
                    discards=discards,
                    tested=tested,
                )
                envelope["endpoints"] = endpoints
                envelope["category_counts"] = category_counts
                envelope["kind_counts"] = kind_counts
                envelope["discarded_count"] = discarded_count
                envelope["discarded_new_count"] = discarded_new_count
                envelope["tested_count"] = tested_total
                envelope["tested_since"] = tested_overlay.since
                envelope["tested_truncated"] = tested_overlay.truncated

            if include("ghost_fields"):
                merged = merge_ghost_fields(await records_for(GhostFieldORM, _ghost_dict))
                if risk is not None:
                    merged = [m for m in merged if m.data.get("classification") == risk]
                if host is not None:
                    merged = [
                        m for m in merged
                        if m.data.get("write_host") == host or m.data.get("read_host") == host
                    ]
                visible: list[dict[str, Any]] = []
                hidden_count = 0
                for m in merged:
                    hidden = discards.ghost_field_discarded(m.data)
                    if hidden:
                        hidden_count += 1
                        if not include_discarded:
                            continue
                    row = dict(m.data)
                    row["discarded"] = hidden
                    visible.append(row)
                envelope["ghost_fields"] = visible[offset : offset + limit]
                envelope["discarded_ghost_fields_count"] = hidden_count

            if include("chunks"):
                merged = merge_chunks(await records_for(ChunkORM, _chunk_dict))
                if host is not None:
                    merged = [
                        m for m in merged
                        if _url_hostname(str(m.data.get("chunk_url", ""))) == host.lower()
                    ]
                envelope["chunks"] = [m.data for m in merged[offset : offset + limit]]

            if include("websockets"):
                merged = merge_websockets(await records_for(WebsocketORM, _websocket_dict))
                if host is not None:
                    merged = [
                        m for m in merged
                        if _url_hostname(str(m.data.get("url_template", ""))) == host.lower()
                    ]
                envelope["websockets"] = [m.data for m in merged[offset : offset + limit]]

            if include("boundaries"):
                # Risk-first ordering, same idea as endpoints: the map is
                # consumed top-down, so the most dangerous boundaries must
                # survive pagination. Within the risk tier: web-exposed first,
                # then origin-unchecked (False/0 sorts first), then
                # IPC-forwarding, then nullable-equality risk; row id keeps it
                # stable.
                merged = merge_boundaries(await records_for(BoundaryORM, _boundary_dict))
                if risk is not None:
                    merged = [m for m in merged if m.data.get("risk") == risk]
                envelope["boundaries"] = [m.data for m in merged[offset : offset + limit]]
            return envelope

    async def get_tree(
        self,
        *,
        node: str | None = None,
        risk: str | None = None,
        kind: str | None = None,
        host: str | None = None,
        category: str | None = None,
        include_hidden: bool = False,
        include_discarded: bool = False,
        limit: int = 100,
        offset: int = 0,
        run_id: str | None = None,
        session_id: str | None = None,
        full: bool = False,
        tested: bool | None = None,
    ) -> dict[str, Any]:
        """One level of the endpoint tree over the SAME view as :meth:`get_map`.

        Contract: root (``node is None``) -> categories -> hosts -> path
        trie, one level per call. Uses the shared merged view (cached per
        engine) and the same filter/count rules as ``get_map``; the CPU part
        runs in a worker thread. Connections (source assets, ghost-field
        entities, shared identifier key names) are built only for ``host`` and
        ``path`` nodes, from the connection evidence cached in the view of the
        same run set. Opening a hidden-category node is the explicit request:
        it reads the same rows as ``include_hidden=True``; every other
        filter still applies, and an explicit ``category`` that differs from
        the node's still answers not-found.

        The envelope carries ``trail``: the ordered node ids from the category
        down to the requested node (this one included, ``[]`` at the root) —
        exactly the ids ``children`` returns when opening the tree one level
        at a time with the same filters. Every side of the connection
        ``entities`` and every ``shared_id_keys`` outside route carries the
        trail of the deepest node holding that route in the filtered view, or
        ``null`` when the route is not in the view.

        Active discards are applied AFTER the cache, through the same
        placement pass as ``get_map``. Opening a node wholly covered by an
        active discard implies ``include_discarded=True``; a node that exists
        only in the discard-free view (all its rows hidden or moved to another
        host) answers ``200`` with lists empty, counters at zero and its
        ``discarded_count`` instead of ``404``.

        ``full=True`` exposes the endpoint rows of the page complete (the
        ``/map`` row shape plus the tree's ``discard``/``node`` annotations)
        instead of the compact shape; the winning snippet is resolved for the
        page rows only, never for the whole view.

        Raises:
            InvalidNodeId: malformed ``node`` id (a ``ValueError`` subclass).
            NodeNotFound: well-formed ``node`` with no row under the filters,
                neither in this placement nor in the discard-free view.
        """
        node_ref = parse_node_id(node) if node is not None else None
        if node_ref is not None and node_ref.category in HIDDEN_CATEGORIES:
            include_hidden = True
        async with self._factory() as session:
            generation = cache_generation(self._engine)
            selection = await _select_runs(
                session, run_id=run_id, session_id=session_id
            )
            if selection is None:
                return empty_tree_envelope()
            discards = await self._load_discards(session)
            view, view_key = await self._load_endpoint_view(
                session,
                run_rows=selection.run_rows,
                ordinals=selection.ordinals,
                run_ids=selection.run_ids,
                explicit_run_id=run_id,
                generation=generation,
            )
            # The published ``tested`` signal of this session: the meta keys
            # first, the annotation rows only on a cache miss, paired off the
            # event loop under ``(view key, tested_version)``. Reads write
            # nothing and a session database without the tables answers an
            # empty state (never an error).
            tested_overlay = await resolve_tested_overlay(
                self._engine, view_key, view.rows, session
            )
            opened_host: str | None = None
            if node_ref is not None and node_ref.level in (LEVEL_HOST, LEVEL_PATH):
                opened_host = node_ref.host
                node_segments = (
                    canonical_segments(node_ref.path_prefix)
                    if node_ref.level == LEVEL_PATH
                    else ()
                )
                if discards.has_active_cover(node_ref.host, node_segments):
                    include_discarded = True
            picked = await asyncio.to_thread(
                _select_endpoint_rows,
                view,
                discards=discards,
                risk=risk,
                kind=kind,
                host=host,
                category=category,
                include_hidden=include_hidden,
                include_discarded=include_discarded,
                ordinals=selection.ordinals,
                explicit_read=run_id is not None,
                opened_host=opened_host,
                node_ref=node_ref,
                tested=tested,
                tested_flags=tested_overlay.published,
            )
            if node_ref is not None:
                if picked.node_state == _NODE_MISSING:
                    raise NodeNotFound(node_ref)
                # ONE cached label read per host for the whole request (never
                # per node, never a live LLM call on read).
                node_labels = await self._node_labels_for(node_ref, picked.ordered)
                if picked.node_state == _NODE_EMPTY:
                    # No filtered rows here: the trail is the structural chain
                    # in the discard-free view (the placement has nothing).
                    level = empty_node_level(
                        node_ref,
                        discards=discards,
                        trail=node_trail(view.rows, view.segments, node_ref),
                        tested_records=picked.tested_records,
                        segments=picked.segments,
                        node_labels=node_labels,
                    )
                else:
                    level = await asyncio.to_thread(
                        build_tree_level,
                        picked.ordered,
                        node=node_ref,
                        sort_keys=picked.sort_keys,
                        segments=picked.segments,
                        ghost_fields=view.ghost_fields,
                        chunk_loaded_from=view.chunk_loaded_from,
                        limit=limit,
                        offset=offset,
                        discards=discards,
                        discarded_ids=picked.discarded_ids,
                        full=full,
                        tested_records=picked.tested_records,
                        node_labels=node_labels,
                    )
            else:
                level = await asyncio.to_thread(
                    build_tree_level,
                    picked.ordered,
                    node=None,
                    sort_keys=picked.sort_keys,
                    segments=picked.segments,
                    ghost_fields=view.ghost_fields,
                    chunk_loaded_from=view.chunk_loaded_from,
                    limit=limit,
                    offset=offset,
                    discards=discards,
                    discarded_ids=picked.discarded_ids,
                    tested_records=picked.tested_records,
                )
            page_records = level.pop("_page_records", None)
            if page_records:
                # Row-level ``tested``: the published signal of each page row
                # (identity survives placement copies, so placed records
                # resolve too). Same 1:1 alignment as the snippets below.
                for record, row in zip(page_records, level["endpoints"], strict=True):
                    row["tested"] = tested_overlay.published.get(
                        record_identity(record)
                    )
            if full and page_records:
                # The page's records are known (light read): resolve their
                # winning snippets by primary key and fill the fresh full rows
                # (never the cached view rows).
                page_keys = {_endpoint_key_of(record.data) for record in page_records}
                candidates = {
                    key: list(view.key_rows[key])
                    for key in page_keys
                    if key in view.key_rows
                }
                snippets = await self._snippets_for_page(session, candidates)
                for record, row in zip(page_records, level["endpoints"], strict=True):
                    row["slice_snippet"] = snippets.get(
                        _endpoint_key_of(record.data), ""
                    )
            return {
                "has_run": True,
                "run_id": selection.run_rows[-1].run_id,
                "category_counts": picked.counts,
                "kind_counts": picked.kind_counts,
                "node": level["node"],
                "children": level["children"],
                "total_children": level["total_children"],
                "endpoints": level["endpoints"],
                "total_endpoints": level["total_endpoints"],
                "connections": level["connections"],
                "trail": level["trail"],
                "discarded_count": picked.discarded_count,
                "discarded_new_count": picked.discarded_new_count,
                # Tested trio: ``tested_count`` is the request WITHOUT the
                # ``tested`` filter (before pagination), counted over the WHOLE
                # request like ``kind_counts`` — even when the read carries a
                # ``node``; ``since``/``truncated`` describe the session's
                # record and survive an explicit ``run_id`` (what was tested
                # belongs to the session, not a run).
                "tested_count": picked.tested_total,
                "tested_since": tested_overlay.since,
                "tested_truncated": tested_overlay.truncated,
            }

    async def load_discard_view(
        self, *, session_id: str | None = None
    ) -> DiscardView | None:
        """Cached endpoint view of every run, for the discard counters.

        ONE read for the discard routes: the same ``_select_runs`` and cached
        view pipeline ``get_map``/``get_tree`` use (every run, every category,
        no request filters), so an item's ``endpoint_count`` describes the
        same rows the tree hides. Returns ``None`` when the session has no
        run at all (items then carry zero counts and ``node: null``).

        Args:
            session_id: Session name filter for the run selection (same value
                the map/tree routes pass).

        Returns:
            The view plus run ordinals and the newest run id, or ``None``.
        """
        async with self._factory() as session:
            generation = cache_generation(self._engine)
            selection = await _select_runs(session, run_id=None, session_id=session_id)
            if selection is None:
                return None
            view, _view_key = await self._load_endpoint_view(
                session,
                run_rows=selection.run_rows,
                ordinals=selection.ordinals,
                run_ids=selection.run_ids,
                explicit_run_id=None,
                generation=generation,
            )
            return DiscardView(
                view=view,
                ordinals=selection.ordinals,
                latest_run_id=selection.run_ids[-1],
            )

    async def load_discards(self) -> DiscardSet:
        """Live discards (proposed or active) of the session, one query.

        Public read for consumers outside this module (the LLM slice selection
        in :mod:`...cartographer.service`): opens its own session and reuses the
        exact query the view build runs, so there is only one definition of
        "live".
        """
        async with self._factory() as session:
            return await self._load_discards(session)

    async def _load_discards(self, session: AsyncSession) -> DiscardSet:
        """Live discards (proposed or active) of the session, one query.

        With no live row the resulting set is empty and the callers skip the
        row traversal entirely: the only extra cost of the feature is this
        single small-table read per request. Discards never enter the view
        cache key: they are applied after the cached view is loaded.
        """
        result = await session.execute(
            select(DiscardORM).where(DiscardORM.status.in_(LIVE_STATUSES))
        )
        rows = result.scalars().all()
        return DiscardSet(
            LiveDiscard(
                id=row.id,
                host=row.host or "",
                path_prefix=row.path_prefix or "",
                status=row.status,
                reason=row.reason or "",
                decided_run_id=row.decided_run_id,
            )
            for row in rows
        )

    async def _load_endpoint_view(
        self,
        session: AsyncSession,
        *,
        run_rows: Sequence[RunORM],
        ordinals: dict[str, int],
        run_ids: list[str],
        explicit_run_id: str | None,
        generation: int,
    ) -> tuple[EndpointView, tuple]:
        """Merged endpoint pipeline of *run_ids*, through the per-engine cache.

        Returns the view AND its cache key: the published ``tested`` signal is
        stored per ``(view key, tested_version)`` (see :mod:`...cartographer.
        tested_view`), so callers that annotate or filter rows need the key
        without recomputing it.

        The light rows (endpoints, ghost fields, chunks) are read here, in the
        event loop; the merge, grouping, ``can_target`` computation and the
        connection evidence run in a worker thread over plain tuples (no
        SQLAlchemy object crosses threads) and only on a cache miss. One build
        at a time per engine: a reader that waited re-checks the cache
        before building. See :mod:`...cartographer.view_cache` for the key and
        invalidation rules.
        """
        run_versions_list = [(row.run_id, row.rules_version) for row in run_rows]
        run_total = (await session.execute(select(func.count()).select_from(RunORM))).scalar_one()
        key = make_view_key(
            generation=generation,
            run_total=int(run_total),
            explicit_run_id=explicit_run_id,
            run_versions=run_versions_list,
        )
        cached = get_cached_view(self._engine, key)
        if cached is not None:
            return cached, key
        async with engine_build_lock(self._engine):
            cached = get_cached_view(self._engine, key)
            if cached is not None:
                return cached, key
            # The fused path is decided by N (the newest run of THIS read),
            # never by the presence of a new-format run somewhere: an explicit
            # ``run_id`` anchors on its own run, a coalesced read on the last
            # one in ``_select_runs`` order. Decided BEFORE the read because
            # it also shapes the SQL below.
            newest_row = run_rows[-1]
            fusion_newest_ordinal = (
                ordinals[newest_row.run_id]
                if newest_row.observed_endpoints_count is not None
                else None
            )
            endpoint_query = select(*_LIGHT_ENDPOINT_COLUMNS).where(
                EndpointORM.run_id.in_(run_ids)
            )
            if fusion_newest_ordinal is not None and explicit_run_id is None:
                # Push the fused-view selection into SQL: everything of N
                # plus, from the older runs, only the rows the fusion keeps
                # (JS marks and shadow mentions, the latter with the mark
                # still NULL). Same answer ``merge_session_rows`` would give
                # dropping the rest, without reading tens of thousands of
                # withdrawn traffic rows on every read.
                endpoint_query = endpoint_query.where(
                    or_(
                        EndpointORM.run_id == newest_row.run_id,
                        EndpointORM.in_js == 1,
                        and_(EndpointORM.in_js.is_(None), EndpointORM.kind == "shadow"),
                    )
                )
            result = await session.execute(endpoint_query)
            raw_rows = [tuple(row) for row in result.all()]
            ghost_result = await session.execute(
                select(*_LIGHT_GHOST_COLUMNS).where(GhostFieldORM.run_id.in_(run_ids))
            )
            ghost_rows = [tuple(row) for row in ghost_result.all()]
            chunk_result = await session.execute(
                select(*_LIGHT_CHUNK_COLUMNS).where(ChunkORM.run_id.in_(run_ids))
            )
            chunk_rows = [tuple(row) for row in chunk_result.all()]
            view = await asyncio.to_thread(
                _build_endpoint_view,
                raw_rows,
                ghost_rows,
                chunk_rows,
                {run_id: version for run_id, version in run_versions_list},
                ordinals,
                explicit_run_id is not None,
                fusion_newest_ordinal=fusion_newest_ordinal,
            )
            put_cached_view(self._engine, key, view)
            return view, key

    async def _read_endpoints(
        self,
        session: AsyncSession,
        *,
        run_rows: Sequence[RunORM],
        ordinals: dict[str, int],
        run_ids: list[str],
        explicit_run_id: str | None,
        generation: int,
        risk: str | None,
        kind: str | None,
        host: str | None,
        category: str | None,
        include_hidden: bool,
        include_discarded: bool,
        exclude_kinds: AbstractSet[str] | None = None,
        limit: int,
        offset: int,
        discards: DiscardSet | None = None,
        tested: bool | None = None,
    ) -> tuple[
        list[dict[str, Any]],
        dict[str, int],
        dict[str, int],
        int,
        int | None,
        int,
        ProbeOverlay,
    ]:
        """Endpoint section of :meth:`get_map` plus its counters.

        Shares the cached merged view and the filter/count helper with
        :meth:`get_tree`. Rows are read WITHOUT ``slice_snippet``; only
        the returned page gets its winning snippet resolved afterwards (API
        output is unchanged). Live discards are applied after the cache
        through the shared selection pass (:func:`_select_endpoint_rows`, one
        worker-thread call covering placement, filters, order and the
        new-discard count): the returned page, ``category_counts`` and
        ``discarded_count`` / ``discarded_new_count`` all come from it, and a
        row moved to another candidate host resolves its snippet by the
        endpoint key of its new host.
        """
        discard_set = discards if discards is not None else DiscardSet()
        view, view_key = await self._load_endpoint_view(
            session,
            run_rows=run_rows,
            ordinals=ordinals,
            run_ids=run_ids,
            explicit_run_id=explicit_run_id,
            generation=generation,
        )
        # The published ``tested`` signal: meta keys first, rows only on a
        # cache miss, paired off the loop under ``(view key, tested_version)``;
        # reads write nothing.
        tested_overlay = await resolve_tested_overlay(
            self._engine, view_key, view.rows, session
        )
        selection = await asyncio.to_thread(
            _select_endpoint_rows,
            view,
            discards=discard_set,
            risk=risk,
            kind=kind,
            host=host,
            category=category,
            include_hidden=include_hidden,
            include_discarded=include_discarded,
            exclude_kinds=exclude_kinds,
            ordinals=ordinals,
            explicit_read=explicit_run_id is not None,
            tested=tested,
            tested_flags=tested_overlay.published,
        )
        ordered = selection.ordered
        counts = selection.counts
        kind_counts = selection.kind_counts
        discarded_count = selection.discarded_count
        discarded_new_count = selection.discarded_new_count
        discarded_ids = selection.discarded_ids
        tested_total = selection.tested_total
        page = ordered[offset : offset + limit]
        if not page:
            return (
                [],
                counts,
                kind_counts,
                discarded_count,
                discarded_new_count,
                tested_total,
                tested_overlay,
            )
        # The light read already knows every row's id, run and endpoint key,
        # so the candidate rows of each page key are known without touching
        # the table again (no per-batch full scan).
        page_keys = {_endpoint_key_of(record.data) for record in page}
        candidates = {
            key: list(view.key_rows[key]) for key in page_keys if key in view.key_rows
        }
        snippets = await self._snippets_for_page(session, candidates)
        endpoints: list[dict[str, Any]] = []
        for record in page:
            data = _copy_row_data(record.data)
            data["slice_snippet"] = snippets.get(_endpoint_key_of(data), "")
            data.pop("bundle_offset", None)
            data["discarded"] = id(record) in discarded_ids
            # Row-level ``tested``: the published signal (or ``None``). The
            # identity survives placement copies, so placed rows resolve too.
            data["tested"] = tested_overlay.published.get(record_identity(record))
            endpoints.append(data)
        return (
            endpoints,
            counts,
            kind_counts,
            discarded_count,
            discarded_new_count,
            tested_total,
            tested_overlay,
        )

    async def _snippets_for_page(
        self,
        session: AsyncSession,
        candidates: dict[tuple[str, str, str, str], list[tuple[int, int]]],
    ) -> dict[tuple[str, str, str, str], str]:
        """Winning ``slice_snippet`` per endpoint key of the returned page.

        The merge policy is ``latest_nonempty``: the latest non-empty snippet
        in (run order, row id) order wins. ``candidates`` maps each page key to
        its ``(run ordinal, row id)`` rows, so snippets are fetched by PRIMARY
        KEY — walking each key's rows newest-first and stopping at the first
        non-empty one. Every row outside the page (or older than a winning
        snippet) is never read.
        """
        pending: dict[tuple[str, str, str, str], list[tuple[int, int]]] = {
            key: sorted(entries, reverse=True)
            for key, entries in candidates.items()
            if entries
        }
        resolved: dict[tuple[str, str, str, str], str] = {}
        while pending:
            ids = [entries[0][1] for entries in pending.values()]
            found: dict[int, str] = {}
            for start in range(0, len(ids), _SNIPPET_ID_CHUNK):
                chunk = ids[start : start + _SNIPPET_ID_CHUNK]
                result = await session.execute(
                    select(EndpointORM.id, EndpointORM.slice_snippet).where(
                        EndpointORM.id.in_(chunk)
                    )
                )
                for row_id, snippet in result.all():
                    if snippet:
                        found[row_id] = snippet
            for key in list(pending):
                entries = pending[key]
                snippet = found.get(entries[0][1], "")
                if snippet:
                    resolved[key] = snippet
                    del pending[key]
                    continue
                entries.pop(0)
                if not entries:
                    del pending[key]
        return resolved


# ── Row helpers ───────────────────────────────────────────────────────────────


def _url_hostname(url: str) -> str:
    from urllib.parse import urlparse

    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _row_to_summary(row: RunORM) -> CartographerRunSummary:
    return CartographerRunSummary(
        run_id=row.run_id,
        session_id=row.session_id,
        status=row.status,
        llm_status=row.llm_status,
        llm_note=row.llm_note,
        started_at=row.started_at,
        finished_at=row.finished_at,
        bundles_scanned=row.bundles_scanned,
        bundles_from_cache=row.bundles_from_cache,
        bundles_truncated=row.bundles_truncated,
        static_assets_fetched=row.static_assets_fetched,
        slices_total=row.slices_total,
        slices_per_asset_capped=row.slices_per_asset_capped,
        link_table_slices_demoted=row.link_table_slices_demoted,
        shadow_endpoints_count=row.shadow_endpoints_count,
        blocked_endpoints_count=row.blocked_endpoints_count,
        unsent_ghost_fields_count=row.unsent_ghost_fields_count,
        blind_write_fields_count=row.blind_write_fields_count,
        lazy_chunks_hidden_count=row.lazy_chunks_hidden_count,
        websockets_count=row.websockets_count,
        high_risk_boundaries_count=row.high_risk_boundaries_count,
        rules_version=row.rules_version,
        observed_endpoints_count=row.observed_endpoints_count,
        unconfirmed_endpoints_count=row.unconfirmed_endpoints_count,
        traffic_rows_dropped=row.traffic_rows_dropped,
    )


def _zero_category_counts() -> dict[str, int]:
    """The eight category counters, all zero, in vocabulary order."""
    return {name: 0 for name in _ALL_CATEGORIES}


def _zero_kind_counts() -> dict[str, int]:
    """The kind counters, all zero, in vocabulary order."""
    return {name: 0 for name in _ALL_KINDS}


def _category_of(data: Mapping[str, Any]) -> str:
    """Row category; absent/blank/unknown values count as ``unknown``."""
    value = data.get("category")
    if isinstance(value, str) and value in _ALL_CATEGORIES:
        return value
    return "unknown"


def _matches_endpoint_host(data: dict[str, Any], host: str) -> bool:
    """Host filter: the row host OR any of its ``candidate_hosts``."""
    if data.get("host") == host:
        return True
    candidates = data.get("candidate_hosts")
    return isinstance(candidates, list) and host in candidates


def _collapse_endpoint_path(path_template: str, operation_key: str) -> tuple[str, str]:
    """Read-side collapse of an encoded-URL path (no history rewrite).

    A persisted path carrying a percent-encoded http(s) URL segment is
    re-normalised to ``{url}`` and its derived ``operation_key`` is cleared
    when the template changes; every other row keeps its stored values. The
    cheap prefilter lives in :func:`normalize_stored_path_template`.
    """
    path = path_template or ""
    normalized = normalize_stored_path_template(path)
    if normalized == path:
        return path, operation_key
    return normalized, ""


def _endpoint_key_of(data: dict[str, Any]) -> tuple[str, str, str, str]:
    """Stable endpoint identity, matching :func:`merge_sections.endpoint_key`."""
    return (
        str(data.get("method") or ""),
        str(data.get("host") or ""),
        str(data.get("operation_key") or ""),
        str(data.get("path_template") or ""),
    )


def _row_endpoint_key(row: Any) -> tuple[str, str, str, str]:
    """Endpoint key of a light-read row (same shape as :func:`_endpoint_key_of`)."""
    path_template, operation_key = _collapse_endpoint_path(
        str(row.path_template or ""), str(row.operation_key or "")
    )
    return (
        str(row.method or ""),
        str(row.host or ""),
        operation_key,
        path_template,
    )


def _endpoint_view_key(entry: EndpointEntry) -> tuple[str, str, str, str]:
    """View key of an entry being saved — the SAME collapse as :func:`_row_endpoint_key`."""
    return _row_endpoint_key(
        SimpleNamespace(
            method=entry.method,
            host=entry.host,
            path_template=entry.path_template,
            operation_key=entry.operation_key,
        )
    )


def _prepare_endpoint_rows(
    run_id: str,
    endpoints: Sequence[EndpointEntry],
    *,
    new_format: bool,
) -> list[tuple[dict[str, Any], tuple[str, str, str, str], bool]]:
    """One INSERT param dict per entry + its view key + its novelty flag.

    Pure CPU work meant for ``asyncio.to_thread`` (the JSON serialization of
    tens of thousands of rows must never block the event loop). An old-format
    run (``new_format=False``) stores NULL in the three evidence columns even
    though ``EndpointEntry`` defaults ``evidence="none"``/``in_js=False``:
    readers tell the formats apart by the STORED value. ``first_run_id``
    stays None here; :meth:`CartographerStorage.save_run` fills it inside the
    transaction. The novelty flag is the ``confirmed_or_in_js`` test on the
    entry's own values.
    """
    prepared: list[tuple[dict[str, Any], tuple[str, str, str, str], bool]] = []
    for entry in endpoints:
        data = entry.to_dict()
        params = {
            "run_id": run_id,
            "kind": data["kind"],
            "method": data["method"],
            "host": data["host"],
            "path_template": data["path_template"],
            "operation_key": data["operation_key"],
            "source_asset": data["source_asset"],
            "risk": data["risk"],
            "body_keys": json.dumps(data["body_keys"]),
            "query_keys": json.dumps(data["query_keys"]),
            "required_gates": json.dumps(data["required_gates"]),
            "sink_tags": json.dumps(data["sink_tags"]),
            "observed_statuses": json.dumps(data["observed_statuses"]),
            "hit_count": data["hit_count"],
            "slice_snippet": data["slice_snippet"],
            "semantic_notes": data["semantic_notes"],
            "category": data["category"],
            "host_source": data["host_source"],
            "bundle_offset": data["bundle_offset"],
            "evidence": data["evidence"] if new_format else None,
            "in_js": data["in_js"] if new_format else None,
            "first_run_id": None,
        }
        qualifies = new_format and confirmed_or_in_js(data["evidence"], data["in_js"])
        prepared.append((params, _endpoint_view_key(entry), bool(qualifies)))
    return prepared


def _is_stale_shadow_row(row: Any) -> bool:
    """Whether a stored row is a JS-only shadow row with NO traffic evidence.

    ``kind == shadow`` with ``hit_count == 0`` and no observed status. Only
    such rows of an older-rules run are retired read-side; a row with any
    traffic evidence (observed, blocked, a 404-only hit) is never retired.
    """
    return (
        str(row.kind or "") == "shadow"
        and int(row.hit_count or 0) == 0
        and not _load_json_list(row.observed_statuses)
    )


def _previous_run_key_batch(
    rows: Sequence[Any],
    run_order: Sequence[str],
) -> tuple[
    dict[tuple[str, str, str, str], tuple[tuple[int, int], str]],
    dict[tuple[str, str, str], tuple[tuple[int, int], str]],
]:
    """View key -> best ``(rank, first_run_id)`` over ONE batch of P's rows.

    Returns the SAME-KEY map and a SHADOW-PATH map (view key without the
    method, only for ``kind == "shadow"`` rows: a JS-only mention of P whose
    method the older slicer got wrong keeps its origin across a GET -> POST
    correction).

    Several rows of the run may share a view key. The inheritance takes the
    OLDEST RUN among their ``first_run_id`` values, in the view's order
    (``started_at``, ``run_id``) — never the row-id order — and a null never
    masks a value another row carries. An id that no longer exists among the
    session's runs cannot be placed in that order: it counts as the origin
    only when no placeable candidate remains (any known run beats it).
    Worker thread; the caller merges batches by keeping the strictly smaller
    candidate, so ties resolve to the first row seen (ascending id).
    """
    rank = {run_id: index for index, run_id in enumerate(run_order)}
    best: dict[tuple[str, str, str, str], tuple[tuple[int, int], str]] = {}
    shadow_best: dict[tuple[str, str, str], tuple[tuple[int, int], str]] = {}
    for row in rows:
        fid = row.first_run_id
        if fid is None:
            continue  # a null never masks a value another row carries
        position = (0, rank[fid]) if fid in rank else (1, 0)
        candidate = (position, fid)
        key = _row_endpoint_key(row)
        current = best.get(key)
        if current is None or candidate < current:
            best[key] = candidate
        if str(row.kind or "") == "shadow":
            path_key = key[1:]
            current = shadow_best.get(path_key)
            if current is None or candidate < current:
                shadow_best[path_key] = candidate
    return best, shadow_best


def _signal_batch_fold(
    rows: Sequence[Any],
    rank: Mapping[str, int],
) -> tuple[dict[tuple[str, str, str, str], int], dict[tuple[str, str, str], int]]:
    """View key -> earliest signal-run index over ONE batch of historic rows.

    Old-P ``first_run_id`` derivation, batched: every historic row
    is judged the same way — evidence derived from statuses and ``in_js`` from
    kind/source asset, NEVER the stored values, even on rows of newer-format
    runs stored before — so what the map used to teach decides. Only the
    smallest index per key crosses back to the loop; the caller merges the
    batches by keeping the minimum. The second map is the SHADOW-PATH one (the
    view key without the method, for ``kind == "shadow"`` rows) that keeps the
    origin across a method correction. Worker thread; no query per key.
    """
    folded: dict[tuple[str, str, str, str], int] = {}
    shadow_folded: dict[tuple[str, str, str], int] = {}
    for row in rows:
        evidence = evidence_from_statuses(_load_json_list(row.observed_statuses))
        in_js = in_js_from_data({"kind": row.kind, "source_asset": row.source_asset})
        if not confirmed_or_in_js(evidence, in_js):
            continue
        key = _row_endpoint_key(row)
        index = rank.get(row.run_id, len(rank))
        current = folded.get(key)
        if current is None or index < current:
            folded[key] = index
        if str(row.kind or "") == "shadow":
            path_key = key[1:]
            current = shadow_folded.get(path_key)
            if current is None or index < current:
                shadow_folded[path_key] = index
    return folded, shadow_folded


def _assemble_session_rows(rows: Sequence[Any]) -> list[SessionEndpointRow]:
    """Build the persisted-row objects in a worker thread (up to 39k today)."""
    return [
        SessionEndpointRow(
            row_id=row.id,
            run_id=row.run_id,
            entry=_endpoint_entry_light(row),
        )
        for row in rows
    ]


def _build_endpoint_view(
    raw_rows: Sequence[tuple[Any, ...]],
    ghost_rows: Sequence[tuple[Any, ...]],
    chunk_rows: Sequence[tuple[Any, ...]],
    run_versions: Mapping[str, str],
    ordinals: Mapping[str, int],
    explicit_run: bool,
    fusion_newest_ordinal: int | None = None,
) -> EndpointView:
    """Merge, group and annotate the light rows (pure CPU, runs in a thread).

    Recipient of the shared pipeline: normal merge over the union of the
    runs, grouping of inferred-host duplicates (skipped for an explicit
    ``run_id``, which is raw history), then ``can_target`` computed per row
    from its final host (view-only, never persisted), plus the merged
    ghost fields and the ``chunk_url -> from_asset`` map that tree connections
    read. *raw_rows*, *ghost_rows* and *chunk_rows* are plain tuples
    in ``_LIGHT_*_FIELDS`` order: no SQLAlchemy object or session ever crosses
    the thread boundary.

    The view path is decided by N (the newest run of the read), never by the
    presence of a new-format run somewhere: with ``fusion_newest_ordinal``
    set, N carries ``observed_endpoints_count`` and the rows fuse through
    :func:`~pwnproxy.services.cartographer.run_merge.merge_session_rows`
    (which keeps only the old rows the fused view still uses — traffic rows
    with the JS mark and mentions — and derives evidence/kind/risk itself);
    without it, the path is unchanged and the evidence is derived from
    statuses. ``first_run_ordinal`` comes from each row's ``first_run_id``
    when that run is among the ones read, else its own run. Every published
    row carries ``access_varies``; ``first_run_id`` never leaves this build.
    """
    records: list[MergeRecord] = []
    key_rows: dict[EndpointKey, list[tuple[int, int]]] = {}
    parsed_rows: list[tuple[Any, str]] = []
    analysed_assets: set[str] = set()
    for raw in raw_rows:
        row = SimpleNamespace(**dict(zip(_LIGHT_ROW_FIELDS, raw, strict=True)))
        rules = run_versions.get(row.run_id, "")
        parsed_rows.append((row, rules))
        asset = str(row.source_asset or "")
        if asset and is_current_analysis_rules(rules):
            analysed_assets.add(asset)
    for row, rules in parsed_rows:
        # Read-side retirement (C.2): an older-rules JS-only shadow row of a
        # bundle a current-rules run analysed again is superseded by that
        # run's rows; its same-asset twins are in the read. Nothing is deleted
        # and traffic-backed rows (observed/blocked), discards and the origin
        # (``first_run_id`` -> ``first_run_ordinal``) are untouched.
        if (
            is_older_rules(rules)
            and _is_stale_shadow_row(row)
            and str(row.source_asset or "") in analysed_assets
        ):
            continue
        ordinal = ordinals[row.run_id]
        record = MergeRecord(
            data=_endpoint_data_light(row),
            row_id=row.id,
            run_ordinal=ordinal,
            run_rules_version=rules,
        )
        # provenance: a row inherited from an earlier run reports THAT
        # run ("was this route seen before the discard was decided?"); a null
        # id or one outside the read falls back to the row's own run.
        if row.first_run_id is not None:
            first = ordinals.get(row.first_run_id)
            if first is not None:
                record.first_run_ordinal = first
        records.append(record)
        key_rows.setdefault(_row_endpoint_key(row), []).append((ordinal, row.id))
    ghost_records: list[MergeRecord] = []
    for raw in ghost_rows:
        row = SimpleNamespace(**dict(zip(_LIGHT_GHOST_FIELDS, raw, strict=True)))
        ghost_records.append(
            MergeRecord(
                data=_ghost_dict(row),
                row_id=row.id,
                run_ordinal=ordinals[row.run_id],
            )
        )
    chunk_records: list[MergeRecord] = []
    for raw in chunk_rows:
        row = SimpleNamespace(**dict(zip(_LIGHT_CHUNK_FIELDS, raw, strict=True)))
        chunk_records.append(
            MergeRecord(
                data=_chunk_dict(row),
                row_id=row.id,
                run_ordinal=ordinals[row.run_id],
            )
        )
    if fusion_newest_ordinal is None:
        merged = merge_endpoints(records)
    else:
        fused = merge_session_rows(records, newest_ordinal=fusion_newest_ordinal)
        merged = fused.records
        # Rows that reached an N row through the matcher (instead of through
        # its key) join its snippet candidates, without repeats.
        for key, pairs in fused.joined.items():
            bucket = key_rows.setdefault(key, [])
            present = set(bucket)
            for pair in pairs:
                if pair not in present:
                    present.add(pair)
                    bucket.append(pair)
    # Raw run history (explicit ``run_id``): read as stored, never grouped
    # It still publishes ``candidate_hosts`` and the aligned
    # ``alternatives``.
    pipeline = (
        [with_candidate_hosts(record) for record in merged]
        if explicit_run
        else group_inferred_hosts(merged)
    )
    # The verdict: AFTER merging and grouping (also for an explicit run_id —
    # it is the same view) and BEFORE the signal frequencies and the sort
    # keys, so an ``unconfirmed`` row is not visible and never counts in the
    # rarity of the visible set. Both paths decide through the ONE function
    # of ``route_evidence``: the old one derives the inputs from statuses,
    # the fused one reads the row's own settled values. Records are built
    # here, then cached read-only.
    for record in pipeline:
        if fusion_newest_ordinal is None:
            apply_view_evidence(record)
        else:
            apply_fused_verdict(record)
    for record in pipeline:
        record.data["can_target"] = is_targetable_host(
            str(record.data.get("host") or "")
        )
        record.data["access_varies"] = access_varies(
            str(record.data.get("kind") or ""),
            record.data.get("observed_statuses") or (),
        )
    frequencies = signal_frequencies(record.data for record in pipeline)
    return EndpointView(
        rows=tuple(pipeline),
        key_rows={key: tuple(entries) for key, entries in key_rows.items()},
        frequencies=frequencies,
        sort_keys={id(record): endpoint_sort_key(record, frequencies) for record in pipeline},
        segments={
            id(record): canonical_segments(str(record.data.get("path_template") or ""))
            for record in pipeline
        },
        ghost_fields=tuple(
            record.data for record in merge_ghost_fields(ghost_records)
        ),
        chunk_loaded_from=chunk_loaded_from_map(
            record.data for record in merge_chunks(chunk_records)
        ),
    )


_NODE_WITH_ROWS = "rows"
_NODE_EMPTY = "empty"
_NODE_MISSING = "missing"


@dataclass(frozen=True)
class _EndpointSelection:
    """Outcome of :func:`_select_endpoint_rows` (pure CPU over the cached view).

    ``node_state`` is ``None`` for requests without a ``node``; otherwise
    ``"rows"`` (the node has rows in this placement), ``"empty"`` (no rows
    here, but it exists in this placement or in the discard-free view) or
    ``"missing"`` (no rows in either -> 404).
    """

    ordered: tuple[MergeRecord, ...]
    counts: dict[str, int]
    kind_counts: dict[str, int]
    discarded_count: int
    discarded_new_count: int | None
    discarded_ids: AbstractSet[int]
    sort_keys: Mapping[int, tuple]
    segments: Mapping[int, tuple[str, ...]]
    node_state: str | None = None
    #: Rows of the request WITHOUT the ``tested`` filter that are tested
    #: (respects kind/category/hidden/discarded, before pagination).
    tested_total: int = 0
    #: The rows behind ``tested_total`` themselves: the tree distributes them
    #: per node by prefix containment (a node's ``tested_count`` ignores the
    #: ``tested`` filter; the tree SHAPE still follows the filtered rows).
    tested_records: tuple[MergeRecord, ...] = ()


def _select_endpoint_rows(
    view: EndpointView,
    *,
    discards: DiscardSet,
    risk: str | None,
    kind: str | None,
    host: str | None,
    category: str | None,
    include_hidden: bool,
    include_discarded: bool,
    exclude_kinds: AbstractSet[str] | None = None,
    ordinals: Mapping[str, int] | None,
    explicit_read: bool,
    opened_host: str | None = None,
    node_ref: NodeRef | None = None,
    tested: bool | None = None,
    tested_flags: Mapping[tuple, dict[str, Any] | None] | None = None,
) -> _EndpointSelection:
    """Shared selection pass of ``get_map`` and ``get_tree``.

    Runs as ONE ``asyncio.to_thread`` call: placement (only with live
    discards), request filters, sort order, ``discarded_count`` /
    ``discarded_new_count`` and, for a ``node`` request, whether the node has
    rows here, is empty but existed (this placement or the discard-free view)
    or is missing. Pure over the cached view: never mutates it, and with no
    live discard it only runs the filter/sort over the cached records.
    """
    if discards.has_live:
        placed = place_rows(
            view.rows,
            discards=discards,
            segments=view.segments,
            sort_keys=view.sort_keys,
            frequencies=view.frequencies,
            opened_host=opened_host,
        )
        rows = placed.rows
        sort_keys = placed.sort_keys
        segments = placed.segments
        discarded_ids = placed.discarded
    else:
        rows = view.rows
        sort_keys = view.sort_keys
        segments = view.segments
        discarded_ids = frozenset()
    ordered, counts, kind_counts, discarded_rows, tested_population = _filter_endpoint_rows(
        rows,
        sort_keys=sort_keys,
        risk=risk,
        kind=kind,
        host=host,
        category=category,
        include_hidden=include_hidden,
        include_discarded=include_discarded,
        exclude_kinds=exclude_kinds,
        discarded_ids=discarded_ids,
        tested=tested,
        tested_flags=tested_flags,
    )
    if node_ref is not None:
        discarded_in_node = filter_rows_for_node(discarded_rows, node_ref, segments)
    else:
        discarded_in_node = discarded_rows
    discarded_count = len(discarded_in_node)
    discarded_new_count = count_new_discarded(
        discarded_in_node,
        discards=discards,
        segments=segments,
        ordinals=ordinals,
        explicit_read=explicit_read,
    )
    node_state: str | None = None
    if node_ref is not None:
        if filter_rows_for_node(ordered, node_ref, segments):
            node_state = _NODE_WITH_ROWS
        elif discarded_in_node:
            # a node whose rows are only here as discarded rows (this
            # placement has them, hidden or moved by the request) exists -> 200.
            node_state = _NODE_EMPTY
        else:
            no_discard_ordered, _, _, _, _ = _filter_endpoint_rows(
                view.rows,
                sort_keys=view.sort_keys,
                risk=risk,
                kind=kind,
                host=host,
                category=category,
                include_hidden=include_hidden,
                include_discarded=True,
                exclude_kinds=exclude_kinds,
                tested=tested,
                tested_flags=tested_flags,
            )
            node_state = (
                _NODE_EMPTY
                if filter_rows_for_node(no_discard_ordered, node_ref, view.segments)
                else _NODE_MISSING
            )
    return _EndpointSelection(
        ordered=tuple(ordered),
        counts=counts,
        kind_counts=kind_counts,
        discarded_count=discarded_count,
        discarded_new_count=discarded_new_count,
        discarded_ids=discarded_ids,
        sort_keys=sort_keys,
        segments=segments,
        node_state=node_state,
        tested_total=len(tested_population),
        tested_records=tuple(tested_population),
    )


def _filter_endpoint_rows(
    pipeline: Sequence[MergeRecord],
    *,
    sort_keys: Mapping[int, tuple],
    risk: str | None,
    kind: str | None,
    host: str | None,
    category: str | None,
    include_hidden: bool,
    include_discarded: bool = False,
    exclude_kinds: AbstractSet[str] | None = None,
    discarded_ids: AbstractSet[int] = frozenset(),
    tested: bool | None = None,
    tested_flags: Mapping[tuple, dict[str, Any] | None] | None = None,
) -> tuple[
    list[MergeRecord], dict[str, int], dict[str, int], list[MergeRecord], list[MergeRecord]
]:
    """Shared filters, counters and sort order of map and tree.

    Order of the pass: ``risk`` and ``host`` -> ``category_counts``
    (carries the eight category counters after placement and grouping,
    respecting ``kind``, ignoring ``category``/``include_hidden``/pagination,
    host by ``host`` or ``candidate_hosts``) -> category, hidden and discarded
    filters -> ``kind_counts`` (the SAME request without ``kind``: respects
    risk, host, category/hidden and discarded, before pagination; it does not
    change when ``kind`` is set or cleared) -> ``kind`` -> sort order. The
    last return value is every discarded row passing the request filters
    (``category``/``include_hidden`` and ``kind`` included), regardless of
    ``include_discarded``: that is the ``discarded_count`` population.
    ``exclude_kinds`` is the internal plugin-reader exclusion: it
    drops rows BEFORE the page is cut, alongside the ``kind`` filter, and both
    counters ignore it (it must never change ``kind_counts``).

    ``tested``/``tested_flags`` apply the published route-test signal like any
    other row filter (the ROW counters respect it); the fifth return value is
    the tested POPULATION: every row of the request WITHOUT the ``tested``
    filter that is tested (respecting kind/category/hidden/discarded, before
    pagination). With no flags at all the population is empty.
    """

    def passes_category(data: Mapping[str, Any]) -> bool:
        if category is not None:
            return _category_of(data) == category
        if include_hidden:
            return True
        return is_visible_category(data.get("category"))

    def passes_discard(record: MergeRecord) -> bool:
        return include_discarded or id(record) not in discarded_ids

    def tested_flag(record: MergeRecord) -> bool:
        if tested_flags is None:
            return False
        return tested_flags.get(record_identity(record)) is not None

    def passes_tested(record: MergeRecord) -> bool:
        return tested is None or tested_flag(record) == tested

    base = [
        record
        for record in pipeline
        if (risk is None or record.data.get("risk") == risk)
        and (host is None or _matches_endpoint_host(record.data, host))
    ]
    counts = _zero_category_counts()
    for record in base:
        if (kind is None or record.data.get("kind") == kind) and passes_tested(record):
            counts[_category_of(record.data)] += 1
    kind_counts = _zero_kind_counts()
    for record in base:
        if (
            not passes_category(record.data)
            or not passes_discard(record)
            or not passes_tested(record)
        ):
            continue
        name = record.data.get("kind")
        if isinstance(name, str) and name in kind_counts:
            kind_counts[name] += 1
    scoped = [
        record
        for record in base
        if (kind is None or record.data.get("kind") == kind)
        and (exclude_kinds is None or record.data.get("kind") not in exclude_kinds)
        and passes_category(record.data)
    ]
    # Tested population: the request WITHOUT the ``tested`` filter (rows the
    # discard hides are not included unless the request asks for them). The
    # envelope counts them; the tree distributes them per node.
    tested_population = [
        record
        for record in scoped
        if tested_flag(record) and (include_discarded or id(record) not in discarded_ids)
    ]
    if tested is not None:
        scoped = [record for record in scoped if passes_tested(record)]
    discarded_rows = [r for r in scoped if id(r) in discarded_ids]
    if not include_discarded and discarded_ids:
        scoped = [r for r in scoped if id(r) not in discarded_ids]
    ordered = sorted(scoped, key=lambda record: sort_keys[id(record)])
    return ordered, counts, kind_counts, discarded_rows, tested_population


def _copy_row_data(data: Mapping[str, Any]) -> dict[str, Any]:
    """Caller-owned copy of a cached row dict (list fields copied too)."""
    return {
        name: list(value) if isinstance(value, list) else value
        for name, value in data.items()
    }


def _endpoint_data_light(row: Any) -> dict[str, Any]:
    """Endpoint row as a merge dict WITHOUT ``slice_snippet`` (never loaded)."""
    path_template, operation_key = _collapse_endpoint_path(
        row.path_template, row.operation_key
    )
    return {
        "kind": row.kind,
        "method": row.method,
        "host": row.host,
        "path_template": path_template,
        "operation_key": operation_key,
        "source_asset": row.source_asset,
        "risk": row.risk,
        "body_keys": _load_json_list(row.body_keys),
        "query_keys": _load_json_list(row.query_keys),
        "required_gates": _load_json_list(row.required_gates),
        "sink_tags": _load_json_list(row.sink_tags),
        "observed_statuses": [int(value) for value in _load_json_list(row.observed_statuses)],
        "hit_count": row.hit_count,
        "slice_snippet": "",
        "semantic_notes": row.semantic_notes,
        "category": row.category,
        "host_source": row.host_source,
        "bundle_offset": row.bundle_offset,
        # Evidence trio as stored (NULL in old-format rows; the old view path
        # re-derives both and overwrites them). ``first_run_id`` is deliberately
        # NOT here: it feeds ``first_run_ordinal`` at build time only and is
        # never published by /map nor /tree.
        "evidence": row.evidence,
        "in_js": row.in_js,
    }


def _endpoint_entry_light(row: Any) -> EndpointEntry:
    """Endpoint row as an :class:`EndpointEntry` without ``slice_snippet``."""
    path_template, operation_key = _collapse_endpoint_path(
        row.path_template, row.operation_key
    )
    return EndpointEntry(
        kind=row.kind,
        method=row.method,
        host=row.host,
        path_template=path_template,
        operation_key=operation_key,
        source_asset=row.source_asset,
        risk=row.risk,
        body_keys=_load_json_list(row.body_keys),
        query_keys=_load_json_list(row.query_keys),
        required_gates=_load_json_list(row.required_gates),
        sink_tags=_load_json_list(row.sink_tags),
        observed_statuses=[int(value) for value in _load_json_list(row.observed_statuses)],
        hit_count=row.hit_count,
        semantic_notes=row.semantic_notes,
        category=row.category,
        host_source=row.host_source,
        bundle_offset=row.bundle_offset,
        # Stored values come back AS STORED: a null ``evidence`` means
        # ``"none"`` and a null ``in_js`` means ``False`` — the same verdict
        # the schema defaults to, so a re-read never upgrades or hides one.
        evidence=row.evidence if row.evidence is not None else "none",
        in_js=bool(row.in_js),
    )


def _chunk_dict(row: Any) -> dict[str, Any]:
    return ChunkManifestEntry(
        chunk_url=row.chunk_url,
        from_asset=row.from_asset,
        chunk_label=row.chunk_label,
        priority_score=row.priority_score,
        loaded_in_traffic=bool(row.loaded_in_traffic),
        fetched=bool(row.fetched),
        truncated_in_traffic=bool(row.truncated_in_traffic),
        sourcemap_status=row.sourcemap_status,
    ).to_dict()


def _ghost_dict(row: Any) -> dict[str, Any]:
    return GhostFieldEntry(
        direction=row.direction,
        entity_family=row.entity_family,
        write_method=row.write_method,
        write_host=row.write_host,
        write_path_template=row.write_path_template,
        read_host=row.read_host,
        read_path_template=row.read_path_template,
        field_key=row.field_key,
        operation_key=row.operation_key,
        inferred_value_type=row.inferred_value_type,
        classification=row.classification,
        sample_write_flow_id=row.sample_write_flow_id,
        sample_read_flow_id=row.sample_read_flow_id,
    ).to_dict()


def _websocket_dict(row: WebsocketORM) -> dict[str, Any]:
    return WebSocketRouteEntry(
        scheme=row.scheme,
        url_template=row.url_template,
        source_asset=row.source_asset,
        inband_actions=_load_json_list(row.inband_actions),
        auth_mode=row.auth_mode,
        slice_snippet=row.slice_snippet,
    ).to_dict()


def _boundary_dict(row: BoundaryORM) -> dict[str, Any]:
    return BoundaryEntry(
        boundary_type=row.boundary_type,
        source_asset=row.source_asset,
        offset=row.offset,
        callback_name=row.callback_name,
        callback_resolved_hops=row.callback_resolved_hops,
        war_exposed=row.war_exposed,
        checks_origin=row.checks_origin,
        forwards_to_ipc=row.forwards_to_ipc,
        nullable_strict_equality_risk=row.nullable_strict_equality_risk,
        risk=row.risk,
        slice_snippet=row.slice_snippet,
        semantic_notes=row.semantic_notes,
    ).to_dict()
