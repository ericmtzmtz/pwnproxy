"""SQLite persistence for the JS application cartographer (Lote 1A).

Eight tables per session database (``cartographer.db`` next to ``traffic.db``):

- ``cartographer_runs``            — one row per run (lifecycle + counters).
- ``cartographer_endpoints``       — discovered HTTP endpoints of a run.
- ``cartographer_ghost_fields``    — unsent / blind-write entity fields.
- ``cartographer_chunks``          — lazy-chunk & source-map manifest entries.
- ``cartographer_websockets``      — WebSocket routes of a run.
- ``cartographer_boundaries``      — trust-boundary crossings of a run.
- ``cartographer_bundle_cache``    — parsed-bundle cache keyed by SHA-256.
- ``cartographer_slice_llm_cache`` — LLM slice annotations keyed by SHA-1.

Patterns follow :mod:`pwnproxy.services.crawler.storage`: dedicated
metadata (never shares ``Base.metadata``), ``PRAGMA journal_mode=WAL`` on
creation and an **additive** ``PRAGMA table_info`` pass that adds missing
columns to pre-existing databases instead of recreating them.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Boolean, Integer, String, Text, select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.sql import text

from pwnproxy.services.cartographer.merge import (
    MergeRecord,
    merge_boundaries,
    merge_chunks,
    merge_endpoints,
    merge_ghost_fields,
    merge_websockets,
)
from pwnproxy.services.cartographer.schemas import (
    LLM_PROMPT_VERSION,
    SLICER_VERSION,
    BoundaryEntry,
    CartographerRunSummary,
    ChunkManifestEntry,
    EndpointEntry,
    GhostFieldEntry,
    WebSocketRouteEntry,
)

logger = logging.getLogger(__name__)

#: Sections accepted by :meth:`CartographerStorage.get_map`.
MAP_SECTIONS = ("all", "summary", "endpoints", "ghost_fields", "chunks", "websockets", "boundaries")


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
    shadow_endpoints_count: Mapped[int] = mapped_column(Integer, default=0)
    blocked_endpoints_count: Mapped[int] = mapped_column(Integer, default=0)
    unsent_ghost_fields_count: Mapped[int] = mapped_column(Integer, default=0)
    blind_write_fields_count: Mapped[int] = mapped_column(Integer, default=0)
    lazy_chunks_hidden_count: Mapped[int] = mapped_column(Integer, default=0)
    websockets_count: Mapped[int] = mapped_column(Integer, default=0)
    high_risk_boundaries_count: Mapped[int] = mapped_column(Integer, default=0)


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
        default = " DEFAULT 0"
        return f"{base} NOT NULL{default}"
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
    if not raw:
        return []
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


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
        await self._additive_migration()

    async def _additive_migration(self) -> None:
        """Add columns missing from pre-existing tables (never recreates them)."""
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
                    logger.info("Migrated %s table: added %s column", table.name, name)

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
    ) -> None:
        """Persist a run and all of its entries in ONE atomic transaction."""
        run_row = RunORM(**summary.to_dict())
        async with self._factory() as session:
            async with session.begin():
                session.add(run_row)
                for entry in endpoints:
                    data = entry.to_dict()
                    session.add(
                        EndpointORM(
                            run_id=summary.run_id,
                            kind=data["kind"],
                            method=data["method"],
                            host=data["host"],
                            path_template=data["path_template"],
                            operation_key=data["operation_key"],
                            source_asset=data["source_asset"],
                            risk=data["risk"],
                            body_keys=json.dumps(data["body_keys"]),
                            query_keys=json.dumps(data["query_keys"]),
                            required_gates=json.dumps(data["required_gates"]),
                            sink_tags=json.dumps(data["sink_tags"]),
                            observed_statuses=json.dumps(data["observed_statuses"]),
                            hit_count=data["hit_count"],
                            slice_snippet=data["slice_snippet"],
                            semantic_notes=data["semantic_notes"],
                        )
                    )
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

    # -- reads ------------------------------------------------------------------

    async def get_latest_run(self, session_id: str | None = None) -> CartographerRunSummary | None:
        """Most recently started run (optionally filtered by session)."""
        async with self._factory() as session:
            query = select(RunORM).order_by(RunORM.started_at.desc())
            if session_id is not None:
                query = query.where(RunORM.session_id == session_id)
            rows = (await session.execute(query)).scalars().all()
            if not rows:
                return None
            return _row_to_summary(rows[0])

    async def get_map(
        self,
        *,
        section: str = "all",
        risk: str | None = None,
        host: str | None = None,
        limit: int = 100,
        offset: int = 0,
        run_id: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        """Read-side projection: summary of one run plus COALESCED sections.

        Without an explicit ``run_id`` the list sections fuse every run of the
        session by stable entity keys (latest non-empty wins, collections
        union — see :mod:`pwnproxy.services.cartographer.merge`), so re-running
        any phase never hides previously stored annotations; when more than one
        run contributes, the additive envelope key ``merged_run_ids`` lists
        them oldest-first. ``summary`` always describes the latest run.

        Args:
            section: ``"all"`` or exactly one of the other
                :data:`MAP_SECTIONS`; anything else raises ``ValueError``.
            risk: Filter applied to ``endpoints.risk``,
                ``ghost_fields.classification`` and ``boundaries.risk``.
            host: Filter applied to ``endpoints.host``,
                ``ghost_fields.write_host``/``read_host`` and the hostname of
                every ``chunks``/``websockets`` URL.
            limit/offset: Pagination applied to each list section.
            run_id: Explicit run anchored view (no coalescing); an unknown id
                yields the empty envelope (``has_run: False``), never an error.
            session_id: Restricts the runs considered for the coalesced view.

        Returns:
            Envelope dict; ``has_run`` is ``False`` when there is no run at
            all (or the requested one does not exist), in which case every
            other field is empty/``None``.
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
        }
        async with self._factory() as session:
            # Runs are collected oldest-first. The summary keeps describing the
            # LATEST run honestly, while every section coalesces across all of
            # them by stable entity keys (monotonicity: a degraded re-run never
            # destroys previously stored data — see :mod:`...cartographer.merge`).
            if run_id is not None:
                anchor = await session.get(RunORM, run_id)
                if anchor is None:
                    return empty_envelope
                run_rows = [anchor]
            else:
                query = select(RunORM).order_by(RunORM.started_at, RunORM.run_id)
                if session_id is not None:
                    query = query.where(RunORM.session_id == session_id)
                run_rows = list((await session.execute(query)).scalars().all())
            if not run_rows:
                return empty_envelope
            ordinals = {row.run_id: index for index, row in enumerate(run_rows)}
            run_ids = [row.run_id for row in run_rows]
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
            }
            if len(run_rows) > 1:
                # Additive provenance of the coalesced view; single-run reads
                # keep the classic envelope shape untouched.
                envelope["merged_run_ids"] = list(run_ids)

            async def records_for(model, mapper):
                rows = (
                    await session.execute(select(model).where(model.run_id.in_(run_ids)))
                ).scalars().all()
                return [
                    MergeRecord(data=mapper(row), row_id=row.id, run_ordinal=ordinals[row.run_id])
                    for row in rows
                ]

            if include("endpoints"):
                # Risk-first ordering: the map is consumed top-down, so the
                # most dangerous endpoints must survive pagination and reach
                # the top of the list. Tiers: high < medium < everything else
                # (low/unknown); within a tier, blocked (observed in traffic)
                # before shadow; then most-hit first; row id keeps it stable.
                merged = merge_endpoints(await records_for(EndpointORM, _endpoint_dict))
                if risk is not None:
                    merged = [m for m in merged if m.data.get("risk") == risk]
                if host is not None:
                    merged = [m for m in merged if m.data.get("host") == host]
                envelope["endpoints"] = [m.data for m in merged[offset : offset + limit]]

            if include("ghost_fields"):
                merged = merge_ghost_fields(await records_for(GhostFieldORM, _ghost_dict))
                if risk is not None:
                    merged = [m for m in merged if m.data.get("classification") == risk]
                if host is not None:
                    merged = [
                        m for m in merged
                        if m.data.get("write_host") == host or m.data.get("read_host") == host
                    ]
                envelope["ghost_fields"] = [m.data for m in merged[offset : offset + limit]]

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
        shadow_endpoints_count=row.shadow_endpoints_count,
        blocked_endpoints_count=row.blocked_endpoints_count,
        unsent_ghost_fields_count=row.unsent_ghost_fields_count,
        blind_write_fields_count=row.blind_write_fields_count,
        lazy_chunks_hidden_count=row.lazy_chunks_hidden_count,
        websockets_count=row.websockets_count,
        high_risk_boundaries_count=row.high_risk_boundaries_count,
    )


def _endpoint_dict(row: EndpointORM) -> dict[str, Any]:
    return EndpointEntry(
        kind=row.kind,
        method=row.method,
        host=row.host,
        path_template=row.path_template,
        operation_key=row.operation_key,
        source_asset=row.source_asset,
        risk=row.risk,
        body_keys=_load_json_list(row.body_keys),
        query_keys=_load_json_list(row.query_keys),
        required_gates=_load_json_list(row.required_gates),
        sink_tags=_load_json_list(row.sink_tags),
        observed_statuses=[int(value) for value in _load_json_list(row.observed_statuses)],
        hit_count=row.hit_count,
        slice_snippet=row.slice_snippet,
        semantic_notes=row.semantic_notes,
    ).to_dict()


def _chunk_dict(row: ChunkORM) -> dict[str, Any]:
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


def _ghost_dict(row: GhostFieldORM) -> dict[str, Any]:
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
