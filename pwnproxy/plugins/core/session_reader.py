"""Read-only bridge from plugin code to the live session's captured data.

Plugins receive a :class:`SessionReader` through ``PluginContext.session_reader``:
the only sanctioned way for a plugin to read the active session's cartographer
map and captured traffic. It follows session switches live (re-reading the
``SessionManager`` on every call), never opens its own connections, and hands
out immutable snapshots so a plugin cannot write back through them.

Layering: ``plugins/core`` may import ``pwnproxy.shared.*`` and
``pwnproxy.services.cartographer`` — never ``apps.*``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.models import Flow

__all__ = ["MappedEndpoint", "MappedGhostField", "SessionReader"]

#: Page-size caps forwarded to ``get_map`` / applied to the flows page.
_MAP_LIMIT_MAX = 1000
_FLOW_LIMIT_MAX = 500


@dataclass(frozen=True)
class MappedEndpoint:
    """Immutable snapshot of one cartographer endpoint (shadow or blocked)."""

    kind: str
    method: str
    host: str
    path_template: str
    operation_key: str = ""
    risk: str = "medium"
    body_keys: tuple[str, ...] = ()
    query_keys: tuple[str, ...] = ()
    required_gates: tuple[str, ...] = ()
    sink_tags: tuple[str, ...] = ()
    category: str = "unknown"
    host_source: str = ""
    candidate_hosts: tuple[str, ...] = ()
    #: View-only: True only for a concrete host without any placeholder. A
    #: default of True keeps consumers built before the field unchanged; the
    #: server always publishes the accurate value. Never an authorization.
    can_target: bool = True
    #: View-only: True when an active branch discard covers the row. Only
    #: rows returned by ``list_endpoints(include_discarded=True)`` can be
    #: marked; never an authorization.
    discarded: bool = False


@dataclass(frozen=True)
class MappedGhostField:
    """Immutable snapshot of one cartographer ghost field (write/read pair)."""

    direction: str
    entity_family: str
    write_method: str
    write_host: str
    write_path_template: str
    read_host: str
    read_path_template: str
    field_key: str
    operation_key: str = ""
    inferred_value_type: str = "unknown"
    classification: str = "medium"
    sample_write_flow_id: int | None = None
    sample_read_flow_id: int | None = None
    #: View-only: True when an active branch discard covers the write side.
    #: Only rows returned by ``list_ghost_fields(include_discarded=True)`` can
    #: be marked; never an authorization.
    discarded: bool = False


def _url_hostname(url: str) -> str:
    """Lower-cased hostname of ``url`` (``""`` when it cannot be parsed)."""
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _flow_from_record(record: FlowRecord, session_name: str | None) -> Flow:
    """Build a read-only :class:`Flow` view of a stored ``FlowRecord``."""
    return Flow(
        id=str(record.id),
        method=record.method,
        url=record.url,
        request_headers=dict(record.request_headers or {}),
        request_body=record.request_body,
        status_code=record.status_code,
        response_headers=dict(record.response_headers or {}),
        response_body=record.response_body,
        tls=bool(record.tls),
        session_id=session_name,
    )


class SessionReader:
    """Read-only window onto the active session, for plugin code.

    Every method re-reads the session manager, so a hot session switch is
    picked up on the next call. With no active session, no cartographer engine
    or no run yet, the readers return ``[]``/``None``: an empty database is
    never an error.
    """

    def __init__(self, session_manager: Any) -> None:
        self._session_manager = session_manager

    def target_blocked_reason(self, url: str) -> str | None:
        """Why ``url`` may not be a target of self-generated traffic, or ``None``.

        The verdict of the **live** scope: the scope in force is read from the
        session manager on every call (never a copy of the instance), and the
        rule is the one every layer of the product uses,
        ``ScopeConfig.target_blocked_reason`` (``scope_off``,
        ``scope_no_rules``, ``out_of_scope`` or ``None``). ``is_in_scope`` is
        never asked: with the scope off it accepts everything.

        Fails closed: with no session manager, no scope in force, or a scope
        that does not expose the rule, the answer is ``scope_off`` — nothing
        is sent. The ``ScopeConfig`` object itself is never handed out.
        """
        get_scope = getattr(self._session_manager, "get_scope", None)
        if not callable(get_scope):
            return "scope_off"
        scope = get_scope()
        verdict = getattr(scope, "target_blocked_reason", None)
        if not callable(verdict):
            return "scope_off"
        reason: object = verdict(url)
        if reason is None or isinstance(reason, str):
            return reason
        return "scope_off"

    @property
    def has_active_session(self) -> bool:
        return bool(
            self._session_manager
            and getattr(self._session_manager, "has_active_session", False)
        )

    @property
    def active_session_name(self) -> str | None:
        return getattr(self._session_manager, "active_name", None) if self.has_active_session else None

    def _cartographer_engine(self):
        getter = getattr(self._session_manager, "get_cartographer_engine", None)
        if callable(getter):
            engine = getter()
            if engine is not None:
                return engine
        return getattr(self._session_manager, "_cartographer_engine", None)

    def _traffic_engine(self):
        getter = getattr(self._session_manager, "get_traffic_engine", None)
        return getter() if callable(getter) else None

    async def list_endpoints(
        self,
        *,
        kind: str | None = None,
        host: str | None = None,
        risk: str | None = None,
        category: str | None = None,
        include_hidden: bool = False,
        include_discarded: bool = False,
        include_observed: bool = False,
        limit: int = 200,
    ) -> list[MappedEndpoint]:
        """Mapped endpoints of the latest run (``kind`` filtered in the store).

        ``include_observed`` (default false) drops the normal ``observed``
        rows so plugin scans never drown in them; an explicit
        ``kind="observed"`` asks for them back. BOTH filters run in the STORE
        before the page is cut (D20/J3c2): filtering here after the fetch
        would leave thousands of normal routes ahead of the leads. An unknown
        ``kind`` yields ``[]``.

        ``category``, ``include_hidden`` and ``include_discarded`` pass through
        to ``get_map``: hidden categories (third-party, static, noise,
        out-of-scope, unconfirmed) and rows covered by an active branch discard
        stay out of the default answer and come back only when requested
        explicitly.
        """
        engine = self._cartographer_engine() if self.has_active_session else None
        if engine is None:
            return []
        capped_limit = max(1, min(limit, _MAP_LIMIT_MAX))
        envelope = await CartographerStorage(engine).get_map(
            section="endpoints",
            risk=risk,
            host=host,
            category=category,
            include_hidden=include_hidden,
            include_discarded=include_discarded,
            kind=kind,
            exclude_kinds=(
                None
                if kind is not None or include_observed
                else frozenset({"observed"})
            ),
            limit=capped_limit,
        )
        if not envelope.get("has_run"):
            return []
        return [
            MappedEndpoint(
                kind=row.get("kind", ""),
                method=row.get("method", ""),
                host=row.get("host", ""),
                path_template=row.get("path_template", ""),
                operation_key=row.get("operation_key", ""),
                risk=row.get("risk", "medium"),
                body_keys=tuple(row.get("body_keys") or ()),
                query_keys=tuple(row.get("query_keys") or ()),
                required_gates=tuple(row.get("required_gates") or ()),
                sink_tags=tuple(row.get("sink_tags") or ()),
                category=row.get("category", "unknown"),
                host_source=row.get("host_source", ""),
                candidate_hosts=tuple(row.get("candidate_hosts") or ()),
                can_target=bool(row.get("can_target", bool(row.get("host", "")))),
                discarded=bool(row.get("discarded", False)),
            )
            for row in envelope.get("endpoints", [])
        ]

    async def list_ghost_fields(
        self,
        *,
        host: str | None = None,
        risk: str | None = None,
        include_discarded: bool = False,
        limit: int = 200,
    ) -> list[MappedGhostField]:
        """Mapped ghost fields of the latest run (write host or read host).

        Ghost fields whose write side falls in an active branch discard stay
        out of the default answer and come back only when
        ``include_discarded=True``.
        """
        engine = self._cartographer_engine() if self.has_active_session else None
        if engine is None:
            return []
        envelope = await CartographerStorage(engine).get_map(
            section="ghost_fields",
            risk=risk,
            host=host,
            include_discarded=include_discarded,
            limit=max(1, min(limit, _MAP_LIMIT_MAX)),
        )
        if not envelope.get("has_run"):
            return []
        return [
            MappedGhostField(
                direction=row.get("direction", ""),
                entity_family=row.get("entity_family", ""),
                write_method=row.get("write_method", ""),
                write_host=row.get("write_host", ""),
                write_path_template=row.get("write_path_template", ""),
                read_host=row.get("read_host", ""),
                read_path_template=row.get("read_path_template", ""),
                field_key=row.get("field_key", ""),
                operation_key=row.get("operation_key", ""),
                inferred_value_type=row.get("inferred_value_type", "unknown"),
                classification=row.get("classification", "medium"),
                sample_write_flow_id=row.get("sample_write_flow_id"),
                sample_read_flow_id=row.get("sample_read_flow_id"),
                discarded=bool(row.get("discarded", False)),
            )
            for row in envelope.get("ghost_fields", [])
        ]

    async def get_flow(self, flow_id: int) -> Flow | None:
        """One captured flow by id, or ``None`` when absent/ineligible."""
        if not self.has_active_session or flow_id <= 0:
            return None
        engine = self._traffic_engine()
        if engine is None:
            return None
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            record = await session.get(FlowRecord, flow_id)
        if record is None:
            return None
        return _flow_from_record(record, self.active_session_name)

    async def list_recent_flows(
        self,
        *,
        host: str | None = None,
        method: str | None = None,
        limit: int = 100,
    ) -> list[Flow]:
        """Most recent flows (``ORDER BY id DESC``); ``method`` matches in SQL
        (upper-cased), ``host`` gets a SQL substring pre-filter plus the exact
        hostname check in Python (newer unrelated flows cannot starve it).

        ``host=""`` returns ``[]`` (never "any host"): an active probe that
        received flows for an empty host would otherwise be aimed at a foreign
        host. ``host=None`` still means any host.
        """
        if not self.has_active_session:
            return []
        if host == "":
            return []
        engine = self._traffic_engine()
        if engine is None:
            return []
        stmt = (
            select(FlowRecord)
            .order_by(FlowRecord.id.desc())
            .limit(max(1, min(limit, _FLOW_LIMIT_MAX)))
        )
        if method:
            stmt = stmt.where(FlowRecord.method == method.upper())
        if host:
            stmt = stmt.where(FlowRecord.url.ilike(f"%//{host.lower()}%"))
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            records = (await session.execute(stmt)).scalars().all()
        session_name = self.active_session_name
        flows = [_flow_from_record(record, session_name) for record in records]
        if host:
            wanted = host.lower()
            flows = [flow for flow in flows if _url_hostname(flow.url) == wanted]
        return flows
