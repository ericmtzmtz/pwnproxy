"""Session-side checkers handed to :class:`PwnAgentService` (Lot 2b).

The service takes three optional async callbacks that answer questions only
the session wiring can answer, and that both the REST layer and the worker
wiring must build the SAME way:

- ``flow_id_checker(wanted) -> set[int]``: which of the proposed evidence
  ids exist among the active session's captured flows (its traffic.db, the
  database the proxy wrote);
- ``flows_since_reader(host, since, limit) -> list[dict]``: the session's
  captured flows of one host newer than ``since``, newest first (a line an
  earlier run exhausted may be retaken when traffic was captured after it);
- ``role_checker(role) -> bool``: whether a suggested role exists and is
  enabled in the global role catalog.

The builders live here once; ``transport/rest/pwnagent.py`` and
``apps/api/server.py`` import them instead of keeping a private copy (the
duplicated pair drifted: one failed open, the other fell back to the
service's own engine). Both fail closed: a missing store or a read error
confirms nothing.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker

from pwnproxy.services.hunt.sanitize import normalize_host
from pwnproxy.shared.db import FlowRecord

logger = logging.getLogger(__name__)

#: ``(wanted flow ids) -> the subset that exist in the session's traffic.db``.
FlowIdChecker = Callable[[list[int]], Awaitable[set[int]]]
#: ``(host, since, limit) -> captured flows of that host newer than ``since````.
FlowsSinceReader = Callable[[str, datetime, int], Awaitable[list[dict[str, Any]]]]
#: ``(role key) -> whether the role exists and is enabled``.
RoleChecker = Callable[[str], Awaitable[bool]]

#: Default row cap of one ``flows_since`` read.
FLOWS_SINCE_LIMIT = 200


def _naive_utc(value: datetime) -> datetime:
    """*value* as UTC without a zone (how ``FlowRecord.timestamp`` is stored)."""
    if value.tzinfo is None:
        return value
    return value.astimezone(UTC).replace(tzinfo=None)


def flow_clause(host: str, since: datetime) -> Any:
    """SQL clause narrowing ``flows`` to one host after *since*.

    The timestamp half is exact (``timestamp`` stores naive UTC, see
    :func:`_naive_utc`). The host half is only a cheap case-insensitive
    prefilter -- the URL carrying the host, with or without a port -- and
    the exact host comparison happens in :func:`flow_matches_host` after
    parsing each URL.
    """
    after = FlowRecord.timestamp > _naive_utc(since)
    return after & (
        FlowRecord.url.ilike(f"%://{host}/%") | FlowRecord.url.ilike(f"%://{host}:%")
    )


def flow_matches_host(url: Any, host: str) -> bool:
    """Whether *url* is exactly of *host* (the rule the line key's host uses).

    The host of a URL is :func:`~pwnproxy.services.hunt.sanitize
    .normalize_host` applied to the whole URL: it drops a default port
    (``api.example.com:80`` is ``api.example.com``) and keeps any other one
    (``localhost:3000`` is not ``localhost``). Exactly the comparison
    :func:`~pwnproxy.services.pwnagent.session_history.newer_flow_ids` makes
    for the history lines.
    """
    return isinstance(url, str) and normalize_host(url) == host


def flow_row(row: FlowRecord) -> dict[str, Any]:
    """One flow as the small dict the session-history checkers read."""
    return {
        "id": int(row.id),
        "method": str(row.method or ""),
        "url": str(row.url or ""),
        "timestamp": row.timestamp,
    }


def build_flow_id_checker(mgr: Any) -> FlowIdChecker | None:
    """Evidence ids for a proposal: this session's captured flows.

    Reads the session's traffic engine through the manager. Returns ``None``
    when the manager exposes no real traffic engine (route-level tests with
    a ``MagicMock`` manager): the service then falls back to the ``flows``
    table of its own engine, if any. Only the PROPOSED ids are queried: a
    session can hold hundreds of thousands of flows.

    A missing engine or a read failure confirms nothing: the returned
    checker fails closed (empty set).
    """
    get_traffic_engine = getattr(mgr, "get_traffic_engine", None)
    if not callable(get_traffic_engine):
        return None
    traffic_engine = get_traffic_engine()
    if not isinstance(traffic_engine, AsyncEngine):
        return None
    factory = async_sessionmaker(traffic_engine, expire_on_commit=False)

    async def _flow_ids(wanted: list[int]) -> set[int]:
        if not wanted:
            return set()
        try:
            async with factory() as session:
                result = await session.execute(
                    select(FlowRecord.id).where(
                        FlowRecord.id.in_(sorted({int(flow_id) for flow_id in wanted}))
                    )
                )
                return {int(row[0]) for row in result.fetchall()}
        except Exception:
            logger.warning(
                "could not read session flow ids for evidence check", exc_info=True
            )
            return set()

    return _flow_ids


def build_flows_since_reader(mgr: Any) -> FlowsSinceReader | None:
    """Flows of one host captured after *since*: this session's traffic.db.

    Same mechanism and same manager check as :func:`build_flow_id_checker`:
    ``None`` when the manager exposes no real traffic engine (route-level
    tests with a stub manager), the service then tries its own engine. The
    read is bounded (``limit`` rows, newest first) and the host is compared
    exactly after parsing each URL: the ``LIKE`` only prefilters. A read
    failure propagates to the service, which logs it and counts the answer as
    empty (nothing is confirmed either way).
    """
    get_traffic_engine = getattr(mgr, "get_traffic_engine", None)
    if not callable(get_traffic_engine):
        return None
    traffic_engine = get_traffic_engine()
    if not isinstance(traffic_engine, AsyncEngine):
        return None
    factory = async_sessionmaker(traffic_engine, expire_on_commit=False)

    async def _flows_since(host: str, since: datetime, limit: int) -> list[dict[str, Any]]:
        normalized = normalize_host(host)
        if not normalized or limit <= 0:
            return []
        async with factory() as session:
            result = await session.execute(
                select(FlowRecord)
                .where(flow_clause(normalized, since))
                .order_by(FlowRecord.timestamp.desc(), FlowRecord.id.desc())
                .limit(limit)
            )
            rows = result.scalars().all()
        return [
            flow_row(row) for row in rows if flow_matches_host(row.url, normalized)
        ]

    return _flows_since


def build_role_checker(storage: Any) -> RoleChecker:
    """Whether a suggested role exists and is enabled (task 2b.1).

    *storage* is the global ``AgentsStorage`` (``app.state.agents_storage``,
    set by the wiring). A read failure confirms nothing: the role is
    refused (fail closed).
    """

    async def _assignable(role: str) -> bool:
        try:
            record = await storage.get_agent(role)
        except Exception:
            logger.warning(
                "could not read agents storage for a proposal role", exc_info=True
            )
            return False
        return record is not None and bool(record.enabled)

    return _assignable


__all__ = [
    "FLOWS_SINCE_LIMIT",
    "FlowIdChecker",
    "FlowsSinceReader",
    "RoleChecker",
    "build_flow_id_checker",
    "build_flows_since_reader",
    "build_role_checker",
    "flow_clause",
    "flow_matches_host",
    "flow_row",
]
