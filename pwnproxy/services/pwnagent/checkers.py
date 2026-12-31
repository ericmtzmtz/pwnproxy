"""Session-side checkers handed to :class:`PwnAgentService` (Lot 2b).

The service takes two optional async callbacks that answer questions only
the session wiring can answer, and that both the REST layer and the worker
wiring must build the SAME way:

- ``flow_id_checker(wanted) -> set[int]``: which of the proposed evidence
  ids exist among the active session's captured flows (its traffic.db, the
  database the proxy wrote);
- ``role_checker(role) -> bool``: whether a suggested role exists and is
  enabled in the global role catalog.

Both builders live here once; ``transport/rest/pwnagent.py`` and
``apps/api/server.py`` import them instead of keeping a private copy (the
duplicated pair drifted: one failed open, the other fell back to the
service's own engine). Both fail closed: a missing store or a read error
confirms nothing.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker

from pwnproxy.shared.db import FlowRecord

logger = logging.getLogger(__name__)

#: ``(wanted flow ids) -> the subset that exist in the session's traffic.db``.
FlowIdChecker = Callable[[list[int]], Awaitable[set[int]]]
#: ``(role key) -> whether the role exists and is enabled``.
RoleChecker = Callable[[str], Awaitable[bool]]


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
    "FlowIdChecker",
    "RoleChecker",
    "build_flow_id_checker",
    "build_role_checker",
]
