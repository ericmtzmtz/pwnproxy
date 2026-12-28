"""Re-publish crawl flows into the session's traffic.db (2nd writer pattern).

The crawler worker publishes ``crawler.flow`` events; the main process
persists them as normal ``FlowRecord`` rows and emits ``flow_stored`` so
History / WS live see them like real proxy traffic. If the job was started with
``scan_while_crawl``, a ``done`` event is also published so the auto-scan
consumers act on it — but only when the scope allows active scanning and the
crawled URL is in scope (``scan_gate``, i.e. ``FlowFilter.allow_active_scan``).
Storage is never gated.

:func:`relay_crawler_event` is the single place where a crawler worker event is
turned into a persistence write or a ``HookBus`` publication, mirroring
:func:`pwnproxy.services.proxy.relay.relay_worker_event` for the proxy. It asks
the session manager for the live traffic engine on every event: the crawler
keeps crawling after the session is switched, and the flows must land in the
session that is active *now*, not in the one the process started with.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import sessionmaker

from pwnproxy.shared.db import FlowRecord

logger = logging.getLogger(__name__)


def _active_traffic_engine(session_manager, fallback):
    """Traffic engine of the active session, read at call time.

    The manager owns the session engines and repoints them on every session
    switch, so it is asked on each event. *fallback* is only for a process with
    no session manager at all (tests, standalone wiring).
    """
    if session_manager is not None:
        getter = getattr(session_manager, "get_traffic_engine", None)
        if callable(getter):
            engine = getter()
            if engine is not None:
                return engine
    return fallback


def relay_crawler_event(
    topic: str,
    data: Any,
    *,
    hook_bus,
    session_manager=None,
    traffic_engine=None,
    scan_gate=None,
) -> None:
    """Handle one crawler worker event in the main process.

    ``crawler.flow`` is persisted to the active session's ``traffic.db`` (see
    :func:`persist_crawl_flow`); every other topic (``crawl.*``,
    ``bruteforce.*``) is forwarded to the ``HookBus`` as is. Both paths tag the
    payload with the active session for the WebSocket rooms unless the writer
    already set ``session_id``.

    Args:
        topic: Event topic sent by the crawler worker.
        data: Payload of the event (dict for every topic the worker emits).
        hook_bus: Main-process ``HookBus``.
        session_manager: ``SessionManager`` of the process, asked for the live
            traffic engine and the active session name. ``None`` falls back to
            *traffic_engine* and tags nothing.
        traffic_engine: Engine to use only when there is no session manager (or
            it has no engine yet); never the one the process started with when
            a manager is present.
        scan_gate: ``FlowFilter`` holding the session scope; decides whether a
            crawled flow also reaches the auto-scan (``done``). ``None`` blocks
            that delivery (the flow is still stored).

    Note:
        Best effort by design: the worker callback must never raise into the
        worker. A failure is logged at debug level and swallowed.
    """
    try:
        if isinstance(data, dict) and "session_id" not in data:
            sid = getattr(session_manager, "active_name", None)
            if sid:
                data["session_id"] = sid
        if topic == "crawler.flow" and isinstance(data, dict):
            engine = _active_traffic_engine(session_manager, traffic_engine)
            if engine is None:
                logger.debug("crawler.flow dropped: no traffic engine for the active session")
                return
            asyncio.create_task(persist_crawl_flow(engine, hook_bus, data, scan_gate=scan_gate))
        else:
            hook_bus.publish(topic, data)
    except Exception:
        logger.debug("could not publish crawler event", exc_info=True)


async def persist_crawl_flow(traffic_engine, hook_bus, data: dict, *, scan_gate=None) -> int | None:
    """Persist a ``crawler.flow`` payload into ``traffic.db``.

    Returns the new ``FlowRecord`` id, or ``None`` if persistence failed
    (the crawl continues; the flow is only lost from History).
    Publishes ``flow_stored`` always, and ``done`` — the auto-scan delivery —
    only when ``_scan_while_crawl`` is set **and** ``scan_gate`` allows it.

    Args:
        traffic_engine: Async engine of the session's ``traffic.db``.
        hook_bus: Main-process ``HookBus``.
        data: ``crawler.flow`` payload sent by the crawler worker.
        scan_gate: ``FlowFilter`` holding the session scope, asked through
            ``allow_active_scan``. Defaults to ``None``, which **blocks** the
            ``done`` event: a caller that forgets the gate loses auto-scan
            (visible, harmless) instead of scanning a host nobody authorised.
    """
    try:
        body = data.get("response_body")
        body_bytes = (
            body.encode("utf-8", errors="replace")
            if isinstance(body, str)
            else body
        )
        factory = sessionmaker(traffic_engine, class_=AsyncSession, expire_on_commit=False)
        record = FlowRecord(
            method=data.get("method", "GET"),
            url=data.get("url", ""),
            request_headers=data.get("request_headers") or {},
            request_body=data.get("request_body"),
            request_body_truncated=data.get("request_body_truncated", False),
            status_code=data.get("status_code"),
            response_headers=data.get("response_headers") or {},
            response_body=body_bytes,
            response_body_truncated=data.get("response_body_truncated", False),
            duration_ms=data.get("duration_ms"),
            error=data.get("error"),
            tls=data.get("tls", False),
        )
        async with factory() as session:
            session.add(record)
            await session.commit()
            db_id = record.id
    except Exception as exc:
        logger.debug("could not persist crawl flow: %s", exc)
        return None

    flow_stored_payload: dict[str, Any] = {
        "id": db_id,
        "method": data.get("method", "GET"),
        "url": data.get("url", ""),
        "status_code": data.get("status_code"),
    }
    if data.get("session_id"):
        flow_stored_payload["session_id"] = data["session_id"]
    hook_bus.publish("flow_stored", flow_stored_payload)
    scan_allowed = scan_gate is not None and scan_gate.allow_active_scan(
        data.get("url", "")
    )
    if data.get("_scan_while_crawl") and scan_allowed:
        done_payload: dict[str, Any] = {
            "id": str(db_id),
            "method": data.get("method", "GET"),
            "url": data.get("url", ""),
            "request_headers": data.get("request_headers") or {},
            "request_body": data.get("request_body"),
            "status_code": data.get("status_code"),
            "response_headers": data.get("response_headers") or {},
            "response_body": data.get("response_body"),
            "duration_ms": data.get("duration_ms"),
            "tls": data.get("tls", False),
            "error": data.get("error"),
        }
        if data.get("session_id"):
            done_payload["session_id"] = data["session_id"]
        hook_bus.publish("done", done_payload)
    return db_id
