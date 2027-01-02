"""Re-publish crawl flows into the session's traffic.db (2nd writer pattern).

The crawler worker publishes ``crawler.flow`` events; the main process
persists them as normal ``FlowRecord`` rows and emits ``flow_stored`` so
History / WS live see them like real proxy traffic. If the job was started with
``scan_while_crawl``, the flow is also delivered to the auto-scan consumers on
the same terms as a flow captured by the proxy
(:func:`pwnproxy.services.proxy.relay.relay_worker_event`):

* a ``flow`` event carrying a :class:`~pwnproxy.shared.models.Flow`, published
  on the ``HookBus`` and on the ``InProcessBus`` — the channel scanner plugins
  consume (``plugins/core/loader.py``); this is the delivery that actually
  reaches the scanners;
* a ``done`` event with the dict payload, kept for its existing consumers
  (WS room relay and anything already reading ``done``).

Both are gated: only when the scope allows active scanning and the crawled URL
is in scope (``scan_gate``, asked through
``FlowFilter.allow_scan_gate`` — the env brake and the target policy, **not**
the per-session auto-scan switch, because the user asked for this scan by
ticking ``scan_while_crawl``) and, like the proxy path, only when the request
body is within ``AUTO_SCAN_MAX_REQUEST_BODY``. Storage is never gated.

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

from pwnproxy.services.proxy.relay import AUTO_SCAN_MAX_REQUEST_BODY
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.models import Flow

logger = logging.getLogger(__name__)


def _body_bytes(value: Any) -> bytes | None:
    """Coerce a payload body (text from the bridge, or already bytes) to bytes."""
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace")
    return value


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
    bus=None,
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
        bus: Optional ``InProcessBus``; the plugin consumers subscribe there.
            It is the channel the scanners actually listen to, so without it a
            crawled flow never reaches a plugin.
        session_manager: ``SessionManager`` of the process, asked for the live
            traffic engine and the active session name. ``None`` falls back to
            *traffic_engine* and tags nothing.
        traffic_engine: Engine to use only when there is no session manager (or
            it has no engine yet); never the one the process started with when
            a manager is present.
        scan_gate: ``FlowFilter`` holding the session scope; decides whether a
            crawled flow also reaches the auto-scan (``flow`` / ``done``).
            ``None`` blocks that delivery (the flow is still stored).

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
            asyncio.create_task(
                persist_crawl_flow(
                    engine, hook_bus, data, scan_gate=scan_gate, bus=bus
                )
            )
        else:
            hook_bus.publish(topic, data)
    except Exception:
        logger.debug("could not publish crawler event", exc_info=True)


async def persist_crawl_flow(
    traffic_engine, hook_bus, data: dict, *, scan_gate=None, bus=None
) -> int | None:
    """Persist a ``crawler.flow`` payload into ``traffic.db``.

    Returns the new ``FlowRecord`` id, or ``None`` if persistence failed
    (the crawl continues; the flow is only lost from History).
    Publishes ``flow_stored`` always, and the auto-scan delivery — ``done`` and
    ``flow`` — only when ``_scan_while_crawl`` is set **and** ``scan_gate``
    allows it.

    The ``flow`` event carries a :class:`Flow` and goes to the ``HookBus`` and,
    when given, the ``InProcessBus``: that is the channel
    ``plugins/core/loader.py`` consumes, so this is what makes a crawled URL
    reach the scanners. ``done`` keeps its dict payload for its own consumers.

    Args:
        traffic_engine: Async engine of the session's ``traffic.db``.
        hook_bus: Main-process ``HookBus``.
        data: ``crawler.flow`` payload sent by the crawler worker.
        scan_gate: ``FlowFilter`` holding the session scope, asked through
            ``allow_scan_gate`` (env brake + scope, without the auto-scan
            switch). Defaults to ``None``, which **blocks** the delivery: a
            caller that forgets the gate loses auto-scan (visible, harmless)
            instead of scanning a host nobody authorised.
        bus: Optional ``InProcessBus`` the plugin consumers subscribe to.
    """
    try:
        factory = sessionmaker(traffic_engine, class_=AsyncSession, expire_on_commit=False)
        record = FlowRecord(
            method=data.get("method", "GET"),
            url=data.get("url", ""),
            request_headers=data.get("request_headers") or {},
            request_body=_body_bytes(data.get("request_body")),
            request_body_truncated=data.get("request_body_truncated", False),
            status_code=data.get("status_code"),
            response_headers=data.get("response_headers") or {},
            response_body=_body_bytes(data.get("response_body")),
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
    scan_allowed = scan_gate is not None and scan_gate.allow_scan_gate(
        data.get("url", "")
    )
    if data.get("_scan_while_crawl") and scan_allowed:
        request_body = _body_bytes(data.get("request_body"))
        if request_body and len(request_body) > AUTO_SCAN_MAX_REQUEST_BODY:
            logger.info(
                "auto-scan skipped for %s: request body of %d bytes exceeds "
                "the %d-byte limit",
                data.get("url", ""),
                len(request_body),
                AUTO_SCAN_MAX_REQUEST_BODY,
            )
            return db_id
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
        # Same delivery as relay_worker_event: a Flow object on the channel the
        # scanner plugins consume.
        flow = Flow(
            id=str(db_id),
            method=done_payload["method"],
            url=done_payload["url"],
            request_headers=done_payload["request_headers"],
            request_body=request_body,
            request_body_truncated=data.get("request_body_truncated", False),
            status_code=done_payload["status_code"],
            response_headers=done_payload["response_headers"],
            response_body=_body_bytes(done_payload["response_body"]),
            response_body_truncated=data.get("response_body_truncated", False),
            duration_ms=done_payload["duration_ms"],
            error=done_payload["error"],
            tls=done_payload["tls"],
            session_id=data.get("session_id"),
        )
        hook_bus.publish("flow", flow)
        if bus is not None:
            await bus.publish("flow", flow)
    return db_id
