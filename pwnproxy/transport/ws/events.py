import asyncio
import contextlib
import json
import logging
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from starlette.websockets import WebSocketState

from pwnproxy.shared.bus.topics import (
    CARTOGRAPHER_COMPLETED,
    CARTOGRAPHER_DISCARDS_CHANGED,
    FINDING_STORED,
    HUNT_EVENT,
    PLUGIN_CONFIG_CHANGED,
    PWN_AGENT_BOARD,
    PWN_AGENT_MESSAGE,
    PWN_AGENT_PRESENCE,
    PWN_AGENT_TURN,
)
from pwnproxy.transport.rest.auth import authorize_websocket

logger = logging.getLogger(__name__)

router = APIRouter(tags=["websocket"])


class ConnectionManager:
    def __init__(self):
        self._connections: set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        # ``authorize_websocket`` already accepted the handshake (it has to, to
        # answer the ``pwnproxy`` subprotocol), and accepting twice is an error.
        # Test doubles without ``client_state`` keep the old behaviour (accept).
        if getattr(ws, "client_state", None) is not WebSocketState.CONNECTED:
            await ws.accept()
        self._connections.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._connections.discard(ws)

    async def broadcast(self, message: str) -> None:
        dead: list[WebSocket] = []
        for ws in self._connections:
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._connections.discard(ws)

    @property
    def count(self) -> int:
        return len(self._connections)


class RoomManager:
    def __init__(self):
        self._rooms: dict[str, set[WebSocket]] = {}

    async def connect(self, room_id: str, ws: WebSocket) -> None:
        if getattr(ws, "client_state", None) is not WebSocketState.CONNECTED:
            await ws.accept()
        if room_id not in self._rooms:
            self._rooms[room_id] = set()
        self._rooms[room_id].add(ws)

    def disconnect(self, room_id: str, ws: WebSocket) -> None:
        room = self._rooms.get(room_id)
        if room:
            room.discard(ws)
            if not room:
                del self._rooms[room_id]

    async def broadcast(self, room_id: str, message: str) -> None:
        room = self._rooms.get(room_id)
        if not room:
            return
        dead: list[WebSocket] = []
        for ws in room:
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            room.discard(ws)
        if not room:
            del self._rooms[room_id]


class RoomDispatcher:
    """Routes global HookBus events into per-session/job rooms.

    Started once at app lifespan, not per-connection. Subscribes to
    global channels, filters by ``session_id`` (and ``job_id`` for job
    rooms), and calls ``room_manager.broadcast(room_id, payload)``.
    Untagged events (no session_id) are NOT fanned out to session rooms.
    """

    # Global HookBus channels that carry session_id (or job_id)
    _CHANNELS = [
        "response",
        "flow",
        "done",
        "flow_stored",
        FINDING_STORED,
        "triage.updated",
        "scan.started",
        "scan.completed",
        "scan.coverage",
        CARTOGRAPHER_COMPLETED,
        CARTOGRAPHER_DISCARDS_CHANGED,
        HUNT_EVENT,
        PWN_AGENT_MESSAGE,
        PWN_AGENT_BOARD,
        PWN_AGENT_TURN,
        PWN_AGENT_PRESENCE,
        "autoscan.started",
        "autoscan.completed",
        "crawl.started",
        "crawl.progress",
        "crawl.completed",
        "crawl.failed",
        "crawl.blocked",
        "bruteforce.started",
        "bruteforce.progress",
        "bruteforce.completed",
        "bruteforce.failed",
        "crawler.url",
        "comment.created",
        "comment.updated",
        "comment.deleted",
    ]

    # Map HookBus channel -> room prefix
    _ROOM_PREFIX: dict[str, str] = {
        "response": "traffic",
        "flow": "traffic",
        "done": "traffic",
        "flow_stored": "traffic",
        FINDING_STORED: "findings",
        "triage.updated": "findings",
        HUNT_EVENT: "hunt",
        PWN_AGENT_MESSAGE: "hunt",
        PWN_AGENT_BOARD: "hunt",
        PWN_AGENT_TURN: "hunt",
        PWN_AGENT_PRESENCE: "hunt",
        "crawler.url": "traffic",
        "comment.created": "traffic",
        "comment.updated": "traffic",
        "comment.deleted": "traffic",
    }

    #: Room envelope ``type`` per channel, when it differs from the channel name.
    #: ``finding.stored`` keeps announcing itself as ``finding`` so a room client
    #: reads the same event shape it already knows from ``/ws/events``.
    _EVENT_TYPE: dict[str, str] = {
        FINDING_STORED: "finding",
    }

    def __init__(self, hook_bus, room_mgr: RoomManager):
        self._hook_bus = hook_bus
        self._room_mgr = room_mgr
        self._tasks: list[asyncio.Task] = []
        self._running = False
        self._untagged: int = 0

    def _extract_session(self, data: Any) -> tuple[str | None, str | None]:
        """Return (session_id, job_id) from event data (Flow or dict)."""
        session_id: str | None = None
        job_id: str | None = None
        if data is None:
            return None, None
        # Flow object (response/flow)
        if hasattr(data, "session_id"):
            try:
                session_id = data.session_id
            except Exception:
                session_id = None
            # Flow may also be the data itself; job_id not applicable
            return session_id, None
        if isinstance(data, dict):
            session_id = data.get("session_id")
            job_id = data.get("job_id") or data.get("task_id")
            # scan/crawl job_id may be int
            if job_id is not None:
                job_id = str(job_id)
        return session_id, job_id

    def _room_for(self, channel: str, session_id: str | None, job_id: str | None) -> str | None:
        if job_id and channel in ("crawl.started", "crawl.progress", "crawl.completed", "crawl.failed", "crawl.blocked", "bruteforce.started", "bruteforce.progress", "bruteforce.completed", "bruteforce.failed", "scan.started", "scan.completed", "scan.coverage", CARTOGRAPHER_COMPLETED, "autoscan.started", "autoscan.completed"):
            return f"job:{job_id}"
        # Cartographer runs may finish without a task tag (CLI/MCP origins):
        # fall back to the session room so the UI still hears about them.
        if channel == CARTOGRAPHER_COMPLETED and not job_id and session_id:
            return f"session:{session_id}"
        # Discard changes carry no job at all: they always go to the session
        # room of the session whose audit log changed (D19, J2b).
        if channel == CARTOGRAPHER_DISCARDS_CHANGED and session_id:
            return f"session:{session_id}"
        prefix = self._ROOM_PREFIX.get(channel)
        if prefix and session_id:
            return f"{prefix}:{session_id}"
        # Generic session channel fallback
        if channel.startswith("session:") and session_id:
            return f"session:{session_id}"
        return None

    async def _run_channel(self, channel: str) -> None:
        queue = self._hook_bus.register(channel)
        try:
            await self._dispatch_channel(channel, queue)
        finally:
            self._hook_bus.unregister(channel, queue)

    async def _dispatch_channel(self, channel: str, queue) -> None:
        """Forward one channel's events to rooms until stopped or cancelled."""
        while self._running:
            try:
                data = await queue.get()
            except asyncio.CancelledError:
                break
            except Exception:
                continue
            session_id, job_id = self._extract_session(data)
            room_id = self._room_for(channel, session_id, job_id)
            if not room_id:
                if not session_id and not job_id:
                    self._untagged += 1
                    logger.debug("RoomDispatcher: untagged event on %s not fanned out", channel)
                continue
            # Build room envelope {type, session_id, data}
            try:
                if hasattr(data, "to_dict"):
                    payload_data = data.to_dict()
                elif hasattr(data, "__dict__") and not isinstance(data, dict):
                    payload_data = {"id": getattr(data, "id", None), "method": getattr(data, "method", None), "url": getattr(data, "url", None)}
                    # Include session_id already captured
                else:
                    payload_data = data
                envelope = json.dumps(
                    {
                        "type": self._EVENT_TYPE.get(channel, channel),
                        "session_id": session_id,
                        "job_id": job_id,
                        "data": payload_data,
                    },
                    default=str,
                )
            except Exception as exc:
                logger.debug("RoomDispatcher envelope failed for %s: %s", channel, exc)
                continue
            with contextlib.suppress(Exception):
                await self._room_mgr.broadcast(room_id, envelope)

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        for channel in self._CHANNELS:
            try:
                task = asyncio.create_task(self._run_channel(channel))
                self._tasks.append(task)
            except Exception as exc:
                logger.warning("RoomDispatcher failed to subscribe %s: %s", channel, exc)

    async def stop(self) -> None:
        self._running = False
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()


traffic_manager = ConnectionManager()
findings_manager = ConnectionManager()
events_manager = ConnectionManager()
room_manager = RoomManager()
room_dispatcher = RoomDispatcher(None, room_manager)  # hook_bus injected at startup

FINDINGS_TABLE = "findings"


@router.websocket("/ws/traffic")
async def ws_traffic(ws: WebSocket):
    """Live traffic stream.

    The handshake must offer ``pwnproxy-token.<token>`` in
    ``Sec-WebSocket-Protocol``; without it (or with a bad token) the socket is
    accepted and closed with ``4401``.
    """
    if not await authorize_websocket(ws):
        return
    await traffic_manager.connect(ws)
    hook_bus = ws.app.state.hook_bus
    queue = hook_bus.register("response")

    try:
        while True:
            flow = await queue.get()
            payload_dict: dict = {
                "type": "flow",
                "method": flow.method,
                "url": flow.url,
                "id": flow.id,
                "status_code": flow.status_code,
            }
            sid = getattr(flow, "session_id", None)
            if sid:
                payload_dict["session_id"] = sid
            payload = json.dumps(payload_dict, default=str)
            await ws.send_text(payload)
    except WebSocketDisconnect:
        pass
    except asyncio.CancelledError:
        pass
    finally:
        traffic_manager.disconnect(ws)
        hook_bus.unregister("response", queue)


@router.websocket("/ws/findings")
async def ws_findings(ws: WebSocket):
    """Persisted findings stream.

    Same handshake as ``/ws/traffic``: the token travels in
    ``Sec-WebSocket-Protocol`` and a missing/invalid one closes with ``4401``.
    """
    if not await authorize_websocket(ws):
        return
    await findings_manager.connect(ws)
    hook_bus = ws.app.state.hook_bus
    # ``finding.stored`` (the persisted row), never the raw ``finding`` channel:
    # a plugin publishes a ``Finding`` dataclass there before it is saved.
    finding_queue = hook_bus.register(FINDING_STORED)

    try:
        while True:
            row = await finding_queue.get()
            try:
                payload = json.dumps({"type": "finding", **row}, default=str)
            except Exception:
                # A message the relay cannot serialise must never close the
                # socket: log it and keep serving the stream.
                logger.warning("ws/findings: skipping a non-serialisable event", exc_info=True)
                continue
            await ws.send_text(payload)
    except WebSocketDisconnect:
        pass
    except asyncio.CancelledError:
        pass
    finally:
        findings_manager.disconnect(ws)
        hook_bus.unregister(FINDING_STORED, finding_queue)


@router.websocket("/ws/events")
async def ws_events(ws: WebSocket):
    """Unified event stream (flows, findings, scan/crawl status).

    Same handshake as ``/ws/traffic``: the token travels in
    ``Sec-WebSocket-Protocol`` and a missing/invalid one closes with ``4401``.
    """
    if not await authorize_websocket(ws):
        return
    await events_manager.connect(ws)
    hook_bus = ws.app.state.hook_bus
    flow_queue = hook_bus.register("flow_stored")
    finding_queue = hook_bus.register(FINDING_STORED)
    scan_started_queue = hook_bus.register("scan.started")
    scan_completed_queue = hook_bus.register("scan.completed")
    scan_coverage_queue = hook_bus.register("scan.coverage")
    cartographer_completed_queue = hook_bus.register(CARTOGRAPHER_COMPLETED)
    discards_changed_queue = hook_bus.register(CARTOGRAPHER_DISCARDS_CHANGED)
    autoscan_started_queue = hook_bus.register("autoscan.started")
    autoscan_completed_queue = hook_bus.register("autoscan.completed")
    triage_queue = hook_bus.register("triage.updated")
    crawler_queue = hook_bus.register("crawler.url")
    crawl_started_queue = hook_bus.register("crawl.started")
    crawl_progress_queue = hook_bus.register("crawl.progress")
    crawl_completed_queue = hook_bus.register("crawl.completed")
    crawl_failed_queue = hook_bus.register("crawl.failed")
    crawl_blocked_queue = hook_bus.register("crawl.blocked")
    bruteforce_started_queue = hook_bus.register("bruteforce.started")
    bruteforce_progress_queue = hook_bus.register("bruteforce.progress")
    bruteforce_completed_queue = hook_bus.register("bruteforce.completed")
    bruteforce_failed_queue = hook_bus.register("bruteforce.failed")
    # A configuration change made by any channel (Web UI, MCP, CLI): an open
    # settings tab refreshes itself instead of showing stale values. Keys only,
    # never a value (``plugins/core/config_service.py``).
    config_changed_queue = hook_bus.register(PLUGIN_CONFIG_CHANGED)

    try:
        while True:
            # Create a separate task for each queue get operation
            flow_task = asyncio.create_task(flow_queue.get())
            finding_task = asyncio.create_task(finding_queue.get())
            started_task = asyncio.create_task(scan_started_queue.get())
            completed_task = asyncio.create_task(scan_completed_queue.get())
            coverage_task = asyncio.create_task(scan_coverage_queue.get())
            cartographer_completed_task = asyncio.create_task(cartographer_completed_queue.get())
            discards_changed_task = asyncio.create_task(discards_changed_queue.get())
            autoscan_started_task = asyncio.create_task(autoscan_started_queue.get())
            autoscan_completed_task = asyncio.create_task(autoscan_completed_queue.get())
            triage_task = asyncio.create_task(triage_queue.get())
            crawler_task = asyncio.create_task(crawler_queue.get())
            crawl_started_task = asyncio.create_task(crawl_started_queue.get())
            crawl_progress_task = asyncio.create_task(crawl_progress_queue.get())
            crawl_completed_task = asyncio.create_task(crawl_completed_queue.get())
            crawl_failed_task = asyncio.create_task(crawl_failed_queue.get())
            crawl_blocked_task = asyncio.create_task(crawl_blocked_queue.get())
            bruteforce_started_task = asyncio.create_task(bruteforce_started_queue.get())
            bruteforce_progress_task = asyncio.create_task(bruteforce_progress_queue.get())
            bruteforce_completed_task = asyncio.create_task(bruteforce_completed_queue.get())
            bruteforce_failed_task = asyncio.create_task(bruteforce_failed_queue.get())
            config_changed_task = asyncio.create_task(config_changed_queue.get())

            done, pending = await asyncio.wait(
                [flow_task, finding_task, started_task, completed_task, coverage_task,
                 cartographer_completed_task, discards_changed_task,
                 autoscan_started_task, autoscan_completed_task, triage_task,
                 crawler_task, crawl_started_task, crawl_progress_task,
                 crawl_completed_task, crawl_failed_task, crawl_blocked_task,
                 bruteforce_started_task, bruteforce_progress_task,
                 bruteforce_completed_task, bruteforce_failed_task,
                 config_changed_task],
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in pending:
                task.cancel()
            for task in done:
                payload = None
                try:
                    result = task.result()
                    if task is flow_task:
                        if isinstance(result, dict):
                            flow_payload: dict = {
                                "type": "flow",
                                "id": result.get("id"),
                                "method": result.get("method", ""),
                                "url": result.get("url", ""),
                                "status_code": result.get("status_code"),
                            }
                            if result.get("session_id"):
                                flow_payload["session_id"] = result["session_id"]
                            payload = json.dumps(flow_payload, default=str)
                    elif task is finding_task:
                        # ``finding.stored`` carries the persisted row; the UI
                        # keeps receiving the same flat ``type: "finding"`` event.
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "finding", **result}, default=str)
                    elif task is started_task:
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "scan.started", **result}, default=str)
                    elif task is completed_task:
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "scan.completed", **result}, default=str)
                    elif task is coverage_task:
                        # Per-scan truncation report: {task_id, session_id,
                        # scanners: {name: ScanCoverage.to_dict()}, timestamp}.
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "scan.coverage", **result}, default=str)
                    elif task is cartographer_completed_task:
                        # One cartographer run finished: {task_id, session_id,
                        # run_id, summary, timestamp}.
                        if isinstance(result, dict):
                            payload = json.dumps({"type": CARTOGRAPHER_COMPLETED, **result}, default=str)
                    elif task is discards_changed_task:
                        # A branch discard was created/decided/revoked:
                        # {session_id, id, status, counts, timestamp}.
                        if isinstance(result, dict):
                            payload = json.dumps(
                                {"type": CARTOGRAPHER_DISCARDS_CHANGED, **result},
                                default=str,
                            )
                    elif task is autoscan_started_task:
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "autoscan.started", **result}, default=str)
                    elif task is autoscan_completed_task:
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "autoscan.completed", **result}, default=str)
                    elif task is triage_task:
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "triage.updated", **result}, default=str)
                    elif task is crawler_task:
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "crawler.url", **result}, default=str)
                    elif task is crawl_started_task:
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "crawl.started", **result}, default=str)
                    elif task is crawl_progress_task:
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "crawl.progress", **result}, default=str)
                    elif task is crawl_completed_task:
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "crawl.completed", **result}, default=str)
                    elif task is crawl_failed_task:
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "crawl.failed", **result}, default=str)
                    elif task is crawl_blocked_task:
                        # Target-policy rejection (API gate, worker gate or a
                        # live scope change). The payload already carries
                        # {job_type, reason, message, urls}; clients show
                        # ``message`` verbatim and never map ``reason``.
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "crawl.blocked", **result}, default=str)
                    elif task is bruteforce_started_task:
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "bruteforce.started", **result}, default=str)
                    elif task is bruteforce_progress_task:
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "bruteforce.progress", **result}, default=str)
                    elif task is bruteforce_completed_task:
                        if isinstance(result, dict):
                            payload = json.dumps({"type": "bruteforce.completed", **result}, default=str)
                    elif task is bruteforce_failed_task and isinstance(result, dict):
                        payload = json.dumps({"type": "bruteforce.failed", **result}, default=str)
                    elif task is config_changed_task and isinstance(result, dict):
                        # Same envelope as every other event; the payload already
                        # carries ``plugin``/``kind``/``target``/``changed``/``scope``.
                        payload = json.dumps(
                            {"type": PLUGIN_CONFIG_CHANGED, **result}, default=str
                        )
                except Exception:
                    # An event this relay cannot serialise (or a queue that blew
                    # up) is logged and skipped: closing the socket would take
                    # every other event stream down with it.
                    logger.warning("ws/events: skipping an event that could not be serialised", exc_info=True)
                    payload = None

                if payload:
                    await ws.send_text(payload)

    except WebSocketDisconnect:
        pass
    except asyncio.CancelledError:
        pass
    finally:
        events_manager.disconnect(ws)
        for channel, subscribed in (
            ("flow_stored", flow_queue),
            (FINDING_STORED, finding_queue),
            ("scan.started", scan_started_queue),
            ("scan.completed", scan_completed_queue),
            ("scan.coverage", scan_coverage_queue),
            (CARTOGRAPHER_COMPLETED, cartographer_completed_queue),
            (CARTOGRAPHER_DISCARDS_CHANGED, discards_changed_queue),
            ("autoscan.started", autoscan_started_queue),
            ("autoscan.completed", autoscan_completed_queue),
            ("triage.updated", triage_queue),
            ("crawler.url", crawler_queue),
            ("crawl.started", crawl_started_queue),
            ("crawl.progress", crawl_progress_queue),
            ("crawl.completed", crawl_completed_queue),
            ("crawl.failed", crawl_failed_queue),
            ("crawl.blocked", crawl_blocked_queue),
            ("bruteforce.started", bruteforce_started_queue),
            ("bruteforce.progress", bruteforce_progress_queue),
            ("bruteforce.completed", bruteforce_completed_queue),
            ("bruteforce.failed", bruteforce_failed_queue),
            (PLUGIN_CONFIG_CHANGED, config_changed_queue),
        ):
            hook_bus.unregister(channel, subscribed)


_VALID_ROOM_PREFIXES = {"session", "traffic", "findings", "job", "hunt"}

def _is_valid_room_id(room_id: str) -> bool:
    if ":" not in room_id:
        return False
    prefix, sid = room_id.split(":", 1)
    if prefix not in _VALID_ROOM_PREFIXES:
        return False
    return not (not sid or not sid.strip())


@router.websocket("/ws/rooms/{room_id}")
async def ws_room(ws: WebSocket, room_id: str):
    """Per-session/job room stream.

    Authentication comes first (``4401`` when the handshake offers no valid
    ``pwnproxy-token.<token>``), then the room scheme (``4404``) and the session
    existence check (``4403``) — an unauthenticated client learns nothing about
    which sessions exist.
    """
    if not await authorize_websocket(ws):
        return
    # Validate scheme before joining — fail closed on 4404. The socket is
    # already accepted by ``authorize_websocket``, so only ``close`` is called.
    if not _is_valid_room_id(room_id):
        await ws.close(code=4404)
        return
    # Validate session exists for session/traffic/findings/hunt rooms using the
    # live SessionManager instance (not the static disk list), and fail closed.
    if ":" in room_id:
        prefix, sid = room_id.split(":", 1)
        if prefix in ("session", "traffic", "findings", "hunt"):
            sm = getattr(ws.app.state, "session_manager", None)
            if sm is None:
                await ws.close(code=4403)
                return
            try:
                # Prefer the live manager's active_name + list() for known sessions
                known = {s["name"] for s in sm.list()}
                # Also accept the active session even if not yet flushed to disk
                if sm.active_name:
                    known.add(sm.active_name)
                if sid not in known:
                    await ws.close(code=4403)
                    return
            except Exception:
                await ws.close(code=4403)
                return
    await room_manager.connect(room_id, ws)
    try:
        while True:
            # Room is push-only via RoomDispatcher.broadcast; keep the socket
            # alive with a 30s receive timeout so we can send pings and detect
            # half-open connections. Most clients are read-only listeners.
            try:
                await asyncio.wait_for(ws.receive_text(), timeout=30.0)
            except TimeoutError:
                try:
                    await ws.send_text('{"type":"ping"}')
                except Exception:
                    break
    except WebSocketDisconnect:
        pass
    finally:
        room_manager.disconnect(room_id, ws)
