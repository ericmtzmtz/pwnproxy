# MessageBus Architecture

## Why

The proxy runs as a subprocess (`proxy_worker.py`) but its events (flows, findings) never reached the main process's `HookBus` — the `EventServer` queue was written but never consumed. Scanners could not see proxied traffic. Each new component (scanners, WS, storage) invented its own communication mechanism. The master roadmap (ADR-004) requires a message queue (Kafka) for H3 — the bus abstraction prevents a rewrite when that migration happens.

## Core Concepts

### MessageBus (ABC)

Defined in `shared/bus/__init__.py`:

```
async def publish(topic: str, data: Any, *, source: str = "") → None
def subscribe(topic: str) → AsyncIterator[Envelope]
```

### Envelope

Every message is wrapped in an `Envelope`:

| Field | Type | Description |
|-------|------|-------------|
| `topic` | `str` | Channel name (e.g. `proxy.flow`) |
| `data` | `Any` | Payload |
| `source` | `str` | Origin identifier |
| `id` | `str` | UUID hex (unique per message) |
| `timestamp` | `datetime` | UTC publication time |

### Standard Topics

| Topic | Producer | Consumer(s) | Payload |
|-------|----------|-------------|---------|
| `proxy.flow` | `proxy_worker.py` (`BridgeRelay`, on response/error — see below) | Scanner plugins | `Flow` (as dict over TCP, deserialized at bridge) |
| `proxy.done` | `proxy_worker.py` (`StorageAddon`, after the row is stored and the auto-scan gate allows it) | Scanner plugins (auto-scan) | clean dict: `Flow.to_dict()` with `id` replaced by `str(db_id)` (`session_id` when known); bodies are decoded text and both `request_body_truncated` / `response_body_truncated` travel as fields |
| `proxy.flow_stored` | `proxy_worker.py` (`StorageAddon`, every stored flow) | HookBus relay / live UI | `{id, method, url, status_code}` (+ `session_id` when known) |
| `finding.new` | Scanner plugins | `FindingStorage`, WS broadcaster | `Finding` |
| `finding.stored` | whoever saves the row (loader's storage consumer, `POST /api/v1/findings`) | `/ws/findings`, `/ws/events`, `RoomDispatcher` | stored row as `dict` (+ `session_id`) |
| `scan.request` | API | Scanner plugins | `ScanRequest` |
| `proxy.status` | `proxy_worker.py` | Health endpoint | heartbeat |

`finding.stored` is the **only** finding channel the WebSocket relays read. The raw `finding`
HookBus channel (a `Finding` dataclass from a plugin) stays for plugins that declare
`consumes=["finding"]`; the event for the UI is published after the row exists, so `id` is always
real. QoS class: `CRITICAL` (`HOOKBUS_QOS` in `shared/bus/topics.py`).

### Topic Naming Convention

- Prefix by source domain: `proxy.*`, `finding.*`, `scan.*`
- Dot-separated: `proxy.flow`, `finding.new`
- Third-party plugins SHOULD prefix with their plugin name

## Transports

### InProcessBus

Implementation in `shared/bus/transports/inprocess.py`:

- asyncio.Queue-based, in-memory delivery
- Single process only
- Zero serialization overhead
- Multiple subscribers on same topic each receive every message
- FIFO ordering per subscriber
- No persistence — unsubscribed messages are lost

Used for: main process internal communication (scanner → storage, scanner → WS).

### TcpBridge

Implementation in `shared/bus/transports/tcp_bridge.py`:

- JSON lines over TCP
- Two sides:
  - **TcpBridgeServer**: runs in `proxy_worker.py`, accepts connections, publishes events
  - **TcpBridgeClient**: runs in main process, connects to server, forwards events to callback
- Auto-reconnect with 1-second backoff on connection loss
- Server publishes to all connected clients; client reconnects if drop detected

Used for: proxy subprocess → main process event forwarding.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│  proxy_worker.py (subprocess)                                   │
│                                                                 │
│  mitmproxy                                                      │
│    ├── BridgeRelay (response/error → proxy.flow, once only)      │
│    │     └── TcpBridgeServer                                    │
│    └── StorageAddon (flow_stored/done/finding → proxy.*)        │
│          └── BridgeHookBus ──→ TcpBridgeServer                  │
│  (ambos publican al mismo TcpBridgeServer)                      │
│                                       │                         │
└───────────────────────────────────────│─────────────────────────┘
                                        │ TCP / JSON lines
                                        │ (127.0.0.1:random_port)
┌───────────────────────────────────────│─────────────────────────┐
│  main process (API + plugins)         │                         │
│                                       v                         │
│  TcpBridgeClient ──→ _on_proxy_event ──→ HookBus.publish(...)   │
│  (conecta, lee       (deserializa:     (entrega a consumidores) │
│   JSON lines)        distingue topics)                          │
│                                                                  │
│  HookBus consumers:                                              │
│  ├── PluginLoader → ScannerPlugin.on_flow(flow)                  │
│  │     → DetectionChain → Finding                               │
│  │     → publish("finding.new") → FindingStorage.save()         │
│  ├── SessionConsumer (token extraction)                          │
│  └── WS broadcaster (real-time traffic)                          │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

## Data Flow (Step by Step)

1. Browser sends request through proxy at `127.0.0.1:17170`
2. mitmproxy (in `proxy_worker.py`) processes the HTTP flow
3. `BridgeRelay` publishes the flow **once**, when the response arrives (`response(f)`) or when the flow errors (`error(f)`); there is no `request` hook, so a request is never published twice. It converts the mitmproxy flow to pwnproxy `Flow` via `Flow.from_mitmproxy(f)` (after the shared `FlowFilter.allow()` check), then serializes to dict via `flow.to_dict()`
4. `TcpBridgeServer.publish("proxy.flow", flow_dict)` sends the dict as JSON line over TCP
4a. A single `StorageAddon` writer task stores flows one by one in arrival order (retrying
    while the database is busy) and then publishes `flow_stored` and (if auto-scan) `done`
    events via `BridgeHookBus`, which wraps `TcpBridgeServer.publish()` with a `proxy.` topic prefix
4b. `TcpBridgeServer` sends these as JSON lines over the same TCP connection
4c. `proxy.done` carries a clean, readable dict (`{**flow.to_dict(), "id": str(db_id)}`, plus
    `session_id` when known): bodies are decoded text and both `*_truncated` flags are
    fields — never a stringified `b'...'` repr. In the main process, `relay_worker_event`
    drops a `proxy.flow`/`proxy.done` whose request body exceeds 64 KiB
    (`AUTO_SCAN_MAX_REQUEST_BODY` in `pwnproxy/services/proxy/relay.py`) before publishing it
    to the plugins, with an `info` log line; the stored row and the always-relayed
    `proxy.flow_stored` are unaffected
5. `TcpBridgeClient._run()` receives the line, parses JSON, calls `self._on_event("proxy.flow", data)`
6. `_on_proxy_event()` in `start.py` reconstructs `Flow.from_dict(data)`, then `hook_bus.publish("flow", flow)`
7. `PluginLoader._run_consumer` gets the `Flow` from its HookBus queue, calls `_handle_flow(plugin, flow)`
8. `ScannerPlugin.on_flow(flow)` runs — `extract_params(flow)` finds injection points, `_scan_point()` delegates to `DetectionChain`
9. `DetectionChain` runs stages (ErrorBasedStage, BooleanBlindStage, etc.) which use `RequestReplayer` to send payloads
10. If a Finding is produced, `_publish_results` calls `hook_bus.publish("finding", finding)`
11. `_consume_findings` task receives the Finding and calls `FindingStorage.save(finding)`
12. Finding is now in the session's `scanner_results.db` and visible at `GET /api/v1/findings`
13. Right after the save, `_consume_findings` re-reads the row by its `id` and publishes it on
    `finding.stored`; `/ws/findings`, `/ws/events` and the `findings:{session}` room forward it as
    `{"type": "finding", ...row}`. `POST /api/v1/findings` does the same publish (plus the raw
    `finding` one, which the storage consumer skips because the row already carries `id`)

## Migration Path

| Horizon | Transport | Why |
|---------|-----------|-----|
| H1 (today) | InProcessBus + TcpBridge | Zero infra, works for single-tenant |
| H2 (SaaS beta) | Redis pub/sub | Multi-process, shared bus across workers |
| H3 (scale) | Kafka | Partitions by topic, replay, durable, HA |

The migration is transparent to all consumers — only the transport implementation changes.

## Usage

```python
from pwnproxy.shared.bus.transports.inprocess import InProcessBus

bus = InProcessBus()

# Subscribe before publish to avoid race
async for envelope in bus.subscribe("finding.new"):
    finding = envelope.data
    await storage.save(finding)

# Publish
await bus.publish("finding.new", finding)
```

## Testing

```python
bus = InProcessBus()
received = []

async def reader():
    async for e in bus.subscribe("test"):
        received.append(e)

async def writer():
    await asyncio.sleep(0.05)
    await bus.publish("test", {"hello": "world"})

await asyncio.gather(reader(), writer())
assert len(received) == 1
assert received[0].data == {"hello": "world"}
```

## Adding a New Transport

1. Implement `MessageBus` in `shared/bus/transports/<name>.py`
2. Wire it in `start.py` or equivalent entry point
3. Subscribers and publishers do not need changes — they use the same `publish`/`subscribe` interface

## Parent Control Channel (stdin, not the bus)

Control traffic from the main process to a worker does **not** travel over the
TCP bridge. Both workers (proxy and crawler) read newline-delimited JSON lines
`{"topic": ..., "data": {...}}` from their stdin
(`pwnproxy/shared/parent_channel.py`, `ParentChannel`):

- The **first** line is always `scope.updated` with `ScopeConfig.to_dict()`,
  and the worker reads it before opening its listening port (proxy) or its
  event bridge/feed (crawler), so nothing runs with a stale scope.
- Later lines are scope changes (`scope.updated`, applied live: the proxy
  hot-swaps its `FlowFilter` via `set_scope`; the crawler mutates its existing
  `ScopeConfig`) or crawler orders (`crawl.start`, `crawl.stop`,
  `bruteforce.start`, `bruteforce.stop`, handled in `crawler_worker.py`). The
  crawler's TCP feed carries only `crawler.feed` (main → worker flows);
  control never rides it.
- A line that is not UTF-8, not JSON, or lacks a string `topic` and dict
  `data` is dropped with a warning; it never ends the channel. A handler that
  raises loses only that message.
- **End of stdin means "terminate"**: the parent exiting (or closing the
  channel for a stop) makes the worker shut down in order — for the proxy,
  mitmproxy's `done` hook flushes pending flows first. This is how a dead
  parent is detected, with no polling and no orphan worker.

Launching, watching and stopping the subprocesses is the shared
`WorkerProcess` (`pwnproxy/shared/worker_process.py`), used by both
`ProxyProcess` and `CrawlerProcess`. The worker announces readiness with one
stdout line, `EVENT_PORT=<port>` (the proxy prints it from its `running` hook,
once its port accepts connections; the crawler once its bridge is open), or
`START_FAILED=<json sentence>` followed by a non-zero exit. `WorkerProcess`
relies on that line instead of probing ports: `running` means announced and
alive. Closing the worker's stdin (`request_stop`/`stop`) is the stop signal;
after a grace period the process is killed.

## TcpBridge Details

### BridgeHookBus (proxy worker only)

The proxy subprocess (`proxy_worker.py`) does not have a `HookBus` instance. When
`StorageAddon` needs to publish events (e.g., `flow_stored`, `done` findings), it
expects a `hook_bus` object with a `publish(topic, data)` method.

`BridgeHookBus` is an inline class created inside `ProxyWorker.start()` that wraps
the `TcpBridgeServer` to satisfy this interface:

```python
class BridgeHookBus:
    def __init__(self, bridge: TcpBridgeServer):
        self._bridge = bridge
    def publish(self, channel: str, data: dict) -> None:
        asyncio.create_task(self._bridge.publish("proxy." + channel, data))
```

Events published via BridgeHookBus are prefixed with `proxy.` and sent as JSON lines
over TCP, just like BridgeRelay events. The main process receives them through the
same `TcpBridgeClient` and dispatches to `HookBus` via `_on_proxy_event`.


### Server (TcpBridgeServer)

```python
server = TcpBridgeServer(host="127.0.0.1", port=0)  # port=0 → random available
port = await server.start()
# port is printed on stdout so parent process can discover it
await server.publish("proxy.flow", flow_dict)
await server.stop()
```

### Client (TcpBridgeClient)

```python
def on_event(topic, data):
    hook_bus.publish("flow", Flow.from_dict(data))

client = TcpBridgeClient(host="127.0.0.1", port=port, on_event=on_event)
await client.start()  # retries connection with 1s backoff
# ...
await client.stop()
```

### Wire Protocol

Messages are newline-delimited JSON:
```
{"topic":"proxy.flow","data":{"id":"...","method":"GET","url":"...",...}}\n
```

The client sends a heartbeat newline periodically. The server keeps the connection open until an error occurs.

The client opens the connection with a 16 MiB line limit
(`BRIDGE_LINE_LIMIT = 16 * 1024 * 1024` in `tcp_bridge.py`, passed as `limit`
to `asyncio.open_connection`). A single bad line loses only itself: an
over-limit line (`ValueError` from `readline()`), a non-UTF-8 or non-JSON
line, a line without a string `topic` and a `data` field, and an event whose
callback raises are each dropped with a `warning` (naming the topic or the
line), and the loop keeps reading the same connection. `CancelledError` is
never swallowed. `TcpBridgeServer.stop()` closes its client writers first and
then waits at most 1 s for `wait_closed()`, so a connected client cannot hang
shutdown.
