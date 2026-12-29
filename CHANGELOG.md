# Changelog

All notable changes to pwnproxy.

Format follows [Keep a Changelog](https://keepachangelog.com/).
Versions are tagged; this file tracks work since the hardening cycle.

## Unreleased

### Session delete race on Windows (28-dic-2026)

#### Fixed
- **Deleting a freshly opened session on Windows no longer fails** with «is not a valid backup folder name» while the automatic open copy is still creating the backup folder. `Path.resolve()` on Windows can return one of two paths naming the same folder with the extended-length prefix (`\\?\` or `\\?\UNC\`) on one side only, and comparing the two spellings as strings says they differ. The new helper `pwnproxy/services/session/paths.py::comparable_path` strips that prefix (normalizing the result with `ntpath.normpath`, so Windows separators are read on any platform) for the comparison and the folder existence check while callers keep the path they resolved, and every session path guard applies it to both: `backup.py` (`_checked_backup_session_name` on the delete copy, `backup_location_problem`, `removable_restore_temp`), `names.py` (`existing_session_path`, `removable_session_path`), `backup_fs.py` (`removable_copy_path`, the active-copy registry key and the in-process lock-file key) and `manager.py` (`_note_backup_left`).

### Cartographer folder labels from the LLM (28-dic-2026)

#### Added
- **Short names for the map branches**: with the LLM enabled (`use_llm`), each cartographer run sends the configured provider the routes of every host — already redacted — to name each tree branch with a short one-line label (at most 60 characters, control characters stripped). The label travels as `llm_label` next to the syntactic `label` in the REST tree, MCP `get_app_tree` and the Web map, never replaces it, and is `null` until a run labels the branch; reading never calls the provider. Each run spends up to 40 extra provider calls: in-scope hosts are labeled first, related hosts next and third parties last; confirmed discards are never sent; a host that fails is retried on the next run and three client errors in a row stop the pass without touching the saved run. Labels are cached per host, branch, model and prompt version.

### Proxy Start Truth (28-dic-2026)

#### Added
- **Published proxy state**: `GET /api/v1/proxy/status` now carries `starting` (bool) and `last_error` (string or null) next to `running`, so clients no longer guess from port probes. `running` means the worker announced it is listening and is still alive; `starting` means launched but not yet announced. The Web UI proxy page shows a real "Starting…" state (Stop stays available), keeps the failure reason on the page until the next good start or stop, surfaces Stop errors, and shows the host and port the status actually reports.

#### Changed
- **Worker control over stdin** (`pwnproxy/shared/parent_channel.py`, new): the proxy and crawler workers take the scope in force as the first line of their stdin (`scope.updated`), read before anything is opened, instead of scope arguments on the command line or a watched scope file. Later scope changes arrive as `scope.updated` lines and mutate the live `FlowFilter`/`ScopeConfig` in place — no restart. The first line is sent whether or not a session is active (empty scope otherwise), so a worker never starts unfiltered for lack of a file.
- **One shared launcher** (`pwnproxy/shared/worker_process.py`, new): `WorkerProcess` launches, watches and stops both subprocesses. It drains stdout/stderr from spawn to exit (no line limit, invalid UTF-8 replaced), and a start that fails, times out (20 s), is cancelled or is stopped mid-flight kills the process and waits for it before returning. Closing a worker's stdin is the stop signal and, for the proxy, flushes pending flows through mitmproxy's `done` hook before exit; if the parent dies, the worker detects the end of stdin and terminates in order — no orphans, no polling.
- **Scope fan-out in one place**: `push_scope(request)` in `transport/rest/session.py` now sends a stored scope change to the interceptor, to the proxy (`send_scope_update`, also while it is still starting) and to the crawler (`send_to_worker`). `PUT /sessions/scope` and `POST /import/burp` both use it; the Burp import no longer mutates the session scope by hand, so an imported scope reaches the running proxy and crawler live.
- **`GET /health` reads the engine, not the port**: `checks.proxy` (`status`/`message`/`port`) comes from the registered proxy engine's `running`/`starting` state — `Proxy is accepting connections`, `Proxy is starting` or `Proxy is not running` — with no test connection to the proxy port. The failure reason is never exposed on this public route; it lives in `last_error` on `/proxy/status`.
- **`SessionManager._reset_proxy_config()`** is now the single reset used by create, load, `_ensure_default`, `_ensure_lazy` and `_leave_no_session`, always keeping the requested host and port; the lazy/no-session paths used to drop them back to the defaults.
- **Automatic scan size gate**: a captured flow whose request body exceeds 64 KiB (`AUTO_SCAN_MAX_REQUEST_BODY` in `pwnproxy/services/proxy/relay.py`) is no longer published to the plugins for automatic scanning (the skip is logged at `info` level). The flow is still stored and announced on `flow_stored`; capture and history are unchanged.

#### Fixed
- **Proxy start no longer lies**: the worker announces `EVENT_PORT` from its `running` hook, only once the listening port accepts connections. `POST /proxy/start` and `/restart` answer `200` only then; they answer `409` when a stop won over a start in flight, and `503` with the reason in words when the bind was refused — port already in use, system forbids that port (permission denied), or the host is not an address of this machine — classified by error type/errno, never by locale-dependent message text and never as a raw errno. `last_error` keeps the sentence until a good start or a requested stop clears it.
- **One delivery per flow**: `BridgeRelay` publishes `proxy.flow` exactly once, on response or on error (no `request` hook), so a captured request is no longer scanned twice.
- **Readable `done` payload**: the `done` event is now `{**flow.to_dict(), "id": str(db_id)}` (plus `session_id` when known) — bodies travel as decoded text with `request_body_truncated` and `response_body_truncated` as fields, instead of the stringified `b'user=ana'` repr. The crawler's republish path stores both truncated flags too.
- **Bridge lines up to 16 MiB, bad lines lose only themselves**: `TcpBridgeClient` reads with a 16 MiB limit; an over-limit, malformed or callback-failing line is dropped with a warning and the connection continues instead of discarding everything queued behind it. `TcpBridgeServer.stop()` closes client writers and waits at most 1 s for close.
- **Concurrent starts/stops**: two starts at once converge on a single worker and listener, and a stop issued right after a start cancels that start cleanly instead of erroring or orphaning a process.

## 0.2.0 (2026-12-28)

### Changed (upgrading from 0.1.0)

- **Default ports changed**: the proxy listens on `17170` (was `8080`) and the API on `17171` (was `8000`); the Web UI uses `17172` and the OOB callback `17173`. Point your browser and tools at the new proxy port (`--proxy-port` and `--api-port` override it).
- **The API now requires a token**: every route except `GET /api/v1/health` and `/docs` needs `Authorization: Bearer <token>`. Run `pwnproxy api token` to get it; clients that send none now get `401`.
- **Reinstall after updating** (`poetry install`): the CLI package moved, so an existing 0.1.0 install will not start.

### Security

- Web UI Repeater: "Copy as cURL (bash)" could run commands or read local files when a command built from a hostile captured request was pasted into bash. Every value is now shell-quoted, it copies to the clipboard instead of overwriting the request, and it targets the same URL the Repeater sends to.

### Fixed

- Web UI Repeater: "Copy as cURL (bash)" now prints readable responses: it adds `--compressed` instead of copying `accept-encoding`.

### JS Application Cartographer (PR #73, #75, #77, #82, #83)

#### Added
- **Cartographer engine** (`pwnproxy/services/cartographer/`): pure-Python JS lexer and slicer over captured traffic and bundles. Produces endpoints (`shadow` — mentioned in the JS and no response has confirmed it; `blocked` — denied every useful response), ghost fields (`unsent_entity_field` / `blind_write_field` between a paired write route and read route), lazy chunks and source maps (`chunks`), WebSocket routes (`websockets`) and trust boundaries (`boundaries`: `postmessage`, `chrome_runtime_on_message`, `shared_worker`, `ipc_bridge`, `custom_event_bridge`, with `checks_origin`, `forwards_to_ipc`, `war_exposed`, `nullable_strict_equality_risk`).
- **REST**: `POST /api/v1/cartographer/run` (`202`, task type `cartographer`) and `GET /api/v1/cartographer/map` with `section`, `risk`, `host`, `category`, `include_hidden`, `limit`, `offset` and `run_id`; progress through `GET /api/v1/tasks/{task_id}`.
- **Tree read** (`GET /api/v1/cartographer/tree`, MCP `get_app_tree`): one level per call (category → host → path) over the same view and filters as `/map`; each node reports `endpoint_count`, `kind_counts`, `risk_counts`, `not_found_only_count` and `expandable`, and host/path nodes carry `connections` (source assets, ghost-field entities, shared identifier key names) from persisted evidence.
- **Tree trails and full rows**: the `/tree` envelope carries `trail` (ordered node ids from the category to the opened node, exactly what `children` returns opening level by level with the same filters; `[]` at the root), and each `entities` write/read side and `shared_id_keys[].outside` route carries the trail of the deepest node holding that route under the request filters (`null` when the route is not in the view). `full=true` returns complete endpoint rows (the `/map` row shape plus `discard`/`node`, snippets resolved for the returned page only); the default keeps the compact rows unchanged.
- **Merged view cache** (`pwnproxy/services/cartographer/view_cache.py`): the merged endpoint view is kept per open session's engine (small LRU, keyed by the exact run set and rules versions) and invalidated when a run is saved; `get_map` and `get_tree` share it.
- **Interfaces**: MCP `run_cartographer` / `get_app_map` / `get_app_tree` / `propose_discard` / `list_discards` / `withdraw_discard`, CLI `pwnproxy cartographer run|map|discards`, Web UI page `/cartographer` with live map tabs and Repeater/Scanner actions.
- **Branch discards** (`discards.py`, `discard_store.py`, `cartographer_discards.py`): a branch is keyed by host + path prefix (every category; a host node is the whole host) and an `active` discard hides its rows and ghost fields from `/map`, `/tree`, the CLI and the plugin session reader (`include_discarded=true` returns them marked). An `agent` token only proposes (hiding nothing until a person confirms with the `full` token) and withdraws its own proposal; `GET/POST /api/v1/cartographer/discards`, `POST .../decision` and `POST .../revoke` publish `cartographer.discards_changed`. Published reasons, `detail` cleaning, the 100/500 caps and the conflict table (`409` with `{reason, message, discard_id}`). Counters `discarded_count`, `discarded_new_count` and `discarded_ghost_fields_count` plus `discard`/`discarded`/`node` per node and row; a slice whose own endpoints are all hidden or discarded goes to the LLM pass's second queue.
- **Route map (Web UI)**: the Cartographer page opens on a **Map** tab drawn from `/tree`. Open it branch by branch (category, host, path) with the mouse or the keyboard; dashed lines join the selected branch to the ones it shares ids with, and a side panel lists its routes and sends one to Repeater or a scan. Discard a branch or a route with a reason, confirm or reject what an agent proposed, and undo, from the card or the panel; the map refreshes when a run ends or somebody else decides. Every branch says how much of it is tested, every tested route carries its mark, and a `Not tested yet` filter on the map and the endpoint table leaves only what is missing; both refresh when a scan ends.
- **Signal map (PR #82, #83)**: seven view categories (`in_scope`, `related`, `unknown`, `third_party`, `static`, `noise`, `out_of_scope`), `category` and `include_hidden` filters in API, MCP, CLI and Web UI, `category_counts` in the envelope, endpoints ordered by risk and signal rarity. Runs are merged on read (`merged_run_ids`) so annotations from earlier runs are kept. Endpoint hosts are resolved from the loading page and classified; the server computes `can_target` and publishes `candidate_hosts`, inferred-host duplicates collapse into one row, percent-encoded URL path segments become `{url}`, and dynamic-host rows with a real route path stay visible as `unknown`.
- **Route evidence and the `unconfirmed` category**: every endpoint row carries `evidence` (`confirmed`, `not_found`, `inconclusive`, `none` — derived from the observed statuses only) and `in_js` (a script bundle mentions the route). A visible-category row nobody confirmed that no script mentions leaves the map as the hidden eighth category `unconfirmed` with `risk = "low"` (view-only: stored data is never rewritten, `CART_RULES_VERSION` does not bump); routes a script mentions are never hidden this way, and the discard counters keep counting those rows while excluding them from `discarded_new_count`. `GET /map` and `GET /tree` gain the public `kind` filter (`shadow`/`blocked`, later extended with `observed`; an unknown value, including the empty string, answers `400 kind must be one of: shadow, blocked, observed`) and publish `kind_counts`: the same request WITHOUT `kind`, before pagination and invariant to `kind`. The tree's compact rows carry `evidence`/`in_js` and `not_found_only_count` counts `evidence == "not_found"`. Same contract in MCP (`get_app_map`/`get_app_tree` gain `kind`), CLI (`cartographer map --kind`) and the Web UI types.
- **The published `tested` signal**: every endpoint row of `/map` and `/tree` carries `tested` — `null` when no answered probe matched it, otherwise `{tools, count, last_status, last_at}` (the session's scan/repeater/intruder sends paired with that exact route through the SAME matcher as the rest of the view; probes never change `evidence`/`kind`). Traffic rows join by exact key; JS-only rows compete as patterns over ALL view rows (hiding/discarding a branch never changes another's signal; a probe that answered `404` still marks its OWN host's row — what proves nothing is a `404` on a foreign host). `tested=true|false` filters the rows like any other filter (`422` on any other value) while the envelope's `tested_count` stays the request WITHOUT the filter; the envelope adds `tested_since`/`tested_truncated` (`null` trio without an endpoints section, present even with an explicit `run_id`). The tree shape is decided over the ALREADY filtered rows (with `tested=false` a wholly tested branch disappears and its `node` answers `404`). A session database without the probe tables publishes `null` rows and a zero count — never a 500. The pairing is cached per engine by `(view key, tested_version)` so a new probe shows up on the next read and reads write nothing. Same field names in REST, MCP (`get_app_map`/`get_app_tree` gain `tested`) and CLI (`cartographer map --tested`, `tested` column and words lines only when the server publishes them). Also fixed: the `tested_truncated` mark of a session-close flush that had to DROP its pending rows no longer leaks into the next session started on the same store. A scan task reads `completed` only after its probes are stored, so a client that reloads the map at that moment already sees them.
- **Consumers speak the map's fields**: the endpoint kinds are `shadow` (mentioned in the JS; no response has confirmed it), `blocked` (denied every useful response) and `observed` (seen answering in the captured traffic); rows carry `evidence` (now also `generic_block`: one shared block page answers many routes) and `access_varies` (some requests got in and others were denied), and the run summary carries the nullable counters `observed_endpoints_count`, `unconfirmed_endpoints_count` and `traffic_rows_dropped` (null on runs recorded by an older version; clients show nothing for a null counter, never a zero). Web UI: endpoint-kind filter with the server's published counts, «Showing n of N» + «Load more» pagination whose loaded rows survive event reloads, a «Shadow routes» card split into blocked · observed · unconfirmed-hidden, and a warning when the run left traffic rows out (the run keeps 10,000). CLI: `cartographer map` grows an `access` column only when some row varies, and the summary reports the new counters. MCP: the tool docs and the tactical playbook say what each kind is for hunting (`shadow` — probe whether it exists and what it asks; `blocked`/`access_varies` — authorization testing with two identities; `observed` — the live surface). Plugin readers keep normal `observed` rows out of scans by default (`SessionReader.list_endpoints(include_observed=True)` or an explicit `kind="observed"` asks for them).
- **Storage**: per-session `cartographer.db` (eight tables, additive schema) and `cartographer_cache/`; bundle parse cache keyed by `(sha256, SLICER_VERSION)`.
- LLM annotation (`use_llm`) is opt-in and degrades gracefully (`llm_status`: `skipped`, `ok`, `degraded`).

### Scope Gate for Repeater, Replay and Intruder

#### Security
- `POST /repeater/replay-flow`, `POST /intruder/run` and `POST /tasks` with `type="intruder"` now require the session scope on, at least one include rule and the target in scope, for every token. Before this, an `agent` token could replay a captured flow, cookies and `Authorization` included, to any host.
- `POST /repeater/send` requires the same for any token other than `full`. Manual sends with the `full` token are unchanged.
- Intruder checks every rendered request against the live scope before sending it, so a payload cannot move the attack to another host.

#### Changed
- The Web UI and scripts get `409` or `422` from Intruder and flow replay when the scope is off, has no include rules or does not cover the target.
### Intruder, Proxy, Scope, Session and CLI Fixes

#### Security
- `pwnproxy session delete` and the session API can no longer delete or write outside the sessions folder. An empty name used to delete every session and `..` the whole `~/.pwnproxy`. Names are validated in one place and the folder is checked again right before it is removed.

#### Fixed
- **Automatic backups** of sessions and `config.toml` in `~/.pwnproxy-backup`, outside the working folder: on open, switch and close, every 30 minutes if something changed, and always before a delete. If that last copy fails, nothing is deleted. Reusing a session name never pushes out the copies of the old session. New `session backup|backups|restore` and `config backups|restore`.
- Renaming or deleting the session that is open now works while the proxy is running: the proxy stops for a moment and comes back on the same port. Renaming no longer empties the map and history, and a delete either completes or removes nothing. With a task or crawl in progress, both answer 409.
- `PWNPROXY_CONFIG_DIR` now moves all the data. Sessions, traffic, findings and logs used to stay in `~/.pwnproxy`. Nothing is moved for you: if sessions are left in the old folder, `pwnproxy start` and `pwnproxy session list` say where they are.
- After switching sessions, the crawler, the scan log and `GET /workers` use the session that is open now; they used to keep writing to the one the process started with.
- Saving the active session no longer cancels the scans, Intruder attacks and Cartographer runs in progress: a scope change, a save from the Web UI or the auto-save used to kill them. Auto-save now also works when the session is picked in the `pwnproxy start` prompt or created later from the Web UI.
- `pwnproxy cartographer` and `pwnproxy plugin config` call the API at `PUBLIC_API_BASE` or `PWNPROXY_API_PORT` when they are set, instead of always port 17171, and a connection error names the address that was called.
- Intruder attacks on captured requests with JSON/GraphQL bodies now work: marker braces no longer break payload generation, and `Content-Length` is recomputed per request (chunked requests stay without it).
- The proxy no longer loses captured requests while the session database is busy: a single writer saves them in arrival order with retries, and gives one up (counted in a single error) only after 60 s of a locked database.
- Checking a URL against a scope with hundreds of patterns is about 150 times faster (8 ms down to 0.04 ms with 750 patterns), with the same verdicts. It runs for every captured request and every route of the map.

### Scanner Delivery

#### Fixed
- Scanners now test the body and the cookies of requests captured over HTTP/1.1. Header names were matched in lower case only, so those probes were cut off or never built while the report said the scanner had run. **Earlier clean results on HTTP/1.1 traffic are worth repeating.**
- JSON fields inside lists, or with a dot in their name, receive the payload; the body used to go out unchanged. `application/*+json` bodies are tested like JSON.
- Repeater and Intruder send multipart bodies with CRLF framing; editing a file upload used to turn it into LF, which strict servers reject. Part content is not touched.
- `POST /scanners/trigger` runs only the scanners you ask for. It used to run every enabled one. It reports the ones that are off or broken, and refuses a flow out of scope (`409`).
- A scanner no longer stops for good when one message makes it fail.
- The XXE scanner sends well-formed XML and only reports a server that tried to load the entity: a control request rules out echoes, generic XML errors and servers that forbid DTDs. The callback test uses the real callback server. **Earlier XXE results, clean or not, are worth repeating.**
- Scan coverage counts the requests that got no response (`requests_failed`). A scanner whose requests all failed is reported `failed`, not as run with nothing found.

### OOB Callback Public Address

#### Added
- `HTTPCallbackServer` now separates the address it listens on (`host`/`port`) from the address advertised in every OOB payload (`public_host`/`public_port`/`public_scheme`), exposed as three new `pwnproxy start` options (`--oob-public-host`, `--oob-public-port`, `--oob-public-scheme`). Without them the URL format does not change. A `--oob-public-host` value that is not a bare host name (e.g. a pasted `https://…` tunnel URL) is rejected at startup, saying which options to use instead.
- A one-time startup warning when the listen address cannot be reached by a real remote target (`0.0.0.0`, `127.0.0.1`, loopback, private), suggesting `--oob-public-host`.

#### Fixed
- SQLi: the only OOB payload that truly confirms is the Oracle one (`UTL_HTTP.request`), and it now carries the real callback URL. The other three payloads were repaired to valid syntax and are documented as not confirmable by this process (they used to break syntax).
- The per-scanner `callback_host`/`callback_port` config, which had done nothing for a long time, was removed from the SSRF TUI; the screen now only shows the server state (read-only).
- A scanner that reports its own error without raising (e.g. the callback server not running) now shows up in the scan coverage, like an exception does. The CLI, the Web UI and the MCP guide show it as incomplete (a `ran` entry with an `error`, printed as an `Incomplete:` line) instead of clean.

### Plugin Activation

#### Added
- **Scanners `hpp` and `header-pollution`** (duplicated parameters, duplicated headers and unstable cache keys) are now built in. They ship disabled; turn them on in Settings.
- **Scanner `jwt`** is now built in, and also ships disabled. It reports servers that accept unsigned tokens, altered signatures, weak HMAC secrets or RS256-to-HS256 confusion. A flow whose token had already expired is reported as skipped, with the reason.
- A built-in plugin can ship turned off (`PluginMetadata.enabled_by_default = False`) until the user enables it.

#### Changed
- Asking for a scanner that is off no longer looks like a clean result: it is reported `skipped` with the `config.toml` line that enables it, and the scan fails before sending anything when every requested scanner is off.
- An enabled scanner that is broken is reported `failed` in API scans instead of disappearing.
- Two plugins with the same name no longer hide each other: the first keeps the name and the other is listed as `<name>@<package>` with the reason.

### Raw HTTP/1.1 Wire Transport (PR #78)

#### Added
- `pwnproxy/shared/wire/`: raw HTTP/1.1 client over a dedicated socket (CONNECT tunnel, scope gate raising `ScopeViolationError` → `409`), raw HTTP/2 client, keep-alive request pairs, early-response canary (`pause_offset` / `pause_ms`, `detect_early_response`, `abort_on_early_response`) and mandatory redaction.
- `POST /api/v1/repeater/send` accepts `wire_mode="raw_http1"` with `url`, `pause_offset`, `pause_ms`, `detect_early_response`, `abort_on_early_response`, `follow_up_raw_request` and `dry_run` (additive; `standard` unchanged). Real raw sending needs the `full` token — an `agent` token gets `403` unless `dry_run=true` — and an out-of-scope target answers `409` before any socket opens.
- `keep_content_length` for `POST /api/v1/repeater/send` (`standard`) and `POST /api/v1/repeater/replay-flow`.
- `PluginContext.wire_client` (scope-gated, rate-limited) and MCP `raw_send`.
- Web UI Repeater: collapsed **Advanced raw** panel.

### Glass-Box Hunt Mode and Scan Coverage (PR #72, #74)

#### Added
- **Per-scan coverage** (`pwnproxy/shared/scan/coverage.py`): each scanner reports `status` (`ran` / `skipped` / `failed`), `points_total`, `points_truncated`, `requests_sent`, `capped`, `skip_reason` and a sanitized `error`. Exposed in the scan task result and `GET /api/v1/scan/{scan_id}` (`coverage`), in SARIF exports, in `pwnproxy scan url` output and in the Web UI (`ScanCoveragePanel`).
- **`hunt` detection depth** (`fast`, `standard`, `deep`, `hunt`): manual-only depth accepted by `pwnproxy scan url --depth`, `POST /api/v1/scan`, MCP and the Web UI scan form; runs every wave with no time ceiling.

#### Fixed
- Detection-stage failures are reported in coverage instead of a silent green result.

### MCP, Scope and Web Fixes (PR #71, #75, #76, #81)

#### Added
- MCP: `proxy_start`, `proxy_stop`, `proxy_restart`, `search_flows`, `replay_flow` and the 6-step tactical playbook; `PWNPROXY_MCP_TOKEN` accepted as the `agent` token; scan target sent in full.
- Plugin `SessionReader` bridge (read-only session window) and `emit_finding` helper.
- `dev.ps1` / `dev.sh`: opt-in backend hot-reload and session prompt; POSIX child process group isolation in `dev_reload`.
- AI client: `#effort` model suffix and `reasoning_effort` for OpenRouter and OpenAI.
- CI: basedpyright with a frozen debt baseline (`.basedpyright/baseline.json`) and a `types` job; path filters skip unaffected jobs; `web` and `architecture` jobs.
- Web UI scan form: detection depth selector.

#### Fixed
- Scope include rules match by URL component.
- Repeater drops a stale `Content-Length` before sending edited bodies and keeps the URL scheme in tabs.
- Repeated HTTP/2 headers are merged instead of overwritten.
- `POST /api/v1/scan` validates `detection_depth`, `evasion_level` and `headers` before creating the task.
- Web UI: scan targets passed by `sessionStorage` seed (avoids HTTP 431); dates shown in flow and finding timestamps.
- Web UI: a date that carries an explicit UTC offset (`+00:00`) is shown as a local date; it used to appear as raw text.
- Message bus: in-process subscribers are unregistered when their iterator ends.

### Dependency and security snapshot

#### Changed
- `poetry.lock`: `mitmproxy 12.3.1`, `h2 4.4.1`, `cryptography 50.0.2`, `weasyprint 70.0` and `pillow 13.0.0` (optional `reports-pdf` extra only).
- README security section rewritten: pinned versions, open advisories (`tornado` capped by `mitmproxy`; `pillow` in the optional extra; `weasyprint` `GHSA-jhhc-3hcp-qhm5` listed for `<= 68.1` with no fixed version and the lock on `70.0`) and the `npm audit` status of `apps/web`.

### SQLi Status Differential

- **Detección de errores SQL mudos**: si un payload de error induce HTTP 5xx sobre un baseline 2xx (sin firma en el body — el error va a stderr, ej. bWAPP low `sqli_1.php`), el scanner emite `error-based`. Complementa la firma textual (que sigue dando `confirmed`).
- **Ladder conservador por defecto**: el 5xx sin firma se emite como `tentative/medium` (2+ payloads o 1 solo), porque un WAF/proxy/error-handler puede producir la misma firma HTTP sin SQL. `inferred/high` solo con `aggressive_status=True` (opt-in, ej. labs conocidos).
- **Guard anti-WAF**: antes de emitir por status differential, el stage (a) excluye 429/503/502 (rate-limit/bot-defense/bad gateway — antes `>=500` los contaba como triggers) y aborta el punto si >50% del barrido es respuesta de intermediario; (b) descarta si las respuestas 5xx parecen block page de WAF (denylist body+headers, `waf.py`); y (c) corre controles no-SQL (basura cruda + lookalikes de SQL válido que un WAF por patrón sí bloquearía) — si un control también 5xx, el cambio de status no es atribuible a SQL y no se emite finding.
- **Evidence cauta**: el finding del differential indica "control passed / no WAF block signature" y número de triggers, sin afirmar DBMS ni extracción de datos.

### SQLi Error-Based Baseline

- **Baseline check en `ErrorBasedStage`**: antes de probar payloads en un punto, se envía una request limpia; si la respuesta ya contiene una firma de error SQL (sesión/estado envenenado, ej. `session-input.php` guardando `1'`), el punto se omite — el error NO lo induce el parámetro. Elimina los falsos positivos `error-based confirmed` en Referer/User-Agent por sesión corrompida.

### Triage LLM Budget

- **Triage LLM: tentative nunca enqueue**: `skip_llm_if_confidence` (default `["tentative"]`) es un gate duro — los findings tentative se deciden solo por heurística y jamás consumen presupuesto LLM (cierra el rate-limit causado por la avalancha de SSRF FPs).
- **Modos**: `off` | `heuristic` (default, sin LLM) | `enrich` (LLM como enriquecimiento sobre confirmed/inferred, con `enrich_fp_threshold` para no tumbar a FP a la ligera) | `legacy_gray` (comportamiento viejo, opt-in).
- **Presupuesto por scan**: `max_llm_per_scan` (20) contado por `scan_id` (el scan tagea `extra.scan_id`); findings sin scan_id comparten el bucket "default".
- **`config.example.toml`**: sección `[triage]` documentada.

### DOM XSS Detection

#### Added
- **Detección de DOM XSS (estática)**: nueva etapa `DomStage` (corre en todos los depths, costo regex-only sobre la respuesta del probe) con dos señales:
  - **canary-in-sink**: el canary inyectado aparece dentro de una sink DOM en el script servido.
  - **param-reads-location**: el script lee el NOMBRE del parámetro desde `location.href/search/hash` (indexOf/split/substring) o `URLSearchParams.get()` y el mismo bloque escribe a una sink — patrón clásico DVWA xss_d donde el servidor NO refleja el valor.
- Sinks cubiertas: `document.write`, `innerHTML`/`outerHTML`/`insertAdjacentHTML`, `eval`/`Function`, `setTimeout`/`setInterval`, `location.href`/`assign`/`replace`, `window.open`, `document.location`. Emite `dom-xss` con `confidence="inferred"` y `severity="medium"` — sin ejecutar JS.
- **Anti-duplicado con reflected**: si el canary está en el HTML body, `ReflectedStage` lo cubre y `DomStage` no reporta.
- **`dom_sinks.py`**: matcher de sinks por regex con canary/param escapados, extensible a nuevas sinks.
- **Verificado en vivo**: el lab `xss_d` de DVWA ahora emite `dom-xss inferred` (sink `document.write`).

### SSRF Scanner Accuracy

#### Added
- **Confirmación OOB obligatoria**: el scanner SSRF solo reporta cuando el callback server recibe la petición del canary inyectado (evidencia real de que el servidor hizo una petición al callback). Un response HTTP (200/302/...) ya no cuenta como SSRF.
- **Filtro de parámetros URL-like**: solo se testean parámetros cuyo nombre sugiera URL/path (`url`, `uri`, `redirect`, `callback`, `file`, ...); se descartan `Referer`/`User-Agent` y parámetros genéricos (`name`, `id`, `default`).
- **Fail-closed**: si el callback server no está corriendo, el scanner no emite findings SSRF.
- **Fix `HTTPCallbackServer`**: al enlazar a puerto 0 (ephemeral), el puerto real ahora se propaga a `get_callback_url()` (antes devolvía `http://host:0/...` inalcanzable).

#### Removed
- **Técnica `ssrf-error-based`**: eliminada — reportaba cualquier response < 400 como SSRF, generando falsos positivos masivos en el auto-scan del proxy.

### Proxy Scope Enforcement

#### Added
- **Scope enforcement en persistencia**: `StorageAddon` acepta un `FlowFilter` opcional y descarta flows out-of-scope antes de escribir a `traffic.db` y de publicar `flow_stored`/`done` (el auto-scan ya no toca sitios fuera de scope). `HookRelayAddon` y el `BridgeRelay` del worker filtran request + response + error de forma consistente.
- **`FlowFilter.set_scope()`**: hot-swap del scope sin reconstruir addons; `reload_scope()` del worker y el `update_scope` de la API lo propagan en runtime (file-watch/Windows, signal/POSIX, y modo embedded).
- **Matcher por candidatos**: `ScopeConfig.is_in_scope` evalúa cada patrón contra `netloc` (`host:port`), hostname y URL completa. Un patrón bare `localhost:4280` ahora matchea su tráfico (antes no matcheaba nada).

#### Fixed
- **Scope era cosmético**: los flows out-of-scope (ej. telemetría de Chrome) seguían persistiéndose y auto-escanéándose; el único filtro existente vivía en el relay y con un `FlowFilter` stale (nunca recibía el scope recargado).
- **Patrón `host:port` no matcheaba**: `urlparse().hostname` no incluye el puerto y `fnmatch` es match completo, así que `localhost:4280` ni siquiera cubría el tráfico legítimo.

### Hardening Cycle (groups 1–9)

#### Added
- **JobState machine** (`shared/job_state.py`): atomic compare-and-swap transitions (`pending → queued → running → completed/failed/cancelled`); `transition_status()` enforces legal moves only; test: 5 atomic CAS tests.
- **JobLifecycle service** (`services/jobs/lifecycle.py`): single public entry point for all job state changes; emits structured log lines for audit trail; wires into scan, intruder, repeater, and crawler workers.
- **Observability** (`shared/observability.py`): `StructuredFormatter` for JSON log lines; `correlation_id` contextvar propagated via `OperationContext`; all endpoints tagged with trace ID.
- **QoS-aware bounded event queues** (`shared/bus/qos.py`, `shared/bus/transports/tcp_bridge.py`): per-client `QoSClassifiedQueue` with topics; `TcpBridgeServer` drains high/normal before low on backpressure; `TOPIC_QOS` mapping for all 15 topics.
- **HookBus QoS per subscriber** (`shared/hooks.py`): `HookBus.register` now hands each subscriber its own `QoSClassifiedQueue` classified by the channel's `HOOKBUS_QOS` mapping, replacing the plain per-channel `asyncio.Queue`. Fan-out is preserved because each subscription owns its queue; `_HookChannelQueue.get()` unwraps `(topic, data)` so consumers keep the pre-QoS `await queue.get() -> data` contract. Rationale for per-subscriber queues (vs one queue per channel, which would make subscribers race for events and break fan-out across the ~20 consumers) is documented in the `register()` docstring.
- **Telemetry ledger** (`ai/llm/usage.py`): extended `UsageRecordORM` with `workflow`, `operation`, `fallback_from`, `fallback_to`, `circuit_state`, `schema_retry`, `success`; `CircuitBreaker.circuit_state()` exposes state; `UnifiedLLMClient.generate()` tracks fallback chain and schema retries; structured log lines on each call.
- **Crawler decomposition** (`services/crawler/`): `events.py` (EventPublisher with topic constants), `lifecycle.py` (CrawlStartConfig, BruteforceStartConfig), `strategies/passive.py` (extract_and_persist, process_passive), `strategies/active.py` (run_crawl with fetcher_cls param), `strategies/directory.py` (run_bruteforce with fetcher_cls param); `crawler_worker.py` slimmed to coordinator with backward-compat delegates + property bridges + `__getattr__`/`__setattr__` for test compat.
- **`_implicit_consumes(plugin)`** extracted in `plugins/core/loader.py` — deduplicates the 3-way call to `requires()` (load, start, activate).
- **`SessionManager.update_scope(data)`** — single scope write point (ownership matrix D1); router calls owner, keeps only component fan-out.
- **Performance baseline** (`tests/perf/test_perf_baseline.py`): opt-in `--perf-record/--perf-check`; in-process HTTP server, 30-page crawl; duration + max_rss (best-effort, Linux only); ×3 tolerance regression detector; baseline: 302ms, 19 pages.
- **17 golden workflow tests** (`tests/golden/`): deterministic E2E paths (scan, intrusive scan, crawl + scan, export) using FakeFetcher + FakeLLMClient; live verification sub-markers for bWAPP.
- **124+ crawler E2E tests**: BFS recursion, seed dedup, TLS verify, stop semantics, include_discovered, 409 conflict handling.

#### Fixed
- **TLS verify inverted**: `verify=self._ssl_insecure` → `verify=not self._ssl_insecure`; default flag changed to `False`.
- **BFS not recursing**: batch dequeue skipped all `depth > 0` entries already in `_visited` — seeds were the only ones ever fetched; removed incorrect dequeue check.
- **Seeds not marked visited**: back-links to seed path re-fetched on subsequent iterations; `__post_init__` now marks seeds.
- **Stop no longer publishes `crawl.failed`**: user-initiated stop flag prevents error toast in UI.
- **ExportEngine HTML template path** fix; LLM provider fallback failures now logged.

#### Changed
- **README repositioned as platform overview**; reference docs split to standalone files (ARCHITECTURE.md, docs/DOCS.md).
- **CrawlStats.maxed** field added to track `max_urls` cap in stats.

#### Scanner Accuracy
- **SQLi boolean-blind 4 rounds + baseline**: canonical pair first, escalation to extra pairs only when ambiguous, 4 consistency rounds (TRUE/FALSE/TRUE/FALSE) against a clean baseline before confirming.
- **Reflection vs XSS**: XSS scanner separates `reflected-xss` (confirmed exploitable breakout) from `unescaped-reflection` (low/`tentative`) via `ContextAnalyzer.is_exploitable`; CLI output now declares coverage scope.
- **`confidence` 3 levels**: `tentative` / `inferred` / `confirmed` carried through findings and TUI scanner screens.

---

## Earlier (pre-hardening)

### Added
- Core mitmproxy-based HTTPS proxy engine with intercept workflow.
- Modular scanner architecture: SQLi, XSS, LFI, XXE, SSRF plugins.
- Plugin system: base classes, PluginLoader, PluginWatchdog, PyPI discovery, config.toml, CLI (install/list/search/create).
- Session management: create/resume/switch/isolate, scope persistence per session.
- Passive crawler: subprocess architecture, URL extraction, scope filtering, API + WebSocket + Dashboard.
- Active crawler: BFS engine, Fetcher (rate-limited), job storage, API, WebSocket events, Web UI.
- Directory bruteforce: builtin wordlists, soft-404 baseline detection, API/WebSocket/Web UI.
- Intruder: sniper mode, payload positions, concurrency, async task polling.
- Repeater: raw HTTP request sender, tab management, resizable split.
- Reports: AI report generation pipeline (LLM-powered).
- FP Triage: heuristic + LLM judge for gray-zone findings.
- Web UI (Astro + Preact + Tailwind v4): Dashboard, Proxy, Scanners, Repeater, Intruder, Reports, Scope, Settings.
- MCP server (pwnproxy-mcp/): scan_url, list_findings, get_status (FastMCP + JSON-RPC fallback).
- Docker deployment: backend + web UI containers, compose stack.
- REST API: `/plugins`, `/scan`, `/import/burp`, `/tasks`, `/sessions`, `/scope`, WebSocket endpoints.
- Command palette (Ctrl+K) in Web UI.
