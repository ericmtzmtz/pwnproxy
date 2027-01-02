# API Reference

The API runs on `http://127.0.0.1:17171` by default (configurable via `--api-port`). Interactive docs at `http://127.0.0.1:17171/docs`.

## Authentication

Every route needs `Authorization: Bearer <token>`, except `GET /api/v1/health` and `/docs`.
`OPTIONS` (CORS preflight) is not authenticated either: the browser cannot attach a header there
and it carries no data.

```bash
# POSIX shell: grab only the "Token:" line (the command prints three lines)
TOKEN=$(pwnproxy api token | sed -n 's/^Token:[[:space:]]*//p')

curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/flows
```

```powershell
# PowerShell
$TOKEN = (pwnproxy api token | Select-String '^Token:') -replace '^Token:\s+', ''

curl.exe -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/flows
```

Every example below sends `Authorization: Bearer $TOKEN` unless it says otherwise (only `health`
does).

### Where the tokens live

| File | Scope | Used by |
|---|---|---|
| `<config_dir>/api-token` | `full` | Web UI, TUI, CLI, Docker, scripts |
| `<config_dir>/mcp-token` | `agent` | MCP server |

`<config_dir>` is `PWNPROXY_CONFIG_DIR` when set, otherwise `~/.pwnproxy`. Both files hold the token
and nothing else (no trailing newline) and are restricted to the current user: `0600` on POSIX, a
protected DACL with a single ACE on Windows. If restricting the permissions fails, the API logs a
warning and keeps running: the token still works and refusing to start would be worse.

The API creates both files on its first start (`pwnproxy start` or the Docker container). It never
rotates them on a later start. Deleting them does not reopen the API: with no token anywhere the
answer is `503`, and deleting just one makes the clients using that one get `401`.

`pwnproxy api token` shows the token, the file it came from and the Web UI URL that carries the
token in the fragment (`http://127.0.0.1:17172/#token=<token>`). If the API never ran, the command
creates `api-token` itself. See [`cli.md`](cli.md).

### Status codes

| Code | Body | When |
|---|---|---|
| `401` | `{"detail": "Missing or invalid API token"}` | No header, a scheme other than `Bearer`, or a wrong token |
| `503` | `{"detail": "No API token configured — run 'pwnproxy api token'"}` | No token anywhere: files deleted and no `PWNPROXY_API_TOKEN` |
| `403` | `{"detail": "This token does not grant access to this resource"}` | The route needs a scope the token does not have |

Every `401` and `503` also carries `WWW-Authenticate: Bearer realm="pwnproxy"`. The `401` body is
fixed: it never says "missing" vs "wrong" and never echoes the received value. The check is
`secrets.compare_digest`, never `==`. A rejected request never reaches the route handler.

The `401`/`503` responses keep the CORS headers, so the Web UI can read the status and show the
"paste the token" screen instead of an opaque network error.

### Scopes and `whoami`

| Token | Scope |
|---|---|
| `api-token`, `PWNPROXY_API_TOKEN` | `full` |
| `mcp-token`, `PWNPROXY_MCP_TOKEN` | `agent` |

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/auth/whoami
# {"scope": "full"}
```

`whoami` is how the MCP and the CLI diagnose "wrong token" without guessing. Routes that need
`full` reject an `agent` token with the fixed `403` above. Today those routes are:

- those that write a plugin's declared secret fields and those that run an action declared
  `requires_scope="full"` (see [Plugin configuration](#plugin-configuration));
- a real raw send through `POST /api/v1/repeater/send` with `wire_mode="raw_http1"` and
  `dry_run=false` (an `agent` token may only ask for the validated plan, see [Repeater](#repeater));
- `POST /api/v1/cartographer/run` with an `extension_dir` (see [Cartographer](#cartographer));
- `POST /api/v1/cartographer/discards/{id}/decision` (confirm or reject a proposed branch discard):
  an `agent` token can only propose discards and withdraw its own proposals (see
  [Branch discards](#branch-discards)).

Every other route accepts both scopes.

**The honest limit.** The `agent` scope keeps secrets out of the MCP tools, but it does not contain
an agent with a shell on the machine: such an agent can read `~/.pwnproxy/api-token` and get `full`.
To contain an agent, run it on another machine or under another user.

### `PWNPROXY_API_TOKEN`

`PWNPROXY_API_TOKEN` adds a `full` token and wins over `api-token`. The API accepts it **in addition
to** the files and never writes it to disk. Use it in CI and in containers that have no
`~/.pwnproxy`.

The MCP **ignores** this variable: it only ever sends an `agent` token (`PWNPROXY_MCP_TOKEN` or
`<config_dir>/mcp-token`), so a `full` value in its environment never reaches the API (see
[`mcp.md`](mcp.md)).

```bash
PWNPROXY_API_TOKEN=$(cat /run/secrets/pwnproxy) pwnproxy start
```

With the variable set, `pwnproxy api token` prints its value and the source instead of the file, and
`pwnproxy api token --rotate` refuses to rotate (`api-token` would not be the token in use anyway).
The value is visible to anyone who can read the process environment (`/proc/<pid>/environ`,
`docker inspect`), so do not use it where a file would do.

### Rotation

```bash
pwnproxy api token --rotate              # api-token
pwnproxy api token --rotate --scope agent  # mcp-token
```

The server re-reads the files on every attempt, so a rotated token stops working on the next
request without restarting the API. WebSockets already open survive until they reconnect: the token
was checked during the handshake. The Web UI notices on the next reconnect (close code `4401`) and
asks for the token again. There is no way to rotate `PWNPROXY_API_TOKEN` from outside: change the
variable and restart the API.

### WebSocket

The browser cannot set headers on a `WebSocket`, so the token travels in the subprotocol:

```js
new WebSocket("ws://127.0.0.1:17171/ws/events", ["pwnproxy", "pwnproxy-token." + token]);
```

The server answers the subprotocol `pwnproxy` (never the one carrying the token). Without the
subprotocol, or with an invalid token, it accepts and closes with code `4401` without sending a
message. **The token is never read from the query string** (`?token=…` is ignored): it would end up
in access logs, `Referer` and shell history. A `4401` means "get a token", not "network error".

### CORS

`CORS_ORIGINS` (comma-separated) lists the origins allowed to *read* responses. Default:
`http://localhost:17172,http://127.0.0.1:17172`. Methods: `GET, POST, PUT, PATCH, DELETE, OPTIONS`.
Headers: `Authorization, Content-Type, X-Correlation-ID`; `X-Correlation-ID` is exposed.

There is no `*` and `allow_credentials=False`: authentication is the `Authorization` header, not a
cookie. CORS and the token do different jobs — CORS decides which pages may read the answer, the
token decides who may call. `curl` ignores CORS, so the token is the boundary.

### `/docs` and `/openapi.json`

- `GET /docs` is public and needs no token: it serves Swagger UI with the OpenAPI schema embedded in
  the HTML (no `fetch` to `/openapi.json`). It takes the token from the fragment
  (`http://127.0.0.1:17171/docs#token=<token>`) or from `localStorage`, so "Try it out" works.
- `GET /openapi.json` requires the token. It is the path for tooling:
  `curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/openapi.json | jq`.
- `/redoc` is disabled.

## Proxy Lifecycle

The status is state the server publishes, never a guess from probing the port:
`running` means the worker announced that it is listening and is still alive,
`starting` means it was launched but has not announced yet, and `last_error`
carries the sentence of the last failed start or unexpected end (`null` after a
good start or a requested stop). `GET /proxy/status` returns all of them plus
the configured `capture_enabled`, `host`, `port`, `ssl_insecure` and `upstream`:

```json
{
  "capture_enabled": true,
  "running": true,
  "starting": false,
  "last_error": null,
  "host": "127.0.0.1",
  "port": 17170,
  "ssl_insecure": false,
  "upstream": null
}
```

The worker only announces itself once its listening port already accepts
connections, so a `200` from start/restart means the proxy really is up. When
the operating system rejects the bind, start/restart answer `503` with the
reason in words in `detail` — for example `Port 17170 is already in use on
127.0.0.1. Close the program that uses it or choose another --proxy-port.`, or
the equivalent sentence for a forbidden port (permission denied) or a host
that is not an address of this machine. A stop that wins over a start still in
flight answers `409` (the detail says the proxy was stopped while it was
starting) instead of leaving a worker behind. A start (or restart) that fails
also leaves the sentence in `last_error` for `GET /proxy/status` to show.

#### Start proxy

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/proxy/start
```

Starting an already active proxy with the same host, port, `ssl_insecure`,
`upstream` and database path does not launch a second worker: it only re-sends
the current scope to the running one.

#### Stop proxy

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/proxy/stop
```

A stop during a start wins over that start: the start is cancelled right away
and no worker is left behind.

#### Restart proxy

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/proxy/restart
```

Same `409`/`503` contract as start (see above).

#### Get proxy status

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/proxy/status
```

## OOB Callback Server

The OOB callback servers (HTTP + DNS) listen on the machine where pwnproxy runs. When a remote target
must reach them, the advertised address is reconfigured **hot** — `get_callback_url()` reads it on
every payload, so nothing restarts. `GET /api/v1/oob/status` works with either token scope (no
`require_scope`); `PUT /api/v1/oob/public-address` requires the `full` token — an `agent` token gets
`403`, because it decides where blind-vulnerability callbacks are delivered.

#### Get OOB server status

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/oob/status
```

```json
{
  "http": {
    "bind_host": "0.0.0.0",
    "bind_port": 16378,
    "public_host": "abc123.ngrok-free.app",
    "public_port": 443,
    "public_scheme": "https",
    "is_running": true,
    "sample_callback_url": "https://abc123.ngrok-free.app:443/sample"
  },
  "dns": {
    "bind_host": "0.0.0.0",
    "bind_port": 53,
    "domain": "oob.pwnproxy.local",
    "is_running": true
  }
}
```

`public_host: null` means the bind address is advertised. A server that was never started (or is
stopped) reports `is_running: false` and `sample_callback_url: null` — the endpoint itself never
fails for that reason.

#### Set the public address

```bash
# $FULL_TOKEN: a full-scope token — the agent/MCP token is refused with 403.
curl -X PUT -H "Authorization: Bearer $FULL_TOKEN" -H "Content-Type: application/json" \
  -d '{"host": "abc123.ngrok-free.app", "port": 443, "scheme": "https"}' \
  http://127.0.0.1:17171/api/v1/oob/public-address
```

Body: `host` (string or null), `port` (int or null), `scheme` (`"http"` default, `"https"` allowed).
`host: null` clears the public address — the server goes back to advertising its bind address. The
response is the `http` block of the status above. This route needs the `full` token scope
(`Depends(require_scope("full"))`): an `agent` token is refused with `403` and nothing changes.

Validation is the same `pwnproxy start` applies (`check_public_address`): a pasted URL, a port
embedded in the host, or a scheme other than http/https is refused with `422` and the exact message
the CLI prints (including the `--oob-public-*` flags to use instead). With no OOB server running the
endpoint answers `503` (`"Start pwnproxy and its OOB callback server first"`).

## Traffic (Flows)

#### List flows

```bash
curl -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:17171/api/v1/flows?limit=50&offset=0"
```

#### Get flow by ID

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/flows/42
```

## Findings

#### List all findings

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/findings
```

Every row is **one logical finding**: repeated detections of the same identity (same scanner,
method, normalized URL, parameter and technique) collapse into a single row that carries
`occurrences` (how many times it was seen) and `last_seen` (when the most recent occurrence
arrived). A stronger repeat upgrades the row in place (confidence/severity/evidence climb);
an equal-or-weaker one only bumps the counters. The JSONL export
(`GET /api/v1/findings/export-triage`) includes both fields as well.

#### Get findings by scanner

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/findings/sqli?limit=100
```

`scanner` is free text: the names come from the plugin catalog (built-ins plus any
installed plugin), so `GET /api/v1/plugins` is the list of valid values.

#### Publish a finding (external producers)

For a plugin, premium module or script that runs outside the proxy process. The body
takes the fields of `Finding`; unknown fields are rejected.

```bash
curl -X POST http://127.0.0.1:17171/api/v1/findings \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  --data @- <<'JSON'
{
  "scanner": "sqli",
  "url": "https://target.local/item?id=1",
  "method": "get",
  "param_name": "id",
  "param_location": "query",
  "technique": "error-based",
  "severity": "high",
  "confidence": "confirmed",
  "payload": "1' OR 1=1-- -",
  "evidence": "SQL syntax error in the response body"
}
JSON
```

Response `201`:

```json
{"id": 17, "scanner": "sqli", "session_id": "acme"}
```

A POST whose finding **already exists** answers `200` instead — the stored row plus
`"duplicate": true`, `"outcome"` (`merged` or `upgraded`), `occurrences` and `last_seen`:

```json
{"id": 17, "scanner": "sqli", "session_id": "acme", "duplicate": true,
 "outcome": "merged", "occurrences": 3, "last_seen": "2026-12-10T21:15:09+00:00", "...": "..."}
```

An equal-or-weaker repeat merges silently (no live event). A **stronger** repeat (higher
confidence, or higher severity at equal confidence) upgrades the row and re-announces it on
`finding.stored` with the **same id** tagged `"updated": true`, so clients replace the row they
already show instead of appending another one.

| Field | Required | Notes |
|---|---|---|
| `scanner` | yes | 1-255 chars, must exist in the plugin catalog (enabled or not) |
| `url` | yes | 1-8192 chars |
| `method` | yes | 1-10 chars, stored upper-cased |
| `param_name` | yes | 1-255 chars |
| `param_location` | yes | 1-50 chars, free text (`query`, `body`, `path`, `header`, ...) |
| `technique` | yes | free text |
| `severity` | yes | `low` \| `medium` \| `high` \| `critical` |
| `confidence` | yes | `tentative` \| `inferred` \| `confirmed` |
| `payload` | yes | up to 65 536 chars |
| `evidence` | yes | up to 65 536 chars |
| `timestamp` | no | defaults to now (UTC) |
| `extra` | no | JSON object, up to 65 536 serialized bytes |
| `request_data` | no | JSON object (the triggering request), same size cap |

Codes: `201` saved (new logical finding); `200` duplicate (merged or upgraded — body is the
stored row with `"duplicate": true`); `422` invalid field, unknown field, out-of-range size or a
`scanner` that is not in the catalog (the message names it and points at
`GET /api/v1/plugins`); `409` no active session; `500` the storage write failed
(`detail` is always `could not save finding` — the exception goes to the server
log, never into the response body).

The finding is persisted with the same deduplicated `FindingStorage.save_or_merge` the internal
scanners use (so the triage callback runs on creation and on upgrades) and only then announced:
the stored row is published on `finding.stored` (the channel `/ws/findings` and `/ws/events`
forward, once per created or upgraded finding) and, for plugins that declare
`consumes=["finding"]`, on the raw `finding` channel as before. One row per logical finding:
repeats bump `occurrences`/`last_seen` instead of creating rows, and an identity can be split on
purpose by plugin authors via `extra["dedup_key"]` (see the plugin architecture guide).

**Access control.** Any token (`full` or `agent`) can publish: this endpoint is a normal write
route. What protects it is the token, not the body validation — validation keeps garbage out, it is
**not** access control. A token is enough to inject findings into the active session, so treat
`mcp-token` as a write credential for the MCP.

## Plugins

#### List plugins

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/plugins
```

```json
{
  "plugins": [
    {"name": "sqli", "source": "builtin", "package": "pwnproxy", "version": "0.3.0",
     "enabled": true, "error": null, "loaded": true, "category": "scanner",
     "description": "", "author": "pwnproxy", "consumes": ["flow"], "produces": ["finding"]},
    {"name": "cors", "source": "builtin", "package": "pwnproxy", "version": "0.2.0",
     "enabled": false, "error": null, "loaded": false, "category": "scanner",
     "description": "...", "author": "pwnproxy", "consumes": ["flow"], "produces": ["finding"]},
    {"name": "my-plugin", "source": "installed", "package": "pwnproxy-scanner-my-plugin",
     "version": "0.1.0", "enabled": false, "error": null, "loaded": false,
     "category": "scanner", "description": "...", "author": "...",
     "consumes": ["flow"], "produces": ["finding"]}
  ],
  "error": null
}
```

- Always `200`; a plugin that failed to import/load is listed with `error` (string) and
  `enabled: false`, never omitted.
- Obligatory fields: `name`, `source` (`builtin` | `installed`), `package`, `version`,
  `enabled`, `error`. Optional: `category`, `description`, `author`, `consumes`,
  `produces`, `loaded`.
- `enabled` is the effective state (config **and** ability to run). Order is stable:
  built-ins first, then `name`.
- A built-in can ship off (`PluginMetadata.enabled_by_default = False`): it is listed with
  `enabled: false` and `error: null` until the user turns it on. An installed package is
  never on by default, whatever its metadata says. `[plugin.activation]` in
  `~/.pwnproxy/config.toml` always wins.
- Names are unique. When a package brings a name that is already taken, the first record
  keeps it and the copy is listed as `<name>@<package>` (or `.2`, `.3`… when that is taken)
  with no ability to run and the collision in `error`, e.g. `name collision with builtin
  'jwt': pwnproxy's own is used and this copy is ignored; uninstall pwnproxy-pro only if you
  need nothing else from it`.
- Without a live loader the answer is `{"plugins": [], "error": "<reason>"}`.

#### Toggle plugin (enable/disable)

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/plugins/sqli/toggle
# {"status": "disabled", "name": "sqli"}
```

The state is **machine-wide** and persisted in `[plugin.activation]` of
`~/.pwnproxy/config.toml` before the call returns; it does not depend on the session.
Codes: `404` the name is not in the catalog; `409` the plugin exists but cannot run
(broken package, failing `on_load`, or a renamed collision copy such as `jwt@pwnproxy-pro`),
with the reason and nothing written to `config.toml`; `500` the config file cannot be
written, in which case the in-memory state is left untouched.

The **body is ignored**: the route flips the current state. There is no `enabled` field to send (a
body carrying `{"enabled": false}` used to be honoured and turned a *disabled* plugin on); read the
result from `GET /api/v1/plugins` after the call.

## Plugin configuration

Every plugin publishes its own configuration schema, and one generic set of routes reads and writes
it. Nothing here is per-plugin: the shape comes from the schema, so a client can paint a form for a
plugin it has never heard of.

| Method | Path | Success | Body |
|---|---|---|---|
| `GET` | `/api/v1/plugins/{name}/schema` | `200` | — |
| `GET` | `/api/v1/plugins/{name}/settings` | `200` | — |
| `PATCH` | `/api/v1/plugins/{name}/settings` | `200` | `{"values": {...}}` (partial) |
| `GET` | `/api/v1/plugins/{name}/collections/{collection}` | `200` | — |
| `POST` | `/api/v1/plugins/{name}/collections/{collection}` | `201` | `{"values": {...}}` |
| `PATCH` | `/api/v1/plugins/{name}/collections/{collection}/{item_id}` | `200` | `{"values": {...}}` (partial) |
| `DELETE` | `/api/v1/plugins/{name}/collections/{collection}/{item_id}` | `204` | — |
| `POST` | `/api/v1/plugins/{name}/actions/{action}` | `200` / `202` | `{"parameters": {...}}` |

A `PATCH` writes only the keys it carries and leaves the rest alone; a `POST` requires every field
the schema marks `required`.

The fields always travel **inside `values`**. A write that carries nothing to write — `{}`,
`{"values": {}}`, or the fields sent one level too high (`{"label": "x"}`) — answers `422` with
`{"field": "values", "message": "Nothing to change: send the fields to write inside \"values\"."}`,
naming the misplaced top-level keys when there are any (names only, never values). Such a request
never reaches the plugin and leaves no audit line. On a `POST` an empty `values` is legal: the
schema decides whether a field is required and answers its own `422`.

#### Schema

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/plugins/example-checker/schema
```

```json
{
  "plugin": "example-checker",
  "schema_version": 1,
  "settings": [
    {"key": "environment", "type": "enum", "required": false, "secret": false,
     "read_only": false, "immutable": false, "default": "lab", "choices": ["lab", "staging"],
     "help": "Where the checks run."},
    {"key": "retries", "type": "integer", "required": false, "secret": false,
     "read_only": false, "immutable": false, "minimum": 0, "maximum": 5}
  ],
  "collections": [
    {"name": "webhooks", "max_items": 5, "help": "Webhooks the plugin calls.",
     "item": [
       {"key": "name", "type": "string", "required": true, "secret": false,
        "read_only": false, "immutable": true, "max_length": 64, "help": "Unique."},
       {"key": "url", "type": "string", "required": true, "secret": false,
        "read_only": false, "immutable": false, "max_length": 2048},
       {"key": "events", "type": "array", "required": false, "secret": false,
        "read_only": false, "immutable": false, "items": "string", "max_items": 32},
       {"key": "status", "type": "enum", "required": false, "secret": false,
        "read_only": true, "immutable": false, "choices": ["active", "failing"],
        "help": "The plugin recomputes it; a client that sends it gets 422."},
       {"key": "signing_key", "type": "string", "required": false, "secret": true,
        "read_only": false, "immutable": false, "max_length": 4096},
       {"key": "auth_header", "type": "string", "required": false, "secret": true,
        "read_only": false, "immutable": false, "max_length": 4096}
     ]}
  ],
  "actions": [
    {"name": "send_test", "long_running": true, "requires_scope": "full",
     "help": "Sends one test request to a webhook.",
     "parameters": [
       {"key": "name", "type": "string", "required": true, "secret": false,
        "read_only": false, "immutable": false},
       {"key": "payload", "type": "string", "required": true, "secret": false,
        "read_only": false, "immutable": false, "max_length": 8192}
     ]}
  ]
}
```

- Always `200`, with **empty lists** when the plugin declares no configuration (never a `404`, so a
  client has one code path).
- `key`, `type`, `required`, `secret`, `read_only` and `immutable` are always present; `help` and the
  type-specific attributes (`default`, `choices`, `minimum`, `maximum`, `max_length`, `max_items`,
  `items`) only when declared. Types: `string`, `integer`, `number`, `boolean`, `enum`, `array`.
- `immutable` marks an item field that is written **once**, on the create, and refused in every
  `PATCH` (`422`, even when the value is the one the item already has). It is only legal on a
  collection item field and never together with `read_only` or `secret`: the plugin's schema is
  rejected with `409` otherwise. A client shows it disabled while editing an item and does not send
  it.
- The schema is public and never contains a secret *value*: a `secret` field is `string` only and
  cannot declare a `default`.

#### Two shapes, one rule

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/plugins/example-checker/settings
```

```json
{"plugin": "example-checker", "schema_version": 1,
 "values": {"environment": {"value": "lab"}, "retries": {"value": 1}}}
```

```bash
curl -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:17171/api/v1/plugins/example-checker/collections/webhooks
```

```json
{"plugin": "example-checker", "collection": "webhooks", "schema_version": 1, "max_items": 5,
 "items": [
   {"id": "app", "values": {"name": {"value": "app"},
                            "url": {"value": "https://hooks.example.test/app"},
                            "events": {"value": ["finding"]},
                            "status": {"value": "active"}}},
   {"id": "ci", "values": {"name": {"value": "ci"},
                           "url": {"value": "https://hooks.example.test/ci"},
                           "events": {"value": []},
                           "status": {"value": "failing"},
                           "signing_key": {"set": true}}}
 ]}
```

A non-secret field is `{"value": <json>}`; a `secret` field is `{"set": true|false}`. **No route
returns a secret value**, which is why activating a plugin that holds credentials is a trust
decision: the credential goes in once (Web UI or CLI) and comes out only to the plugin.

#### Writing

```bash
curl -X PATCH -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"values": {"environment": "staging", "retries": 3}}' \
  http://127.0.0.1:17171/api/v1/plugins/example-checker/settings
```

The write answers with the settings again. A declared `secret` is written the same way — a
collection item, `-d '{"values": {"signing_key": "<key>"}}'` — and comes back as `{"set": true}`,
never as a value. An unknown key, a wrong type, a value outside
`choices`/`minimum`/`maximum`/`max_length`/`max_items`, a missing `required` field on a create, a
`read_only` field or an `immutable` field sent in a `PATCH` is a `422` from the core; a rule of the
plugin (uniqueness, "webhook names must be unique", …) is a `422` from the plugin, with its own
message.

An `immutable` field goes in the `POST` (it is part of what the item *is*) and never in a `PATCH`:
`-d '{"values": {"name": "app"}}'` against an existing `webhooks/app` answers `422`
`{"detail": {"field": "webhooks.name", "message": "cannot change after the item is created"}}`
without the plugin being called, and that includes sending the value the item already has.

#### Actions

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"parameters": {"name": "app", "payload": "{\"event\": \"test\"}"}}' \
  http://127.0.0.1:17171/api/v1/plugins/example-checker/actions/send_test
# {"plugin": "example-checker", "action": "send_test", "status": "running",
#  "task_id": "9f2c…"}
```

A short action answers `200` with `{"status": "completed", "result": …}`; a `long_running` one
answers `202` with a `task_id` and the result lands in `GET /api/v1/tasks/{task_id}`. Action
parameters can never be `secret`: a long action persists them, so a secret would be at rest outside
the plugin's own store.

#### Codes

| Code | When | `detail` |
|---|---|---|
| `403` | an `agent` token writes a declared secret | `Secret fields can only be written with a token of scope 'full' (Web UI or CLI)` |
| `403` | an `agent` token runs an action that requires `full` | `This token does not grant access to this resource` |
| `404` | unknown plugin, collection, action or item | `plugin '<n>' not found`, `plugin '<n>' declares no collection '<c>'`, `plugin '<n>' declares no action '<a>'`, `plugin '<n>' has no <c> '<id>'` |
| `409` | the plugin cannot be served now | `plugin '<n>' cannot run: <reason>`, `plugin '<n>' declares an invalid … schema`, `plugin '<n>' is not loaded`, `collection '<c>' is full (max <n> items)`, `plugin '<n>' declares no <method>` |
| `422` | the values break a rule | `{"field": "<key or collection.key>", "message": "<rule>"}` |
| `500` | the plugin raised | `plugin '<n>' failed` (the traceback goes to the log only) |
| `503` | the process has no plugin loader, or no task store for a long action | `plugin_loader not available`, `task store not available` |

The secret check runs **before** the body is validated: with an `agent` token the request is refused
without looking at the values, so no `422` can describe a secret.

#### Scope matrix

| Operation | `full` (`api-token`, Web UI, CLI) | `agent` (`mcp-token`, MCP) |
|---|---|---|
| Read the schema, settings or a collection | yes | yes |
| Write a non-secret setting or item field | yes | yes |
| Create or delete an item | yes | yes |
| Write a declared `secret` field | yes | `403` |
| Run an action with `requires_scope="agent"` | yes | yes |
| Run an action with `requires_scope="full"` (the default) | yes | `403` |

An unknown or absent scope fails closed (it is treated as insufficient).

#### Configuration works while the plugin is disabled or its `on_load()` fails; actions do not

A plugin whose `on_load()` fails because of its own configuration — or because an external
requirement is not met yet — would otherwise be impossible to fix outside its own CLI. So reads and
writes build a **disposable** instance from the catalog's factory and never call `on_load()` on it.
The plugin stays **broken** everywhere else: it is not loaded, `GET /api/v1/plugins` reports the same
`error` and `enabled: false`, toggling it still answers `409`, and its actions answer `409`
(`plugin '<n>' cannot run: <reason>`), because an action means "do it now" and a plugin that is off
cannot promise it.

The other failure is different: when the **constructor** raises (or discovery never produced a
factory) there is no instance to ask, so every configuration route answers `409` with the catalog's
reason. A plugin with no configuration contract at all is unaffected: it answers `200` with an empty
schema and empty values, as before.

A write **does not reload** the plugin: the plugin's own `config_write`/`collection_*` persists the
change and applies it to the live state, which is the only seam. Activation stays a separate,
machine-wide flag (`POST /api/v1/plugins/{name}/toggle`), so configuring a plugin never enables it.

#### Audit event

Every **confirmed** write publishes `plugin.config_changed` (QoS `critical`) and logs one line;
`/ws/events` forwards it with the usual envelope:

```json
{"type": "plugin.config_changed", "plugin": "example-checker", "kind": "settings",
 "target": "settings", "item_id": null, "changed": ["environment", "retries"],
 "scope": "full", "timestamp": "2026-11-23T10:00:00+00:00"}
```

`kind` is `settings`, `collection` or `action`; `changed` carries the **names** of the keys written
(empty for a delete or an action) and never a value; a write that failed publishes nothing.

## Headless Scan (API)

#### Launch a scan

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:17171/api/v1/scan?url=https%3A%2F%2Fexample.com%2Fpage%3Fid%3D1&scanners=sqli,xss"
```

The endpoint takes query params: `url` (required), `scanners` (comma-separated), `detection_depth`,
`evasion_level`, and the fields of the target request (`method`, `body`, `content_type`, `cookies`,
`headers` — `headers` is a JSON object whose values are strings).

`detection_depth` and `evasion_level` are validated **before** the task is created:

| Param | Valid values | Default |
|---|---|---|
| `detection_depth` | `fast`, `standard`, `deep`, `hunt` | `fast` |
| `evasion_level` | `none`, `light`, `aggressive` | `none` |

`hunt` is the manual mode: it runs every wave with no time ceiling per flow or point. It is
accepted by this endpoint and by `pwnproxy scan url`; the proxy's automatic scan keeps to `fast`,
`standard` and `deep`.

`scanners` never turns a scanner on. A requested scanner that is off does not run and its
coverage entry is `status: "skipped"` with `skip_reason` naming the `config.toml` line that
turns it on (`Scanner is off: turn it on in Settings, or set jwt = true under
[plugin.activation] in config.toml`); the others still run. An unknown name, a broken plugin,
or a request where **every** named scanner is off fails the task before any request is sent,
with the message in `error` (e.g. `Scanner 'jwt' is off: ...` or `Scanners 'hpp', 'jwt' are
off: ...`). Without `scanners` the scan runs every enabled plugin: plugins that are off stay
silent and an enabled plugin that is broken is reported `failed` in the coverage.

An unknown value answers `400` with the exact list of valid values, and no task is created:

```json
{"detail": "detection_depth must be one of: fast, standard, deep, hunt"}
{"detail": "evasion_level must be one of: none, light, aggressive"}
```

With the `agent` token (never a `full` one) the target and every `Host` header are judged against
the live scope before any task row exists: `409` when the scope is off or has no include rule,
`422` when the URL or a `Host` is out of scope (`reason: "out_of_scope"`). The same gate covers
`POST /tasks` with `type="scan"`. The task also carries a server-set `enforce_scope` mark, so the
runner judges every redirect hop against the live scope and stops before the first one out of
scope.

#### Poll scan results

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/scan/<scan_id>
```

The response carries the findings and a `coverage` object keyed by scanner. Each entry reports
`status` (`ran` | `skipped` | `failed`), `points_total`, `points_truncated`, `requests_sent`,
`requests_failed`, `points` (the truncated points as `{name, location, truncated}`), `capped`,
`skip_reason` (when the scanner had nothing injectable, or when it was requested but is off) and
`error` (when it raised, a detection stage failed, or requests got no response; paths are replaced
by `[path]` and the text is capped at 160 characters). A `ran` entry with a non-empty `error` means
the scanner ran but could not make one of its checks (e.g. the OOB callback server was not
running): the scan is incomplete and a missing finding from that scanner proves nothing.

`requests_failed` counts requests that got **no response** (network error, timeout, or a request
that could not be built). An HTTP answer of any status — including 4xx/5xx — is a response, not a
failure. When every request of a scanner got no response the entry is `status: "failed"` with an
`error` such as `None of the 5 requests got a response (last error: ReadTimeout)`; when only some
failed the scanner stays `ran` with `requests_failed` > 0 and
`K of N requests got no response (last error: <Type>)`. Only the exception type is reported, never
its message (which can carry URLs or secrets). A `requests_failed` > 0 means the scan is **not**
clean: a missing finding proves nothing. Older reports without the field are treated as having
failed 0.

## Burp Import (API)

#### Import Burp config

```bash
curl -X POST http://127.0.0.1:17171/api/v1/import/burp \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: multipart/form-data" \
  -F "file=@burp-config.json"
```

The imported scope is stored through the same `manager.update_scope` write
point as `PUT /sessions/scope` and then pushed live to the interceptor, the
proxy (when active) and the crawler (when running) — the import does not
restart any worker and does not leave the proxy filtering with the old scope.

## Sessions

#### List sessions

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/sessions
curl -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:17171/api/v1/sessions?token_type=jwt"
curl -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:17171/api/v1/sessions?search=example.com"
```

#### Get session by ID

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/sessions/1
```

#### Delete session

```bash
curl -X DELETE -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/sessions/1
```

#### Create, load, save, rename and delete a session

```bash
curl -X POST http://127.0.0.1:17171/api/v1/sessions/manage \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"action": "rename", "name": "old-name", "new_name": "new-name"}'
curl -X POST http://127.0.0.1:17171/api/v1/sessions/manage \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"action": "delete", "name": "old-name"}'
```

Actions: `create`, `load`, `save`, `rename` (with `new_name`) and `delete`. Renaming or
deleting the session the proxy has **open** is handled entirely by the server: it stops the
proxy worker subprocess (it holds its own connection to the session's `traffic.db`), closes
the databases, moves or removes the folder, repoints every engine and brings the proxy back
up **on the same port** — on the new folder after a rename, without a database after a
delete (like the startup without a session), and only when it was running before; a restart
that fails is logged, never turned into an error. The crawler follows the session. The
map, the traffic history, the discards and the tasks of the session survive the rename —
the rows keep their stored name and the reads never filter by it.

Status codes for `rename` and `delete` of the open session:

* `200` — done;
* `400` — an invalid name (the validation sentence) or `Session '<name>' not found`;
* `409` — refused, **nothing was cancelled and nothing was lost**:
  * a task of the session is still running — **or an active crawl is in flight** (its job row
    lives in the session's `crawler.db`) — the sentence says so and names the fix
    ("Wait for it to finish or cancel it first"); the crawl is never cut off;
  * the move was refused because **another process has the session folder open** (the running
    proxy, its crawler, an open handle): the sentence says so, **nothing was deleted** and —
    for `delete` — the final backup copy already exists; the session stays whole and active;
  * for `delete`, the final backup copy failed — the session stays whole and usable.

Deleting the open session leaves the server where the startup **without** a session leaves it:
the databases go back to the process defaults, there is no task store, and every read answers
like that state (`GET /flows` → `200 []`, `GET /tasks` → `503`, the cartographer reads → `409`)
— never `500`, and the deleted folder is not recreated.

#### Get scope

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/sessions/scope
```

```json
{
  "in_scope": ["*.example.com"],
  "out_of_scope": ["ads.example.com"],
  "enabled": true,
  "active_scan_allowed": true,
  "active_scan_blocked_reason": null
}
```

`active_scan_allowed` (bool) says whether automatically captured traffic is delivered to the
active scanners: the scope must be **on** with at least one include rule. The server owns the
rule — clients never recompute it. `active_scan_blocked_reason` carries the sentence to display
when it is blocked, and `null` when it is allowed:

```json
{
  "active_scan_allowed": false,
  "active_scan_blocked_reason": "Scope is off: active scanners only run on in-scope traffic. Turn the scope on."
}
```

The other blocked sentence is `"Scope has no include rules: add at least one target to scan."`
`GET /api/v1/workers` publishes the same verdict and the same sentence (see
[Target-policy state and events](#target-policy-state-and-events)). Capture and history are not
affected by either: with the scope off, traffic keeps being captured, stored and shown.

#### Update scope

```bash
curl -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"in_scope": ["*.example.com"], "out_of_scope": ["ads.example.com"], "enabled": true}' \
  http://127.0.0.1:17171/api/v1/sessions/scope
```

After the session manager stores the new scope, one server-side function
(`push_scope` in `transport/rest/session.py`) pushes that same scope to every
live component: the interceptor, the proxy subprocess when it is `active`
(running or still starting) over its stdin control channel, and the crawler
worker when it is `running`. No worker is restarted for a scope change. The
same push runs after `POST /api/v1/import/burp`, so an imported Burp scope
reaches the proxy and the crawler the same way (see [Burp Import (API)](#burp-import-api)).

## Interceptor

#### Get interceptor status

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/interceptor/status
```

#### Toggle interceptor

```bash
curl -X PUT -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/interceptor/toggle
```

## Repeater

#### Send raw HTTP request

```bash
curl -X POST http://127.0.0.1:17171/api/v1/repeater/send \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "raw_request": "GET /get HTTP/1.1\r\nHost: httpbin.org\r\n\r\n"
  }'
```

By default (`wire_mode="standard"`) the request travels the httpx path with the
stale `Content-Length` dropped and recomputed — identical to the pre-change
contract. The endpoint also accepts these **additive** fields (change
`raw-wire-transport`); nothing changes unless you send them:

| Field | Default | Meaning |
|---|---|---|
| `wire_mode` | `"standard"` | `"raw_http1"` sends the exact bytes over a dedicated socket (`RawHttp1Client`, no httpx/h11). |
| `url` | `null` | Absolute target for `raw_http1`; when absent the target comes from the absolute-form request line or the `Host` header. |
| `keep_content_length` | `false` | `standard` only: the declared `Content-Length` travels as written (httpx/h11 still enforce body coherence — use `raw_http1` for a deliberately mismatched length). |
| `pause_offset` | `null` | `raw_http1`: byte offset to flush before holding the rest (CL.0 canary). |
| `pause_ms` | `0` | `raw_http1`: hold window in milliseconds while the body is withheld. |
| `detect_early_response` | `false` | `raw_http1`: mark `early_response_detected` when the server answers before the withheld body arrives. |
| `abort_on_early_response` | `true` | `raw_http1`: close our socket immediately on an early response — zero orphan bytes. |
| `follow_up_raw_request` | `null` | `raw_http1`: a second request sent over the SAME socket (keep-alive pair). |
| `dry_run` | `false` | Validate the byte plan AND the session scope gate WITHOUT sending anything (a refused target answers `409` / `422`, no socket). |

Raw mode errors, all before any socket opens:

- `400` — malformed request line, unresolvable target (no absolute form, no `Host`), or malformed `url`/follow-up.
- `403` — real raw sending requires a `full`-scope token; with an `agent`-scope token only `dry_run=true` is allowed (it returns the validated plan).
- `409` — with a `full` token, the target is outside the session scope: structured `detail` in the same format as `/crawler/start` (`reason: "out_of_scope"`, display-ready `message`, offending `urls`).
- `409` — with any other token (`agent`), the scope is off or has no include rule (`scope_off` / `scope_no_rules`).
- `422` — with any other token (`agent`), the target URL or a `Host` header is out of scope (`reason: "out_of_scope"`).

The gate validates `dry_run=true` plans too (design D7) — still without opening a socket.

```bash
# Raw probe with a mismatched Content-Length and a dry run first:
curl -X POST http://127.0.0.1:17171/api/v1/repeater/send \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "raw_request": "POST / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 99\r\n\r\nabc",
    "wire_mode": "raw_http1",
    "dry_run": true
  }'
```

The `dry_run` answer carries the validated plan (`target_url`, `byte_length`,
`pause_offset`, `pause_ms`, `detect_early_response`, `abort_on_early_response`,
`has_follow_up`, `redacted_preview`) and sends zero requests. A real raw send
answers with the server's real reaction (`status_code`, `headers`, `body_preview`,
`ttfb_ms`, `total_ms`, `early_response_detected`, `timed_out_stage`, `protocol`,
`bytes_written`, plus `follow_up`/`connection_reused` for a pair). Everything
that leaves the process — API payload and persisted task evidence — passes
through `redact_wire()`: `Cookie`, `Set-Cookie`, `Authorization` and
`Proxy-Authorization` values arrive as `[redacted]` (auth schemes stay visible).

#### Replay a captured flow

```bash
curl -X POST http://127.0.0.1:17171/api/v1/repeater/replay-flow \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{ "flow_id": 42 }'
```

Additive flag `keep_content_length` (default `false`): with the default the
captured `Content-Length` is dropped so httpx recomputes it; with `true` the
captured value travels as written.

**`flow_id` is the template, not the request sent.** The replay creates its
own `repeater` **task**: cite it by `task_id` (`GET /api/v1/tasks/{task_id}`;
the PwnAgent `get_task` tool projects it to `config.method_sent`,
`config.url_sent`, `config.flow_id`, `config.session_flow_id`,
`result.status_code` and a bounded, header-less body). The response now also
carries `session_flow_id`: the id of the flow whose request secrets were sent
(the template `flow_id` unless `session_flow_id` was given). The task's params
hold only those ids, `method_sent` and `url_sent` (query string stripped) —
never a cookie, `Authorization`, header or body value.

**`session_flow_id`** (integer ≥ 1, optional): send the template flow's
request with the session of **another flow captured with that login**. The
server drops the template's own `Cookie`/`Authorization` (any casing), puts
the other flow's in their place, then applies `header_overrides`; the values
are re-sent server-side and never appear in the response, task params, logs
or error messages. Rules: the other flow must exist (`404`, `"Session flow
not found"`); it must share the final URL's origin — scheme, host and port
(`422`); and it must carry a `Cookie` or `Authorization` (`422`). The scope
gate above runs first, before any credential is read or assembled, so an
out-of-scope final URL is refused without touching the session flow. Without
`session_flow_id`, the template's own session is used as before.

**`without_session`** (boolean, default `false`) and the identity fields are in
the "Anonymous control" and "Session identity" sections below: the template is
sent with no `Authorization`/`Proxy-Authorization`/`Cookie`, the answer and the
task result carry `session_sent`, `target_changed`, `body_sha256`,
`request_sha256`, `template_identity`, `used_identity` and `same_identity`.

## Intruder

#### Run fuzzing attack

```bash
curl -X POST http://127.0.0.1:17171/api/v1/intruder/run \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "raw_request": "GET /search?q=§fuzz§ HTTP/1.1\r\nHost: example.com\r\n\r\n",
    "mode": "sniper",
    "wordlist_path": "/path/to/wordlist.txt",
    "concurrency": 10
  }'
```

Supported modes: `sniper` (default), `cluster_bomb`.

### Scope requirement for Repeater, replay and Intruder

| Route | Token | Requirement |
|---|---|---|
| `POST /repeater/replay-flow` | any, `full` included | scope on, at least one include rule, final URL in scope (checked before `session_flow_id` credentials are read) |
| `POST /intruder/run`, `POST /tasks` with `type="intruder"` | any, `full` included | same, on the request with its markers at their base values |
| `POST /repeater/send`, both wire modes | anything but `full` | same, on the resolved URL and every `Host` header (judged as `<scheme>://<Host><path>`; only a live OOB DNS canary `Host` is exempt) |
| `POST /repeater/send` | `full` | none in the standard mode; `raw_http1` keeps its own `is_in_scope` check (`409`) |

A refusal happens before a task or tab is created, the wordlist is read or anything is sent:
`409` (`scope_off`, `scope_no_rules`) or `422` (`out_of_scope`, with the URL in `urls`). `detail` is the
same `{reason, message, urls}` object the crawler returns, and the same `crawl.blocked` event is published.

Intruder also checks every rendered request against the live scope right before sending it, because a
payload can change the host. A blocked payload never reaches the network; it is listed with
`status_code: 0` and `error: "Blocked: target outside the session scope"`, and the others continue.

## Scanners

Both trigger routes run the scanners **on the live plugin loader**, each in a tracked background
task: the response returns immediately and the flow never travels through the shared flow queue,
so only the requested scanners run. Running them bypasses a full queue, and a per-plugin lock keeps
an explicit trigger from overlapping with the plugin's consumer or another trigger.

A scan trigger's target must satisfy the target gate before anything launches: the scope must be
on with at least one include rule and the flow URL must be in scope, otherwise the route answers
`409` with the structured `{"reason", "message", "urls"}` detail (same shape as the crawler gate;
`message` is server-owned text).

#### Trigger scanners on a captured flow

```bash
curl -X POST http://127.0.0.1:17171/api/v1/scanners/trigger \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "flow_id": 42,
    "scanners": ["sqli", "xss"]
  }'
```

- `scanners` names the scanners to run. Matching is exact first, then case-insensitive and with
  `_` read as `-`; duplicates run a plugin once. An **empty or absent list** runs every enabled
  healthy scanner in the catalog.
- Off and broken plugins do not run: they appear in `skipped` with the reason, and when at least
  one scanner still runs the response is `200`:

```json
{
  "status": "triggered",
  "flow_id": 42,
  "scanners": ["sqli", "xss"],
  "skipped": {"lfi": "Scanner is off: turn it on in Settings, or set lfi = true under [plugin.activation] in config.toml"}
}
```

- Errors: `400` for an unknown scanner name (`Unknown scanner(s): [...]. Available: [...]`), `404`
  for a missing flow, `409` when no requested scanner can run (all off/broken, detail is the
  reason) or when the target gate rejects the flow, `503` when the plugin loader is unavailable.

#### Trigger scanners on an inline flow

```bash
curl -X POST http://127.0.0.1:17171/api/v1/scanners/trigger-flow \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "f1",
    "method": "GET",
    "url": "https://target.com/search?q=1",
    "request_headers": {"Host": "target.com"}
  }'
```

There is no scanner list: every enabled healthy scanner runs. The response keeps
`"status": "scanning"` plus the same `scanners` and `skipped` fields as above; the target gate and
the `409`/`503` refusals apply here too.

## WebSocket Events

Real-time event streams for live UIs and team collaboration.

```bash
# Traffic stream
ws://127.0.0.1:17171/ws/traffic
# → {"type": "flow", "method": "GET", "url": "...", "id": "...", "status_code": 200}

# Findings stream
ws://127.0.0.1:17171/ws/findings
# → {"type": "finding", "id": 12, "scanner": "sqli", "session_id": "demo", ...}

# Unified events stream (traffic + findings)
ws://127.0.0.1:17171/ws/events

# Room-isolated stream (multi-client team sessions)
ws://127.0.0.1:17171/ws/rooms/{room_id}
```

All four need the token in the subprotocol (`["pwnproxy", "pwnproxy-token.<token>"]`); without it
they close with `4401` before any event is delivered.

Both finding streams forward the **stored row** (the same fields as an item of
`GET /api/v1/findings`, including `occurrences` and `last_seen`, plus `session_id`) published on
the bus channel `finding.stored`, so `id` is always the id in the session database. Findings from
a plugin, from a built-in scanner and from `POST /api/v1/findings` look identical here. Only
created or upgraded findings are announced: merged repeats stay silent, and an upgrade reuses the
existing `id` with `"updated": true` — clients should replace the row they already show. A message
the relay cannot serialise is logged and skipped; it never closes the socket. The
`findings:{session_id}` room receives the same row inside the room envelope
`{type, session_id, job_id, data}`.

## Crawler

#### Start active crawl

```bash
curl -X POST http://127.0.0.1:17171/api/v1/crawler/start \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"seeds": ["https://target.com/"], "depth": 3}'
```

Nothing that generates traffic on its own starts without the scope **on** with at least one include
rule, and every seed in scope (the target policy; bruteforce uses the same rule). A refusal arrives
**before any job row is created**, as structured `detail`, and publishes a `crawl.blocked` event:

- `409` — the gate is closed: `{"reason": "scope_off" | "scope_no_rules", "message": "<server sentence>", "urls": []}`
- `422` — some seeds are out of scope: `{"reason": "out_of_scope", "message": "...", "urls": ["<offending>"]}`

`message` is owned by the server (`build_target_blocked_message`) — clients show it verbatim and never
map `reason` codes to words. The crawler worker re-verifies on receipt and the engine refuses to fetch an
out-of-scope seed even if those layers were bypassed.

#### Get crawl status

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/crawler/status
```

#### Stop crawl

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/crawler/stop
```

#### List discovered URLs

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/discovered
```

## Cartographer

The cartographer maps the hidden application surface of the active session from captured traffic
and JS bundles: endpoints mentioned in the JS that no response has confirmed (`shadow`), routes every useful response
denied (`blocked`), routes seen answering in the captured traffic (`observed`), ghost fields, lazy
chunks and source maps, WebSocket routes and trust boundaries. All three routes need an active
session and the session's `cartographer.db`.

#### Start a run

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{}' http://127.0.0.1:17171/api/v1/cartographer/run
# 202
# {"task_id": "9f2c1a4e", "status": "queued"}
```

The body is optional; every knob is opt-in:

| Field | Default | Meaning |
|---|---|---|
| `fetch_static_assets` | `false` | Also fetch the target's JS assets over HTTPS. Off by default: the run reads only captured traffic |
| `use_llm` | `false` | Annotate the top slices with the LLM. Degrades gracefully (`llm_status`: `skipped`, `ok`, `degraded`) |
| `max_llm_slices` | `40` | Most slices the LLM pass may annotate (`1`–`200`) |
| `max_static_requests` | `35` | Cap of static asset fetches (`1`–`100`) |
| `extension_dir` | `null` | Local extension directory to scan |

A `202` creates a `cartographer` task; progress and the run summary are read from
`GET /api/v1/tasks/{task_id}`. Refusals happen before any task row is created, in this order:

| Code | When | `detail` |
|---|---|---|
| `403` | `extension_dir` sent with a token that is not `full` | `This token does not grant access to this resource` |
| `409` | no active session | `No active session — select or create a session first` |
| `503` | the session has no cartographer or traffic engine | `Cartographer storage engine not available` |
| `422` | `extension_dir` is empty or fails directory validation | the reason (`extension_dir must not be empty`, or the validation error) |
| `409` | `fetch_static_assets` with the target gate closed (scope off or no include rules) | structured: `reason` (`scope_off` or `scope_no_rules`), display-ready `message`, `urls` |
| `409` | a cartographer run is already queued or running in this session | `A cartographer run is already active in this session` |

A run started with the `agent` token carries a server-set `enforce_scope` mark: every static
download is judged against the live scope before it is sent (a page, a bundle and a CDN alike — no
reference exception), a closed scope fails closed as `scope_off`, and the run summary counts what
was refused in `static_assets_skipped` (by reason).

#### Read the map

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:17171/api/v1/cartographer/map?section=endpoints&risk=high&limit=50"
```

| Param | Default | Meaning |
|---|---|---|
| `section` | `all` | `all`, `summary`, `endpoints`, `ghost_fields`, `chunks`, `websockets` or `boundaries` |
| `risk` | — | `high`, `medium` or `low`; filters the matching sections |
| `kind` | — | `shadow` (mentioned in the JS; no response has confirmed it — a mention whose traffic only answered `404` is still `shadow`), `blocked` (denied every useful response) or `observed` (seen answering in the captured traffic); anything else answers `400`. Filters the endpoint rows; `kind_counts` counts what the same request would return WITHOUT `kind` |
| `host` | — | Matches the row's `host` or any of its `candidate_hosts` |
| `category` | — | One of the eight view categories (below) for the endpoint section; an explicit `category` wins over `include_hidden` |
| `include_hidden` | `false` | Include the endpoint rows of the hidden categories |
| `include_discarded` | `false` | Also return the rows and ghost fields covered by an active branch discard (marked `discarded`) |
| `limit` | `100` | Rows per list section (`1`–`1000`) |
| `offset` | `0` | Rows to skip before the page |
| `run_id` | — | Read one specific run instead of the merged view |
| `tested` | — | `true`/`false`: filter the endpoint rows by the session's probe record (see [The tested signal](#the-tested-signal) below); any other value answers `422` |

Before any run (or for an unknown `run_id`) the answer is `200` with `has_run: false`,
`run_id: null`, `summary: null`, empty lists and `category_counts`/`kind_counts` all zeros — an
empty map is a valid state, never an error. An unknown `category` answers `400`:

```json
{"detail": "category must be one of: in_scope, related, unknown, third_party, static, noise, out_of_scope, unconfirmed"}
```

An unknown `kind` (including the empty string) answers `400`:

```json
{"detail": "kind must be one of: shadow, blocked, observed"}
```

Without `run_id` the list sections fuse every run of the session (latest non-empty value wins,
collections are unioned); when more than one run contributes, the envelope adds `merged_run_ids`
(oldest first) and `summary` describes the latest run.

Example (`section=endpoints`, two of the five rows shown; captured from a real
response over synthetic traffic). `summary` is only filled with `section=all` or
`section=summary`; a single-section read returns it as `null`:

```json
{
  "has_run": true,
  "run_id": "ead8eb8b81374a8b83231f86911678b7",
  "summary": null,
  "endpoints": [
    {
      "kind": "shadow", "method": "GET", "host": "app.example.com",
      "path_template": "/api/admin/panel", "operation_key": "",
      "source_asset": "https://app.example.com/static/app.js", "risk": "medium",
      "body_keys": [], "query_keys": [], "required_gates": [],
      "sink_tags": ["admin_mutation"], "observed_statuses": [], "hit_count": 0,
      "slice_snippet": "fetch(\"https://app.example.com/api/admin/panel\", {method: \"GET\"});\n",
      "semantic_notes": "", "category": "in_scope", "host_source": "literal",
      "evidence": "none", "in_js": true,
      "candidate_hosts": ["app.example.com"], "can_target": true,
      "access_varies": false, "discarded": false, "tested": null
    },
    {
      "kind": "observed", "method": "GET", "host": "app.example.com",
      "path_template": "/api/me", "operation_key": "",
      "source_asset": "", "risk": "medium",
      "body_keys": [], "query_keys": [], "required_gates": [],
      "sink_tags": [], "observed_statuses": [200, 401], "hit_count": 2,
      "slice_snippet": "", "semantic_notes": "", "category": "in_scope",
      "host_source": "",
      "evidence": "confirmed", "in_js": false,
      "candidate_hosts": ["app.example.com"], "can_target": true,
      "access_varies": true, "discarded": false,
      "tested": {"tools": ["scan", "repeater"], "count": 4, "last_status": 200, "last_at": "2026-12-28T10:00:00+00:00"}
    }
  ],
  "ghost_fields": [],
  "chunks": [],
  "websockets": [],
  "boundaries": [],
  "category_counts": {
    "in_scope": 5, "related": 0, "unknown": 0,
    "third_party": 0, "static": 1, "noise": 0, "out_of_scope": 0,
    "unconfirmed": 1
  },
  "kind_counts": {"shadow": 1, "blocked": 1, "observed": 3},
  "discarded_count": 0,
  "discarded_new_count": 0,
  "discarded_ghost_fields_count": null,
  "tested_count": 1,
  "tested_since": "2026-12-27T09:00:00+00:00",
  "tested_truncated": false
}
```

- `summary` (with `section=all` or `section=summary`) carries `run_id`, `session_id`, `status`,
  `llm_status`, `llm_note`, `started_at`, `finished_at` and the counters `bundles_scanned`,
  `bundles_from_cache`, `bundles_truncated`,
  `static_assets_fetched`, `slices_total`, `shadow_endpoints_count`, `blocked_endpoints_count`,
  `observed_endpoints_count`, `unconfirmed_endpoints_count`, `unsent_ghost_fields_count`,
  `blind_write_fields_count`, `lazy_chunks_hidden_count`,
  `websockets_count`, `high_risk_boundaries_count`, `traffic_rows_dropped` and `rules_version`.
  `observed_endpoints_count`, `unconfirmed_endpoints_count` and `traffic_rows_dropped` are
  `null` on a run recorded by an older version (an old run keeps its day's data until it is
  re-run); clients show nothing for a `null` counter, never a zero.
  `traffic_rows_dropped` counts the traffic rows the run's budget cut (the run keeps 10,000).
- Endpoint `kind`: `shadow` (mentioned in the JS and no response has confirmed it — a mention
  whose traffic only answered `404` is still `shadow`; base risk `medium`), `blocked` (a `401` or
  `403` was seen and nothing came back below `400`; base risk `high`) or `observed` (seen
  answering in the captured traffic — the live surface; base risk `low`, or `medium` when
  `access_varies`). The base risk is what the deterministic rule sets before any LLM upgrade.
  Rows also carry `evidence` (`confirmed`, `generic_block` = one shared block page answers many
  routes and says nothing about this one, `not_found`, `inconclusive`, `none`: what the observed
  statuses prove about the route), `access_varies` (`true` when some requests got in and others
  were denied) and `in_js` (a script bundle mentions the route).
  `category` is one of the eight view categories; `third_party`, `static`, `noise`,
  `out_of_scope` and `unconfirmed` are hidden from the endpoint section by default and only
  counted. `unconfirmed` is view-only: a visible-category row nobody confirmed that no script
  mentions leaves as `unconfirmed` with `risk = "low"` (its stored category and risk are
  untouched); routes the JS mentions are never hidden this way.
  `category_counts` always carries all eight category counts of the endpoint section; `kind_counts`
  carries the per-kind counts (`shadow`, `blocked`, `observed`) of the SAME request without `kind`
  (before pagination; it does not
  change when `kind` is set or cleared). When a run exists and the read does not include the
  endpoints section both are `null`.
- `candidate_hosts` lists every host the row could belong to (inferred-host duplicates of one
  endpoint collapse into one row). `can_target` is computed by the server from the final `host`:
  it is `false` when the host is empty, malformed or carries a `{param}` placeholder. It is view
  metadata, not an authorization — the scope gate still decides whether a request goes out.
- `ghost_fields` rows carry `direction` (`unsent_entity_field` or `blind_write_field`),
  `entity_family`, `write_method`/`write_host`/`write_path_template`,
  `read_host`/`read_path_template`, `field_key`, `operation_key`, `inferred_value_type`,
  `classification`, `sample_write_flow_id` and `sample_read_flow_id` (the flow ids accepted by
  `replay_flow`). A write endpoint without a read counterpart produces no ghost fields.
- `chunks` rows carry `chunk_url`, `from_asset`, `chunk_label`, `priority_score`,
  `loaded_in_traffic`, `fetched`, `truncated_in_traffic` and `sourcemap_status`
  (`none`, `inline` or `remote`).
- `websockets` rows carry `scheme`, `url_template`, `source_asset`, `inband_actions`, `auth_mode`
  and `slice_snippet`.
- `boundaries` rows carry `boundary_type` (`postmessage`, `chrome_runtime_on_message`,
  `shared_worker`, `ipc_bridge`, `custom_event_bridge`), `source_asset`, `offset`, `callback_name`,
  `callback_resolved_hops`, `war_exposed`, `checks_origin`, `forwards_to_ipc`,
  `nullable_strict_equality_risk`, `risk`, `slice_snippet`, `semantic_notes`.
- **Branch discards.** An `active` discard (see [Branch discards](#branch-discards)) hides the rows
  and ghost fields it covers from `/map` by default. The envelope adds `discarded_count` (rows of the
  endpoint section that pass the filters and the discard hides; the same with or without
  `include_discarded`, and `null` when the read does not include endpoints), `discarded_new_count`
  (`null` when `discarded_count` is, and also `null` when newness is unknown: an explicit `run_id`,
  or a `decided_run_id` that is not among the runs read) and `discarded_ghost_fields_count` (`null`
  unless the ghost fields section is read). `category_counts` keeps counting every row, discarded
  included. Endpoint and ghost-field rows carry `discarded` (`true` when the default view hides
  them) and nothing else: `/map` rows do not carry `node` or `discard`. No client recomputes any
  of this: the server places the rows once and publishes the flags and the counts.
- **The tested signal.** Every endpoint row carries `tested`: `null` when no answered probe of the
  session matched it, otherwise `{tools, count, last_status, last_at}` — what the session's
  scan/repeater/intruder sends proved about that exact route (`tools` in that order, `count` sums
  their answered sends, `last_status`/`last_at` belong to the most recent one). Probes never change
  `evidence` or `kind`: those come from captured traffic. A row seen in the traffic joins an
  annotation by its exact key (host, path, operation, method); a JS-only row is matched through the
  same matcher as everything else, so ALL view rows compete (hiding or discarding a branch never
  changes what another row counts as tested). A probe that answered `404` still marks its OWN
  host's row (`last_status: 404` says the send was answered); what proves nothing is a `404` on a
  FOREIGN host. The filter `tested=true|false` works like any other filter (`tested=false`
  is the list of what still lacks a probe; an invalid value answers `422`) while the
  envelope's `tested_count` stays the request WITHOUT the filter (before pagination,
  hidden/discarded categories respected). The envelope adds `tested_since` (when the
  session started recording probes) and `tested_truncated` (`true` when the per-session
  cap dropped new probes): all three are `null` when there is NO run at all or the read
  includes no endpoints section (a `section` projecting something else), and they travel
  even with an explicit `run_id` — what was tested belongs to the session, not to a
  single run. A session database without the probe tables (it never recorded a probe)
  publishes `null` rows and a zero count — never an error. The pairing runs once per
  cached view and its version, so a new probe shows up on the very next read; reads
  write nothing. Probes are written about two seconds after they are answered; a scan
  task writes its own before it reads `completed`, so a client that reloads the map
  when the scan ends already sees them.

#### Read the tree

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:17171/api/v1/cartographer/tree?limit=50"
```

`GET /api/v1/cartographer/tree` returns ONE level of the endpoint map per call — category, then
host, then path segments — over the same view and filters as `/map` (merge, inferred-host
grouping, `can_target`), so with the same filters the sum of the root's `endpoint_count` over its
`children` equals the total rows of `/map?section=endpoints`.

| Param | Default | Meaning |
|---|---|---|
| `node` | — | Opaque id taken from a previous response; absent reads the root. Clients neither build nor interpret it |
| `category` | — | One of the eight view categories (same rule as `/map`: an explicit `category` wins over `include_hidden`) |
| `include_hidden` | `false` | Include the endpoint rows of the hidden categories |
| `include_discarded` | `false` | Also return the rows covered by an active branch discard (marked `discarded`) |
| `full` | `false` | Return complete endpoint rows (the `/map` row shape, plus `discard` and `node`) instead of compact rows; snippets are resolved only for the returned page. The default keeps the compact shape |
| `risk` | — | `high`, `medium` or `low` |
| `kind` | — | `shadow` (mentioned in the JS; no response has confirmed it), `blocked` (denied every useful response) or `observed` (seen answering in the captured traffic); anything else answers `400`. Filters the rows of the level; the envelope's `kind_counts` is the whole request without `kind` |
| `host` | — | Matches the row's `host` or any of its `candidate_hosts` |
| `limit` | `100` | Rows per list (`1`–`1000`) |
| `offset` | `0` | Rows to skip before the page |
| `run_id` | — | Read one specific run instead of the merged view |
| `tested` | — | `true`/`false`: filter the rows by the session's probe record (same contract as `/map`, see [The tested signal](#the-tested-signal)); any other value answers `422` |

`limit` and `offset` paginate `children` and `endpoints` separately, with the same pair of values;
`total_children` and `total_endpoints` are the totals before pagination. A node carries `id`,
`level` (`category`, `host` or `path`), `label`, `llm_label`, `category`, `host`, `path_prefix`,
`endpoint_count`, `not_found_only_count`, `kind_counts` (`shadow`, `blocked`, `observed`),
`tested_count`, `risk_counts`
(`high`, `medium`, `low`) and `expandable`. `expandable: false` means the node has no child nodes,
not that it is empty: every node has at least one row, read by opening it (`endpoints`).

`llm_label` is the cached LLM name of the branch — a short one-line label of at most 60
characters, control characters stripped — next to the syntactic `label`, which it never replaces.
It is `null` (and absent from the Web map) until an LLM run labels the branch: with `use_llm=true`,
after the run is saved, the configured provider labels each host's branches from the redacted
route prefixes, at most 40 provider calls per run; confirmed discards are never sent. Reading the
tree never calls the provider.
`not_found_only_count` counts the rows whose `evidence` is `not_found` (only `404`/`410` answered):
those rows sort at the end of `endpoints`; the ones a script mentions stay visible, the rest leave
as `unconfirmed` (hidden by default, counted). Every compact row carries `evidence`, `in_js` and
`access_varies` (`true` when some requests got in and others were denied). Opening a
hidden-category node needs no
`include_hidden` — the node itself is the explicit request — and the other filters still apply.
`category_counts` is the same eight-counter map as in `/map` (it respects `host`, `risk` and
`kind` and ignores `category` and `include_hidden`). The envelope's `kind_counts` is likewise the
WHOLE request without `kind` (global even with `node`; each child carries its own `kind_counts`).

The envelope also carries `trail`: the ordered node ids from the category down to the opened node,
itself included — exactly the ids `children` returns when the tree is opened level by level with the
same filters (compressed branches included); `[]` at the root. On `connections`, each `entities`
write/read side and each `shared_id_keys[].outside` route carries the same `trail` of the deepest
node holding that route under the request filters, or `null` when the route is not in the view
(hidden category, discarded, or dropped by a filter).

An `active` branch discard hides the rows it covers; `include_discarded=true` returns them marked
`discarded`, and a node covered by an active discard opens without asking for it. A child whose
rows are ALL discarded does not appear in `children` without `include_discarded`. The envelope adds
`discarded_count` (rows of the node the discard hides, the same with or without
`include_discarded`) and `discarded_new_count` (`null` when unknown). Every node carries `discard`
(`{id, status, reason, node}` of the closest live discard that covers the node whole, else `null`;
`null` on categories and on the root). Every row of `endpoints` carries `discarded`, `discard` (as
on the nodes, according to the host where it is shown) and `node`: the id of the branch that would
discard that single row, with its full canonical path (`null` on the rows owned by the opened node,
where the node itself is the discard target, and on rows without a path, whose branch would be the
whole host). A node whose rows are all hidden by discards answers `200` with empty lists and its
`discarded_count`, never `404`.

The published `tested` signal works exactly as in `/map` ([The tested
signal](#the-tested-signal)): every row carries `tested` (`null` or the probe record) and each
node carries its own `tested_count`; the `tested_since`/`tested_truncated` pair lives on the
envelope only, and the envelope describes the WHOLE request — a read with `node` still counts
the entire session, like `kind_counts`. A node's `tested_count` is the same request WITHOUT the
`tested` filter (respecting kind/category/host/hidden/discarded/placement): under `tested=false`
a wholly probed branch vanishes from `children` yet keeps counting in its mother — never in a
surviving sibling. The `tested` filter is applied BEFORE the shape is decided — the node and tree
are built over the ALREADY filtered rows, so with `tested=false` a wholly tested branch disappears
from `children` and opening its `node` answers `404` like any empty branch. The trio is `null`
only when there is NO run at all (or the explicit `run_id` does not exist) — `/tree` always reads
endpoints — and it is present even with an explicit `run_id`.

`connections` is filled only on `host` and `path` nodes, only from persisted evidence. Each list
is capped at 20 items and its pre-cap total travels in `connections.totals`:

- `source_assets` — `{asset, loaded_from, endpoint_count}`: JS assets that expose rows of the
  node; `loaded_from` is the chunk's `from_asset` (`null` when unknown).
- `entities` — ghost fields whose write or read side falls in the node:
  `{entity_family, field_key, direction, write: {method, host, path_template, trail}, read: {host, path_template, trail}}`.
- `shared_id_keys` — identifier key NAMES (never values; the last dotted part ends in `_id`, `Id`,
  `ID` or `uuid`) present inside the node and in 1 to 5 routes outside it:
  `{key, inside_count, outside: [{host, path_template, trail}]}`. A key present in more than 5 routes
  outside is treated as generic and omitted.

| Code | When | `detail` |
|---|---|---|
| `400` | `category` is not one of the eight values | `category must be one of: in_scope, related, unknown, third_party, static, noise, out_of_scope, unconfirmed` |
| `400` | `kind` is not one of `shadow`/`blocked`/`observed` (the empty string included) | `kind must be one of: shadow, blocked, observed` |
| `400` | `node` is malformed | `node must be a tree node id`, `node category is unknown` or `node path prefix is invalid` |
| `404` | well-formed `node` with no rows under these filters, hidden or discarded included (a node whose rows exist but are all hidden by discards is `200` with empty lists and its `discarded_count`) | `node not found` |
| `422` | `tested` is neither `true` nor `false` | FastAPI's query-validation detail |
| `409` | no active session | `No active session — select or create a session first` |
| `503` | the session has no cartographer storage engine | `Cartographer storage engine not available` |

Without runs (or for an unknown `run_id`) the answer is `200` with `has_run: false`, `node: null`,
`trail: []`, empty lists and every `category_counts`/`kind_counts` counter at zero.

Root call, captured from a real response over synthetic traffic (one child shown):

```json
{
  "has_run": true,
  "run_id": "ead8eb8b81374a8b83231f86911678b7",
  "category_counts": {
    "in_scope": 5, "related": 0, "unknown": 0,
    "third_party": 0, "static": 1, "noise": 0, "out_of_scope": 0,
    "unconfirmed": 1
  },
  "kind_counts": {"shadow": 1, "blocked": 1, "observed": 3},
  "node": null,
  "children": [
    {
      "id": "in_scope", "level": "category", "label": "in_scope", "llm_label": null,
      "category": "in_scope", "host": "", "path_prefix": "",
      "endpoint_count": 5, "not_found_only_count": 0,
      "tested_count": 0,
      "kind_counts": {"shadow": 1, "blocked": 1, "observed": 3},
      "risk_counts": {"high": 1, "medium": 2, "low": 2},
      "expandable": true,
      "discard": null
    }
  ],
  "total_children": 1,
  "endpoints": [],
  "total_endpoints": 0,
  "connections": {
    "source_assets": [], "entities": [], "shared_id_keys": [],
    "totals": {"source_assets": 0, "entities": 0, "shared_id_keys": 0}
  },
  "trail": [],
  "discarded_count": 0,
  "discarded_new_count": 0,
  "tested_count": 0,
  "tested_since": null,
  "tested_truncated": false
}
```

Opening the `/api` path node (`node=in_scope%7Capp.example.com%7C%2Fapi`): three compact rows —
one of each kind, `/api/me` carrying `access_varies: true` — plus the deeper `/api/user` branch
(its two rows materialize as a child, not as rows here) and the node's connections:

```json
{
  "has_run": true,
  "run_id": "ead8eb8b81374a8b83231f86911678b7",
  "category_counts": {
    "in_scope": 5, "related": 0, "unknown": 0,
    "third_party": 0, "static": 1, "noise": 0, "out_of_scope": 0,
    "unconfirmed": 1
  },
  "kind_counts": {"shadow": 1, "blocked": 1, "observed": 3},
  "node": {
    "id": "in_scope|app.example.com|/api", "level": "path", "label": "/api",
    "llm_label": "api surface",
    "category": "in_scope", "host": "app.example.com", "path_prefix": "/api",
    "endpoint_count": 5, "not_found_only_count": 0,
    "tested_count": 0,
    "kind_counts": {"shadow": 1, "blocked": 1, "observed": 3},
    "risk_counts": {"high": 1, "medium": 2, "low": 2},
    "expandable": true,
    "discard": null
  },
  "children": [
    {
      "id": "in_scope|app.example.com|/api/user", "level": "path", "label": "/api/user",
      "llm_label": null,
      "category": "in_scope", "host": "app.example.com", "path_prefix": "/api/user",
      "endpoint_count": 2, "not_found_only_count": 0,
      "tested_count": 0,
      "kind_counts": {"shadow": 0, "blocked": 0, "observed": 2},
      "risk_counts": {"high": 0, "medium": 0, "low": 2},
      "expandable": false,
      "discard": null
    }
  ],
  "total_children": 1,
  "endpoints": [
    {
      "kind": "blocked", "risk": "high", "category": "in_scope",
      "evidence": "confirmed", "in_js": false, "access_varies": false,
      "method": "GET", "host": "app.example.com",
      "path_template": "/api/secret", "operation_key": "",
      "observed_statuses": [403], "hit_count": 1, "can_target": true,
      "source_asset": "",
      "candidate_hosts": ["app.example.com"],
      "discarded": false, "discard": null,
      "node": "in_scope|app.example.com|/api/secret",
      "tested": null
    },
    {
      "kind": "shadow", "risk": "medium", "category": "in_scope",
      "evidence": "none", "in_js": true, "access_varies": false,
      "method": "GET", "host": "app.example.com",
      "path_template": "/api/admin/panel", "operation_key": "",
      "observed_statuses": [], "hit_count": 0, "can_target": true,
      "source_asset": "https://app.example.com/static/app.js",
      "candidate_hosts": ["app.example.com"],
      "discarded": false, "discard": null,
      "node": "in_scope|app.example.com|/api/admin/panel",
      "tested": null
    },
    {
      "kind": "observed", "risk": "medium", "category": "in_scope",
      "evidence": "confirmed", "in_js": false, "access_varies": true,
      "method": "GET", "host": "app.example.com",
      "path_template": "/api/me", "operation_key": "",
      "observed_statuses": [200, 401], "hit_count": 2, "can_target": true,
      "source_asset": "",
      "candidate_hosts": ["app.example.com"],
      "discarded": false, "discard": null,
      "node": "in_scope|app.example.com|/api/me",
      "tested": null
    }
  ],
  "total_endpoints": 3,
  "connections": {
    "source_assets": [
      {"asset": "https://app.example.com/static/app.js", "loaded_from": null, "endpoint_count": 1}
    ],
    "entities": [
      {
        "entity_family": "user", "field_key": "institutionAdmin", "direction": "unsent_entity_field",
        "write": {"method": "POST", "host": "app.example.com", "path_template": "/api/user", "trail": ["in_scope", "in_scope|app.example.com", "in_scope|app.example.com|/api", "in_scope|app.example.com|/api/user"]},
        "read": {"host": "app.example.com", "path_template": "/api/user", "trail": ["in_scope", "in_scope|app.example.com", "in_scope|app.example.com|/api", "in_scope|app.example.com|/api/user"]}
      }
    ],
    "shared_id_keys": [],
    "totals": {"source_assets": 1, "entities": 1, "shared_id_keys": 0}
  },
  "trail": ["in_scope", "in_scope|app.example.com", "in_scope|app.example.com|/api"],
  "discarded_count": 0,
  "discarded_new_count": 0,
  "tested_count": 0,
  "tested_since": null,
  "tested_truncated": false
}
```

#### Branch discards

A branch discard hides a part of the map that adds no value (third-party SDKs, static content,
telemetry, framework internals, dead routes, routes already tested). It is **keyed by host + path
prefix**, never by category (the category of a row can change between runs):

- `path_prefix` `""` is the whole host; the prefix is stored as given and never recanonicalized.
- **The branch is host + path prefix: it covers its rows in EVERY category, not only the category
  in the node id (a host node means the whole host).** A request names the branch with the opaque
  tree `node` and the server derives the key from it. A category node (`400`) and the whole hostless
  node (`400`) cannot be discarded; a prefix under the hostless node can.
- An `active` discard hides its rows from `/map`, `/tree`, the CLI and the plugin session reader; a
  `proposed` one hides nothing.

| Route | Who | Answer |
|---|---|---|
| `GET /api/v1/cartographer/discards?status=&limit=&offset=` | both scopes | `{reasons: [{key, label, requires_detail}], counts, total, items}` |
| `POST /api/v1/cartographer/discards` `{node, reason, detail?}` | both: `agent` creates `proposed`, `full` creates `active` | `201` with the item |
| `POST /api/v1/cartographer/discards/{id}/decision` `{decision: "confirm"\|"reject"}` | `full` only | `200` with the item |
| `POST /api/v1/cartographer/discards/{id}/revoke` | `full`: any live row; `agent`: its own `proposed` | `200` with the item |

Statuses: `proposed` (waiting for a person), `active` (hides), `rejected` and `revoked` (closed;
never live again). No row is ever deleted: the table is the audit.

| Action | `agent` | `full` |
|---|---|---|
| create | stays `proposed` | stays `active` |
| confirm or reject a proposal | `403` | yes |
| revoke | only its own `proposed` (`403` otherwise) | any live row |
| propose again a key a person rejected or revoked | `409` | yes (created `active`) |

Reasons, published in `reasons`: `third_party_service`, `static_content`, `telemetry`,
`framework_internal`, `dead_route`, `already_tested`, `out_of_program`, `other` (`other` requires
`detail`). `detail` is cleaned when stored (non-printable characters out, whitespace collapsed) and
capped at 500 characters.

Item (identical in all four answers):

```json
{
  "id": 7,
  "host": "app.acme.example",
  "path_prefix": "/static",
  "node": "in_scope|app.acme.example|/static",
  "reason": "static_content",
  "reason_label": "Static content",
  "detail": "",
  "status": "proposed",
  "created_by": "agent",
  "created_at": "2026-12-27T00:00:00+00:00",
  "decided_by": null,
  "decided_at": null,
  "rows_at_decision": null,
  "endpoint_count": 42,
  "shared_count": 5,
  "risk_counts": {"high": 1, "medium": 41, "low": 0},
  "new_since_count": null,
  "can_confirm": true,
  "can_reject": true,
  "can_revoke": true
}
```

- `endpoint_count` = rows of the branch the discard hides today (or would hide on confirm, counting
  the other actives); `risk_counts` splits those rows; `shared_count` = rows of the branch that stay
  visible because another host is still free; `rows_at_decision` = `endpoint_count` when decided.
- `node` = id of the branch in the category with the most rows today (`null` when no row covers the
  branch today).
- `new_since_count` = rows of `endpoint_count` whose first run is after `decided_run_id`; `null`
  in the other statuses and also `null` in `active` when it cannot be known (the run of the
  decision is not among the runs read). A run recorded by an older version did not store the
  `observed` endpoint rows: when a branch was discarded under such a run, the first run
  after the update brings every one of those rows back at once, and `new_since_count` (likewise
  `discarded_new_count`) counts them as new — they are new in the MAP, not new on the site.
- `can_confirm`, `can_reject` and `can_revoke` come from the same rule the routes enforce, and they
  depend on the token the question is asked WITH: a `full` token gets `true` on the decision flags
  (and `can_revoke` on any live row); an `agent` token never gets `can_confirm`/`can_reject` and
  only `can_revoke` on its own `proposed` rows. An unknown or missing scope fails closed like
  `agent`.
- `GET` without `status` returns every row (`proposed`, then `active`, then closed; newest first
  inside each group). `limit` `1`–`1000` (default `200`). `counts` is the four-status tally of the
  whole session (`status` not applied) and `total` counts the rows that pass `status`, before
  pagination. An unknown `status` answers `400` with the valid values.

Errors, in this order: body (`422`) → session and engine (`409`/`503`, as `/map`) → token scope
(`403`) → `node` (`400`) → branch without rows (`404`) → conflicts (`409`). A `409` carries
`detail = {reason, message, discard_id}`; `message` is display-ready and is shown verbatim:

| `reason` | When | `discard_id` |
|---|---|---|
| `already_live` | the key already has a live discard | the live one |
| `covered_by_active` | an active ancestor already covers the key | the most specific |
| `decided_by_user` | an agent proposes a key a person rejected or revoked | that decision |
| `too_many_proposed`, `too_many_live` | caps of 100 pending proposals and 500 live discards | `null` |
| `not_proposed` | deciding a row that is not `proposed` | the same id |
| `not_live` | revoking a row that is already closed | the same id |

Every committed mutation publishes `cartographer.discards_changed` on the bus,
`{session_id, id, status, counts, timestamp}` (no host, no path), relayed by `/ws/events` for the
Web UI to refresh the map.

### Capture flow (`POST /cartographer/capture`, `GET /cartographer/capture-session`)

The Cartographer's "Capture flow" action: send ONE request for one persisted endpoint row, store
the request/response pair as a normal flow, and recompute the row's `kind`/`evidence`/`risk` with
the same table a run uses (`route_evidence`). Both routes require the `full` token (an `agent`
token gets `403`).

`GET /api/v1/cartographer/capture-session?url=<absolute-url>` answers whether the EXACT origin of
`url` (scheme, host and port all equal — never a subdomain, another port or userinfo) has a
captured flow carrying `Cookie` or `Authorization`:

```json
{"available": true, "flow_id": 42, "captured_at": "2026-12-29T10:00:00+00:00",
 "header_names": ["Cookie", "Authorization"]}
```

Only the header NAMES, the flow id and its date travel. The values are read server-side and never
reach the browser, the response, the logs or the task result. With no usable flow the answer is
`{"available": false}`. A malformed `url` (bad IPv6 brackets, a port outside 0-65535, an unfilled
`{placeholder}`) is `422`; no active session is `409`; no engine is `503`.

`POST /api/v1/cartographer/capture` body:

```json
{
  "row_method": "GET", "row_host": "shop.example.test",
  "row_path_template": "/api/users/{id}", "row_operation_key": "",
  "method": "GET", "url": "http://shop.example.test/api/users/7",
  "headers": {}, "body": null, "use_captured_session": false
}
```

- The row is named by the identity the map publishes (its method, host, path template and operation
  key — the map rows carry no database id); a row no run holds is `404`.
- `method`/`url`/`headers`/`body` are the request actually sent (the person may edit them). The
  method must be one of `GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE`; `url` must be absolute
  http(s); no header carries CR/LF; and the path may not hold a `{...}` placeholder anywhere
  (whole segment, partial like `/x/{id}.json`, or percent-encoded `/x/%7Bid%7D`) — all `422`.
- `use_captured_session: true` copies the `Cookie`/`Authorization` of the newest captured flow of
  the ORIGIN OF THE SENT URL (values read server-side; a header of that name typed in `headers`
  wins). Since the payload never carries those values, they are redacted in the reply.
- The strict target-policy gate runs on the FINAL URL **and** on the `Host` header, for every
  token (`409`/`422` with the shared `TargetBlockedDetail`; the Host verdict judges
  `<scheme>://<Host><path>`, and only a live OOB DNS canary is allowed to differ).
- The send goes through `RepeaterEngine` (no redirects followed: a `3xx` is stored as-is, and the
  engine records the probe as a `repeater` tested-route mark). A request with no answer is `502`
  and stores nothing.
- The flow is stored as a normal `FlowRecord`; the body is capped at 1 MiB with
  `request_body_truncated`/`response_body_truncated` set truthfully. Only `flow_stored` is
  published: a capture never triggers an automatic scan.
- The row is updated only when the sent request still names it: the capture asks the same matcher
  a run uses (`route_match.match_routes`, comparing the row's mention with the sent flow's
  concrete route from its authority, normalized path, operation key and method) — a `UNKNOWN`/`GET`
  mention joins a concrete flow and takes its method, while a row with traffic evidence keeps its
  method (another method makes a new row, it never renames). The rows are re-read inside the write
  transaction (two overlapping captures keep each other's statuses) and the answer's
  `observed_statuses`/`kind`/`evidence` are the newest run's row AFTER the update. When the URL
  does not fit the row as typed (`route_updated: false`), the answer is the row's stored values
  untouched (never another URL's status disguised as this row's) and `status_code` is the send's
  own answer.

```json
{"flow_id": 43, "status_code": 200, "elapsed_ms": 182.4,
 "kind": "observed", "evidence": "confirmed", "observed_statuses": [200],
 "used_session": true, "route_updated": true}
```

The UI opens the result with a link to `/proxy/?flow=<flow_id>` and a plain-words verdict; a
`401`/`403` tells the operator a `full` token is needed.

## Directory bruteforce

Same target policy as the crawler: `POST /api/v1/bruteforce/start` answers `409` (gate closed) or `422`
(base URLs out of scope, listed in `detail.urls`) with the same structured `detail` and the display label
«Brute force». Wordlist errors keep their own plain-text `422`.

## Target-policy state and events

`GET /api/v1/workers` publishes the global verdicts so clients can disable «Start» up front:

```json
{
  "active_scan_allowed": false,
  "active_scan_blocked_reason": "Scope is off: active scanners only run on in-scope traffic. Turn the scope on.",
  "crawl_allowed": false,
  "crawl_blocked_reason": "The scope is off. Turn the scope on and add at least one target."
}
```

`active_scan_allowed` / `active_scan_blocked_reason` are the auto-scan verdict — the same pair
(and the same sentences) as `GET /api/v1/sessions/scope`: the strip shows the auto-scan as paused
with that reason instead of "idle". `crawl_allowed` / `crawl_blocked_reason` gate the crawler and
the bruteforce. Per-URL verdicts stay per-request (the start endpoints list the offending URLs in the `422`).

`GET /api/v1/workers` also publishes `dropped_flows`, the cumulative flows that never reached a
scanner because its bounded BEST_EFFORT `flow` queue (64 slots) was full:

```json
{
  "dropped_flows": {"sqli": 120, "xss": 4}
}
```

The map is `{scanner: dropped_count}` and only lists scanners that dropped at least one flow since
the process started. The count is per scanner, so it is kept across toggling the plugin off and on.
The queue warning in the log is logged periodically (every 50 drops) and names the scanner:
`QoS BEST_EFFORT queue full for subscriber <scanner> on topic flow: dropped N events ...`.

Every refusal — API-side before the job exists, worker-side on re-verification, or a running job stopped
because a live `scope.updated` closed the gate — publishes `crawl.blocked` on `/ws/events`:

```json
{"type": "crawl.blocked", "job_type": "crawl" | "bruteforce", "reason": "…", "message": "…", "urls": ["…"]}
```

A job stopped mid-run by the policy ends terminal `failed` with the policy sentence as its error (never a
generic "cancelled"), and no extra `crawl.failed` follows it.

## Hunt run tracking

Thirteen routes under `/api/v1/hunt` let an **external agent client** (an orchestrator driving its
own `discovery`/`checker`/`scorer`/`chain_builder`/`impact`/`reporter` stages — the Hunt Agents MCP
tools are one such client, but anything can be) log its own work against the active session as a
**hunt run**, independent of pwnproxy's own scan/crawl jobs. Storage is the session's `hunt.db`,
created once alongside the session (same lifecycle as `cartographer.db`); every route needs an
active session (`409` with none) and the engine (`503` if somehow missing).

Error order is the same as the sibling cartographer-discards routes: body `422` → session/engine
`409`/`503` → scope `403` → not-found `404` → conflict `409`. A malformed body always loses first,
even against a missing session or the wrong token scope.

### Runs

```bash
curl -X POST http://127.0.0.1:17171/api/v1/hunt/runs \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"model_policy": {"name": "claude"}, "host_request_budget": 500}'
```

```json
{
  "id": "a1b2c3d4",
  "status": "running",
  "started_at": "2026-12-29T10:00:00+00:00",
  "ended_at": null,
  "model_policy": {"name": "claude"},
  "host_request_budget": 500,
  "summary": null,
  "last_event_id": null
}
```

An empty body (`{}`) is legal: `model_policy` defaults to `{}`, `host_request_budget` to `null`
(no declared ceiling — see [Budget](#budget-declared-not-enforced) below).

- `GET /runs?status=&limit=&offset=` — newest first, envelope `{runs, total}`. `limit` is `1..500`
  (default `50`), `offset` `>= 0`. `status` is a **plain equality filter, not vocabulary-checked**:
  an unrecognized value just answers an empty page, never `400`/`422`.
- `GET /runs/{run_id}` — `404` if the run is not in the active session (including a run that
  belongs to a *different* session — a session switch never leaks another session's runs).
- `POST /runs/{run_id}/close` — body `{"status": "completed" | "failed" | "stopped_on_proof",
  "summary"?: "<= 4 KB"}`. `summary` is written here and **only** here. Cancels the run's pending
  approval, if any, in the same transaction. `409` if the run is already terminal.

### Status machine

```
running ──┬──> awaiting_approval ──┬──> running (decision applied, either way)
          │                        ├──> completed / failed / stopped_on_proof
          ├──> completed / failed / stopped_on_proof
          └──> abandoned  (only from running — see the stale sweep below)
```

`completed`/`failed`/`stopped_on_proof`/`abandoned` are **terminal**: any further write on a
terminal run is `409`. A run past `HUNT_STALE_MINUTES` (60) with no activity — the newest of
`started_at`, its last event, its last approval request or its last approval decision — is
abandoned **lazily**: the sweep runs as a side effect of the next read of that session's runs, not
on a timer, so a run can sit stale for longer than 60 minutes if nobody reads it, and is
immediately abandoned on the next `GET /runs`/`GET /runs/{run_id}` after that. The resulting
`run_abandoned` client-visible event is published like any other (see
[Live events](#live-events-hunt-event) below) even though the request that triggered the sweep was
a plain read.

### Client events

```bash
curl -X POST http://127.0.0.1:17171/api/v1/hunt/runs/$RUN_ID/events \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"role": "checker", "event_type": "progress", "target_host": "api.target.test", "request_count": 3}'
```

```json
{
  "id": 7,
  "run_id": "a1b2c3d4",
  "ts": "2026-12-29T10:05:00+00:00",
  "role": "checker",
  "event_type": "progress",
  "target_host": "api.target.test",
  "payload": null,
  "model_used": null,
  "request_count": 3
}
```

An event is a **pure append-only log entry — it never transitions the run's status**, no matter
its `event_type` (even `stopped_on_proof`, which is also a *run* status reachable only through
`POST .../close`). `role` and `event_type` are each a fixed vocabulary; anything outside them is
`422` from FastAPI's own shape validation, no extra code involved:

| `role` | `event_type` |
|---|---|
| `orchestrator`, `discovery`, `checker`, `scorer`, `chain_builder`, `impact`, `reporter` | `started`, `progress`, `budget_spent`, `finding_candidate`, `discarded`, `stopped_on_proof`, `error` |

`role: "system"` and the event types the server reserves for its own announcements
(`awaiting_approval`, `approval_decided`, `approval_handed_over`, `chain_proposed`, `chain_updated`, `run_closed`,
`run_abandoned`) are **not** in those vocabularies — a client posting one is `422`, same mechanism.
`payload` is a free-form object (`<= 8 KB`); `request_count > 0` **requires** `target_host` (`422`
otherwise) and only feeds the [declared budget](#budget-declared-not-enforced) — pwnproxy never
measures or enforces it against real traffic. `409` if the run is already terminal.

```bash
curl "http://127.0.0.1:17171/api/v1/hunt/events?after_id=0&limit=100" \
  -H "Authorization: Bearer $TOKEN"
```

`GET /events?after_id=&run_id=&limit=` is the **session-wide** event cursor — deliberately the
only events-listing route, so a client following several runs at once still only needs one
monotonic cursor (ids are ascending across every run of the session). `after_id` defaults to `0`,
`limit` is `1..500` (default `100`). `run_id` optionally narrows to one run (`404` if it is not in
the active session). This route also carries every server-reserved event type above, so it is the
only way to learn `run_abandoned`, `chain_proposed`, `approval_decided`, etc.

### Chain candidates

Propose and track an IDOR/BOLA chain-building hypothesis: a write endpoint that returns an
identifier and a read endpoint suspected of accepting the same one unchecked.

```bash
curl -X POST http://127.0.0.1:17171/api/v1/hunt/runs/$RUN_ID/candidates \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "shared_key": "urlId",
    "write_endpoint": {"method": "POST", "host": "a.test", "route_template": "/orders"},
    "read_endpoint": {"method": "GET", "host": "a.test", "route_template": "/orders/{id}"},
    "hypothesis": "shared_id_key across tenants"
  }'
```

```json
{
  "id": 1,
  "run_id": "a1b2c3d4",
  "created_at": "2026-12-29T10:06:00+00:00",
  "updated_at": "2026-12-29T10:06:00+00:00",
  "status": "proposed",
  "shared_key": "urlId",
  "write_endpoint": {"method": "POST", "host": "a.test", "route_template": "/orders"},
  "read_endpoint": {"method": "GET", "host": "a.test", "route_template": "/orders/{id}"},
  "hypothesis": "shared_id_key across tenants",
  "evidence_flow_ids": [],
  "outcome_finding_id": null
}
```

`evidence_flow_ids` (pwnproxy's own captured flow ids) defaults to `[]` and is never validated
against anything real. `GET /runs/{run_id}/candidates?status=` lists them (envelope
`{candidates}`; `status` is the same unchecked plain filter as `GET /runs`).
`PATCH /runs/{run_id}/candidates/{candidate_id}` transitions one — body `{"status": "...",
"outcome_finding_id"?: "..."}`:

| Current | Legal next |
|---|---|
| `proposed` | `testing`, `rejected` |
| `testing` | `confirmed`, `rejected` |
| `confirmed`, `rejected` | *(none — terminal)* |

Any other move — `proposed` straight to `confirmed`, repeating the current status, or leaving
`confirmed`/`rejected` — is `409`. Confirming additionally passes the evidence, triage and CVSS
gates (pwnagent design D18/D20): `evidence_flow_ids` must be non-empty and every flow must exist
in the session, the triage verdict must be `will_pay`/`gray_area`, and an **effective**
`outcome_finding_id` (the one in this same `PATCH` if given, otherwise the stored one) must
reference a stored finding **with a CVSS score already assigned** — a missing, unknown or
CVSS-less outcome is `409` naming the exact gap. `outcome_finding_id` stays optional on every
non-`confirmed` move. `404` if the run or the candidate id is unknown; `409` if the run itself
is already terminal.

### Approvals — "quien pide no decide"

```bash
curl -X POST http://127.0.0.1:17171/api/v1/hunt/runs/$RUN_ID/approvals \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"action": {"method": "DELETE", "host": "a.test", "route_template": "/accounts/{id}", "reason": "destructive action needs sign-off"}}'
```

Any token scope may **request** an approval — only **deciding** one is restricted. The run moves to
`status: "awaiting_approval"` and a second pending request on the same run is `409` (one at a
time). `GET /runs/{run_id}/approvals` lists them (envelope `{approvals}`); each row is
`{id, run_id, action, status, requested_at, decided_at, decider, decider_reason, decider_label,
can_decide, decided_by, decided_by_label, decision_reason}`, `status` one of `pending`, `approved`,
`rejected`, `cancelled` (`cancelled` only when the run closes or is abandoned while still pending).

| Field | Meaning |
|---|---|
| `decider` | Who must decide it: `person` (the default, and what older rows read) or `orchestrator`. `decider_label` is its display text |
| `decider_reason` | Why it was handed to that decider, or `null` |
| `can_decide` | Whether **this** caller can decide it now: pending, waiting for a person, and a `full` token. Clients show the buttons from this field |
| `decided_by` | Who did: `person`, `orchestrator` or `self_cleanup`; `null` while pending. `full` and `tester` in older rows read `person`. `decided_by_label` is its display text |

Nothing in the server requests an `orchestrator` decision yet, so today every request waits for a
person.

```bash
curl -X POST http://127.0.0.1:17171/api/v1/hunt/approvals/$APPROVAL_ID/decision \
  -H "Authorization: Bearer $FULL_TOKEN" -H "Content-Type: application/json" \
  -d '{"decision": "approved", "decision_reason": "scoped to the one account"}'
```

`POST /approvals/{approval_id}/decision` needs the **`full`** token scope
(`Depends(require_scope("full"))`) — an `agent` token (the MCP server's own) gets the fixed `403`
of [Status codes](#status-codes), which never names the missing scope. The run returns to
`running` either way: approving and rejecting are both just a decision, never a veto that keeps the
run paused. There is no MCP tool for this route by design — a client that requested an approval
polls `GET .../approvals` or the session-wide `GET /events` (for the `approval_decided` event) to
learn the outcome; there is no push for a client with no socket. An unknown approval id is
`404`; deciding one that is no longer `pending`, or one the orchestrator is deciding, is `409`.

**pwnagent reuses this route.** When a specialist tool runs in `ask` mode (see
[PwnAgent](#pwnagent-the-in-process-agent-harness)), the loop pauses instead of executing: the
approval is created through the hunt service inside the process (never through this HTTP route),
the run moves to `awaiting_approval`, the task to `awaiting_human`, and a `question` chat message
carries `{approval_id, task_id, tool, arguments}` (arguments sanitized) in its payload — that
payload is the **only** approval↔task link; the `approval_id` is not stored in the task's
`agent_state`. Deciding here (token `full`, "quien pide no decide") publishes `approval_decided`
and enqueues an `approval_decided` turn that resumes the loop from `agent_state`: approved runs
the tool, rejected answers the model `rejected by human`. Only one approval may be `pending` per
run: a second loop reaching `ask` while one is live saves its state and goes `blocked` with
`summary = 'approval queue busy'` — no second approval, no `question` — until the decided turn
resumes it and it asks again.

### Budget (declared, not enforced)

```bash
curl http://127.0.0.1:17171/api/v1/hunt/runs/$RUN_ID/budget -H "Authorization: Bearer $TOKEN"
```

```json
{
  "run_id": "a1b2c3d4",
  "budget": 500,
  "hosts": [{"host": "api.target.test", "spent": 3, "over_budget": false}],
  "total_spent": 3
}
```

Built **only** from the `request_count`/`target_host` a client's own `POST .../events` calls
declared — pwnproxy never measures or enforces this against real traffic (it is a client-honesty
signal, not a rate limit). `host_request_budget` on the run (`null` = no declared ceiling) is what
`over_budget` compares each host's `spent` against.

### Field size caps

Enforced by a dependency that re-parses the raw body before any other check runs, so a body over
the cap is `422` even before a missing-session `409` or a wrong-scope `403`:

| Field | Cap |
|---|---|
| `payload` (client event) | 8 KB |
| `model_policy`, `summary` | 4 KB |
| `hypothesis`, `action` (approval request) | 2 KB |
| `decision_reason` | 1 KB |
| `shared_key` | 256 B |
| `write_endpoint`, `read_endpoint` | 512 B |
| `model_used` | 128 B |
| `target_host` | 253 B (DNS name ceiling) |

### Live events: `hunt.event`

Every mutating route publishes each `hunt_events` row its call produced on the bus channel
`hunt.event` (`QoS: CRITICAL`) — including any `run_abandoned` row the lazy stale sweep produced as
a side effect of an otherwise unrelated read. A failing bus is logged and the already-committed
request still answers normally; the event is never lost, only its live delivery — `GET
/events?after_id=` always has it.

The room is `hunt:{session_id}`, over the generic `ws://127.0.0.1:17171/ws/rooms/{room_id}`
endpoint documented in [WebSocket Events](#websocket-events). Envelope:

```json
{"type": "hunt.event", "session_id": "demo", "job_id": null, "data": {"session_id": "demo", "id": 7, "run_id": "a1b2c3d4", "ts": "...", "role": "checker", "event_type": "progress", "...": "..."}}
```

`data` is the exact `hunt_events` row (see [Client events](#client-events) above) plus
`session_id`; its `id` (never `event_id`) is what a client's gap detection keys on. There is **no
redelivery**: a client that suspects it missed a message (a reconnect, a gap in consecutive `id`s)
recovers by polling `GET /events?after_id=<last id it saw>` — the same cursor it would use with no
socket at all.

## PwnAgent (the in-process agent harness)

Thirteen routes under `/api/v1/pwnagent` drive pwnagent, the LLM operator that lives **inside**
the process: an orchestrator turn reads a digest of the run and emits validated actions, and
specialist roles execute them as tasks on a board. Storage is the **same session `hunt.db` and
engine as [Hunt run tracking](#hunt-run-tracking)** — pwnagent adds its own tables
(`hunt_tasks`, `hunt_messages`, `hunt_turns`, `hunt_participants`) to that database, never a
second store — so every route except `GET /tools` needs an active session (`409` with none) and
the engine (`503` if somehow missing), and a run created here is an ordinary hunt run (close it
through `POST /api/v1/hunt/runs/{id}/close`). Error order mirrors hunt: body `422` →
session/engine `409`/`503` → scope `403` → not-found `404` → conflict `409`. Reads accept any
token; **every write needs the `full` token**, gated after the body-shape check so a malformed
body still answers `422` first.

Writes also accept the optional `X-PwnAgent-Participant: <id>` header (cooperative attribution,
not cryptography — there is one shared `full` token in v1): absent or blank, the write proceeds
attributed to the fixed author `"human"`; present but unknown, `422`; a participant whose cap
is `auditor` is refused on writes with `403`. Omitting the header skips the capability signal,
never the token gate.

| Method and path | Body | Answer |
|---|---|---|
| `POST /kick` | `{goal?, title?, mode?, limits?}` (body itself optional) | `201 {run, turn}` |
| `GET /state?run_id=` | — | `200 {run, counts, pending_approvals, last_message_id, participants}` |
| `GET /chat?after_id=&limit=&run_id=` | — | `200 {data: [message]}` |
| `POST /chat` | `{text, in_reply_to?, run_id?}` | `201 {message, turn}` |
| `GET /board?run_id=&status=&summary=` | — | `200 {data: [task]}` |
| `GET /board/{task_id}` | — | `200 {data: task}`, complete; `404` unknown |
| `POST /board` | `{title, role, run_id?, host?, question?, budget?, priority?}` | `201 task` |
| `PATCH /board/{task_id}` | `{status?, priority?}` (at least one) | `200 task` |
| `POST /turns` | `{run_id, reason?}` | `202 {turn}` |
| `GET /turns?run_id=` | — | `200 {data: [turn]}` |
| `POST /participants` | `{name}` | `201 {id, name, cap}` |
| `GET /tools` | — | `200 {default_mode, modes, effects, groups, tools}` |
| `GET /coverage?run_id=` | — | `200 {run_id, available, reason, hosts, gaps, gaps_total}` |
| `GET /metrics?run_id=` | — | `200 {run_id, roles}` |

Details that are part of the contract:

- **`POST /kick`** creates the run through the hunt **service** (it is not a second public
  run-creation route next to `POST /api/v1/hunt/runs`). `409` when the target-policy scope gate
  is closed (scope off or no include rules) or when a run is already active (`running` /
  `awaiting_approval`). `goal`/`title` have no column of their own: when either is present they
  are posted, joined by a blank line, as the run's first human chat message, and the kickoff
  turn's `trigger_ref` points at that message, so the orchestrator reads the engagement goal
  from the chat itself. `mode` and `limits` (`{key: number}`, any subset of the
  [limit keys](#run-limits-and-mode-getput-apiv1pwnagentlimits)) override the saved defaults for
  this run only; an unknown key, an out-of-range value or `null` is a `422`
  `{detail: {field, message}}` and no run is created.
- **`GET /state` and the other run-scoped reads** take an optional `run_id`; omitted means the
  newest active run (`409` when there is none, "kick one first"). An explicit unknown `run_id`
  is `404` — a run from another session never leaks. `counts` always carries all six task
  statuses (`proposed`, `in_progress`, `awaiting_human`, `blocked`, `done`, `discarded`), even
  at zero. `pending_approvals` is the run's approvals still `pending` (same row shape as hunt's).
- **`GET /chat`** is the session-wide chat cursor: ascending by message `id`, `after_id`
  defaults to `0`, `limit` is `1..200` (default `100`), and `run_id` optionally narrows to one
  run. A message is `{id, run_id, ts, author_kind, author, kind, body, payload, in_reply_to,
  task_id}`; `kind` is `text`, `question`, `card`, `progress` or `system`. A client that
  suspects a gap recovers by re-reading from its last seen `id` — nothing is lost, the cursor
  is the database.
- **`POST /chat`** (`text` 1..8192 chars) posts the human message and enqueues its
  `human_message` turn in one step; `201 {message, turn}`. `409` with no active run (kick
  first) or a terminal run; `404` for an unknown `run_id` or `in_reply_to`. Answering a
  `question` with `in_reply_to` is also what resumes a task paused on that question.
- **What answers a run brake.** A brake `question` (`payload.brake`: `cost`, `turns` or
  `suggest_stop`) is answered by a human message of the same run, decided in one place
  (`resolve_brake_questions`). A `turns` or `suggest_stop` brake is answered by an explicit
  reply (`in_reply_to` = the question) **or** by any later human chat message (higher
  message id) — typing "continúa" in the chat box lifts it. A `cost` brake needs the explicit
  reply (a plain message never raises the cost limit and never counts as a confirmation);
  each plain message that leaves it open gets one `system` notice saying the run is still
  stopped by its cost limit, the spent amount and the limit, and to use Reply on the
  question `#<id>`. An agent, system or external message never answers any brake, and a
  message older than the question never lifts it.
- **`POST /board`** proposes a task in `proposed` (`title` ≤ 300, `question` ≤ 2048, `budget`
  `0..1000000000` request calls or `null`, `priority` ≥ 0 default `50`). **`PATCH
  /board/{task_id}`** moves `status` and/or `priority`: an out-of-vocabulary status or an empty
  patch is `422`; an illegal transition (or a terminal run) is `409`; an unknown task is `404`.
  A task row is `{id, run_id, title, role, role_version, host, question, hypothesis, request,
  expected, budget, status, priority, parent_id, created_by, created_at, updated_at, closed_at,
  summary, summary_truncated, agent_state, evidence_task_ids}`, plus `report_id` (the latest saved report of that
  task, or `null`) from the saved-reports contract. **Every REST route that answers a board
  task — `GET /board`, `GET /board/{task_id}`, `POST /board` and `PATCH /board/{task_id}` —
  answers through one serializer and therefore the same shape**, `summary_truncated` included
  (`false` on the create and patch answers). The `pwnagent.board` WebSocket payload is
  unchanged.
- **Step budget and evidence hand-over (orchestrator `create_task` action).** Each specialist
  role gets its own step budget from `[pwnagent.max_steps_by_role]` (role key → integer `>= 0`,
  `0` = no step limit; `[pwnagent] max_steps` is the default for roles with no row, 20). Built-in
  defaults: `exploit-validator` 0, `pentest-discovery` 30, `api-audit` / `web-vulns` /
  `auth-tester` / `pwnproxy` 24, `chain-builder` 20. Every limited role sees how many steps
  remain on each model call; its last step offers only `finish_task`, and a model that still
  does not finish is closed `partial` with its last text and the tools that ran. The
  orchestrator's `create_task` action accepts optional `evidence_task_ids` (at most 10 ids of
  earlier tasks of the same run; unknown or foreign ids reject that action), and the referenced
  tasks' title, role, status and summary are given to the specialist in its first prompt as
  untrusted data. See `config.example.toml` for every `[pwnagent]` key.
- **`POST /turns`** enqueues a `manual` turn and is **idempotent**: if a `queued` turn already
  exists for the run, that same turn is returned (`202 {turn}`) instead of creating a second
  one. `409` only when the run is terminal or **braked** (cost/turns run brake engaged or due):
  a brake is answered in chat, not bypassed with "sigue".
- **Stopping a run's pending work is `POST /runs/{run_id}/pause`** (see *Pause and resume*
  below): it flags the running turn for cooperative cancellation and leaves the run open
  (closing it is hunt's close route). There is no separate stop route.
- **`POST /participants`** (`name` 1..120 chars): the first participant of a session is
  `owner`, the rest `tester`; a duplicate name is `409`. The answer is exactly `{id, name, cap}`.

### Pause and resume (`pwnagent-autonomy`, part A)

Two routes pause and resume a PwnAgent run. Both need the `full` token (`403` otherwise), have
no body, and answer `200 {run}` where the run carries its `autonomy` object. Contract:
`openspec/changes/pwnagent-autonomy/contracts/autonomy-api.md` sections 1, 4 and 9.

| Method and path | Body | Answer |
|---|---|---|
| `POST /api/v1/pwnagent/runs/{run_id}/pause` | — | `200 {run}` (`status: paused`, `autonomy`) |
| `POST /api/v1/pwnagent/runs/{run_id}/resume` | — | `200 {run}` (`status: running`/`awaiting_approval`, `autonomy`) |

**Pause** sets the run to `paused` (`pause_by`/`pause_reason`/`pause_since` on the run), flags
its running turn for cancellation (the worker cuts the in-flight model call and keeps the
run's tasks `in_progress` for the resume), and cancels the run's background `TaskStore` tasks
(scans, Cartographer, plugin actions). A queued turn is **not** cancelled: `claim_turn` skips a
paused run and the resume coalesces into it. An already-sent target request gets up to 10 s to
record its response (its result enters the checkpoint, so a resume never sends it again);
the calls after it get `error: not executed; run paused`. Repeating pause answers the same
item. A person pause emits no event.

**Resume** is idempotent when the run is already active (the same item; the scope gate is not
checked). Resume during `pausing` cancels the pause: if the worker had not cut the turn yet it
keeps running, and if the cut had already begun that turn ends `cancelled` ("run paused") and a
new turn continues the same tasks from their checkpoint — no work is lost. Otherwise the run
goes back to `awaiting_approval` if a pending approval remains, else `running`, and a turn
continues the tasks kept `in_progress` from their checkpoint (a turn with pending approvals
does not continue until an approval is decided). A paused run allows kicking another one.

**Errors** (`409` `{detail: {code, text}}`):

| Code | When |
|---|---|
| `run_closed` | The run is terminal (either route) |
| `external_run` | Not opened by PwnAgent (either route) |
| `other_run_active` | Resume: another PwnAgent run is active (`detail.run_id` names it) |
| `scope_disabled` | Resume: the session scope is off or has no include rule (the same gate `kick` applies) |

Order of checks, both routes: `404` unknown run → `external_run` → `run_closed` →
`scope_disabled` (resume only, and only when the run is paused). An external run is not a
PwnAgent run, so its `external_run` wins even when it is terminal.

**Change the limits of an existing run**: `PATCH /api/v1/pwnagent/runs/{run_id}/limits` (`full`
token), body `{"limits": {"cost_usd": 10}, "resume": false}`, answers `200 {run}` like pause and
resume.

- `limits` is a non-empty object with any of the five limit keys. Keys that are not sent keep
  their value. The mode of an existing run cannot be changed: `mode` in the body is a `422`.
- It is all or nothing: one invalid key changes nothing.
- A sent `cost_usd`, `duration_s` or `llm_calls` must be **greater** than what the run already
  used; otherwise `422` `{detail: {field, message}}`, the same shape as `PUT /limits`.
- `resume: true` changes the limits and continues the run. If it cannot continue, the limits go
  back to their previous values and the answer is the resume's own error.
- `409` `{detail: {code, text}}`: `external_run`, `run_closed`, `no_limits` (a run created before
  limits existed) and, with `resume: true`, the resume codes above. `404` for an unknown run.

**The `autonomy` object** (on the run in `GET /state` and in both pause/resume answers;
`null` for an external run):

```json
{
  "state": "paused",              // running | waiting | pausing | paused | closed
  "state_label": "Paused: Paused by a person",
  "can_pause": false,
  "can_resume": true,
  "resume_blocked_reason": null,  // another run is active, or a limit is still reached
  "pause": {"by": "person", "reason": "requested", "text": "Paused by a person", "since": "<ISO>"},
  "end_reason": null,
  "mode": null, "next_attempt": null, "limits": null, "usage": null
}
```

`pausing` (accepted, cut not finished yet) vs `paused` (nothing in flight) is derived from
whether a turn of the run is still `running`.

`end_reason` is `{"code", "text"}` once the run has ended and its reason is known:
`closed_by_person` (closed with the `full` token), `inactive` (ended by the sweep after a period
without activity) or `finished` (the orchestrator closed it as `completed` with its `finish_run`
action; refused while a task, review, approval, question or coverage gap is pending, or a person's
message is unread). It is `null` while the run is open, when it ended before this field existed and
when an external agent closed its own run. The run itself carries the raw code in `end_reason`.

`mode` and `limits` (`{key: value}`, always the five keys) are the run's **own copy**, taken when
it was launched by a person or by a schedule: changing the defaults later does not change a run
that already exists. Both are `null` in a run created before this field existed.

`usage` is what the run has used so far: `{cost_usd, cost_unknown_calls, llm_calls, duration_s,
idle_turns, requests}`. `duration_s` adds up the time of its turns, not the time since launch.
`idle_turns` and `requests` are `null` until they are measured (not zero). The whole object is
`null` when it could not be read.

**Limits pause, they never close.** Before every model call the run is compared with its own
`cost_usd`, `duration_s` and `llm_calls`. On reaching one it is paused with `pause.by: "limit"`
and `pause.reason` set to that key, its tasks stay where they were, and `resume` answers `409
limit_reached` until the limit is raised with `PATCH /runs/{run_id}/limits`. A run with its own
`cost_usd` limit no longer asks the cost-brake question. Runs without limits behave as before.

**Events** (`hunt.event` channel; see [Live events](#live-events-pwnagent-channels-and-the-huntsession-room)):
a person pause/resume emits nothing. A pause or resume requested by anything other than a
person (a limit or the supervisor, part B) emits `run_paused` / `run_resumed` with the run's
id, status and pause codes.

### Light board and task detail (contract v1)

Contract agreed with the UI session (task 2c.1 / 2c.2). The board list answers every task with
its whole `summary` (up to 8 KB each) and the Web UI polls it, so the list also has a light mode
and there is a detail route for one task. Both routes answer through the **same serializer**, so
the list and the detail can never disagree.

| Method and path | Body | Answer |
|---|---|---|
| `GET /api/v1/pwnagent/board?summary=preview` | — (works with `run_id` and `status`) | `200 {data: [task]}` with `summary` cut to the first 300 characters and `summary_truncated` |
| `GET /api/v1/pwnagent/board/{task_id}` | — | `200 {data: task}` — the same task, complete |

- **`summary=preview`** (`2c.1`): each task's `summary` is its first **300 characters** (`null`
  when there is none) and `summary_truncated` is `true` only when characters were actually cut.
  The cut is by characters, not bytes: multi-byte text is cut on a character boundary. Without
  the parameter the response is what it was before (whole summary), plus `summary_truncated:
  false` on every task. Any other value of `summary` is a `422`; the preview mode still works
  with the existing filters (`run_id`, `status`).
- **`GET /board/{task_id}`** (`2c.2`): the same task object, complete — whole summary,
  `report_id` and every other board field — in the `{data: task}` envelope of the sibling
  single-item reads. `404 Task not found` when the task does not exist in the **active session**
  (a task id that exists only in another session's database never leaks), `409` without an
  active session, `503` without the engine, `401` without a valid token. Allowed for `full` and
  `agent` tokens, like the other reads. The route lives under `/board/{task_id}` next to the
  existing `PATCH /board/{task_id}`; it does not shadow it.
- **No extra queries per task**: the preview cut is pure string work on the row the service
  already serialized. The preview mode costs the same number of database statements with 1 and
  with 50 tasks (the complete mode's `hunt_reports` link is one grouped `IN` lookup either way).
- The `pwnagent.board` WebSocket notification is unchanged: it still carries the full task row
  plus `session_id`.

### Relaunch a blocked task (`POST /api/v1/pwnagent/board/{task_id}/redispatch`)

Sends a `blocked` task back to `proposed` **keeping its saved progress** (`agent_state`), so it
continues instead of starting over. Token `full`, no body; answers `200 {task}`.

- In an active run it also queues a `manual` turn (or joins the one already queued). In a paused
  run the task only becomes `proposed`: it runs after the run is resumed.
- Every task of the board and of the task detail carries `can_redispatch` (boolean) and
  `redispatch_blocked_reason` (`null` when it can be relaunched, else the server's text). The
  route uses the same decision, so show the button only from `can_redispatch`.
- `404 Task not found`; `409` without an active session; `409` `{detail: {code, text}}` with
  `not_blocked` (the task is not blocked, also the loser of two simultaneous calls) or
  `run_closed` (the run is terminal).

### Tool catalog (`GET /api/v1/pwnagent/tools`)

Contract: `openspec/changes/pwnagent-framework-gaps/contracts/tools-catalog-api.md`. Any token
may read it (**no session gate**, no active session needed: it reflects the global tool
registry, not a session), and no token is `401`.

It answers the human-readable catalog of the PwnAgent tool registry, in presentation order. The
Web UI renders it instead of copying tool names and prose: a role's permission screen lists
these `label`/`description` pairs, and a `group` with no tools is never published.

```json
{
  "default_mode": "deny",
  "modes": [
    { "id": "deny", "label": "Off", "description": "The role cannot use this tool." },
    { "id": "ask", "label": "Ask first", "description": "Each use waits for a person's approval." },
    { "id": "allow", "label": "Allowed", "description": "The role can use it without asking, inside the session scope, unless a policy restricts it." }
  ],
  "effects": [
    { "id": "read", "label": "Reads data", "description": "Only reads data stored in pwnproxy." },
    { "id": "write", "label": "Saves data", "description": "Saves or changes data in pwnproxy. Sends nothing to the target." },
    { "id": "request", "label": "Contacts the target", "description": "Can send traffic to the target." }
  ],
  "groups": [ { "id": "traffic", "label": "Captured traffic" } ],
  "tools": [
    {
      "name": "get_flow",
      "label": "Read a captured request",
      "description": "Shows one captured request and its response.",
      "group": "traffic",
      "effect": "read",
      "configurable": true
    }
  ]
}
```

- `name` is the key that `PUT /api/v1/agents/{key}/tools` accepts.
- `tools[].group` and `tools[].effect` are an `id` of `groups` and `effects`.
- `configurable: false` (today `finish_task` and `finish_review`, both loop signals the
  specialist loop owns) means a role's mode does not control it: the Web UI does not show it as
  a permission.
- `default_mode` is `deny`: a tool with no grant row for a role is off
  (`AgentsStorage.DEFAULT_TOOL_MODE`).
- This catalog does not change the text the model receives: the specialist loop keeps its own
  descriptions and schemas from the registry.
- Group and tool order are the presentation order (the contract's table): `traffic`, `map`,
  `scans`, `send`, `findings`, `memory`, `context`, `control`.

### Roles readiness (`GET /api/v1/pwnagent/readiness`)

Any token may read it (**no session gate**, no active session needed: it reflects the global
role catalog, `agents.db`), and no token is `401`. It only informs: nothing is changed or
blocked by reading it.

It answers whether the two roles a run expects are in place, in the fixed order
`orchestrator`, `reviewer`:

```json
{
  "roles": [
    { "key": "orchestrator", "status": "missing", "text": "Runs use generic instructions and the default model" },
    { "key": "reviewer", "status": "ok", "text": null }
  ]
}
```

- `status` is `ok`, `missing` (no catalog row) or `disabled` (row with `enabled = false`).
- `text` is `null` when `ok`, otherwise the consequence the code applies:
  - `orchestrator`: a missing row reads `missing` ("Runs use generic instructions and the
    default model"). The orchestrator turn reads the role with no `enabled` check, so a
    disabled row reads `disabled` with "The orchestrator is disabled but runs still use it"
    (its prompt, skills and model are used as they are).
  - `reviewer`: needs the row **and** `enabled`. Without it, reviews are born `blocked`
    (`REVIEWER_MISSING_SUMMARY`) and only resume once the role is enabled.

The grant count on **`GET /api/v1/agents`** changed with this contract: `tools_count` counts
**only configurable tools the role has in `ask` or `allow`**. A stored `deny` row means "no tool"
and is not counted, and neither is a grant for a name the catalog does not publish as
configurable. Everything else in that response is unchanged, and `PUT /{key}/tools` still
stores `deny` rows the same way (sending `deny` is equivalent to not having the tool).

### Run limits and mode (`GET`/`PUT /api/v1/pwnagent/limits`)

The default mode and limits of PwnAgent runs. They are global (one row in `agents.db`) and both
routes work **without an active session**. Each run takes its own copy at launch. `cost_usd`,
`duration_s` and `llm_calls` are enforced; `requests_per_host` and `idle_turns` are only stored
and published for now.

| Method and path | Body | Answer |
|---|---|---|
| `GET /api/v1/pwnagent/limits` | — (any token) | `200 {mode, modes, limits}` |
| `PUT /api/v1/pwnagent/limits` | `{mode?, limits?: {key: number \| null}}` (token `full`; `agent` → `403`) | the same body as `GET` |

- `mode` is `ask_me` (factory default) or `yolo`; `modes` lists both as `{id, label}`. In `yolo` the
  orchestrator's own questions are answered by the server ("no person available") and it decides
  in the same turn. Approvals of sensitive calls: in `yolo` the orchestrator decides every
  approval; in `ask_me` the orchestrator decides except for policies marked as requiring a
  person, which go to a person; a `supervised` run or one without a mode always asks a person.
- `limits` is a list in display order. Each entry carries its effective value, its factory value,
  its bounds and the modes that require it:

| Key | Unit | Factory | Range |
|---|---|---|---|
| `cost_usd` | USD (the only one that accepts decimals) | 5 | 0.5–500 |
| `duration_s` | seconds | 14400 | 600–259200 |
| `llm_calls` | model calls | 1000 | 10–50000 |
| `requests_per_host` | requests | 1000 | 1–100000 |
| `idle_turns` | turns without progress | 5 | 1–50 |

- `PUT` changes only what is sent; `null` restores the factory value of that limit. An unknown
  key or mode, a value out of range, a boolean or `NaN` is a `422` `{detail: {field, message}}`
  that names the field and its range, and **nothing** of that request is saved.
- The factory value of `cost_usd` and `idle_turns` is replaced by `[pwnagent]
  max_cost_per_run_usd` and `max_turns_without_human` when `config.toml` sets them explicitly and
  they are in range; an out-of-range config value is ignored with a log warning.

### Saved progress (`agent_state`, autonomy D2)

The task checkpoint (`hunt_tasks.agent_state`, the same field the loop checkpoints after every
step) holds **only the conversation**: the system message is saved as the placeholder marker
`<<<PWNPROXY-PROGRESS-PREFIX>>>`. The role prompt, its skills and the scope block are **not**
stored; on resume they are rebuilt from the task's fixed `role_version` snapshot plus the live
scope (or the live role, with an `on_role_snapshot_missing` event, when the snapshot row is gone).
Tool permissions are always read live. A checkpoint saved in the old format (prompt + skills +
scope block) is still read: the old prompt is replaced, never duplicated nor sent next to the new
one. The 64 KB cap on one checkpoint still applies.

### Schedules and external messages

Five more routes under `/api/v1/pwnagent` cover scheduling (`hunt_schedules`, D9) and messages
posted by a machine client (D11). Schedules are stored in the same session `hunt.db` as the
pwnagent tables above; **only the active session's schedules run**, and only while the process
is on (the clock lives next to the pwnagent worker in the API lifespan and is stopped when the
session switches or the API shuts down).

| Method and path | Body | Answer |
|---|---|---|
| `GET /schedules` | — | `200 {data: [schedule]}` |
| `POST /schedules` | `{kind, spec, tz, action, enabled?}` | `201 schedule` |
| `PATCH /schedules/{id}` | `{kind?, spec?, tz?, action?, enabled?}` | `200 schedule` |
| `DELETE /schedules/{id}` | — | `204` |
| `POST /external/messages` | `{text, run_id?, author?}` | `201 {message, turn}` |

- A schedule is `{id, kind, spec, tz, action, enabled, next_run_at, last_result, last_run_at,
  created_at, updated_at}`. `kind` is `interval` (minimum **15** minutes; `spec: {"minutes": N}`),
  `daily` (`spec: {"time": "HH:MM"}`) or `weekly` (`spec: {"time": "HH:MM", "weekdays": [1..7]}`
  with ISO weekday numbers, 1 = Monday). `tz` is an IANA zone name resolved with `zoneinfo`; an
  unknown name is `422`, and on Windows without the `tzdata` package every named zone is `422`
  with a message that says so (`UTC` always resolves, no database needed). `action` is `turn`
  (enqueue a `scheduled` turn on the active run), `cartographer` (start a cartographer pass) or
  `kick` (open a new run). `next_run_at` and `last_result` are **server-owned**: no body can set
  them.
- **Writing a schedule** (create, patch, delete) needs the `full` token (`403` for an `agent`
  token, gated after the body-shape `422`). **Reading** accepts any token. Error order: body
  `422` → session/engine `409`/`503` → scope `403` → not-found `404` → definition `422`.
- **The same gates as a person.** A due schedule runs through the routes' own rules: `kick`
  refuses `409`-equivalently (stored in `last_result`) when the target-policy scope gate is closed
  or a run is already active; `turn` refuses when the scope gate is closed (off or no include
  rules), there is no active run, the run is terminal, or the run is **braked** (engaged or due);
  `cartographer` refuses when a cartographer task is already queued/running in the session. Its
  config comes from `CartographerRunRequest`'s defaults with `use_llm` forced **false** (an
  automatic firing never spends on models) and the server-set `enforce_scope` mark a non-`full`
  token's run carries, and it dispatches through the same shared task runner
  `POST /cartographer/run` uses. A scheduled fire writes and publishes through the same
  `on_change` listener and `hunt.event` mirror the REST routes use (`pwnagent.turn`,
  `pwnagent.message`, `hunt.event`), so the Web tab sees it like a person's. The `scheduled`
  trigger is **automatic**: it never resets any brake and never answers a question. A refused run
  records the reason in `last_result` (one short sentence) and moves on to the next due instant —
  no retry loop.
- **Missed firings collapse.** However many due instants passed while the app was off, one run is
  produced and `next_run_at` is computed in the future. The due instant is **claimed atomically**
  (one conditional `UPDATE` on `next_run_at`, checked by rowcount), so two clocks firing at once
  trigger only once and the same due instant never executes twice.
- **`POST /external/messages`** is the machine client's entry point (D11) — the one pwnagent
  write that accepts the `agent` token. `author_kind` is set by the server to `external` (no body
  field can override it; an unknown field is `422`), `author` is a display name prefixed
  `external:` (default `external`), the body is capped at 2 KB (`422` over it), and the rate is
  limited **per session across every author** (10 per 60 s → `429` with `Retry-After`; a fresh
  `author` name does not reset the budget). The route writes through the request's own service
  (with its `on_change` listener) and publishes `pwnagent.message`, `pwnagent.turn` and
  `hunt.event` like `POST /chat`. An external message **never answers a question, an approval or
  a brake** (those only count `author_kind == "human"`), it enters the orchestrator digest marked
  `is_untrusted` (and a top-level `untrusted_messages` note), and it raises the automatic
  `external_message` trigger on the addressed run (`409` with no active run when `run_id` is
  omitted; `404` for an unknown run, `409` for a terminal one). If a turn is already queued for
  the run, the trigger coalesces into it (the message still lands in chat and in the digest), and
  a **braked** run stores the message but enqueues no turn — the response carries `turn: null`.
- **A human message into a queued automatic turn.** When a person posts through `/chat` while a
  queued `scheduled` or `external_message` turn is waiting, that turn is converted in the same
  transaction to `human_message` with the message's id as `trigger_ref` (so the person's request
  is not run as an automatic, untrusted turn and cancelled under a brake). Any other queued
  trigger (`task_result`, `kickoff`, `approval_decided`, `manual`) is returned as-is.

### Run coverage: `GET /api/v1/pwnagent/coverage?run_id=`

`200` with the run's host coverage (board contract section 4). Any token may read it; `run_id`
follows the same rules as every other run-scoped read (omitted = the active run, `409` when
there is none, `404` for an unknown one).

```json
{
  "run_id": "r-1",
  "available": true,
  "reason": null,
  "hosts": { "covered": 3, "total": 5, "percent": 60.0 },
  "gaps": [{ "host": "api.shop.test", "reason": "No finished task" }],
  "gaps_total": 2
}
```

- A host counts as covered when it is in the map, inside the scope, not discarded, and has at
  least one `work` task in `done`. It does not mean the host was fully tested: the label says
  "hosts with finished work", never "safe" or "complete".
- `gaps` carries up to 10 examples; `gaps_total`, all of them.
- Without a map: `available: false`, `reason` says why, and `hosts`, `gaps` and `gaps_total`
  are `null`. With a map but no hosts in scope: the same, with its own reason.

### Metrics per role: `GET /api/v1/pwnagent/metrics?run_id=`

`200` with, per role, the tasks it worked, its known cost, how many of its LLM calls had no
price, the reviews of its tasks and the leads it proposed. Any token may read it; `run_id`
follows the same rules as every other run-scoped read (omitted = the active run, `409` when
there is none, `404` for an unknown one).

```json
{
  "run_id": "r-1",
  "roles": [
    {
      "role": "api-audit",
      "tasks": { "total": 6, "open": 1, "candidate": 2, "clean": 1, "partial": 1, "blocked": 0, "discarded": 1, "unknown": 0 },
      "cost": 0.42,
      "cost_unknown_calls": 3,
      "reviewed": 2,
      "refuted": 1,
      "refuted_percent": 50.0,
      "proposals": { "proposed": 4, "approved": 2, "discarded": 1, "pending": 1, "useful": 1 }
    }
  ]
}
```

- `tasks` counts by the role that **works** the task and never counts a `kind: "review"` row;
  the seven categories are exclusive and sum to `total`. `unknown` are the tasks closed with no
  `result` recorded (older rows).
- `reviewed`/`refuted` belong to the **author** of the reviewed task, never to the `reviewer`
  role, and only a closed review counts. With `reviewed: 0`, `refuted_percent` is `null`, not
  `0`.
- `proposals` belongs to the role that **proposed** the task: `approved` are the leads that were
  ever dispatched; `useful`, the approved ones closed `candidate` whose review was not
  `refuted`; `proposed = approved + discarded + pending`. It is always the five-counter object
  (zeros when the role proposed none), never `null`.
- `cost` is USD, summed from the `ai_usage` ledger rows stamped with **this** `run_id`; a priced
  call adds to `cost`, a call that answered without a price adds one to `cost_unknown_calls`
  (never `0` for a missing price). A call that never answered (an error or a rate-limit retry)
  counts neither, matching `hunt_turns.cost_unknown_calls`; a timed-out call counts as unknown.
  A role with work but no ledger row of this run (a run from before the ledger carried a run id)
  answers `cost: null` and `cost_unknown_calls: null` — never `0`.
- A role whose tasks were all worked by someone else (a pure proposer) appears with
  `tasks.total: 0`. The orchestrator's own spend is on its own `orchestrator` role and is never
  folded into a specialist.

### Live events: `pwnagent.*` channels and the `hunt:<session>` room

Every committed pwnagent change publishes **after** the write commits (persist first, publish
after — a failing bus is logged and the answer stands) on its own topic, and every mirrored
`hunt_events` row also goes out on the existing `hunt.event` channel as in
[Hunt](#live-events-hunt-event):

| Channel | QoS | Payload |
|---|---|---|
| `pwnagent.message` | `CRITICAL` (never dropped) | the full message row, plus `session_id` |
| `pwnagent.board` | `IMPORTANT` | the full task row, plus `session_id` |
| `pwnagent.turn` | `IMPORTANT` | the full turn row, plus `session_id` |
| `pwnagent.presence` | `BEST_EFFORT` | participant join/leave telemetry, plus `session_id` |

All four ride the room `hunt:{session_id}` over the generic
`ws://127.0.0.1:17171/ws/rooms/{room_id}` endpoint (see [WebSocket Events](#websocket-events)):
the room envelope is `{type, session_id, job_id, data}` with `type` the channel name and `data`
the payload above. Participant joins/leaves publish on `pwnagent.presence` — there is no
separate participant topic. Nothing here is the source of truth: on a reconnect or a gap in
ids, re-read `GET /chat?after_id=<last id>` (and `GET /state`/`GET /board`/`GET /turns` for the
board and turns) instead of trusting the socket.

### Role catalog (`agents.db`)

Eight routes under `/api/v1/agents` manage the native roles pwnagent runs. Unlike the routes
above, the catalog is **global** (`<config_dir>/agents.db`, not per-session) and there is **no
session gate**: reads accept any token, writes need `full`. Error order: body `422` (a malformed
body beats the scope error) → scope `403` → `404` unknown role/skill → `409` skill-count cap /
`422` unknown tool.

| Method and path | Body | Answer |
|---|---|---|
| `POST /api/v1/agents` | `{key, name, description?, system_prompt?, model?, llm?, enabled?}` | `201` detail (`409` key exists) |
| `GET /api/v1/agents` | — | `200 {data: [{key, name, enabled, model, llm, legacy_pin, model_route, version, tools_count}]}` |
| `GET /api/v1/agents/{key}` | — | `200 {...agent, skills, tools}` |
| `PUT /api/v1/agents/{key}` | `{name?, description?, system_prompt?, model?, llm?, enabled?}` | `200` refreshed detail, version bumped |
| `GET /api/v1/agents/{key}/versions` | — | `200 {data: [{version, created_at, created_by}]}` |
| `GET /api/v1/agents/{key}/versions/diff?from=N&to=current` | — | `200` diff (see below) |
| `POST /api/v1/agents/{key}/versions/{version}/restore` | `{expected_state}` | `200` detail + restore fields |
| `POST /api/v1/agents/{key}/skills` | `{name, content, position?}` | `201` skill |
| `PUT /api/v1/agents/{key}/skills/{skill_id}` | `{name?, content?, enabled?, position?}` | `200` skill |
| `DELETE /api/v1/agents/{key}/skills/{skill_id}` | — | `204` |
| `PUT /api/v1/agents/{key}/tools` | `[{tool, mode}]` | `200 {key, tools}` |

- A role detail is `{key, name, description, system_prompt, model, llm, legacy_pin, model_route,
  enabled, version, updated_at, skills, tools}`; a skill is `{id, agent_key, name, content,
  enabled, position}`; `tools` is a `{tool: mode}` map of the grants actually stored
  (`allow`/`ask`/`deny`, no defaults filled in).
- `llm` is what is **stored on the role** (fills the role form):
  `{"provider": null, "model": null, "effort": "low", "thinking": null}`. `model_route` is what
  will **really be used** (the card and warnings): `{provider, model, effort, thinking,
  sources: {model, effort, thinking}, usable, reason, listed, ignored}`; `sources` names the winner
  (`role`, `agent_default`, `ai_config` or `none`); `usable: false` carries a display-ready
  `reason`; `listed` is `true`/`false` per the last cached model list (`null` with no list);
  `ignored` lists values that are **not sent**
  (`[{"field": "effort", "value": "high", "reason": "Not supported by this model"}]`), and the
  route does not claim them: an ignored `effort`/`thinking` is published as `null` with source
  `"none"`. A value is ignored when the final model's capability says `no`, when it is outside the
  `values` list of a `yes` capability (`"Not supported by this model"`), or when its support is
  `unknown` and it is outside the provider/service capability table — the values the request
  builder can really express; with no model list cached that table (`reasoning.py`) is used
  (`"Not supported by this provider"`). This applies to **any** source, role-chosen included: a
  role `thinking: "off"` on a service with no thinking switch is reported as ignored and not sent.
  A value also contradicts (and is dropped as) `"Ignored because thinking is off"` when it pairs
  badly with the other reasoning field (`effort != none` with `thinking: "off"`, or `none` with
  `"on"`). `effort`/`thinking` inherit field by field (`role` → `agent_default` → `[ai]`); the
  `[ai]` level contributes only `[ai.openai].reasoning_effort` of the final provider (the
  OpenAI-compatible provider is the only one that sends that setting; Anthropic and Ollama ignore
  it). A role's own value always wins over an inherited contradicting one; when two inherited
  levels contradict, the agent default wins.
- A legacy pin (`model` text) is translated on read: `anthropic/claude-x#low` becomes
  `provider: "anthropic"`, `model: "claude-x"`, `effort: "low"`, `thinking: null`; a non-native
  prefix (`deepseek/...`) translates to `openai` per the D1 table. A pin that translates carries
  `legacy_pin: null` (the text is not shown as a warning). Only an **untranslatable** pin keeps the
  four `llm` fields `null`, carries the original text in `legacy_pin`, and yields
  `model_route.usable: false` with its reason (never silently falls back). An unknown `#effort`
  suffix (`openai/m#max`, anything outside `none..xhigh`) makes the pin untranslatable too, with
  `"Unknown effort 'max'; expected one of: none, minimal, low, medium, high, xhigh"`. `model` stays
  in the responses and is still accepted on write for the old UI/import script; the new form uses
  `llm`. A write carrying `llm` replaces a legacy pin in the same transaction (even the four
  `null`s or an effort alone); a write without `llm` keeps the pin — except that a `model` write
  whose value **differs** from the stored pin (or clears it) also clears the stored `llm` in the
  same transaction (equal values, `null == null` included, leave `llm` alone). `GET /agents` and
  `GET /agents/{key}` build `llm`, `legacy_pin` and `model_route` with the same function, so the
  two reads always agree.
- `POST` (create) validates `llm` exactly like `PUT`; both replace `llm` whole (all four fields
  required, missing one is a `422` list). Omitting `llm` on `PUT` leaves the model untouched; on
  `POST` it means the four fields in `null`. Clearing back to default is the four in `null`.
  Validation `422`s carry `{"detail": {"reason", "field", "message"}}` (or a list for a malformed
  body): `incomplete_model` (only one of `provider`/`model`), `unsupported_value` (a role-chosen
  `effort`/`thinking` the model declares unsupported, checked offline against the model catalog;
  `unknown` never blocks), `conflicting_reasoning` (`thinking: "off"` with an `effort` other than
  `none`, or `"on"` with `"none"`), `conflicting_fields` (`llm` and legacy `model` in the same
  body). An unconfigured provider or an unlisted model is still saved — `model_route` warns. These
  `422`s beat the scope `403` for **any** token (`agent` included), not only `full`.
- **`PUT /{key}` always bumps `version`** (after applying the edit, so the snapshot in
  `GET /{key}/versions` records the new state). **Creating a role records its version-1
  snapshot**; a skill or tool edit creates **one** version **only when it changes something**,
  in the same transaction as the change (a no-op save writes nothing; a tool with no row reads
  as `deny`, so `deny` over an absent row is not a change; one `PUT /{key}/tools` with several
  entries is one version). Opening the database reconciles: a missing photo of the current
  version is saved with that number; a photo that differs from the role becomes a new version
  with `created_by: "reconcile"` (a second open does nothing).
  Every field of `PUT /{key}` is optional and only the ones sent change. `model` absent leaves the pin alone
  (unless the same body carries `llm`, which replaces it); `model: ""` (or `null`) clears it back
  to the `[ai]` default (`null` stored); any other value must be `provider/model[#effort]` with no
  whitespace (`422` otherwise). `system_prompt` is capped at 32 KB of UTF-8. Unknown body fields
  are `422`. An unknown key is `404` (`No agent with key '<key>'`).
- Skills: at most **10 per role** (`409` past the cap) and at most **16 KB** of UTF-8 content
  each (`422`). An unknown skill id is `404` (`Skill not found`).
- **`PUT /{key}/tools`** writes one grant per entry (`422` with `Unknown tool: '<name>'` when a
  tool is not in the real tool registry — the admin surface (scope, proxy, tokens, deletes) is
  not in that registry, so it can never be granted), unknown key `404`. The answer's `tools` is
  the stored `{tool: mode}` map with the entries applied. An `allow` grant for an `external`
  tool is `422` unless its server is trusted: `web_search` always caps at `ask`, and an
  `mcp.<server>.<tool>` only accepts `allow` when `[pwnagent.mcp_servers.<server>] trusted =
  true` is in `config.toml` (design D12/D13; the loop also caps at `ask` when it calls).
- **`tools_count`** in `GET /api/v1/agents` counts only **configurable** tools (see
  `GET /api/v1/pwnagent/tools`) the role has in `ask` or `allow`; a stored `deny` row does not
  count (it means "no tool").

### Hardening policies (`agents.db`)

Five routes under `/api/v1/agents/policies` manage the policies that only ever **harden** a
specialist call (design D8, tasks 3.2/3.3). They live in the global `agents.db` next to the role
catalog (`agent_policies`, created additively on an existing database) and there is **no session
gate**: reads accept any token, writes need `full`. Error order: body `422` → scope `403` →
`404` unknown id. The policies router is mounted **before** the role catalog, so
`/api/v1/agents/{key}` never swallows `/policies`.

| Method and path | Body | Answer |
|---|---|---|
| `GET /api/v1/agents/policies` | — | `200 {data: [policy]}` (ordered by id) |
| `POST /api/v1/agents/policies` | `{role?, tool?, host_glob?, method?, except_methods?, effect, reason?, enabled?}` | `201 policy` |
| `GET /api/v1/agents/policies/{policy_id}` | — | `200 policy`; `404 No policy with id <id>` |
| `PUT /api/v1/agents/policies/{policy_id}` | same body as `POST` (a full replace) | `200 policy`; `404` when unknown |
| `DELETE /api/v1/agents/policies/{policy_id}` | — | `204`; `404` when unknown |

- A policy is `{id, role, tool, host_glob, method, except_methods, effect, reason, enabled}`.
  **`effect` is `ask`, `ask_person` or `deny`** (`allow` is `422`: a policy can never loosen a
  role's own mode). `ask_person` marks a question only a person may answer; today every `ask`
  already waits for a person. At least one filter is required (`role`, `tool`, `host_glob`,
  `method` or `except_methods`; none → `422`). `method` is an HTTP method token (`422`
  otherwise) and is stored uppercased. `except_methods` is a non-empty list of method tokens and
  means "every method except these"; it cannot be combined with `method` (`422`). `reason` is
  capped at 500 chars;
  `host_glob` at 253. Unknown body fields are `422`. **`tool` must be a real registry tool and
  `role` a role of the catalog** (`422` naming the value: a policy that names something that
  never matches would make the author believe the target is protected). `host_glob` is a
  host-only pattern — a value with a scheme, port, path, query or whitespace (`https://pay…`,
  `pay:8443`, `pay/x`) is `422`, because it would never match; it is stored lowercased with the
  trailing FQDN dot dropped (`pay.example.test.` → `pay.example.test`).
- `policies` is a **reserved role key**: `POST /api/v1/agents` answers `422` for it (a role with
  that name would be unreachable, its routes shadowed by `/api/v1/agents/policies`).
- **The fold, at call time:** the effective permission is the strictest of the role's tool mode,
  every enabled policy covering the call, and the `pre_tool` hooks (`deny` > `ask_person` > `ask`
  > `allow`).
  `host_glob`, `method` and `except_methods` are judged against the call's real target(s),
  compared with the host lowercased and its trailing dot stripped. For `replay_flow` that is the
  request that will really be sent: the stored flow merged with the call's changes. The method
  counts as **unknown** when the flow cannot be read, when the request carries a method override
  (`X-HTTP-Method-Override` and its variants, or a `_method` parameter) or when a GET/HEAD has a
  body; an unknown method matches both `method` and `except_methods`. A **`local` tool never matches a `host_glob`/`method`
  filter** (it sends no traffic: `{method: DELETE, deny}` does not touch `list_flows`/`ask_human`;
  a role/tool-only policy does reach it). A `request` call that cannot say where it goes
  (`server_judged` with no target, or an extractor that raised) matches any host/method filter —
  the safe reading hardens. **The policy judges the destination the agent asks for, not the
  redirects the server follows** (those are judged by the session scope). A policy is re-read on
  every call, so **a policy created while a call waits for approval is honoured when it resumes**:
  a human approval does not rescue a call that is `deny` now. A policy read that fails, and a
  `pre_tool` hook that raises or returns garbage, both count as `deny`.
- A policy never replaces the session scope gate: the scope is checked first, unchanged.

### Lesson memory (`memory.db`)

Eight routes under `/api/v1/pwnagent/lessons` manage the lessons the agent proposes and a person
approves (design D7). The store is **global** (`<config_dir>/memory.db`, not per-session) and
there is **no session gate** on the routes themselves. Reads accept any token; `POST /` (propose)
accepts the `agent` scope (that is how the agent remembers); activate, edit, archive and delete
need `full`. Error order: body `422` first (a malformed body beats the `403`) → scope `403` →
`404` → the service's `422` refusals.

The **session is always the active one** the server holds (`SessionManager.active_name`), never
a body or query field: a body `session` field is refused by the model (`422`) and a `session`
query parameter is ignored.

| Method and path | Body | Answer |
|---|---|---|
| `GET /api/v1/pwnagent/lessons` | — (filters: `status`, `kind`, `host`, `query`, `limit`, `offset`) | `200 {data: [lesson…]}` (`uses` on every row) |
| `GET /api/v1/pwnagent/lessons/recall` | — (`query`, `run_id`, `task_id`, `limit` ≤ 10) | `200 {data: [lesson…]}` (active only, use recorded) |
| `GET /api/v1/pwnagent/lessons/{id}` | — | `200 lesson` + `uses`; `404 Lesson not found` |
| `POST /api/v1/pwnagent/lessons` | `{kind, text, tags?, host?, author?, source_run?, source_task?}` | `201 lesson` (`status: proposed`) |
| `PATCH /api/v1/pwnagent/lessons/{id}` | `{text?, tags?, kind?, host?}` | `200 lesson` (re-validated before writing) |
| `POST /api/v1/pwnagent/lessons/{id}/activate` | — | `200 lesson` (`status: active`, `approved_by`) |
| `POST /api/v1/pwnagent/lessons/{id}/archive` | — | `200 lesson` (`status: archived`) |
| `DELETE /api/v1/pwnagent/lessons/{id}` | — | `204`; `404` when unknown |

- An `agent` token sees only what it could recall: with `GET /` the listing filters to `active`
  lessons visible in the active session (a `target_fact` only in its own session), and
  `GET /{id}` answers `404` for anything else (a `proposed` lesson or another engagement's fact
  stays hidden). A `full` token sees every status and every session.
- A lesson is `{id, kind, text, tags, session, host, source_run, source_task, status, author,
  created_at, updated_at, approved_by, approved_at, use_count, last_used_at, uses}`. `kind` is
  `technique`, `false_positive`, `target_fact` or `preference`; `status` is `proposed`, `active`
  or `archived`; `text` is at most 1000 characters.
- **Only `active` lessons are recalled** and only they enter the digest or any prompt.
  `POST /` always creates a `proposed` lesson — an `agent` token can propose but never
  activate. Activating an already `active` lesson is a no-op that stays `active`; a person may
  also reactivate an `archived` one (the three statuses are a flat set, no conflict error).
- **`target_fact` needs `host` and a session** (`422` otherwise) and is recalled only in its own
  session. The `host` must look like a host (hostname labels, IPv4, or `localhost`, optionally
  with a port); free text is refused. The other kinds cross sessions but are refused (`422`)
  when the text or tags name a host of the scope (matched with `host_mentions.target_mention`,
  which catches URLs, bare `host:port`, IP literals, percent-encoded forms and `*.x` apexes).
  Every lesson is refused when the text or tags carry a secret detected by `sanitize_text` or
  hidden/bidi characters `strip_hidden_chars` would rewrite. The same rule runs on propose, edit
  and activate.
- **`GET /recall`** returns at most 10 active lessons visible to the active session; a query is
  reduced to plain quoted words, so FTS5 operators (`OR`, `NEAR`, `text:`, `*`) are literal and
  never raise. Both FTS5 and the `LIKE` fallback **OR** the tokens. With a query the order is by
  relevance (`bm25`) then recency; with no query (the digest) a `target_fact` of the active
  session and a `preference` come first, then the rest, newest approved first within each group.
  `use_count` never decides the order. Each recall records a use against `run_id`/`task_id` and
  bumps `use_count`.
- The **digest** carries up to 5 active lessons under `lessons: {untrusted_data, items}`, marked
  as data and not instructions; when the digest exceeds its 6144-byte cap the lessons are trimmed
  before the recent human messages. A use is recorded only for the lessons that stay in the
  digest after trimming, once per lesson per run.

### Repeat cutoff (investigation lines) — design D11

A **line** is what an investigation repeats on:
`method + normalized route + failure class + host`, inside one run. The route
uses the project's one route normalizer (`endpoint_pattern`: numeric ids, UUIDs
and hex collapse to `{id}`, query dropped); the host comes from `normalize_host`;
the class is the shared vocabulary of `task_variety` (`classify_task`). A task
whose text names no method, no path-like token or no class has **no line**: it
is never blocked and never shown. A human-created task is never blocked (the
guard only lives in the orchestrator's `create_task` action).

- **method and route from task text** (`_extract_request`): a task row has no
  method/route column, so both are parsed from `title`/`request`. An absolute
  URL is parsed (path only; its host wins over the task's `host`). A bare path
  is accepted only at a token boundary (start, whitespace, quote, backtick,
  bracket, `,`, `:`, `;`, `=`) — `IDOR/BOLA` is not `/BOLA`, and a URL's
  `//host` is never a route. When a field names several different normalized
  routes the task is ambiguous and gets no line, unless an upper-case method
  keyword is directly followed by one route (`POST /api/x` wins); the `title`
  decides first, and a request pair is ignored when the title names a different
  route (the request often carries a template flow). A lower-case prose word
  (`get the basket`) is never a method.
- **exhausted**: after 3 finished (`done`) tasks of the line in a row without
  new evidence, the next `create_task` on it is refused by the server
  (`RejectAction` reason naming the line, the attempts and what to do instead).
  Only `done` counts; `discarded`, `proposed`, `in_progress`, `awaiting_human`
  and `blocked` do not (D11 says "finished"). An exhausted line that never used
  its validation still accepts **one** `exploit-validator` task (the first
  validation is free, see below).
- **new evidence is server data, dated**: a task produced new evidence when a
  confirmed finding of the session or a `confirmed` chain candidate of the run
  naming the line was created between the task's creation and its close
  (`created_at <= stamp <= closed_at`). A finding/candidate dated before the
  task does not reset the counter. Rows without a usable timestamp never count
  as new evidence. The task's own summary wording never counts.
- **candidate close is evidence by link (lot 2)**: a task closed with
  `result == "candidate"` and a `candidate_id` that exists in this run and is
  not `rejected`/`discarded` produced new evidence for its line — an explicit
  link, no timestamp needed (the task row itself carries the id). A plain claim
  (`result == "candidate"` with no `candidate_id`, or an id of another run or a
  rejected candidate) is not evidence.
- **review rows never count (lot 2, design D5)**: a task with
  `kind == "review"` is created and dispatched by the verification layer; it is
  never an attempt of a line, never consumes the validation/report quota and is
  never blocked (it is skipped before the line is grouped). A `confirmed`
  candidate (after an upheld review) closes the line the same way a confirmed
  finding does; the orchestrator's `update_candidate` to `confirmed` is the
  normal path and needs no extra rule.
- **a `propose_task` lead bypasses `create_task` (lot 2)**: a lead is a
  `proposed` task created by a specialist (`created_by = "agent:proposal"`),
  never through the `create_task` guard. The guard runs the **same** decision
  when the lead is dispatched (`dispatch_task`), with the task itself excluded
  from the counting rows: a task the guard accepted at creation (or with an
  accepted reopen) is never refused by its own existence. A person's task is
  never blocked. A refused lead dispatch leaves the lead `proposed` and tells
  the orchestrator to discard it with `close_task status=discarded` and a
  reason. A `create_task` with `dispatch: true` evaluates the check once (the
  dispatch half is part of the same action).
- **evidence belongs to this run**: findings are session-wide, so a finding or
  candidate dated before the run's first task (the earliest task `created_at`)
  came from an earlier run and never confirms this run's line nor resets a
  counter. A pre-run confirmed finding may still be listed in the digest's
  `findings` section, but it does not block this run's work.
- **confirmed depends on the finding, not the role**: a line is `confirmed`
  when a confirmed finding of the session (dated in this run) matches it or a
  chain candidate of the run is `confirmed` and names it. A candidate that is
  only `proposed`/`testing` (a lead, even with `evidence_flow_ids`) or
  `rejected`/`discarded` never confirms a line. A `confirmed` line accepts
  exactly one validation task (`exploit-validator`) and one report task
  (`pentest-report`), then anything further is refused. The validator that
  produces the finding may be the one that confirms the line.
- **validation and report counting** (unconfirmed line): the first validation
  task and the first report task are free (they do not count toward the 3);
  every later validation or report task on a line with no confirmed finding is
  an ordinary attempt, so repeated validators/reports exhaust the line.
- **reopen**: only the orchestrator may reopen an exhausted line, **once**.
  The `create_task` action carries `reopen_evidence_task_ids` (task ids of this
  run). The server checks the run and the time (a cited task must have
  finished after the exhaustion and its line must carry evidence), never the
  model's text. The accepted reopen is written as a `hunt_line_reopens` row (one
  per line per run, keyed by the uncut SHA-256 of the normalized line, so long
  routes that collide after the 120-char display cut keep distinct keys) in the
  same transaction as the task; the line then counts only tasks created after
  that stamp.
- **digest**: when any line is closed, the digest carries a bounded `lines`
  section (`{"closed": [{line, state, tasks, evidence?, validation?, report?,
  reopened?}], "omitted"?}`) rendered only when non-empty; the line text is
  sanitized (`strip_hidden_chars`) and cut to 120 chars, and at most 6 rows are
  kept. The 6144-byte cap holds with every additive section rendered together
  (`coverage`, `session_identities`, `lines`); the trimming loop shrinks them
  last: lessons, oldest messages down to the last 5, coverage gap examples,
  oldest terminal tasks, task summaries, candidates, session identity items
  (last dropped, counted in `omitted`), closed lines (last dropped, counted in
  `omitted`), findings rows, the remaining messages, lowest-priority open tasks,
  then half the trigger text. The `session_identities` fence note never goes.
- **regex safety (change 5)**: the line regexes stay linear on 2048-char worst
  cases; the URL scheme is bounded to 16 chars after a non-word boundary, and
  `_method_route_pairs` matches at a position instead of slicing the rest of
  the text per method token.

Reopens are read internally by the digest and the guard
(`PwnAgentService.list_line_reopens`); no REST route exposes them.

### Saved reports (contract v1)

Reports the agent saves (design D13). The store is **per-session** (`<session>/hunt.db`, table
`hunt_reports`) and, unlike the lessons, **does apply the session gate**: with no active session
the routes answer `409`, and a report that does not exist in the active session is `404`. Reads
accept either token (`agent` or `full`); the save route accepts either scope too (that is how
the `save_report` tool writes).

| Method and path | Body | Answer |
|---|---|---|
| `GET /api/v1/pwnagent/reports` | - (query: `run_id`, `limit` = 50 (1..200), `offset` = 0) | `200 {items: [Resumen], total}` newest first, latest version only |
| `GET /api/v1/pwnagent/reports/{id}` | - | `200` Resumen + `markdown` + `versions: [{id, version, created_at}]`; `404` unknown |
| `GET /api/v1/pwnagent/reports/{id}/download` | - | `200` `text/markdown; charset=utf-8`, `Content-Disposition: attachment; filename="pwnagent-report-<id>.md"`, `X-Content-Type-Options: nosniff` |
| `POST /api/v1/pwnagent/reports` | `{title, markdown, run_id, task_id, agent, finding_ids?, replaces_report_id?}` | `201 {id, version, series_id}`; body `422` on refusal, `404` unknown `replaces_report_id`, `409` version conflict |

The **`POST /api/v1/pwnagent/reports`** route is the write route of the `save_report` tool
(the same body the tool sends); it needs the active session (`409` without one), any token
(`401` without a valid one) and the token's scope. Authorship is **required and never taken on
trust**: `run_id`, `task_id` and `agent` are mandatory non-empty fields (`422` when missing or
empty) and must describe a task that really exists in the active session's `hunt_tasks`
(`422 unknown task_id: ...` otherwise; a task of another run or an `agent` that is not the
task's role is likewise `422`). The request body cannot carry `validation` or a redacted
field (`extra="forbid"`, `422`), and secrets are always redacted server-side before saving; the
65536-byte cap is a `422` with a clear message.

- A **Resumen** is `{id, version, title, run_id, task_id, agent, created_at, finding_ids,
  source, validation, validation_label, may_be_truncated}`. `source` is `tool` (saved through
  the tool/route) or `task_summary` (written automatically when a `pentest-report` task closes
  `done` without a `save_report`, or recovered from an old `done` summary when the table is
  first created; recovery is idempotent, stamps `created_at` from the task's close date and
  never modifies or deletes a task row). A `task_summary` report takes the task's own `title`
  (secrets redacted, cut to 512 UTF-8 bytes on a character boundary), or the fallback
  `Task report <first 8 chars of the task id>` when the task title is empty.
  `may_be_truncated` is true when the summary came within 32 bytes of the 8 KB cap, or when the
  body was cut to the `markdown` limit, so the text may be incomplete. `false` is not a guarantee:
  redacting a secret while the task closes can shorten a cut summary below that margin.
- `markdown` is at most **65536 UTF-8 bytes**; one byte over is refused with a `422` whose
  message states the byte count and the limit (never a silent cut). `title` is redacted and
  trimmed to the same size rules as the other text fields. A body over 8000 characters is
  stored whole: the cap is the only truncation boundary.
- **Versions**: passing `replaces_report_id` of a report of the same run creates a new
  version of that series (the previous row is kept and still readable by id); an id from
  another run is refused (`422`), an unknown id is `404`. The listing shows only the latest
  version of each series and its `total` counts series, not versions.
- **`finding_ids`** must all exist in the session's finding store; any unknown id refuses the
  whole report (`422 unknown finding_id(s): ...`).
- **Secrets are redacted before saving** on all three paths (tool, automatic, recovery): the
  same `redact_secrets` used for report exports covers `Authorization: Bearer ...`/`Basic`,
  `Cookie:` lines (known session-cookie names), `curl -H 'Authorization: ...'`/`-H "Cookie:
  ..."`, JSON `"Authorization"`/`"cookie"` members, any compact JWT standing alone (header,
  payload and optional signature, including a bare `token eyJ...`) and a bare `token=value`
  pair (`_token` and `csrf_token` are deliberately left intact).
- **`validation` is computed on read** from the real triage state of the cited findings, never
  stored: `rejected` if any cited finding has the `false_positive` verdict; else `confirmed`
  if every cited finding is confirmed (`true_positive` verdict, or `confidence` `confirmed`
  with no verdict); else `unvalidated` (also when no finding is cited, the verdict is
  `uncertain`, or a cited finding is gone). `validation_label` is the human string:
  `Confirmed`, `Rejected`, `Not validated`.
- The board's task rows (`GET /api/v1/pwnagent/board`, `GET /board/{task_id}`) carry `report_id`:
  the latest saved report of that task, or `null`.

### Notifications (outbound alerts)

Three routes under `/api/v1/pwnagent/notifications` manage the outbound alerts of design D10
(Telegram, Discord, Slack, generic `https` webhook). The configuration is **global**
(`<config_dir>/notifications.db`, not per-session; no `[notifications]` section in `config.toml`
and no environment variables) and **no session gate**: nothing is sent until the global switch,
the channel switch, the channel's `ready` and the event's own switch are all on.

| Method and path | Body | Answer |
|---|---|---|
| `GET /api/v1/pwnagent/notifications/settings` | — (any token) | `200` settings payload |
| `PATCH /api/v1/pwnagent/notifications/settings` | partial patch (token `full`; `agent` → `403`) | `200` settings payload; `422` on an invalid field |
| `POST /api/v1/pwnagent/notifications/test` | optional `{channel}` (token `full`) | `200 {results: [{channel, ok, error}]}`; `429` + `Retry-After` |

The settings payload is exactly:

```json
{
  "enabled": false,
  "include_details": false,
  "events": {
    "approval_pending": true, "question": true, "brake": true,
    "candidate_upheld": true, "turn_failed": true, "run_closed": true,
    "finding_created": true
  },
  "channels": {
    "telegram": { "enabled": false, "ready": false, "reason": "Bot token is not set", "bot_token": { "set": false }, "chat_id": null },
    "discord":  { "enabled": false, "ready": false, "reason": "Webhook URL is not set", "webhook_url": { "set": false } },
    "slack":    { "enabled": false, "ready": false, "reason": "Webhook URL is not set", "webhook_url": { "set": false } },
    "webhook":  { "enabled": false, "ready": false, "reason": "Webhook URL is not set", "url": { "set": false } }
  }
}
```

- **A secret is never returned**, not even in part: only `{"set": true|false}`. The secrets are
  `bot_token`, both `webhook_url` and `url`; `chat_id` is not a secret and travels as text
  (`null` when unset). `ready` says whether the channel is missing a datum, `reason` which one;
  it does not depend on `enabled`. Nothing is sent unless the global switch, the channel switch,
  `ready` and the event are all on; everything starts off except the events.
- **`PATCH` changes only what is sent** (absent field = it stays as it is). In a secret, `null`
  clears it, a text replaces it, `""` is `422`. The change applies to the next send, with no
  restart; a send already retrying re-reads the settings. Enabling a channel that is missing a
  datum is allowed: `enabled: true`, `ready: false` with its reason. The answer is the shape of
  the `GET`. The patch is atomic: one bad field rejects the whole body and nothing is stored.
- **`422` naming the field**, never repeating the sent value, has the shape of
  `role-models-api.md`: `{"detail": {"reason", "field", "message"}}` with `field` as the full path
  (`channels.telegram.bot_token`). `reason` is `invalid_format` (Telegram token, `chat_id` or URL
  malformed), `insecure_url` (no `https`), `wrong_host` (Discord or Slack that is not its own
  service) or `empty_secret` (`""`). A malformed body (wrong type, unknown field, unknown
  channel/event) keeps FastAPI's `detail` list `{type, loc, msg}` **without `input`**. The
  redaction applies only to these routes; every other route keeps FastAPI's normal `422`.
- **`POST /test` uses the stored settings** (save first, then test) and answers `200` in both
  cases: with no active channel and no `channel`, `{"results": []}`; with a channel missing a
  datum, `ok: false` and in `error` the same text as `reason`, without touching the network. With
  `channel` it works even when the channel is switched off; an unknown `channel` is `422` with
  `field: "channel"` and `reason: "unknown_channel"`. It needs **no active session** (the
  configuration is global) and answers `403` for an `agent` token, `429` with `Retry-After` when
  called again too fast. The body it sends says it is a test (`✅ Test notification`, hint
  `This is a test, not a real alert.`, footer `PwnAgent` with no id) so it cannot be mistaken for
  a real `run_closed`.
- **The seven events** (default on, each switched off with `events.<name>: false`):
  `approval_pending`, `question`, `brake`, `candidate_upheld`, `turn_failed`, `run_closed` and
  `finding_created` (a new finding saved by PwnAgent through `POST /api/v1/findings`). A stored
  settings row from before `finding_created` existed already has it on.
- **Message format.** Plain text (Discord, Slack, webhook `text`) is the event's heading and hint
  on the first line, the detail, a footer and the link, separated by blank lines:

  ```
  🐞 New finding

  High · shop.example.test · BOLA on order detail

  PwnAgent · #6
  http://127.0.0.1:17172/
  ```

  The raw event name and `[pwnagent]` no longer appear in the text; the webhook payload keeps
  its `event` field. Telegram carries the same content as HTML (`parse_mode: "HTML"`): heading in
  `<b>`, detail in `<blockquote>`, footer in `<i>`, link as plain text, every dynamic value
  HTML-escaped; no inline buttons (Telegram refuses localhost button URLs). One heading/hint per
  event (`🐞 New finding` for `finding_created`, `🏁 Run closed` for `run_closed`, ...). The link
  points to `/pwnagent` for the six original events and to `/` (the Dashboard, where the Web UI
  lists findings) for `finding_created`.
- **What leaves for the external channel**: always the heading and hint, a short id and a local
  link (`127.0.0.1`, opens only on this machine); with `include_details` the detail is a title
  of up to 120 characters instead of the hint, mentions and links stripped, and only for
  `candidate_upheld` (the candidate's), `approval_pending` and `question` (the task's) and
  `finding_created` (`<Severity> · <host> · <technique>`, host only) - `brake`, `turn_failed` and
  `run_closed` add nothing. Never evidence, requests, responses, headers, the question text or
  secrets. A title is
  written by a model and may name the host, a path or the vulnerability; hidden/bidi characters,
  mentions and URLs are stripped in a loop until the text stops changing. Discord payloads carry
  `"allowed_mentions": {"parse": []}` (no mention can ping anyone).
- **Delivery** goes through the session's `hunt_notifications` outbox (one row per event and
  channel, atomic claim, 3 retries honouring `Retry-After`, restart recovery). Every event is
  enqueued inside the transaction that confirms the fact (a savepoint with a flush, so a missing
  table or a duplicate key never breaks the caller's commit) and delivered later: on session
  activation (`recover_sending=True`, the only place a `sending` row is returned to `pending`)
  and then on every poll interval, one delivery at a time per channel: a channel waiting on a
  `Retry-After` never delays the others. A pending row older than 24 h is
  never sent: it becomes `failed` with `last_error: "expired"`. Only network failures, `429` and
  `5xx` are retried (a `4xx` is final); the wait uses `asyncio.sleep` by default. The title is
  stored sanitized in the row and sent only if `include_details` is on at delivery time. An
  outbox row never stores a secret. A failure on one channel never stops the other channels, the
  turn or the hunt close; the outbound log never shows a token or webhook URL.

#### External tools (`external` class: `web_search` and `mcp.*`)

External tools have **no REST route that creates or edits a server** — the whole surface is
`config.toml` (design D12/D13), read on boot and on config change:

```toml
[pwnagent]
max_external_calls_per_task = 10     # shared by web_search and MCP; checkpointed per task

[pwnagent.web_search]
provider = "searxng"                 # "searxng" | "brave" | "" (not offered)
base_url = "https://searx.example.test"
api_key_env = "BRAVE_API_KEY"        # the variable NAME; the key is never logged/echoed

[pwnagent.mcp_servers.files]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
env = ["HOME"]                       # the ONLY variables the child inherits beyond PATH/SystemRoot
trusted = false                      # allow needs true; otherwise the ceiling is ask
timeout_s = 20.0
```

- **Born deny.** Both kinds are announced on the role's tool grants but default to `deny`; an
  `allow` above the ceiling is refused `422` at `PUT /agents/{key}/tools` and capped to `ask`
  by the loop when called. `web_search` is not offered at all when no provider is configured.
- **Fingerprint.** `mcp.<server>.<tool>` is offered only after a person with `full` accepted its
  SHA-256 of `(name, description, schema)` in `external_tool_acceptances` (`agents.db`). Any
  change to the name, description or schema invalidates it until re-accepted. The fingerprint is
  re-checked before EACH call: a tool that changed after acceptance is never invoked.
- **Refusal.** `web_search` refuses ANY host the scope knows — an in-scope host, the bare apex of
  a `*.x` include (`*.example.test` → `example.test`), or an `out_of_scope` host — and any
  secret, whatever the mode (`allow`, `ask`, explicit approval do not rescue it). MCP arguments
  use the operator's scope gate (`ScopeConfig.target_blocked_reason`): a host INSIDE the scope
  passes, a host OUTSIDE it — including an excluded host, or anything while the scope is off or
  has no include rules — is refused, and a secret is refused always. A file name is not a host;
  an argument tree too deep/big to check is refused (nothing sent unexamined). A tool's
  description is third-party data (sanitized, capped) and is NOT filtered by host name.
- **Ceiling.** `web_search` and every MCP call share `max_external_calls_per_task` (default 10),
  stored in the task's `agent_state` so it survives a resume; `config.toml`'s
  `[pwnagent] max_external_calls_per_task` sets it for the worker's `LoopLimits`.
- **Live surface.** The loop resolves the external surface on every step (not a boot-time
  snapshot): an acceptance, a server that finished starting, or a config change applies without
  a restart. `GET /api/v1/pwnagent/external-tools` reads what is in memory (never starts or
  queries a server); `POST /api/v1/pwnagent/external-tools/accept` accepts one fingerprint
  (`200`/`404`/`409`). No route creates or edits a server.
- **Provider alias.** An MCP tool is posted to OpenAI/Anthropic under a deterministic
  `[a-zA-Z0-9_-]{1,64}` alias (the dotted internal name is kept in permissions/API/logs) and the
  loop translates the call back. A remote tool name that is empty, has a control character, is
  longer than 128 chars, or not `[A-Za-z0-9_-]{1,64}` is not registered.
- **Warning.** pwnproxy does not control an MCP server's traffic: a server is a third-party
  program the operator declares in `config.toml`, and its own behaviour (network calls, file
  access) is outside pwnproxy's scope gate.
- **Lazy SDK.** The optional `mcp` package (`pwnproxy[external-mcp]`) is imported on first use;
  without it the app still boots and the declared servers report `mcp package is not installed`.
  A server's child never inherits the process's env except the declared names. Servers start in
  the background in parallel (`reason: "starting"` until they answer); a dead server is marked
  unavailable and retried with a growing backoff, accepted tools re-checked before each call.
- **Local closed tools added with this class:** `transform_data` (base64/url/hex/hash/`jwt_decode`
  with `signature_verified: false`/`json_extract`, 64 KB input cap, no model regex) and
  `compare_flows` (two flows of the active session, credentials redacted, structural JSON diff).

#### `GET /api/v1/pwnagent/external-tools`

Any token. Reads in-memory state only (never starts or queries a server). Shape:

```json
{
  "web_search": {"configured": true, "provider": "searxng", "reason": null},
  "servers": [
    {
      "name": "files",
      "available": true,
      "reason": null,
      "trusted": false,
      "tools": [
        {"tool": "mcp.files.read", "description": "...", "fingerprint": "<sha256>",
         "status": "new", "max_mode": "ask"}
      ]
    }
  ],
  "max_calls_per_task": 10
}
```

`status` is `accepted | new | changed`; a server that is booting reads
`available: false, reason: "starting"`; `reason` never includes command/args/env values;
`description` is shown as plain text.

#### `POST /api/v1/pwnagent/external-tools/accept`

Full token. Body `{"tool": "mcp.files.read", "fingerprint": "<sha256>"}`. `200` with the `tools`
element (`status: "accepted"`), idempotent. `404` when the tool or its server is not available;
`409` when the fingerprint is no longer the current one.

> **pwnproxy does not control an MCP server's traffic.** A server is a third-party program the
> operator declares in `config.toml`; what it does (network calls, file access) is outside
> pwnproxy's scope gate.

## Session identity (additive, 31-dic-2026)

Who is behind a captured session, as a **label only**. It is derived from a
JWT-shaped value in the flow's *request* headers (`Authorization`, or a `Cookie`
value); the payload is decoded **without verifying the signature** and only
three claim families are read — the subject id (`sub`/`id`/`user_id`/`uid`),
an email (`email`/`email_address`) and a username (`username`/`user_name`/
`name`), also when nested in `data`/`user`. Nothing else comes back: never the
token, a cookie, a password hash or another claim (Juice Shop nests a hash in
`data`). Labels are sanitized and length-capped. An opaque session (a random
cookie, an opaque bearer token) produces `null`; nothing is guessed.

- **`GET /api/v1/flows` and `GET /api/v1/flows/{id}`** carry an additive
  `session_identity` field: `{"subject": str|null, "email": str|null,
  "username": str|null, "expired": bool|null}`. `expired` is `null` when the
  token has no `exp`. On a list page without bodies (`include_bodies=false`) the
  headers were not loaded, so the field is `null`.
- **`POST /api/v1/repeater/replay-flow`** answers `template_identity`,
  `used_identity`, `same_identity` and `target_changed`: labels of the template
  flow and of the flow whose session was actually sent, and `true`/`false` when
  both name a user (`null` when either is unknown). `target_changed` is `true`
  when the replay changed what it targets (the final URL with its query differs
  from the template's, or the body was replaced/patched). `same_identity` is
  only meaningful when `target_changed` is `false`: an unchanged template with
  `same_identity: true` sent the owner's own session to the owner's own
  resource, so the answer proves nothing about another user's access. With a
  changed target the owner of the new resource is unknown, so `same_identity`
  is `null` — a changed path with the owner's own session *is* a valid
  cross-user test. The same keys are stored in the replay's task result
  (`GET /api/v1/tasks/{id}`).
- **`session_flow_id` refusal**: when the template sends `Authorization` and the
  chosen `session_flow_id` carries none (a login request — its token is in the
  response body), the route answers `422` **before sending**, naming a later
  same-origin flow of that user when one exists. A `header_overrides` entry
  that sets `Authorization` allows it. The token is never extracted from the
  login body and sent. Existing same-origin, scope and Host rules run first and
  are unchanged.
- **Orchestrator digest**: a bounded `session_identities` block (at most 10
  identities per in-scope origin, `latest_flow_id` = newest flow that carries
  that session) built from a column-only query over the flow table — never a
  flow body — and fenced as untrusted data. Two listed identities on one origin
  mean cross-user tests are possible without asking a person for a session.

## Anonymous control (additive, 31-dic-2026)

A validator stored a "confirmed BOLA" high-severity finding on a **public**
list: the same request without any session answered the same body. The
control is now enforced by code.

- **`POST /api/v1/repeater/replay-flow`** gains `without_session: bool = false`.
  When true the server removes `Authorization`, `Proxy-Authorization` and
  `Cookie` from the template and sends the request that way. Mutually exclusive
  with `session_flow_id` and with a `header_overrides` entry for any of those
  three headers (`422` before sending; scope, Host and approval rules still run
  first). The answer carries `session_sent: false`, `used_identity: null`,
  `same_identity: null`; a normal replay reports `session_sent` from the headers
  really sent.
- The replay's **task result** gains `body_sha256`: SHA-256 of the full
  response body before any truncation, over a canonical form when it is valid
  JSON (sorted keys, no extra whitespace), so two answers with the same data but
  a different key order hash equal. `null` when the body could not be hashed.
  It also gains `request_sha256`: SHA-256 of the request actually sent (method +
  full final URL with its query + body, never a header), so the access and
  anonymous replays of one finding can be proven to be the same request
  (`url_sent` is stored without its query, so it cannot do that alone). The same
  `session_sent`/`target_changed`/`body_sha256`/`request_sha256` keys are in
  `GET /api/v1/tasks/{id}`.
- **`add_finding`** gains `access_task_id` and `anonymous_task_id` (API replay
  task ids). The gate applies only when `confidence` is `confirmed`, the method
  is `GET`/`HEAD`, and the finding is an access-control one (IDOR/BOLA/cross-user,
  decided by the shared `task_variety` vocabulary). Then: both ids are required;
  the server reads both tasks itself (never the model's data) and requires
  completed replays of the same method and URL (normalized like `url_sent`, so a
  finding on `/x?id=5` matches its replay) as each other and the finding, an
  equal `request_sha256` on both (same request, query included), the access one
  with `session_sent` true, the anonymous one with `session_sent` false, the
  access one 2xx and not an unchanged-template `same_identity: true`; and
  refuses when the anonymous answer is 2xx with the same `body_sha256` (the
  resource is public — the message says the right finding is missing
  authentication). Tentative or inferred findings, other classes and mutating
  methods are not blocked; a mutating request is never suggested to be replayed
  without a session.
- **Known limit**: only `Authorization`, `Proxy-Authorization` and `Cookie` count
  as a session. An API that identifies the user through another header (for
  example `X-API-Key`) reports `session_sent: false`, so its finding cannot pass
  this control as `confirmed` and is stored as tentative instead.
### Role versions: compare and restore

Two routes over a role's snapshot history (`GET /{key}/versions` lists it). Contract:
`openspec/changes/pwnagent-framework-gaps/contracts/role-versions-api.md` (v2).

`GET /api/v1/agents/{key}/versions/diff?from=3&to=current` (any token)

- `from` is a version number; `to` a number or `current` (the default = the role as stored now).
  `404` when the role or either version does not exist; `422` when a value is not a positive
  integer or `current` (or `from` is missing).

```json
{
  "key": "api-audit",
  "from": 3,
  "to": "current",
  "current_version": 7,
  "identical": false,
  "state": "9f2c...",
  "restorable": true,
  "fields": [
    {"field": "system_prompt", "restorable": true, "from": "...", "to": "...", "unified_diff": "--- v3\n+++ current\n..."},
    {"field": "llm", "restorable": true, "from": {"provider": null, "model": null, "effort": null, "thinking": null},
     "to": {"provider": "openai", "model": "m", "effort": "low", "thinking": null}}
  ],
  "skills": [
    {"name": "x", "change": "added", "restorable": true, "from": null,
     "to": {"content": "...", "enabled": true, "position": 0}, "unified_diff": "..."}
  ],
  "tools": [
    {"tool": "replay_flow", "from": "deny", "to": "ask", "available": true, "restorable": true}
  ]
}
```

- `identical` is true when nothing differs (`fields`, `skills` and `tools` empty). Only what
  changes appears; `fields` may carry `name`, `description`, `system_prompt`, `model`, `llm` and
  `enabled`; `unified_diff` only comes for `system_prompt` and skills; `change` is `added`,
  `removed` or `changed`, seen from `from` to `to`.
- `state` is an opaque text that identifies the **current** content of the role (fields, skills,
  permissions and `enabled`), whatever `to` is. Send it back verbatim when restoring.
- `restorable` on each entry: whether restoring `from` would change it. It is `false` on
  `enabled` and on tools with `available: false` (the tool is no longer in the registry). The
  root `restorable` is whether restoring `from` would change anything on the **current** role,
  computed against the stored role even when `to` is another version.
- A tool with no row reads as `deny`: not having a row and having `deny` is not a change. A
  version saved before `llm` existed reads with the four fields `null` and its text `model`.

`POST /api/v1/agents/{key}/versions/{version}/restore` (token `full`) body `{"expected_state": "9f2c..."}`

- `expected_state` is mandatory (the `state` the caller received when comparing). If anything of
  the role changed since — skills and tool grants included — the answer is `409`
  `{"detail": {"reason": "role_changed", "message": "..."}}` and nothing is written.
- `404` unknown role or version, `403` with an `agent` token, `422` when the restored content no
  longer passes the same validation as `PUT` (nothing is written then either).
- If the current content differs from its last recorded snapshot it is first saved as its own
  version, in the same transaction (`saved_current_as` is that number; `null` when it was
  already in the history). If restoring would change nothing the answer is `409`
  `{"detail": {"reason": "nothing_to_restore", "message": "..."}}` and no version is created.
- The content written is the chosen version's name, description, prompt, `model`, `llm`, skills
  and tool grants; the history is never rewritten, a new version is appended. **`enabled` is not
  restored**: restoring never turns an off role on. A grant for a tool the registry no longer
  knows is not restored and is reported in `skipped_tools`; tools the registry knows and the
  chosen version did not grant go back to `deny`.

`200` answer: the usual role detail plus `restored_from`, `saved_current_as`, `tools_changed`
(`[{"tool", "from", "to"}]`) and `skipped_tools` (`["old_tool"]`).

### Roles as files: `pwnproxy agents export|import`

The catalog can be exported to and imported from plain files; the database stays the source of
truth. One folder per role:

```
<dir>/<role-key>/role.md     # TOML front matter between +++ lines, then the prompt (exact bytes)
<dir>/<role-key>/tools.toml  # [tools] tool = "allow" | "ask" | "deny"
<dir>/<role-key>/skills/*.md # TOML front matter (name, enabled, position), then the skill content
```

- `pwnproxy agents export <dir> [--force]`: writes every role of the catalog. Refuses a non-empty
  folder that is not a previous export without `--force`; never deletes a foreign file; never
  writes API keys or `config.toml`.
- `pwnproxy agents import <dir> [--yes]`: validates every role with the same rules as the API
  (`422`-tier errors name the file), shows what would change and asks before writing (`--yes`
  skips the question; with no interactive terminal and no `--yes` it writes nothing and exits
  non-zero). All roles are written in one transaction. A role whose content equals its folder is
  left alone (no version bump), a new one is created, a changed one takes the folder's content
  and bumps one version, and a role in the database with no folder is untouched and reported.
  The preview calls out widened permissions (`deny`→`ask`/`allow`, `ask`→`allow`) and a role
  turning on.

## AI providers and model catalog

Two read routes under `/api/v1/ai` back the role model picker (any token; both
are reads, rejected with `401` without a token). They never return or log an
API key, the full base URL or a provider error body: `service` is only the
host (plus port when not the scheme default) of the configured `base_url`.

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/ai/providers
curl -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:17171/api/v1/ai/providers/openai/models?refresh=false"
```

### `GET /api/v1/ai/providers`

Reads `config.toml` only (no network). The three providers always come back, in
this fixed order: `openai` (the OpenAI-compatible service of
`[ai.openai] base_url` — Wafer, OpenRouter, DeepSeek…), `anthropic` and
`ollama`.

```json
{
  "providers": [
    { "id": "openai", "label": "OpenAI-compatible", "service": "openrouter.ai", "configured": true, "reason": null },
    { "id": "anthropic", "label": "Anthropic", "service": "api.anthropic.com", "configured": false, "reason": "No API key configured" },
    { "id": "ollama", "label": "Ollama", "service": "127.0.0.1:11434", "configured": false, "reason": "Not named in [ai]" }
  ]
}
```

- `openai` / `anthropic` count as configured when an API key is set
  (`[ai.<name>].api_key`, or the `PWNPROXY_AI_*_API_KEY`/`OPENAI_API_KEY`/
  `ANTHROPIC_API_KEY` environment variables `load_llm_config` already reads).
- `ollama` counts as configured **only when `[ai]` names it**: in `provider`, in
  `fallback_chain`, or through its own `[ai.ollama]` section. Its default
  `base_url` alone does not make it configured.
- A provider with `configured: false` comes with its `reason`.

### `GET /api/v1/ai/providers/{provider}/models`

The provider's own model list, sorted by `id`, complete (not paginated), cached
for **10 minutes** in the server. `refresh=true` bypasses the cache with a
minimum of 10 s between real fetches: after a success the last list is returned
unchanged (`stale: false`, `error: null`); after a failed first read the same
error comes back for 10 s. Concurrent requests share one fetch (per provider
AND configuration; storing a list drops the other configurations of that
provider).

```json
{
  "provider": "openai",
  "models": [
    {
      "id": "vendor/model-a",
      "name": "Model A",
      "effort":   { "support": "yes",     "values": ["none", "minimal", "low", "medium", "high", "xhigh"] },
      "thinking": { "support": "yes",     "values": ["off", "on"] }
    }
  ],
  "fetched_at": "2026-12-31T10:00:00+00:00",
  "stale": false,
  "error": null,
  "manual_capabilities": {
    "effort":   { "support": "unknown", "values": ["none", "minimal", "low", "medium", "high", "xhigh"] },
    "thinking": { "support": "unknown", "values": ["off", "on"] }
  }
}
```

- `support`: `yes` (the provider declares the model admits it), `no` (not
  admitted; `values` is empty and the selector disables it) or `unknown` (the
  provider does not publish it; the Web shows `values` with a "not verified for
  this model" note). Per-model capability comes from what each service
  publishes: OpenRouter `supported_parameters` (which must contain `reasoning` —
  `include_reasoning` alone proves nothing) and its per-model `reasoning` object
  (`supported_efforts`, `mandatory`); Anthropic `/v1/models` `capabilities`
  (`effort`, `thinking.types`); Wafer `wafer.capabilities.reasoning` and
  `wafer.capabilities.reasoning_effort.efforts`; anything else is `unknown` —
  never guessed from the model name.
- `values` is what the provider code can really send to that provider/service
  (the same table the request builder reads). It never translates a level the
  API does not accept verbatim: a generic OpenAI-compatible host has no
  thinking (`[]`), Anthropic only offers `off` for thinking (its payload
  carries `temperature: 0.2` and thinking accepts only `temperature: 1`), and
  Ollama has no effort level.
- `manual_capabilities` comes in **every** answer: what a model id typed by hand
  may use (treated as `unknown`). Its `values` depend on the provider/service:
  OpenRouter/OpenAI `none..xhigh`, DeepSeek `none, low, high`, Wafer
  `none, low, medium, high, xhigh`, Anthropic `none, low, medium, high, xhigh`,
  Ollama none; thinking `off, on` for OpenRouter/DeepSeek/Wafer/Ollama, `off`
  for Anthropic, empty for a generic OpenAI-compatible host.
- The probe endpoints are `{base_url}/models` (OpenAI-compatible, Bearer),
  `/v1/models` paginated (Anthropic, `x-api-key` + `anthropic-version`, the
  cursor sent as a query param) and `/api/tags` (Ollama). Redirects are never
  followed; the body is read in chunks and abandoned past 4 MiB; one 10 s
  deadline covers all pages.
- A provider failure is still **`200`**: `error.reason` is one of
  `not_configured`, `unauthorized` (401/403), `unreachable` (no answer,
  timeout, 429, 5xx), `unsupported` (404/405/501: the service publishes no
  list) or `invalid_response` (3xx, unreadable body, malformed JSON); with the
  last known list (`stale: true`) or `models: []` and `fetched_at: null`. A
  later Anthropic page failing is a full failure, never a partial list. An
  empty list (`models: []`) is valid, not an error. `404` is only for a
  `{provider}` that is not one of the three.

### Role defaults: `GET / PUT /api/v1/ai/agent-defaults`

Defaults that every role with its model/effort/thinking in "Default" inherits, stored in
`agents.db` (never in `config.toml` — the UI never writes the file holding API keys).

`GET` (any token):

```json
{
  "llm": { "provider": null, "model": null, "effort": null, "thinking": null },
  "effective": { "provider": "openai", "model": "vendor/model-a", "effort": "low", "thinking": null },
  "sources": { "model": "ai_config", "effort": "ai_config", "thinking": "none" },
  "usable": true, "reason": null
}
```

- `llm` is what was saved from the UI (`null` = use `[ai]` from `config.toml`).
- `effective` is what a role with everything on "Default" would inherit; a `null` there means
  "decide by the provider" (the UI shows "Default (provider default)"). It is computed with the
  same resolver and the same model catalog as the role `model_route`, so it equals the
  `model_route` of a role whose `llm` is all `null` (capability filtering included: an
  `effort`/`thinking` the provider cannot express is `null` and `sources` says `"none"`).
- `usable: false` carries the display-ready `reason` (e.g. `"No API key configured"`).

`PUT` (token `full`): the body is the `llm` object itself, with all four fields. Responds like the
`GET`. Same `422`s as the role write (minus `conflicting_fields`), validated before the scope
check so the contract error beats `403`.

### `[ai.openai] model_ids`

`model_ids = "prefixed" | "bare"` declares which shape the OpenAI-compatible
service expects for model ids: `prefixed` (`vendor/model`, OpenRouter-style) or
`bare` (`model`). When missing it defaults to `prefixed` if the host of
`[ai.openai] base_url` is `openrouter.ai` or a subdomain of it (host match,
never a substring of the whole URL), and `bare` otherwise. An invalid value is
a config error at load time (`LLMConfigError`).

### `effort` and `thinking` per provider

`LLMRequest` accepts `provider` (pin the call to one provider, no fallback),
`thinking` (`on`/`off`), `effort` (`none..xhigh`) and `effort_resolved` (bool, default `False`).
A role-driven call sets `effort_resolved=True` once the route resolved its effort/thinking: with
`effort` `null` the provider must NOT fall back to its configured `reasoning_effort` / `#effort`
suffix (an ignored value was dropped on purpose). The `pinned_model_fallback` chain branch and
every fallback attempt of `UnifiedLLMClient` reset it to `False` and clear `effort`/`thinking`;
an unpinned request keeps its `model` across the chain (only a pinned request clears `model` on
a fallback attempt). A pinned call never
falls back silently; `[pwnagent] pinned_model_fallback = true` (design D2) lets
a failing pinned provider continue down the `[ai]` chain, each later provider on
its **own** configured model, with the ledger recording `fallback_from`. Only an
explicit `effort`/`thinking` on the request uses the per-service mapping below; without
them the legacy `#effort` suffix / `reasoning_effort` setting behaves exactly as
before (OpenAI-compatible sends it, Anthropic and Ollama ignore it). `thinking`
wins over a contradictory `effort`: `off` with `effort != none`, or `on` with
`effort: none`, sends no effort. A value the provider cannot express is not sent
and a warning is logged (never translated, without prompt content). The service
behind `[ai.openai] base_url` is matched by host (exact or subdomain):

| Service (host) | `effort` | `thinking` |
|---|---|---|
| OpenRouter (`openrouter.ai`) | `reasoning: {"effort": X}`; `none` → `{"enabled": false}` | `reasoning: {"enabled": true|false}` (merged with effort) |
| DeepSeek (`deepseek.com`) | `reasoning_effort: low|high` (native only); `none` → `thinking: {"type": "disabled"}` | `thinking: {"type": "enabled"|"disabled"}` |
| Wafer (`wafer.ai`) | `reasoning_effort: X` (none..xhigh, `none` off) | `thinking: {"type": "enabled"|"disabled"}` |
| OpenAI / generic compatible | `reasoning_effort: X` | not sent (no documented switch; warns) |
| Anthropic | `output_config: {"effort": low|medium|high|xhigh}`; `none` → `thinking: {"type": "disabled"}` | `off` only → `thinking: {"type": "disabled"}`; `on` not sent (temp 0.2; warns) |
| Ollama | `none` → `think: false`; other levels not sent (warns) | `think: true|false` |

## Health

```bash
curl http://127.0.0.1:17171/api/v1/health
```

The only route that needs no token. The dev scripts and the Docker entrypoint probe it.

`checks.proxy` is read from the registered proxy engine's own published state
(`running` / `starting`), never by opening a test connection to the proxy
port. Because the route is public it only ever says one of three things, with
the configured `port` alongside: `{"status": "ok", "message": "Proxy is
accepting connections"}`, `{"status": "down", "message": "Proxy is starting"}`
or `{"status": "down", "message": "Proxy is not running"}` (the last one also
when no engine is registered). The failure reason is never exposed here; it
lives only in `last_error` on `GET /api/v1/proxy/status`. Any `down` proxy
check makes the overall `status` `degraded`.

## Not covered by the token

- The proxy on `17170`: speaking HTTP to it is the point, so it has no credential.
- The SSRF callback on `17173`: the scanned targets call it, so it cannot ask for a token.
- `pwnproxy scan url`: it uses `httpx` against the target and never talks to the API.
