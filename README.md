<p align="center">
  <img src="https://img.shields.io/badge/python-3.12+-blue.svg" alt="Python 3.12+">
  <img src="https://img.shields.io/badge/license-AGPLv3-blue.svg" alt="AGPL v3">
  <img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests passing">
  <img src="https://img.shields.io/badge/MCP-native-purple.svg" alt="MCP Native">
  <a href="https://github.com/ericmtzmtz/pwnproxy/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/ericmtzmtz/pwnproxy/ci.yml?label=CI" alt="CI">
  </a>
</p>

<p align="center">
  <sub>CI: <code>suite</code> · <code>types</code> · <code>goldens</code> · <code>perf-check</code> · <code>architecture</code> (always) · <code>web</code> — baseline <code>281.9ms</code> / 19 pages (<code>tests/perf/baseline.json</code>) — <a href="https://github.com/ericmtzmtz/pwnproxy/actions/workflows/ci.yml"><code>.github/workflows/ci.yml</code></a></sub>
</p>

<h1 align="center">pwnproxy</h1>

<p align="center">
  <strong>One security testing engine. Every interface.</strong>
</p>

<p align="center">
  An open, local-first security testing platform for pentesters,
  AI agents, CI/CD pipelines, and teams.
</p>

---

## Security testing is no longer a desktop-only workflow

Traditional security tools were designed around a single tester using a desktop interface.

pwnproxy is built around a shared security testing engine that can be controlled through a Web UI, terminal, TUI, REST API, WebSocket streams, CI/CD pipelines, or AI agents through MCP.

```text
                    ┌─────────────────────┐
                    │    pwnproxy core    │
                    │                     │
                    │ Proxy · Scanners    │
                    │ Repeater · Intruder │
                    │ Sessions · Plugins  │
                    └──────────┬──────────┘
                               │
       ┌───────────┬───────────┼───────────┬───────────┐
       ▼           ▼           ▼           ▼           ▼
      CLI         TUI        REST API   WebSocket      MCP
       │           │           │           │           │
  Pentesters   Pentesters   Automation   Teams      AI Agents
```

The same core is used whether you are manually intercepting traffic, running an automated scan, integrating security checks into CI/CD, or giving an AI agent access to your testing workflow.

## Why pwnproxy?

### Local-first

The proxy, scanners, storage, and automation run on your infrastructure.

No cloud dependency is required for the core testing workflow.

### One engine, multiple interfaces

The CLI, TUI, REST API, WebSocket streams, and MCP server are interfaces to the same underlying system.

You do not need separate tools for manual testing and automation.

### Built for automation

Run scans directly from the command line, consume JSON or SARIF output, and integrate findings into CI/CD pipelines.

### AI-native

pwnproxy exposes its capabilities through a native MCP server so compatible AI agents can interact with the same testing engine used by human operators.

### Extensible

Scanners and hooks use a plugin architecture designed for built-in and third-party extensions.

## Quickstart

### 1. Clone and install

```bash
git clone https://github.com/ericmtzmtz/pwnproxy.git
cd pwnproxy

poetry install
```

Python 3.12 or later is required.

### 2. Start the proxy and API

```bash
poetry run pwnproxy start --proxy-port 17170 --api-port 17171
```

This starts:

- Proxy → `127.0.0.1:17170`
- API → `127.0.0.1:17171`
- Docs → `http://127.0.0.1:17171/docs`
- API token → `~/.pwnproxy/api-token`
- Web UI → `http://127.0.0.1:17172/#token=<token>`

The API requires `Authorization: Bearer <token>` on every route except `GET /api/v1/health`. The
first start creates `api-token` (scope `full`) and `mcp-token` (scope `agent`) in `~/.pwnproxy`, and
the panel prints the Web UI URL with the token in the fragment: open it and the UI stores the token
by itself. If the UI ever asks for the token (`401`, or a rotated token), run:

```bash
pwnproxy api token
```

That prints the token, its file and the Web UI URL again. `pwnproxy scan url`, the proxy on `17170`
and the SSRF callback on `17173` need no token.

### 3. Send traffic through the proxy

```bash
curl -x http://127.0.0.1:17170 http://httpbin.org/get
```

### 4. Inspect captured traffic

```bash
poetry run pwnproxy history
```

### Or scan a target directly

```bash
poetry run pwnproxy scan url https://example.com \
  --scanners sqli,xss \
  --output sarif \
  --output-file report.sarif
```

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Scan completed, no findings |
| 1 | Scan completed, findings found |
| 2 | Error |

pwnproxy is installed from source using Poetry. The project version is `0.2.0`
(`pyproject.toml`); `CHANGELOG.md` tracks the changes since the hardening cycle.
PyPI packaging is planned for a future release.

Configuration lives in `~/.pwnproxy/config.toml` — see `config.example.toml` for `[triage]` / `[llm]` / `[pwnagent]` / `max_llm_per_scan` and scope settings. Core testing (proxy, scanners, storage) works without an LLM API key; triage runs on heuristics by default.

## Features

### Intercepting Proxy

Pause, inspect, modify, and resume HTTP/HTTPS traffic.

- mitmproxy-based interception
- Textual TUI
- request and response inspection
- session-aware traffic storage
- REST API access
- real-time event streaming

### Automated Scanners

Built-in scanners currently include:

| Scanner | Detection |
|---|---|
| SQLi | Error-based (signatures + muted 5xx with negative controls / anti-WAF guards), boolean-blind (multi-round + baseline), time-based, OOB |
| XSS | Reflected/stored with context-aware exploitability (reflection ≠ XSS); static DOM sink signals (`dom-xss`, inferred) |
| LFI | Content signatures, traversal, and PHP wrappers |
| XXE | Error-based, XInclude, JSON mutation, and OOB workflows |
| SSRF | OOB/callback confirmation only (fail-closed; no speculative error-based SSRF) |
| Command injection | Output signatures of injected OS commands (Unix and Windows payloads); the output must be added over the baseline response and the body must be textual |
| CORS (off by default) | Origin reflection, `Origin: null`, trusted-suffix and untrusted-domain techniques, each accepted only after a repeat; a private-data control drops answers that are public |
| Authorization matrix (off by default) | Cross-identity replay (BOLA/BFLA) of captured flows with the stored identities, refreshed on `401`/`403`, confirmed with the origin's seeded marker and scored by impact |

Findings use three confidence levels — **tentative**, **inferred**, and **confirmed** — so weak signals are not treated as exploits. LLM triage is opt-in; by default the pipeline stays on heuristics and **never sends `tentative` findings to the LLM judge**.

Scanners consume captured flows and can also be executed directly in headless mode.

OOB confirmation is fail-closed: a stage whose callback server is not running leaves a short note in
the scan coverage instead of failing silently. The address carried in OOB payloads is the
process-wide public address, configured once at startup with `pwnproxy start --oob-public-host <host>
--oob-public-port <port> --oob-public-scheme <http|https>` — not a per-scanner setting.

Every scan reports per-scanner coverage — `ran`, `skipped` (with `skip_reason`) or `failed` (with a
sanitized `error`), plus `points_total`, `points_truncated`, `requests_sent` and `capped` — printed
by `pwnproxy scan url`, returned in `coverage` by the API and carried in the SARIF export. A `ran`
entry with a non-empty `error` means the scan is incomplete: the scanner ran but could not make one
of its checks, so a missing finding proves nothing.

Detection depth is `fast`, `standard`, `deep` or `hunt`; `hunt` is manual-only (accepted by
`pwnproxy scan url` and `POST /api/v1/scan`, not by the proxy's automatic scan) and runs every
stage with no time ceiling. See [`docs/cli.md`](docs/cli.md) and [`docs/api.md`](docs/api.md).

#### Pollution scanners (off by default)

`hpp` and `header-pollution` ship disabled. Turn them on in Settings; their settings live in
`<config dir>/plugin-settings/<name>.json`:

| Setting | `hpp` | `header-pollution` | Meaning |
|---|---|---|---|
| `depth` | yes | yes | `fast` (no confirmation), `standard` (confirms each difference), `deep` (runs as `standard`) |
| `max_requests_per_flow` | yes | yes | requests per flow, 1 to 20 (default 10) |
| `pollute_headers` | no | yes | headers to duplicate |

#### JWT scanner (off by default)

`jwt` ships disabled. Turn it on in Settings; its settings live in
`<config dir>/plugin-settings/jwt.json`:

| Setting | Meaning |
|---|---|
| `depth` | `fast` (skips the algorithm-confusion search), `standard` (every technique), `deep` (runs as `standard`) |
| `max_requests_per_flow` | replays per flow, controls and JWKS discovery GETs included, 1 to 40 (default 16) |
| `weak_secret_check` | check the captured HMAC signature against the embedded weak-secret list before any replay (no request is spent) |
| `discover_public_key` | search the flow's own origin for an RSA public key (JWKS) to try the algorithm-confusion technique with |

It reports a forged-token acceptance as one of `jwt-unsigned`, `jwt-signature-not-verified`,
`jwt-weak-hmac-secret` (the server's signature reproduced byte for byte from the embedded
list, named by entry position only) or `jwt-algorithm-confusion`. It never replays an
unsafe method (POST/PUT/PATCH/DELETE), and an endpoint that answers even without the
token is reported as a coverage skip, not a finding — that is a different defect class.

#### CORS scanner (off by default)

`cors` ships disabled. Turn it on in Settings; its settings live in
`<config dir>/plugin-settings/cors.json`:

| Setting | Meaning |
|---|---|
| `depth` | `standard` (every technique plus its repeat), `fast` (no repeat), `deep` (runs as `standard`) |
| `max_requests_per_flow` | replays per flow, controls included, 1 to 20 (default 14) |
| `check_null_origin` | test `Origin: null` |
| `check_trusted_suffix` | test a random subdomain of the target (`<canary>.<host>`) |
| `check_untrusted_domain` | test third-party domain shapes |

It reports `cors-origin-reflected`, `cors-null-origin`, `cors-trusted-suffix` or
`cors-untrusted-domain`, always `inferred` (never `confirmed`). Wildcard `Access-Control-Allow-Origin: *`
never counts, a technique is published only after a second identical answer, and before a `high` is
published the same probe is repeated **without** the credential headers: an answer that is public
drops the finding. A captured flow without a session caps the severity at `medium`.

#### Authorization matrix scanner (off by default)

`authorization-matrix` ships disabled. It replays the captured flows of one identity with the
credentials of the other **stored** identities and reports a cross-identity leak (BOLA/BFLA,
`confirmed` when the origin identity's seeded marker shows up in the attacker's response) with an
impact score that caps the severity by the deployment environment. It needs the anonymous identity
plus at least one authenticated one, and stays idle otherwise. Only `GET`, `HEAD` and `OPTIONS`
flows are replayed, only to hosts an authenticated identity declares, only when the captured
baseline was `2xx`, at most once per attacker per flow; anything else is counted and reported as
`skipped` in the coverage and never leaves the machine.

Its configuration lives in `~/.pwnproxy/identities.db` (one global store, not per session) and is
read and written through the generic plugin configuration routes:

```bash
pwnproxy plugin config show authorization-matrix
pwnproxy plugin config set authorization-matrix environment=staging
pwnproxy plugin config collection list authorization-matrix identities
```

| Setting / item field | Meaning |
|---|---|
| `environment` (setting) | `prod`, `staging`, `dev` or `unknown` (default): the environment factor of the score; `dev` caps at `medium` and `unknown` at `high` |
| `anonymous_identity` (setting, read-only) | always `anonymous`; it is not an item of the collection |
| `label` | name of the identity, immutable after creation, and the only way findings and messages refer to it |
| `hosts` | hosts whose traffic may carry this identity's credentials (required) |
| `cookie`, `authorization` | the credentials, write-only (`set`/`unset` on read), `full` token needed to write |
| `markers` | values only this identity owns; a confirmed leak needs one of them |
| `refresh_method`, `refresh_url`, `refresh_body`, `refresh_extract` | the per-identity recipe used on `401`/`403`: the new credential is read from a dotted path of the refresh answer; `refresh_url` must be one of the identity's `hosts` |
| `state` (read-only) | `active` or `expired` |

At most four authenticated identities exist (a fifth answers `409`). The two actions are
`validate_identities` (does the matrix have enough to run? labels and counts only) and
`identities_import` (load a TOML file all-or-nothing; credentials come as `${VAR}` references read
from the environment of the process). No credential value ever leaves the store: responses, findings,
evidence, logs and the audit line carry labels, counts and key names only.

### Repeater

Replay and modify raw HTTP requests independently from the proxy.

Findings preserve request data so detected issues can be manually validated.

The opt-in `wire_mode="raw_http1"` sends the exact request bytes over its own socket (no header
rewriting; byte-offset pause, early-response abort, optional follow-up) from the Web UI **Advanced
raw** panel. It needs the `full` token (`agent` tokens may only pass `dry_run=true`) and an
out-of-scope target answers `409` before any socket opens ([`docs/api.md`](docs/api.md#repeater)).
With any token other than `full` the gate is the strict target policy: `409` when the scope is off
or has no include rule, `422` when the URL or a `Host` header is out of scope (a `Host` that
diverges from the URL is judged as `<scheme>://<Host><path>`, the only exemption being a live OOB
DNS canary).

### JS Application Cartographer

Map the hidden application surface of the active session into a persisted map with five sections:
**endpoints** (`shadow` — mentioned in the JS and no response has confirmed it; `blocked` — denied
every useful response;
`observed` — seen answering in the captured traffic; eight view categories, five of them hidden
and counted), **ghost fields**
(`unsent_entity_field` / `blind_write_field` between a paired write and read route), **chunks**,
**websockets** and **boundaries** (postMessage, extension messaging, workers, IPC bridges and
custom event bridges, with `checks_origin`, `forwards_to_ipc`, `war_exposed`,
`nullable_strict_equality_risk`).

A run reads only captured traffic by default; `fetch_static_assets` needs the session scope on with
an include rule, `extension_dir` needs the `full` token, and `use_llm` annotation is opt-in. A run
started with the `agent` token carries a server-set `enforce_scope` mark: every static download is
judged against the live scope (the page, a bundle and a CDN alike — no reference exception), and
the answer counts what was refused (`static_assets_skipped`). Runs
are merged on read; the server computes `can_target` from the final host (never true for a
placeholder) and lists `candidate_hosts`.

The map can also be read one level at a time — category, then host, then path segments — through
`GET /api/v1/cartographer/tree` (MCP `get_app_tree`), which lets a person or an agent open only the
branch it needs. Each node carries its own counts (`endpoint_count`, `kind_counts`, `risk_counts`)
and how many of its rows only answered `404` (`not_found_only_count`), and host and path nodes list
what they connect to from persisted evidence: which JS asset exposes them, which entity they write
or read, and which identifier key names they share with routes outside the node.

Branches that add no value (a third-party SDK, static content, telemetry, routes already tested)
can be discarded. A discard is **host + path prefix** and covers its rows in every category (a host
node is the whole host). An `agent` only proposes one, which hides nothing until a person confirms
it with the `full` token; the map counts what is hidden (`discarded_count`, `discarded_new_count`,
`discarded_ghost_fields_count`), shows it with `include_discarded`, and an active discard keeps the
LLM pass from spending its slice budget on the branch.

Exposed through the CLI (`pwnproxy cartographer run|map|discards`), REST
(`/api/v1/cartographer/run`, `/api/v1/cartographer/map`, `/api/v1/cartographer/tree`,
`/api/v1/cartographer/discards`), MCP (`run_cartographer`, `get_app_map`, `get_app_tree`,
`propose_discard`, `list_discards`, `withdraw_discard`) and the Web UI page.

### Intruder

Request fuzzing using Burp-style §marker§ positions.

Supported modes include:

- Sniper
- Cluster Bomb

### Directory Discovery

Wordlist-based path and file discovery with:

- built-in wordlists
- custom extensions
- soft-404 detection
- scope enforcement
- live result streaming

### Session Management

Automatically extract and store:

- JWTs
- Cookies
- CSRF tokens

Sessions are isolated and persisted locally.

### Plugin System

Extend pwnproxy with custom scanners and hooks.

Plugins can be:

- built into the core
- installed locally
- distributed as Python packages

A Python package becomes a plugin by declaring an entry point in the
`pwnproxy.plugins` group; after `pip install`, activate it with the toggle in Settings
(`POST /api/v1/plugins/{name}/toggle`) — installed plugins start **disabled**. The same
plugin interface is used for built-in and third-party scanners; `GET /api/v1/plugins`
is the single list of what exists, where it came from and whether it is enabled.

A plugin runs **inside the proxy process**, with your permissions and no sandbox:
activating one is a trust decision, not a toggle you flip for an untrusted package.

A plugin that declares a configuration schema publishes its settings, collections and actions on the
API (`/api/v1/plugins/{name}/schema`, `…/settings`, `…/collections/{collection}`, `…/actions/{action}`);
the Web UI, the MCP and the CLI (`pwnproxy plugin config`, `pwnproxy plugin action`) consume them
without their own code. A field declared `secret` is write-only — reads say `set`/`unset`, never the
value — and writing it needs the `full` token, so the MCP (`agent` scope) can configure a plugin but
never read or write its credentials. A configuration an operator thinks about by name may also get a
short façade over those same routes — `pwnproxy identity` for the test identities of the
`authorization-matrix` scanner (`add|list|remove|add-host|import`; see
[`docs/cli.md`](docs/cli.md#pwnproxy-identity)).

A watchdog tracks plugin failures and can automatically disable repeatedly failing plugins.

## One engine, multiple interfaces

### CLI

Run pwnproxy directly from the terminal.

```bash
pwnproxy start
pwnproxy history
pwnproxy findings
pwnproxy scan url https://example.com
pwnproxy plugin list
pwnproxy identity list
pwnproxy session list
```

### TUI

Use an interactive terminal interface for:

- captured traffic
- request interception
- findings
- repeater workflows
- session inspection

### Web UI

An Astro + Preact app in `apps/web/`. `dev.ps1`/`dev.sh` start it on `http://127.0.0.1:17172` with
the token in the URL fragment (`#token=<token>`). Pages: Dashboard, Proxy, Interceptor, Scanners,
Repeater, Intruder, Crawler, Directory Bruteforce, Cartographer, Reports, Scope and Settings. The
scan form has depth and per-scanner coverage, the Repeater the collapsed **Advanced raw** panel,
the Cartographer page a route map you open branch by branch and prune (plus one table per section,
rows sent to Repeater or a scan) and Settings the plugin configuration editor.

### REST API

Control the platform programmatically.

```bash
# The token: every route except GET /api/v1/health needs it
TOKEN=$(pwnproxy api token | sed -n 's/^Token:[[:space:]]*//p')

curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17171/api/v1/flows
```

Without the header the API answers `401` with a fixed body and `WWW-Authenticate: Bearer
realm="pwnproxy"`; with no token configured at all it answers `503`. On PowerShell use `curl.exe`
(the `curl` alias is `Invoke-WebRequest`) with the same header.

The API exposes functionality for:

- proxy lifecycle
- traffic
- findings
- sessions
- scanners
- repeater
- intruder
- plugins
- crawling
- directory discovery

Interactive API documentation is available at:

`http://127.0.0.1:17171/docs`

`/docs` is public (it embeds the schema and holds no data) and takes the token from the fragment, so
`http://127.0.0.1:17171/docs#token=<token>` makes "Try it out" work. `/openapi.json` needs the
token and `/redoc` is disabled. See [`docs/api.md`](docs/api.md) for the full authentication
contract.

### WebSocket

Consume real-time events for traffic, findings, crawler activity, and other workflows.

Example streams:

- `/ws/traffic`
- `/ws/findings`
- `/ws/events`

This allows external interfaces and automation systems to react to testing activity in real time.

## Built for AI agents

pwnproxy includes a native MCP server that exposes the testing platform to MCP-compatible agents.

```text
Claude / Copilot / Custom Agent
                │
                ▼
        ┌──────────────┐
        │  MCP Server  │
        └──────┬───────┘
               │
               ▼
        ┌──────────────┐
        │ pwnproxy API │
        └──────┬───────┘
               │
     ┌─────────┼─────────┐
     ▼         ▼         ▼
   Traffic   Findings   Scanners
     │         │         │
     └─────────┼─────────┘
               ▼
        Security workflow
```

Start pwnproxy:

```bash
pwnproxy start
```

The MCP server is a separate package in `apps/mcp/` (own dependency, `mcp`), not installed by
`poetry install`: run `poetry run python -m pip install -e apps/mcp` once. Then configure your
MCP-compatible agent (replace `/path/to/pwnproxy` with the absolute path of your clone; on Windows
escape backslashes, e.g. `C:\\tools\\pwnproxy`):

```json
{
  "mcpServers": {
    "pwnproxy": {
      "command": "poetry",
      "args": ["-C", "/path/to/pwnproxy", "run", "pwnproxy-mcp"]
    }
  }
}
```

`PUBLIC_API_BASE` (API URL, default `http://127.0.0.1:17171/api/v1`) and `PWNPROXY_SESSION`
(pins a session; when set, the server checks it exists at startup) can be set in the `env` block.

The MCP server is a thin integration layer over the pwnproxy platform, covering the proxy
lifecycle, flows (`search_flows`, `replay_flow`, `raw_send`), findings, sessions, repeater,
intruder, tasks, plugins, scans, the cartographer (`run_cartographer`, `get_app_map`,
`get_app_tree`, `propose_discard`, `list_discards`, `withdraw_discard`), the PwnAgent run
(`pwnagent_state`, `pwnagent_chat`, `pwnagent_board`, `pwnagent_coverage`, and the one write
`pwnagent_post_message` — saved as `external`, untrusted, it cannot answer a question or lift a
brake: posting to a braked run stores the message with `turn: null`, the run staying braked; no
tool kicks, answers, decides, stops or edits the board) and `health_check`. It authenticates with `~/.pwnproxy/mcp-token` (scope `agent`), created by the
first `pwnproxy start`; `PWNPROXY_MCP_TOKEN` in the `env` block replaces it (`PWNPROXY_API_TOKEN`,
scope `full`, is ignored). With the `agent` scope the server refuses (`403`) to write a plugin's
secret fields, run an action declared `requires_scope="full"`, send a raw request for real
(`raw_send` accepts only `dry_run=true`) or point a cartographer run at a local `extension_dir`.
The `agent` token is also held to the live session scope: a scan, repeater send, replay or
intruder launch is refused (`409` when the scope is off or has no include rule, `422` when the
target or a `Host` header is out of scope) before anything is sent, each redirect hop of an agent
scan and each static download of an agent cartographer run is judged the same way, and the two
stateful actions of authorization-matrix (`probe_shadow_routes`, `probe_ghost_fields`) judge every
request they send against the live scope with any token (a plain matrix scan only judges the
session-refresh URL, and only with the `agent` token). A `full` token keeps the old behaviour
except on the routes that judge every token (see [`docs/api.md`](docs/api.md)).
The `agent` scope keeps the credentials of your test accounts out of the agent's tools, but it
does not contain an agent that has a shell on the same machine — see [`docs/mcp.md`](docs/mcp.md).

See:

`docs/mcp.md`

for agent-specific configuration and tool documentation.

### Pairing with external knowledge

pwnproxy deliberately does not ship a memory of past research: pair it with your own
notes or knowledge base, kept outside the tool, where you archive publicly disclosed
vulnerability reports and writeups. Search it by symptom or technique before a new
session so you do not repeat research that is already done. Maintaining that base is
the operator's (or the agent tooling's) job, not a pwnproxy feature. For pwnagent runs, an
external layer pastes the relevant context into the per-role `system_prompt` (editable in the
UI) or into the free-form `model_policy` object (at most 4 KB) sent when creating a run
(`POST /runs`); those two text slots are the intended hook, and pwnproxy itself stays unaware
of any private knowledge base.

pwnagent additionally neutralizes two deceptive-text families in tool output before it reaches a
model: invisible Unicode characters and bidirectional override controls are replaced in place by
visible `[U+XXXX]` markers naming the removed codepoint, never silently deleted. Hidden CSS,
injection phrases, mixed-script homoglyphs and decoy-shaped credentials are left unmodified and
flagged (`content_flags`), so the model treats them as untrusted target data and verifies them
independently. Separately, an operator may optionally connect their own external knowledge base —
notes or findings from earlier runs, for example — to a pwnagent run through those same two
free-text hooks (the editable per-role `system_prompt` and the per-run `model_policy` field; see
`openspec/changes/pwnagent/design.md`, D21). That is an advanced, optional integration:
pwnagent ships with and requires no such base, and any instance the maintainers run themselves is
private and not part of this repository.

## Architecture

```text
                           pwnproxy

                     ┌───────────────┐
                     │  Proxy Layer  │
                     │  mitmproxy    │
                     └───────┬───────┘
                             │
                             ▼
                    ┌─────────────────┐
                    │     HookBus     │
                    │  async events   │
                    └────────┬────────┘
                             │
          ┌──────────────────┼──────────────────┐
          ▼                  ▼                  ▼
       Scanners          Sessions            Plugins
          │                  │                  │
          └──────────────────┼──────────────────┘
                             │
                             ▼
                    ┌─────────────────┐
                    │  Storage Layer  │
                    │ SQLite / async  │
                    └────────┬────────┘
                             │
                             ▼
        ┌──────────────────────────────────────┐
        │             Control Plane            │
        │                                      │
        │ FastAPI · REST · WebSocket · Events  │
        └──────────────────┬───────────────────┘
                           │
       ┌──────────┬────────┼────────┬──────────┐
       ▼          ▼        ▼        ▼          ▼
      CLI        TUI      REST      WS         MCP
```

pwnproxy is designed so that the core testing workflow is independent from the interface used to control it.

## Coming from Burp Suite?

pwnproxy is not a Burp Suite clone.

Burp Suite remains an excellent tool for GUI-based manual testing.

pwnproxy focuses on a different architecture:

| | Burp Suite | pwnproxy |
|---|---|---|
| Primary model | Desktop application | Shared testing engine |
| Manual testing | GUI | Web UI + TUI + API interfaces |
| Automation | Extensions / integrations | CLI + REST + SARIF |
| AI agents | External integrations | Native MCP server |
| Plugins | Java ecosystem | Python-based plugins |
| Headless workflows | Limited | Native |
| CI/CD | External tooling | Built-in output and exit codes |
| Local deployment | Yes | Yes |

pwnproxy can also import Burp scope configurations.

```bash
pwnproxy import burp --config burp-config.json
```

See:

`docs/burp-migration.md`

for migration details.

## Headless and CI/CD

Run scans without starting the proxy:

```bash
pwnproxy scan url https://example.com \
  --output sarif \
  --output-file report.sarif
```

Example GitHub Actions workflow:

```yaml
- name: Install pwnproxy
  run: |
    git clone https://github.com/ericmtzmtz/pwnproxy.git
    cd pwnproxy
    pip install poetry
    poetry install

- name: Security scan
  run: |
    cd pwnproxy
    poetry run pwnproxy scan url ${{ matrix.url }} \
      --output sarif \
      --output-file report.sarif
  continue-on-error: true

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: pwnproxy/report.sarif
```

## Storage

pwnproxy stores its data as local SQLite and JSON files under `~/.pwnproxy`. Setting
`PWNPROXY_CONFIG_DIR` moves **all** of it there (sessions, databases, tokens, config, logs,
wordlists); nothing is moved for you, and if the old folder still holds sessions `pwnproxy start`
and `pwnproxy session list` tell you — copy the session folders into `<config dir>/sessions/` by
hand, with pwnproxy closed. The layout:

```text
~/.pwnproxy/
├── api-token, mcp-token       # full-scope (Web UI, TUI, CLI) and agent-scope (MCP) tokens
├── config.toml, sessions.db   # optional configuration, default token storage
└── sessions/
    ├── .last_session          # last active session name
    └── <session>/
        ├── session.json, scope.json, proxy.json, modules.json  # metadata, rules and config
        ├── traffic.db, scanner_results.db, tokens.db  # flows/comments, findings, extracted tokens
        ├── tasks.db, crawler.db   # tasks (scan, intruder, repeater, cartographer) and crawl jobs
        └── cartographer.db, cartographer_cache/  # map entries, parse cache, static assets
```

This keeps testing data isolated and portable.

A complete session is one directory and can be backed up or moved as such.

### Backups

pwnproxy copies sessions and `config.toml` on its own, into a folder **outside** the working
folder — `~/.pwnproxy-backup` by default, the sibling of `~/.pwnproxy`:

```text
~/.pwnproxy-backup/
├── config/<stamp>/config.toml
└── sessions/<session>/<stamp>/
    ├── manifest.json          # reason, fingerprint, database quick_check
    ├── session.json, traffic.db, ...   # the session files as they were
    └── ...
```

| Moment | What gets copied |
|---|---|
| opening a session | that session |
| switching sessions | the one left behind |
| every `[backup] interval_minutes` (default 30) | the active session, if it changed |
| clean shutdown | the active session, if it changed, and `config.toml` |
| `config.toml` changed (startup, each check, shutdown) | the config |
| `pwnproxy session delete` (or the API delete) | the session, one final copy **before** removing it |

- Each copy is verified before it counts: the databases are copied with SQLite's own backup API
  from a read-only connection and checked with `PRAGMA quick_check`. A copy that fails leaves the
  session untouched, and the API answers `409` instead of deleting it.
- Copies are kept for **two newest plus the newest of an earlier day**; the final copy made by a
  delete is never pruned, so a deleted session can always be restored.
- **A reused session name never loses the old evidence.** When a session folder is created again
  with a name that already has copies (a lost `~/.pwnproxy` and a new `default`), the newest
  previous copy is protected like a delete copy *before* the first copy of the new session: it does
  not count for retention and is never removed automatically. Each reuse protects one more copy;
  restoring with the same name continues the same history. If the old copy cannot be protected, no
  copy of the new session is made and the reason is recorded. `pwnproxy session backups` marks
  protected copies in words.
- One copy per session at a time, across processes and threads: an OS lock on the lock file
  (released by the OS when the process dies; the PID inside is informative only).
- Copying never blocks opening or switching a session — it runs in a background thread.
- A restore in progress unpacks into a hidden `.restore-*` folder, never listed as a session; a
  leftover from a restore that died is removed by the next restore unless still in use.
- `[backup] enabled = false` in `config.toml` stops only the automatic copies. Manual copies and
  the delete copy keep working. `[backup] path` or `PWNPROXY_BACKUP_DIR` pick another folder; one
  inside, equal to, or above `~/.pwnproxy` (or its `sessions/`) is refused.
- A backup folder that ends up deleted entirely still leaves the working folder intact — the
  copies are a safety net, not a second live database.

CLI:

```bash
pwnproxy session backup [name]                 # copy a session now (defaults to the last one)
pwnproxy session backups [name]                # list copies of one session or of all of them
pwnproxy session restore <name> [--from <stamp>] [--as <new>]   # bring a copy back
pwnproxy session delete <name>                 # final copy first, then remove
pwnproxy session delete <name> --no-backup     # skip the copy (asks for confirmation)
pwnproxy config backups                        # list copies of config.toml
pwnproxy config restore [--from <stamp>]       # restore config.toml (restart to apply)
```

For larger collaborative or infrastructure deployments, the storage layer is designed around SQLAlchemy async abstractions.

## Development

### Run the development environment

Linux / macOS:

```bash
./dev.sh
```

Windows PowerShell:

```powershell
.\dev.ps1
```

This starts:

- Proxy → `:17170`
- API → `:17171`
- Web UI → `:17172` — started in the background; the URL with `#token=<token>` is printed only
  once the Web UI answers on its port (60 s by default, `PWNPROXY_WEBUI_TIMEOUT` overrides it),
  so the printed link works on the first click
- Logs → `.dev-logs/pwnproxy.log` (pwnproxy stdout/stderr; `.dev-logs/pwnproxy.err.log` on
  Windows) and `.dev-logs/webui.log` (Astro output, also streamed to the console)

Both scripts run pwnproxy from the repo virtualenv (`poetry run pwnproxy`) when poetry is
available, and only fall back to a `pwnproxy` on `PATH` (with a warning) otherwise. If the proxy
dies at startup, or the Web UI dies or never answers, the last lines of its log are printed and
every started service is stopped again. They also print `[dev] API token: OK` (or `NOT FOUND`
plus the command that shows one) so it is obvious whether the printed URL carries a token; the
token itself only ever appears in that URL.

### Run tests

```bash
poetry run pytest
```

### Development principles

- Python 3.12+
- async/await for I/O-heavy workflows
- type hints on public interfaces
- SQLAlchemy 2.0 async patterns
- avoid blocking the proxy event loop
- shared contracts between subsystems
- deterministic tests and reproducible workflows

Maturity signals: 38 golden E2E tests (`pytest -m golden`, in `tests/golden`), a versioned perf baseline (`tests/perf/baseline.json`, `281.9ms` / 19 pages), a basedpyright `types` CI job with a frozen debt baseline (`.basedpyright/baseline.json`), and `correlation_id` observability.

See the contribution documentation for architecture and development details.

## Roadmap

### Recently completed

- AI integration layer
- Passive crawler
- Active crawler
- Directory bruteforce
- Soft-404 detection
- Scope validation hardening
- Scanner validation fixtures
- Scanner request reproduction data
- Architecture hardening: state ownership, JobState machine, shared contracts, golden E2E workflows
- Event-bus backpressure / QoS (per-subscriber queues)
- Operational observability (`correlation_id`) and extended LLM usage telemetry
- CI: suite, goldens, versioned perf baseline (`281.9ms` / 19 pages, `tests/perf/baseline.json`), basedpyright `types` job
- WebSocket rooms v1; flow comments
- Command-injection scanner
- JS application Cartographer (REST, MCP, CLI and Web UI page)
- Per-scan coverage reporting and the manual `hunt` depth
- Raw HTTP/1.1 wire mode and `raw_send`; MCP proxy controls, flow search/replay and cartographer tools
- Cartographer branch discards: the rules and routes, and every consumer (session reader, LLM slice
  selection, MCP `propose_discard`/`list_discards`/`withdraw_discard`, CLI `pwnproxy cartographer
  discards`, Web page counters and switch)

### Next (post-hardening)

- Cartographer: node map in the Web UI (branches opened one at a time, discarded or confirmed in place)
- Scanner SSTI with a 4xx/5xx error oracle (`scanner-ssti`, core)
- HTTP desync scanner in `pwnproxy-pro` on top of the core raw wire transport
- Marketplace API (curated PyPI index plus git-sourced plugins) and its Web UI

## Documentation

| Topic | Documentation |
|---|---|
| Installation | `docs/installation.md` |
| CLI | `docs/cli.md` |
| API | `docs/api.md` |
| MCP | `docs/mcp.md` |
| Architecture | `docs/architecture.md` |
| Plugins | `docs/plugin-architecture.md` |
| Scanners | `docs/scanners.md` |
| Directory Discovery | `docs/directory-bruteforce.md` |
| Burp Migration | `docs/burp-migration.md` |
| Flow Comments | `docs/comments-on-flows.md` |
| Development | `docs/development.md` |

## Security

> [!WARNING]
> **Security disclaimer — dependency advisories.** pwnproxy's proxy engine is built on `mitmproxy`, which pins several transitive dependencies to exact upper bounds. Some Dependabot advisories therefore **cannot be fixed from this repository** and stay open until upstream `mitmproxy` widens those constraints. They are documented below and re-evaluated on every `mitmproxy` upgrade. Everything else is kept on the latest patched release.

### Pinned versions (`poetry.lock`)

`mitmproxy 12.3.1` (which caps `tornado <=6.5.10`, `h2 <=4.4.1` and `cryptography <=50.0.2`),
`weasyprint 70.0` and `pillow 13.0.0` (the last two only in the optional `reports-pdf` extra). As of
2026-12-27 no open advisory affects `mitmproxy 12.3.1`, `h2 4.4.1` or `cryptography 50.0.2`.

### Open advisories

| Package | Advisories | Fixed in | Where it ships |
|---|---|---|---|
| `tornado` | 4 — chunked-body event-loop blocking (`GHSA-r4j5-9xpp-3985`), open redirect in `RedirectHandler` (`GHSA-pw9p-v7r6-gx4p`), quadratic CPU on folded headers (`GHSA-pcg2-g6cj-q92c`), incomplete fix of the redirect (`GHSA-5cjw-f85j-cv6r`) | `6.6` (the first three) and `6.6.1` (the follow-up); `mitmproxy 12.3.1` pins `<=6.5.10` | runtime, via `mitmproxy` |
| `pillow` | `GHSA-rr9w-vmjp-9cg9` — `ImageMath` integer division can raise a hardware exception; no patched release yet | none yet | only with the optional `reports-pdf` extra |

`weasyprint` is not listed: `GHSA-jhhc-3hcp-qhm5` (CSS injection) is published for `<= 68.1` with no
fixed version declared and the lock has `70.0`, outside that range, so GitHub shows no open alert for
it in this repository — which is not a statement that `70.0` fixes it.

**Impact & mitigation:** these paths handle HTTP controlled by the target being tested. As with any interception proxy, only run pwnproxy against systems you are authorized to test, keep it bound to loopback by default, and treat captured traffic as untrusted. Tracking: GitHub Dependabot alerts, reviewed on every `mitmproxy` release.

### Web UI dependencies (`apps/web`)

As of 2026-12-30, `npm audit --prefix apps/web` reports 0 vulnerabilities in the Web UI
dependency tree. The packages previously listed here — `astro`, `@astrojs/preact`, `svgo`,
`css-select`, `domutils`, `node-html-parser`, `vite-prerender-plugin` and `semver` — are still
installed, but none has an open advisory; `domutils` is pinned to `^4.1.0` through `overrides`
in `apps/web/package.json`. These are Web UI build dependencies only; they are not part of the
Python install or the proxy.

### Fixed in this release

- **npm** (`apps/web`): `astro` remote code execution (critical), `sharp`, `svgo` (×2), `js-yaml`, `smol-toml`; `css-what` pinned to `^8.1.0` through `overrides`, and `domutils` pinned to `^4.1.0` through `overrides` (PR #139).
- **pip**: `weasyprint` SSRF (both variants) in the optional `reports-pdf` extra, now `^70`; `cryptography` raised to `50.0.2`.

### Residual

- `pillow` `GHSA-rr9w-vmjp-9cg9` has **no upstream patch** yet. The `reports-pdf` extra is optional and not installed by default, so it does not affect the core install.

### Checking locally

```bash
npm audit --prefix apps/web
poetry run pip-audit        # if pip-audit is installed
```

To report a security issue, contact [info@nextechsolutions.mx](mailto:info@nextechsolutions.mx).

## Contributing

Contributions are welcome.

```bash
git clone https://github.com/ericmtzmtz/pwnproxy.git
cd pwnproxy

poetry install
poetry run pytest
```

Before submitting a pull request:

- Create a feature branch.
- Add or update tests.
- Run the full test suite.
- Keep changes focused on a clear architectural responsibility.
- Document public interfaces when necessary.

Architecture and contract documentation:

- [`docs/architecture.md`](docs/architecture.md) — components and layers
- [`docs/ownership-matrix.md`](docs/ownership-matrix.md) — state ownership rules
- [`docs/plugin-architecture.md`](docs/plugin-architecture.md) — plugin contracts and extension points
- [`docs/development.md`](docs/development.md) — development workflow and tests

## Commercial Support

pwnproxy is maintained by [NEXTECH SOLUTIONS](https://nextechsolutions.mx) — a cybersecurity services company based in Mexico.

The core platform is free and open source under the AGPLv3 license.

Professional services may include:

| Service | Description |
|---|---|
| Security assessments | Professional pentesting engagements and reporting |
| Custom development | Custom scanners, plugins, and integrations |
| Training | Hands-on security and DevSecOps training |
| Automation | Security testing workflows integrated into CI/CD |

For inquiries:

[info@nextechsolutions.mx](mailto:info@nextechsolutions.mx)

[NEXTECH SOLUTIONS](https://nextechsolutions.mx)

## License

pwnproxy is licensed under the GNU Affero General Public License v3.0.

See:

`LICENSE`

You are free to use, modify, and distribute pwnproxy under the terms of the AGPLv3.

External contributions require signing the Contributor License Agreement (CLA) once: you keep the
copyright of your contribution and grant the maintainer a license that also covers commercial use.
See [CONTRIBUTING.md](CONTRIBUTING.md) for how to sign, and [`CLA.md`](CLA.md) for the full text.

<p align="center"> Built for security testing beyond the desktop. </p>
