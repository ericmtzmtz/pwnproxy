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
  <sub>CI: <code>suite</code> · <code>goldens</code> · <code>perf-check</code> — baseline <code>281.9ms</code> / 19 pages (<code>tests/perf/baseline.json</code>) — <a href="https://github.com/ericmtzmtz/pwnproxy/actions/workflows/ci.yml"><code>.github/workflows/ci.yml</code></a></sub>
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

pwnproxy is built around a shared security testing engine that can be controlled through a terminal, TUI, REST API, WebSocket streams, CI/CD pipelines, or AI agents through MCP.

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

pwnproxy is currently installed from source using Poetry (`0.1.0` pre-release; `0.2.0-dev` in `CHANGELOG.md`). PyPI packaging is planned for a future release.

Configuration lives in `~/.pwnproxy/config.toml` — see `config.example.toml` for `[triage]` / `[llm]` / `max_llm_per_scan` and scope settings. Core testing (proxy, scanners, storage) works without an LLM API key; triage runs on heuristics by default.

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

Findings use three confidence levels — **tentative**, **inferred**, and **confirmed** — so weak signals are not treated as exploits. LLM triage is opt-in; by default the pipeline stays on heuristics and **never sends `tentative` findings to the LLM judge**.

Scanners consume captured flows and can also be executed directly in headless mode.

### Repeater

Replay and modify raw HTTP requests independently from the proxy.

Findings preserve request data so detected issues can be manually validated.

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
never read or write its credentials.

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
pwnproxy session list
```

### TUI

Use an interactive terminal interface for:

- captured traffic
- request interception
- findings
- repeater workflows
- session inspection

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

Then configure your MCP-compatible agent:

```json
{
  "mcpServers": {
    "pwnproxy": {
      "command": "python",
      "args": [
        "-m",
        "apps.mcp.src.pwnproxy_mcp.server"
      ]
    }
  }
}
```

The MCP server acts as a thin integration layer over the pwnproxy platform.

It authenticates with `~/.pwnproxy/mcp-token` (scope `agent`), created by the first `pwnproxy
start`; `PWNPROXY_MCP_TOKEN` in the `env` block replaces it (`PWNPROXY_API_TOKEN`, scope `full`,
is ignored by the MCP). The `agent` scope keeps the credentials
of your test accounts out of the agent's tools, but it does not contain an agent that has a shell on
the same machine — see [`docs/mcp.md`](docs/mcp.md).

See:

`docs/mcp.md`

for agent-specific configuration and tool documentation.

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
| Manual testing | GUI | TUI + API interfaces |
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

pwnproxy uses local SQLite storage per session.

A session can contain:

```text
~/.pwnproxy/sessions/<session>/
├── traffic.db
├── scanner_results.db
├── sessions.db
└── tasks.db
```

This keeps testing data isolated and portable.

A complete session can be backed up or moved as a directory.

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

Maturity signals: 17 golden E2E workflows (`tests/golden`), versioned perf baseline (`tests/perf/baseline.json`, `281.9ms` / 19 pages), and `correlation_id` observability.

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
- CI: suite, goldens, versioned perf baseline (`281.9ms` / 19 pages, `tests/perf/baseline.json`)
- WebSocket rooms v1

### Next (post-hardening)

- Comments on flows
- Extended report templates
- AI-assisted finding descriptions / payload assistance
- Marketplace surface (PyPI / git-sourced plugins)
- Self-describing plugin metadata (ongoing polish)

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

### Open advisories blocked upstream (`mitmproxy 12.2.x`)

These are transitive runtime dependencies whose installable version is capped by mitmproxy:

| Package | Advisories | Allowed by mitmproxy | Fixed in |
|---|---|---|---|
| `tornado` | 7 — DoS, credential leak, gzip bomb, OOB read | `>=6.5.0,<=6.5.5` | `6.5.8` |
| `h2` | 1 — duplicate `Host` request smuggling | `=4.3.0` | `4.4.1` |
| `cryptography` | 1 — PKCS#7 Bleichenbacher oracle | `>=42.0,<=48.1` | `50.0.0` |
| `msgpack` | 1 — OOB read on `Unpacker` reuse | `>=1.0.0,<=1.1.2` | `1.2.1` |

**Impact & mitigation:** these paths handle HTTP controlled by the target being tested. As with any interception proxy, only run pwnproxy against systems you are authorized to test, keep it bound to loopback by default, and treat captured traffic as untrusted. Tracking: GitHub Dependabot alerts, reviewed on every `mitmproxy` release.

### Fixed in this release

- **npm** (`apps/web`): `astro` remote code execution (critical), `sharp`, `svgo` (×2), `js-yaml`, `smol-toml`.
- **pip**: `weasyprint` SSRF (both variants) in the optional `reports-pdf` extra, now `^70`.

### Residual

- `weasyprint` CSS injection (`GHSA-jhhc-3hcp-qhm5`) has **no upstream patch** yet. The `reports-pdf` extra is optional and not installed by default, so it does not affect the core install.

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

Detailed architecture changes and specifications are tracked in:

- `openspec/`
- `openspec/changes/`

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
