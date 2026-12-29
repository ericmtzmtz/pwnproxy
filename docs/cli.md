# CLI Reference

pwnproxy ships a Typer CLI. Run `pwnproxy --help` for the full command tree.

Commands that talk to a running pwnproxy (`cartographer`, `plugin config`) call the API at
`PUBLIC_API_BASE` if it is set, else at `http://127.0.0.1:$PWNPROXY_API_PORT/api/v1`, else at
`http://127.0.0.1:17171/api/v1`. A value that is not a usable URL or port stops the command with
exit code `1` and names the variable.

## Data directory (`PWNPROXY_CONFIG_DIR`)

pwnproxy keeps all of its state in one folder: `~/.pwnproxy` by default. Setting
`PWNPROXY_CONFIG_DIR` moves **all** of it — sessions, traffic and findings databases, tokens,
`config.toml`, the AI usage ledger, wordlists, logs and the Repeater tabs — to that folder.
Nothing is moved, copied or deleted for you, and nothing changes when the variable is unset.

If the variable points somewhere else while `~/.pwnproxy/sessions` still holds sessions,
`pwnproxy start` and `pwnproxy session list` print a notice (on stderr, so JSON output stays
clean) telling you how many sessions are left behind and where pwnproxy looks now. Move the old
sessions by hand:

```bash
# with pwnproxy closed
cp -r ~/.pwnproxy/sessions/<name> "$PWNPROXY_CONFIG_DIR/sessions/"
```

## pwnproxy start

Start the proxy server and API control plane.

```bash
pwnproxy start --proxy-port 17170 --api-port 17171
```

| Option | Default | Description |
|--------|---------|-------------|
| `--proxy-port` | `17170` | Proxy listen port |
| `--api-port` | `17171` | API server port |
| `--tui` | — | Launch the TUI dashboard |
| `--no-tui` | — | Run without TUI (default) |
| `--host` | `127.0.0.1` | Bind address for both proxy and API |
| `--upstream` | — | Upstream proxy URL (`socks5://host:port` or `http://host:port`) |
| `--session` | — | Load an existing session on boot |
| `--session-name` | — | Create and activate a new session on boot |
| `--no-restore-session` | — | Start with empty state, do not restore last session |
| `--callback-port` | `17173` | Port for the SSRF callback server |
| `--oob-public-host` | — | Host name only — no `https://` — advertised in OOB callback URLs (e.g. an ngrok domain); a value that is not a bare host is rejected at startup naming the flags to use; unset advertises the bind host, with a startup warning when that looks unreachable from a real remote target |
| `--oob-public-port` | — | Public port advertised in OOB callback URLs; omit for tunnels with an implied port (e.g. ngrok https) |
| `--oob-public-scheme` | `http` | Scheme advertised in OOB callback URLs (`http` or `https`) |

Output on start:

```
Session: default
Proxy    → http://127.0.0.1:17170
API      → http://127.0.0.1:17171
API Docs → http://127.0.0.1:17171/docs
API token → /home/you/.pwnproxy/api-token
Web UI   → http://127.0.0.1:17172/#token=<token>
```

The Web UI line is the one to open: the token travels in the fragment, which the browser never sends
to a server. The token appears in no other line; every other line prints the file path.

With `PWNPROXY_API_TOKEN` set the server accepts that value and ignores the file, so the panel prints
the bare URL plus a note naming the variable (never its value):

```
Web UI   → http://127.0.0.1:17172/
token: PWNPROXY_API_TOKEN (from the environment; ask whoever set it)
```

Press `Ctrl+C` to stop both servers gracefully.

## pwnproxy api token

Show the token the local API asks for, or rotate it.

```bash
pwnproxy api token
```

```text
Token:   Xq7Zk3Lm9Rt2Vw5Yb8Nc1Df4Gh6Jk0Pn3Qs5Tu7AaBb
File:    /home/you/.pwnproxy/api-token
Web UI:  http://127.0.0.1:17172/#token=Xq7Zk3Lm9Rt2Vw5Yb8Nc1Df4Gh6Jk0Pn3Qs5Tu7AaBb
```

| Option | Default | Description |
|--------|---------|-------------|
| `--scope` | `api` | `api` → `api-token` (scope `full`: Web UI, TUI, CLI); `agent` → `mcp-token` (scope `agent`: MCP) |
| `--rotate` | — | Write a new token for the selected scope |

Plain text, one field per line, no wrapping — that is what `dev.ps1`/`dev.sh` parse. To keep only
the token: `pwnproxy api token | sed -n 's/^Token:[[:space:]]*//p'`.

- Both files are created by the API on its first start. If `api-token` does not exist yet, this
  command creates it with the same restricted permissions and adds a `Note:` line saying so.
- `--scope agent` prints `mcp-token` and no Web UI URL. It does **not** create the file: only
  `pwnproxy start` does, so a UI command does not hand out agent credentials. Missing file → exit
  `1` with the instruction to start the API once.
- With `PWNPROXY_API_TOKEN` set it prints that value and
  `Source:  PWNPROXY_API_TOKEN (this value wins over <file>)`. `--rotate` then refuses for the `api`
  scope (exit `1`, nothing written) because the server would keep accepting the variable; the
  `agent` scope still rotates.
- `--rotate` output:

```text
Rotated: /home/you/.pwnproxy/api-token
Token:   <new token>
Old clients get 401 on their next request; WebSockets already open keep working until they reconnect.
Web UI:  http://127.0.0.1:17172/#token=<new token>
```

Exit codes: `0` shown or rotated; `1` no agent token yet, or `--rotate` blocked by the variable;
`2` `--scope` is neither `api` nor `agent`.

The server re-reads the file on every request, so the old token stops working on the next request
without a restart. WebSockets already open keep working until they reconnect (then they get `4401`
and the client asks for the token). `PWNPROXY_API_TOKEN` cannot be rotated from outside: change the
variable and restart.

## pwnproxy history

Query proxy traffic history.

```bash
# List recent flows
pwnproxy history

# Get flow by ID
pwnproxy history get 42
```

| Option | Default | Description |
|--------|---------|-------------|
| `-n`, `--limit` | `10` | Number of flows to show |

Outputs a rich table with ID, method, URL, status code, and timestamp.

## pwnproxy findings

Browse scanner findings.

```bash
# List all findings (grouped by scanner)
pwnproxy findings

# Filter by scanner type
pwnproxy findings --scanner xss

# Limit results
pwnproxy findings --scanner sqli --limit 20
```

| Option | Default | Description |
|--------|---------|-------------|
| `--scanner`, `-s` | `all` | Filter by scanner name (free text; the names present in the database are listed, e.g. `sqli`, `xss`, `lfi`, `xxe`, `ssrf`, `command-injection`, `hpp`, `header-pollution`, `jwt`, `cors`, `authorization-matrix`) |
| `--limit`, `-n` | `20` | Max findings to show |

## pwnproxy session

Manage the proxy sessions and their backup copies (see "Backups" in the README).

```bash
pwnproxy session list
pwnproxy session backup                       # copy the last session now
pwnproxy session backups acme                 # copies kept for one session
pwnproxy session restore acme --as acme-old   # never overwrites an existing session
pwnproxy session delete acme                  # final copy first, then remove
```

| Subcommand | Description |
|------------|-------------|
| `list` | List the sessions |
| `info <name>` | Show one session |
| `pick` | Choose the session the dev scripts resume |
| `rename <old> <new>` | Rename a session. With the local API answering (a token file exists and the API is reachable) the rename goes **through the API**: the running proxy follows the session to its new folder — map, history, discards and tasks survive it. Without an API the folder is renamed locally. A refusal (a task still running → 409, invalid name, unusable `PUBLIC_API_BASE`) is reported and nothing is renamed (exit 1) |
| `delete <name>` | Copy the session first, then move the folder to a staging sibling and remove it. If the copy fails nothing is deleted (exit 1). If another process has the folder open the move is refused: the sentence says so, nothing was deleted and the final copy already exists (exit 1). `--no-backup` skips the copy and asks first |
| `backup [name]` | Copy a session now (default: the last one) |
| `backups [name]` | List the copies of one session, or of all of them |
| `restore <name>` | Restore the newest copy; `--from <stamp>` picks another, `--as <new>` another name |

### pwnproxy config

| Subcommand | Description |
|------------|-------------|
| `config backups` | List the copies of `config.toml` |
| `config restore` | Restore the newest copy (`--from <stamp>` picks another); restart to apply |

## pwnproxy oob

Configure the address the OOB callback server advertises in its payloads, without restarting
pwnproxy. The tunnel URL (ngrok and friends) is only known after `pwnproxy start` is already
running, so these commands talk to the running API process.

```bash
pwnproxy oob status                          # what the callback servers advertise
pwnproxy oob tunnel                          # interactive: shows the ngrok hint, pastes the URL
pwnproxy oob tunnel --url https://abc123.ngrok-free.app    # non-interactive (scripts)
pwnproxy oob tunnel --url https://abc.example:8443         # explicit port
pwnproxy oob tunnel --clear                  # back to advertising the bind address
```

| Subcommand | Description |
|------------|-------------|
| `status` | Bind and public addresses of the HTTP and DNS callback servers, plus a sample callback URL. Exits `1` (with a clear sentence, no traceback) when the API is unreachable |
| `tunnel --url <url>` | Advertise `<url>`'s host/port/scheme. Parses with `urllib.parse`; a non-http(s) URL or one without a host exits `1` without calling the API. The API's refusal (a `422` from validation, a `503` when the OOB server is not running) is printed verbatim |
| `tunnel --clear` | Clear the public address; payloads go back to advertising the bind address |
| `tunnel` (no flags) | Shows the local bind port and the `ngrok http <port>` hint, then asks for the tunnel URL. Blank input cancels (exit `0`, nothing changed). Exits `1` without prompting when the OOB server is not running |

Both commands print the sample callback URL the server will now generate (e.g.
`https://abc123.ngrok-free.app:443/sample`). `--url` and `--clear` together exit `2`.

## pwnproxy scan url

Headless scan a target URL without starting the proxy.

```bash
# Basic scan
pwnproxy scan url https://example.com

# Specify scanners
pwnproxy scan url https://example.com --scanners sqli,xss

# Authenticated scan (session cookies)
pwnproxy scan url "https://example.com/page?id=1" --cookie "PHPSESSID=abc123; security_level=0"

# POST / body-based scan (e.g. XXE)
pwnproxy scan url "https://example.com/xxe" --method POST --data "<reset><login>bee</login></reset>" --content-type "text/xml"

# JSON output to file
pwnproxy scan url https://example.com --output json --output-file results.json

# SARIF output for CI/CD
pwnproxy scan url https://example.com --output sarif --output-file report.sarif
```

| Option | Default | Description |
|--------|---------|-------------|
| `--scanners`, `-s` | all active | Comma-separated scanner filter. Built-in names: `sqli`, `xss`, `lfi`, `xxe`, `ssrf`, `command-injection`, `hpp`, `header-pollution`, `jwt`, `cors`, `authorization-matrix` (the last five ship off); installed plugins use their plugin name (`pwnproxy plugin list`) |
| `--timeout`, `-t` | `60` | Scan timeout per URL in seconds |
| `--output`, `-o` | `json` | Output format: `json`, `sarif`, `html`, `pdf` |
| `--output-file`, `-f` | stdout | Write output to file |
| `--cookie`, `-c` | — | Cookie header for authenticated targets (repeatable) |
| `--header`, `-H` | — | Extra header `Name: Value` (repeatable) |
| `--method`, `-m` | `GET` | HTTP method for the target request (GET, POST, PUT, PATCH) |
| `--data`, `-d` | — | Raw request body (XML, JSON, form) |
| `--content-type` | — | Content-Type header for the body (e.g. `text/xml`) |
| `--depth` | `fast` | Detection depth: `fast`, `standard`, `deep`, `hunt`. `hunt` runs every stage with no time ceiling and is accepted only by manual scans (`pwnproxy scan url` and `POST /api/v1/scan`) |
| `--evasion` | `none` | Evasion level: `none`, `light`, `aggressive` |

Depth selects the stages: `fast` is error-based only, `standard` adds boolean-blind and
time-based, `deep` runs every stage including OOB, and `hunt` runs every wave with no time ceiling
per flow or point. An unknown `--depth` or `--evasion` prints the valid values and exits `2`
before any request is sent.

**Exit codes**: `0` = no findings, `1` = findings found, `2` = error.

`--scanners` never turns a scanner on: a named scanner that is off does not run and prints a
`Skipped:` line with the reason and the `config.toml` line that enables it (`set jwt = true
under [plugin.activation]`); the rest of the scan runs. If every named scanner is off (or a
name is unknown or its plugin is broken), the command fails with exit code `2` and sends no
request. `_` is accepted for `-` in scanner names (`command_injection` =
`command-injection`). Without `--scanners`, plugins that are off stay silent and an enabled
plugin that is broken prints a `Failed:` line.

The scan command uses httpx directly (no proxy needed) and returns results in-memory. Findings include `request_data` — the exact payload request — so you can send them to the Repeater for manual validation.

**Coverage.** After the scan the CLI prints what the scan budget did and why a scanner stayed
silent:

```text
Coverage: <truncated> of <total> point(s) truncated by the scan budget
Requests: <sent> sent, <failed> failed
Skipped: <scanner> (<skip_reason>)
Failed: <scanner> (<error>)
Incomplete: <scanner> (<error>)
```

The `Coverage:` line appears only when the budget truncated at least one injection point;
`Requests:` appears only when at least one request of the scan got no response (network error,
timeout, or a request that could not be built; an HTTP 4xx/5xx answer is a response, not a
failure). `Skipped:` and `Failed:` appear for the scanners in those states, and a scanner that ran
and tested everything prints nothing extra. `Incomplete:` appears for a scanner that ran but could
not make one of its checks — for example because the OOB callback server was not running — so it
stays `ran` with an `error`: a missing finding from it proves nothing. A scanner whose requests *all* got no response reports
`failed` with an `error` such as `None of the 5 requests got a response (last error: ReadTimeout)`;
one where only some failed stays `ran` with an error like
`2 of 4 requests got no response (last error: ConnectError)`. Only the error type is shown, never
the exception text (it can carry URLs or secrets). A non-zero failed count means the scan is not
clean.

The same per-scanner coverage
(`scanner`, `status`, `points_total`, `points_truncated`, `requests_sent`, `requests_failed`,
`points`, `capped`, `skip_reason`, `error`) travels in `--output sarif`. Each scanner reports one
`status`: `ran`, `skipped` (with `skip_reason`) or `failed` (with the error text, paths replaced by
`[path]` and truncated to 160 characters).

## pwnproxy cartographer

Map the hidden application surface of the active session: endpoints mentioned in the JS that no
response has confirmed (`shadow`), ghost fields, lazy chunks and source maps, WebSocket routes and trust
boundaries. The commands are clients of the API and need it running (`pwnproxy start`); they use
the `full` token (`api-token`, or `PWNPROXY_API_TOKEN` in the environment).

```bash
# Run the cartographer over the active session and print its summary
pwnproxy cartographer run

# Read the recorded map
pwnproxy cartographer map

# Only the high-risk endpoints, as JSON
pwnproxy cartographer map --section endpoints --risk high --format json

# Proposals an agent left waiting, and the decision on them
pwnproxy cartographer discards list --status proposed
pwnproxy cartographer discards confirm 7
```

### pwnproxy cartographer run

Start a run over the active session and report its map. The command posts to
`POST /api/v1/cartographer/run` and waits for the task (`GET /api/v1/tasks/{id}`) until it reaches
`completed`, `failed` or `cancelled`.

| Option | Default | Description |
|--------|---------|-------------|
| `--fetch-static-assets` / `--no-fetch-static-assets` | `--no-fetch-static-assets` | Also fetch the target's JS assets over HTTPS. Requires the session scope on with at least one include rule (`409` otherwise) |
| `--use-llm` / `--no-use-llm` | `--no-use-llm` | Annotate the top slices with the LLM. Without a usable LLM the run still completes and reports `llm_status` `skipped` or `degraded` |
| `--max-llm-slices` | `40` | Most slices the LLM pass may annotate (`1`–`200`) |
| `--max-static-requests` | `35` | Cap of static asset fetches (`1`–`100`) |
| `--extension-dir` | — | Local extension directory to scan (the CLI holds the `full` token; the MCP cannot pass one) |
| `--wait` / `--no-wait` | `--wait` | Poll the task until it finishes; `--no-wait` prints `Task:` and `Status:` and returns |
| `--format` | `table` | Output format: `table` or `json` |

With `--wait`, a completed run prints the summary counters (`Run:`, `Status:`, `LLM:`, `Bundles:`,
`Endpoints:`, `Ghost fields:`, `WebSockets:`, `High-risk boundaries:`, ...), one
`Hidden endpoints: N (...)` line when hidden categories have rows, and nothing else. The
`Endpoints:` line adds the `observed` and `unconfirmed` counts. `Routes left out: N` reports the
traffic rows the run's budget cut (the run keeps 10,000). Both only appear when the run recorded
those counters: a run recorded by an older version leaves them `null` — the `Endpoints:` line
still prints, without those two counts, and no `Routes left out:` line appears;
`--format json` prints the run summary as JSON. A failed or cancelled run prints the server's error and exits `1`.

### pwnproxy cartographer map

Print the structured app map recorded for the active session.

| Option | Default | Description |
|--------|---------|-------------|
| `--section` | `all` | What to read: `all`, `summary`, `endpoints`, `ghost_fields`, `chunks`, `websockets`, `boundaries` |
| `--risk` | — | Filter entries by risk: `high`, `medium` or `low` |
| `--kind` | — | Filter endpoint rows by kind: `shadow` (mentioned in the JS; no response has confirmed it), `blocked` (denied every useful response) or `observed` (seen answering in the captured traffic). Any other value answers the server's `400` message without a traceback |
| `--host` | — | Filter entries by host (or by one of the row's candidate hosts) |
| `--category` | — | Filter endpoints by view category: `in_scope`, `related`, `unknown`, `third_party`, `static`, `noise`, `out_of_scope`, `unconfirmed`. An explicit category wins over `--include-hidden` |
| `--include-hidden` | — | Include the hidden categories (`third_party`, `static`, `noise`, `out_of_scope`, `unconfirmed`) |
| `--include-discarded` | — | Include the rows and ghost fields covered by an active branch discard |
| `--limit` | `100` | Maximum rows per section |
| `--offset` | `0` | Rows to skip before the page |
| `--run-id` | — | Read one specific run instead of the merged view |
| `--tested` | — | Filter rows by the session's probe record: `true` (an answered probe matched the route) or `false` (the list of what still lacks a probe). Any other value exits `2` with `--tested must be true or false` without calling the API |
| `--format` | `table` | Output format: `table` or `json` |

`--format table` is a readable projection that hides internal ids and skips empty sections;
`--format json` prints the API response verbatim (see [`api.md`](api.md#cartographer)). Before any
run, the table format prints:

```text
No cartographer map recorded for this session yet — run 'pwnproxy cartographer run' first.
```

After the `Hidden endpoints:` line the table adds the discard counters, with the same rule (no
value or `0` prints nothing):

```text
Discarded endpoints: 42 (3 new since the decision)
Discarded ghost fields: 2
```

The endpoint and ghost-field tables gain a `discarded` column only when a row comes back marked,
and the endpoint table gains an `access` column (`varies`, empty otherwise) only when some row
comes back with `access_varies` — an older answer without the field never grows a dead column.
The endpoint table gains a `tested` column (the probe record in words, e.g.
`scan+repeater x7 (500)`) only when some row carries it; after the discard counters the table adds
`Tested endpoints: N` for a positive `tested_count`, followed by `(recording since YYYY-MM-DD HH:MM UTC)`
when the session has a recording date — and NO parenthesis at all when it does not — and, when the
session's probe record is incomplete, `Probe record incomplete: new probes were dropped at the
per-session cap.`
Every server text the table format prints, **table cells included** (hosts, paths, field keys,
`detail`, `llm_note`, error messages), is cleaned first: control characters, ESC sequences, bidi
overrides and zero-width characters never reach the terminal. `--format json` is untouched.

### pwnproxy cartographer discards

Branch discards of the active session. A discard hides a branch that adds no value (third-party
SDKs, static content, telemetry, framework internals, dead routes, routes already tested). **The
branch is host + path prefix: it covers its rows in EVERY category, not only the category in the
node id (a host node means the whole host). Open the branch first and propose the deepest node that
fits.**

An agent proposes them (MCP `propose_discard`); this command lists them and decides: confirm,
reject or revoke. It has no command to create one: creating a discard directly as `active` with the
`full` token is `POST /api/v1/cartographer/discards` (see [`api.md`](api.md#branch-discards)).

| Command | What it does |
|---|---|
| `discards list [--status] [--limit 200] [--offset 0] [--format table\|json]` | `GET /api/v1/cartographer/discards` |
| `discards confirm ID...` | `POST /api/v1/cartographer/discards/{id}/decision` `{"decision": "confirm"}` |
| `discards reject ID...` | the same route with `{"decision": "reject"}` |
| `discards revoke ID...` | `POST /api/v1/cartographer/discards/{id}/revoke` |

`list --format json` prints the API answer verbatim. The table is:

```text
Proposed: 2  Active: 5  Rejected: 0  Revoked: 1
  id  status    branch                         hides  shared  risk               new      reason          by
  12  proposed  app.acme.example/static        42     5       high 1, medium 41  -        Static content  agent
  9   active    app.acme.example (whole host)  3      0       low 3              2        Dead route      user
  detail: Confirmed with the owner on 26/12
  8   active    app.acme.example/api/legacy    1      0       high 1             unknown  Already tested  user
```

- `branch` is host + prefix; an empty host prints `(no host)` and an empty prefix
  `<host> (whole host)`. `hides` is `endpoint_count`, `shared` is `shared_count`, `risk` lists only
  the levels with rows, `new` is `new_since_count` (`unknown` while it is `null` in an `active` row,
  `-` in the other statuses), `reason` is `reason_label` and `by` is `created_by`.
- `detail`, when present, prints whole on its own line right under its row.
- With more pages the last line is `Showing 200 of 340 - use --offset to see more`. Without rows:
  `No discards recorded for this session.` (`No <status> discards.` with `--status`); an empty page
  of a non-empty session says `No discards on this page (100 in total).`

`confirm`, `reject` and `revoke` take one or more ids (a repeated id is sent once), in order, one
request each. Each success prints one line:

```text
Confirmed 7: app.acme.example/static - hides 42 endpoints (5 more stay visible under another host)
Rejected 7: app.acme.example/static
Revoked 7: app.acme.example/static
```

A failure prints `<id>: <server message>` to stderr and the command exits `1`. Only a `404` or a
`409` whose `detail` is the conflict object belongs to that id and the rest are still sent; any
other error (no connection, token, no session) stops the loop at once, because the remaining ids
would fail the same way.

**Exit codes and errors.** `0` success; `1` when the API answers `4xx`/`5xx`, when the API cannot be
reached (`Cannot reach the pwnproxy API (...)`), when the run fails or is cancelled, or when
`--format` is neither `table` nor `json`. The message printed is the server's: the token
explanation for `401`, the target-policy sentence for a `409`, `field: message` for a `422`, and the
`detail` otherwise.

## pwnproxy plugin

Manage the plugin system.

```bash
# List loaded + available plugins
pwnproxy plugin list

# Search PyPI for community plugins
pwnproxy plugin search sqli

# Install a plugin from PyPI
pwnproxy plugin install pwnproxy-scanner-my-scanner

# Scaffold a new plugin project
pwnproxy plugin create --template scanner my-scanner
```

| Subcommand | Description |
|------------|-------------|
| `list` | List active and available plugins |
| `search <term>` | Search PyPI for `pwnproxy-*` packages |
| `install <name>` | Install a plugin via pip |
| `create --template scanner\|hook <name>` | Scaffold a PyPI-ready plugin project |

`plugin list` shows every catalog record with its source, package, version, `Enabled` and
`Error`. A plugin whose name is already taken is listed as `<name>@<package>` with the
collision in `Error`; a built-in that ships off shows `no` until it is enabled. The footer
names the file and table the state lives in: `~/.pwnproxy/config.toml [plugin.activation]`.

### pwnproxy plugin config

Read and write the configuration a plugin publishes (its schema, its settings and its collections).

```bash
# Everything the plugin declares, plus its current values
pwnproxy plugin config show example-checker

# One collection instead of the settings
pwnproxy plugin config show example-checker --collection webhooks

# Write some settings (partial: only the keys named are sent)
pwnproxy plugin config set example-checker environment=staging

# One secret, read from stdin so it does not land in the shell history
printf '%s\n' "$SIGNING_KEY" | pwnproxy plugin config collection update example-checker webhooks app signing_key=-

# Items of a collection
pwnproxy plugin config collection list example-checker webhooks
pwnproxy plugin config collection add example-checker webhooks name=ci url=https://hooks.example.test/ci events=finding,scan
pwnproxy plugin config collection update example-checker webhooks ci events=finding
pwnproxy plugin config collection remove example-checker webhooks ci
```

`pwnproxy plugin config show example-checker`:

```
Plugin:  example-checker
Schema:  version 1
Settings:
  environment: lab
  retries: 1
Collections:
  webhooks: max 5 items
Actions:
  send_test: long-running, scope full
  ping: inline, scope agent
```

A plugin that declares nothing prints `Plugin:  example-checker` and
`Config:  none declared by the plugin`. A secret reads `set` or `unset` — the value never leaves the
plugin, not even to the CLI.

`pwnproxy plugin config set example-checker environment=staging`:

```
Updated example-checker: environment
  environment: staging
  retries: 1
```

`pwnproxy plugin config collection list example-checker webhooks`:

```
Collection: webhooks (2/5)
  app:
    auth_header: unset
    events: finding
    name: app
    signing_key: set
    status: active
    url: https://hooks.example.test/app
  ci:
    auth_header: unset
    events: scan, finding
    name: ci
    signing_key: unset
    status: failing
    url: https://hooks.example.test/ci
```

`collection add` and `collection update` print `Created webhooks/ci` / `Updated webhooks/ci`
followed by that item's block; `collection remove` prints `Removed webhooks/ci`.

**Values.** Every argument is `KEY=VALUE`; the type comes from the schema, so `retries=3` goes as an
integer, `debug=true` as a boolean and `events=finding,scan` as an array (comma-separated). A value
that does not parse exits `1` (`retries: expected an integer, got 'abc'`). `KEY=-` reads **one line**
from stdin, so several `KEY=-` arguments consume one line each, in order:
`printf '%s\n' "$SIGNING_KEY" | pwnproxy plugin config collection update example-checker webhooks app signing_key=-`.

### pwnproxy plugin action

Run an action a plugin declares, and read back a long one.

```bash
# A short action: its result is printed inline
pwnproxy plugin action run example-checker ping name=app

# A long action: it prints the task id and how to read it, and does not block
pwnproxy plugin action run example-checker send_test name=app payload='{"event": "test"}'
pwnproxy plugin action status 9f2c1a4e
```

```
Status:  running
Task:    9f2c1a4e
Read it with: pwnproxy plugin action status 9f2c1a4e
```

```
Status:  completed
Result:
{
  "delivered": true,
  "status_code": 204
}
```

`status` prints the task's `Status:` and, when it failed, `Error:   <message>`; a `Result:` block
follows once the task has one. An action's parameters are `KEY=VALUE` like the rest, and can never be
a secret: an action uses a credential the plugin already stores.

**Exit codes.** `0` success. `1` when the API answers `4xx`/`5xx` (the server's `detail` is printed
on stderr, e.g. the `403` of a secret written with an `agent` token), when the API cannot be reached
(`Cannot reach the pwnproxy API (…) — is it running?`), or when an argument is not `KEY=VALUE` or does
not parse to the declared type.

## pwnproxy identity

The test identities the `authorization-matrix` scanner replays with: the built-in anonymous identity
plus up to four authenticated ones. They are the `identities` collection of that plugin's
configuration contract, so these five verbs are a façade over the same routes `pwnproxy plugin config`
and `pwnproxy plugin action` call — **the server decides**: hosts required, one credential header at
least, the refresh recipe, the ceiling of four, the label that cannot change.

```bash
# An identity: at least one --host and one credential header
pwnproxy identity add --label ana --role-note "tenant-a user" \
  --host app.client.test --cookie "session=$ANA_COOKIE"

# With a refresh recipe (its URL must point at a host the identity declares)
pwnproxy identity add --label bia --host app.client.test \
  --authorization "Bearer $BIA_TOKEN" \
  --refresh-url https://app.client.test/token --refresh-extract token \
  --refresh-body "grant_type=refresh_token&refresh_token=$BIA_REFRESH"

# What is stored, and whether the set is enough to run a matrix job
pwnproxy identity list

# Complete an identity with another host, without re-entering its credentials
pwnproxy identity add-host ana --host api.client.test

# Create or complete identities from a versioned TOML file (credentials as ${VAR})
pwnproxy identity import --file identities.toml --dry-run
pwnproxy identity import --file identities.toml

# Delete one: the label is the item id, and the anonymous identity is not an item
pwnproxy identity remove ana
```

| Command | Route |
|---|---|
| `add --label L [--role-note T] [--host H]* [--cookie C]* [--authorization A] [--marker M]* [--refresh-method M] [--refresh-url U] [--refresh-body B] [--refresh-extract F]` | `POST /api/v1/plugins/authorization-matrix/collections/identities` |
| `list` | `GET …/collections/identities` + `POST …/actions/validate_identities` |
| `remove L` | `DELETE …/collections/identities/{L}` |
| `add-host L --host H...` | `GET` the collection, fuse the hosts, `PATCH …/collections/identities/{L}` |
| `import --file F [--dry-run]` | `POST …/actions/identities_import` with an **absolute** path |

`pwnproxy identity add` prints two lines; the count and the host list are the server's (it stores the
canonical host, so `APP.Client.Test:443` comes back as `app.client.test`):

```text
Identity 'ana' registered (1 of 4 authenticated identities in use).
Hosts: app.client.test (credentials are sent nowhere else).
```

`--host`, `--cookie` and `--marker` repeat; repeated `--cookie` values become one header joined with
`; `. Only the keys named on the command line travel, except `label`, `role_note` and `hosts`, which
always do — an empty `hosts` is the plugin's own `422` (`Identity 'ana' declares no host…`), which is
the message the operator needs.

`pwnproxy identity list` prints one tab-separated line per authenticated identity — the columns of the
plugin's own `IdentitySummary.render_line`: label, `state`, `credentials`, `refresh`, `markers`,
`hosts`, `role` — and then the verdict:

```text
ana	state=active	credentials=yes	refresh=no	markers=0	hosts=app.client.test	role=tenant-a user
bia	state=expired	credentials=yes	refresh=yes	markers=2	hosts=none	role=-
ready: 3 identities, 2 authenticated.
```

- The anonymous identity always exists and is **not** an item of the collection, so it has no line;
  the `identities` count of the closing line includes it.
- A credential reads `yes`/`no` (what `credentials=` says), never its value: the API sends
  `{"set": bool}` for a secret and the CLI reads only that flag.
- Not ready prints the server's reason and **still exits `0`**:
  `not ready: The matrix needs at least 2 identities: … No request was sent.` The same line answers
  while the plugin is off: `not ready: plugin 'authorization-matrix' is not loaded`.

`pwnproxy identity add-host` is a read-fuse-write: the contract has no "append to an array" verb, so
the hosts the identity already declares are read from the collection, the new ones are appended
without repeating an existing entry, and the whole list goes back in a partial `PATCH`. The line
prints the list the server stored:

```text
Identity 'ana' may now be used on: app.client.test, api.client.test.
```

`pwnproxy identity import` takes a versioned TOML file: it declares hosts, markers and the refresh
recipe and carries **no secret**, only `${VAR}` references. Those are resolved in the **API**
process, not in this shell — the server's own note says so — and the path travels absolute because
that process may run in another directory:

```text
Dry run: nothing was written.
ana: created, hosts=app.client.test, variables=ANA_COOKIE
bia: updated, hosts=none, variables=none
environment: prod
The ${VAR} references of the file were resolved from the environment of the API process, not from the client that called the action.
/home/you/identities.toml: 2 identit(ies), 1 created, 1 updated.
```

The `environment:` line appears only when the file declares one, and the `Dry run:` header only with
`--dry-run` (which sends `dry_run: true` and writes nothing).

**Exit codes.** `0` success — `list` included, `ready` or `not ready`. `2` the identity configuration
was refused: the API's `4xx`/`5xx` with its `detail` on stderr (`field: message` for a `422`, the
token explanation for a `401`, `collection 'identities' is full (max 4 items)` for the fifth
identity), and a usage error of the command itself (Click's own `2`: a missing `--label` or `--host`).
`1` the API was not reached at all (`Cannot reach the pwnproxy API (…) — is it running?`) or the
environment names an invalid base: nothing was decided. Like every other command, this family uses no
code of its own.

## pwnproxy import burp

Import Burp Suite configuration.

```bash
pwnproxy import burp --config burp-config.json
```

Imports the target scope (include/exclude URL rules) from a Burp Suite JSON export and writes them to `~/.pwnproxy/burp_scope.json`.
