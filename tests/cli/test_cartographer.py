"""``pwnproxy cartographer``: the CLI as a client of the map contract.

The command talks to the API with the ``full`` token (so ``--extension-dir``
is allowed here, unlike in the MCP), waits for the task it started, and prints
what the server renders: the task ``result`` summary for ``run``, the map body
for ``map``. So the interesting cases are: the polling sequence
(``queued -> running -> completed``), a policy ``409`` whose
``TargetBlockedDetail.message`` must be shown verbatim, a failed task that
exits ``1`` with the server's own error, and ``map --format table`` vs
``--format json`` over **exactly the same** server dict — the table being the
readable projection of that dict (no fake zeros without a run, no internal
ids in the table).

The API is an ``httpx.MockTransport`` behind the real
:func:`pwnproxy.shared.api_client.create_sync_api_client`, so the Bearer token,
the base URL and the request bodies are the ones the CLI really builds.
"""

from __future__ import annotations

import json
import re

import httpx
import pytest
from typer.testing import CliRunner

from apps.terminal.cli import app
from apps.terminal.cli import cartographer as cli
from pwnproxy.shared.api_client import create_sync_api_client
from pwnproxy.shared.api_token import write_token

#: The ``full`` token the CLI has to send; it goes to a temporary config dir.
FULL_TOKEN = "cli-full-token-8d2f1c"

RUN_PATH = "/api/v1/cartographer/run"
MAP_PATH = "/api/v1/cartographer/map"
TASK_PATH = "/api/v1/tasks/task-1"

#: The blocked-target sentence the API sends with a policy ``409``
#: (``TargetBlockedDetail.message``: display-ready, shown verbatim).
BLOCKED_MESSAGE = "Static fetching is blocked: the scope gate is closed for this session."

#: One cartographer run summary, as the API persists it (``result`` of the task).
SUMMARY = {
    "run_id": "run-1",
    "session_id": "sess-1",
    "status": "completed",
    "llm_status": "skipped",
    "llm_note": "",
    "started_at": "2026-12-22T10:00:00+00:00",
    "finished_at": "2026-12-22T10:00:05+00:00",
    "bundles_scanned": 3,
    "bundles_from_cache": 1,
    "bundles_truncated": 0,
    "static_assets_fetched": 2,
    "slices_total": 12,
    "shadow_endpoints_count": 4,
    "blocked_endpoints_count": 2,
    "unsent_ghost_fields_count": 3,
    "blind_write_fields_count": 1,
    "lazy_chunks_hidden_count": 2,
    "websockets_count": 1,
    "high_risk_boundaries_count": 0,
}

#: The rendering contract of the summary block: one line per counter the
#: summary carries, the label padded to 22 columns, then the value — in the
#: order the CLI documents. Values come from :data:`SUMMARY` (the fixture),
#: not from the implementation's output.
EXPECTED_SUMMARY = "\n".join(
    [
        f"{'Run:':<22}run-1",
        f"{'Session:':<22}sess-1",
        f"{'Status:':<22}completed",
        f"{'LLM:':<22}skipped",
        f"{'Bundles:':<22}3 scanned, 1 from cache, 0 truncated",
        f"{'Static fetched:':<22}2",
        f"{'Slices:':<22}12",
        f"{'Endpoints:':<22}4 shadow, 2 blocked",
        f"{'Ghost fields:':<22}3 unsent, 1 blind-write",
        f"{'Lazy chunks hidden:':<22}2",
        f"{'WebSockets:':<22}1",
        f"{'High-risk boundaries:':<22}0",
    ]
) + "\n"

#: A map response with one run recorded, as ``GET /cartographer/map`` returns
#: it: every section populated, plus the internal ids the table must not show.
MAP_WITH_RUN = {
    "has_run": True,
    "run_id": "run-1",
    "summary": SUMMARY,
    "endpoints": [
        {
            "kind": "shadow",
            "method": "POST",
            "host": "api.app.test",
            "path_template": "/admin/purge",
            "risk": "high",
            "required_gates": ["role:admin"],
            "hit_count": 0,
        },
        {
            "kind": "blocked",
            "method": "GET",
            "host": "api.app.test",
            "path_template": "/internal/debug",
            "risk": "medium",
            "required_gates": [],
            "hit_count": 0,
        },
    ],
    "ghost_fields": [
        {
            "direction": "unsent_entity_field",
            "entity_family": "profile",
            "write_method": "PATCH",
            "write_host": "api.app.test",
            "write_path_template": "/v1/me",
            "read_host": "api.app.test",
            "read_path_template": "/v1/me",
            "field_key": "is_admin",
            "inferred_value_type": "boolean",
            "classification": "high",
            "sample_write_flow_id": 42,
            "sample_read_flow_id": 43,
        },
    ],
    "chunks": [
        {
            "chunk_url": "https://app.test/static/chunk-7.js",
            "from_asset": "https://app.test/main.js",
            "chunk_label": "chunk-7",
            "priority_score": 8,
            "loaded_in_traffic": False,
            "truncated_in_traffic": False,
            "sourcemap_status": "none",
        },
    ],
    "websockets": [
        {
            "scheme": "wss",
            "url_template": "wss://app.test/live/{channel}",
            "source_asset": "main.js",
            "inband_actions": ["subscribe", "ping"],
            "auth_mode": "cookie",
        },
    ],
    "boundaries": [
        {
            "boundary_type": "postmessage",
            "source_asset": "main.js",
            "offset": 12345,
            "callback_name": "onParent",
            "callback_resolved_hops": 2,
            "war_exposed": True,
            "checks_origin": False,
            "forwards_to_ipc": True,
            "nullable_strict_equality_risk": True,
            "risk": "high",
        },
    ],
}

#: The same endpoint before any run: ``has_run: false``, no fake zeros.
EMPTY_MAP = {
    "has_run": False,
    "run_id": None,
    "summary": None,
    "endpoints": [],
    "ghost_fields": [],
    "chunks": [],
    "websockets": [],
    "boundaries": [],
}


class FakeApi:
    """An in-memory API behind ``httpx.MockTransport``.

    A route maps to one reply or to a list of replies (consumed in order, the
    last one repeats) so a polling sequence can be served from one path. An
    unregistered route answers ``599`` so a wrong URL in the CLI fails the
    test instead of passing silently.
    """

    def __init__(self) -> None:
        self.replies: dict[tuple[str, str], object] = {}
        self.seen: list[dict[str, object]] = []

    def handler(self, request):
        body = json.loads(request.content) if request.content else None
        self.seen.append(
            {
                "method": request.method,
                "path": request.url.path,
                "query": dict(request.url.params),
                "body": body,
                "authorization": request.headers.get("Authorization"),
            }
        )
        queued = self.replies.get((request.method, request.url.path))
        if queued is None:
            return httpx.Response(
                599,
                json={"detail": f"unexpected {request.method} {request.url.path}"},
                request=request,
            )
        reply = queued
        if isinstance(queued, list):
            # A list of replies is consumed in order; the last one repeats, so
            # a polling sequence can be served from a single route.
            reply = queued.pop(0) if len(queued) > 1 else queued[0]
        status, detail = reply
        if status == 204:
            return httpx.Response(204, request=request)
        return httpx.Response(status, json=detail, request=request)

    def routes(self) -> list[tuple[str, str, object]]:
        """The requests made, as ``(method, path, body)`` (no token in the way)."""
        return [(r["method"], r["path"], r["body"]) for r in self.seen]


@pytest.fixture
def api(tmp_path, monkeypatch):
    """Serve the CLI from :class:`FakeApi` (the real client, a mock transport).

    The ``full`` token lives in a **temporary** config dir: the CLI reads the
    token from the file, and nothing here may touch ``~/.pwnproxy``.
    """
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    write_token("full", FULL_TOKEN)
    fake = FakeApi()

    def transport_client(**kwargs):
        return create_sync_api_client(transport=httpx.MockTransport(fake.handler), **kwargs)

    monkeypatch.setattr(cli, "create_sync_api_client", transport_client)
    return fake


def run(*args: str):
    """Invoke ``pwnproxy cartographer …`` the way the shell does."""
    return CliRunner().invoke(app, ["cartographer", *args])


#: The body ``run`` posts by default (``extension_dir`` travels as ``null``).
DEFAULT_BODY = {
    "fetch_static_assets": False,
    "use_llm": False,
    "max_llm_slices": 40,
    "max_static_requests": 35,
    "extension_dir": None,
}


# ------------------------------------------------------------------------ run


def test_run_waits_and_prints_the_summary_table(api):
    """The polling sequence ``queued -> running -> completed`` ends in the table."""
    api.replies[("POST", RUN_PATH)] = (202, {"task_id": "task-1", "status": "queued"})
    api.replies[("GET", TASK_PATH)] = [
        (200, {"task_id": "task-1", "status": "queued"}),
        (200, {"task_id": "task-1", "status": "running"}),
        (200, {"task_id": "task-1", "status": "completed", "result": SUMMARY}),
    ]

    result = run("run", "--poll-interval", "0.01")

    assert result.exit_code == 0
    assert api.routes() == [
        ("POST", RUN_PATH, DEFAULT_BODY),
        ("GET", TASK_PATH, None),
        ("GET", TASK_PATH, None),
        ("GET", TASK_PATH, None),
    ]
    assert {request["authorization"] for request in api.seen} == {f"Bearer {FULL_TOKEN}"}
    assert result.output == EXPECTED_SUMMARY


def test_run_wait_json_prints_the_summary_json(api):
    """``--format json`` is the summary dict, verbatim and machine-readable."""
    api.replies[("POST", RUN_PATH)] = (202, {"task_id": "task-1", "status": "queued"})
    api.replies[("GET", TASK_PATH)] = (
        200,
        {"task_id": "task-1", "status": "completed", "result": SUMMARY},
    )

    result = run("run", "--format", "json", "--poll-interval", "0.01")

    assert result.exit_code == 0
    assert result.output == json.dumps(SUMMARY, indent=2) + "\n"


def test_run_no_wait_prints_the_task_id(api):
    """``--no-wait`` does not poll: it hands back the task and leaves."""
    api.replies[("POST", RUN_PATH)] = (202, {"task_id": "task-1", "status": "queued"})

    result = run("run", "--no-wait")

    assert result.exit_code == 0
    assert api.routes() == [("POST", RUN_PATH, DEFAULT_BODY)]
    assert result.output == "Task:    task-1\nStatus:  queued\n"


def test_run_no_wait_json_prints_the_task_payload(api):
    api.replies[("POST", RUN_PATH)] = (202, {"task_id": "task-1", "status": "queued"})

    result = run("run", "--no-wait", "--format", "json")

    assert result.exit_code == 0
    assert api.routes() == [("POST", RUN_PATH, DEFAULT_BODY)]
    assert result.output == json.dumps(
        {"task_id": "task-1", "status": "queued"}, indent=2
    ) + "\n"


def test_run_extension_dir_travels_in_the_body(api):
    """The CLI holds the ``full`` token, so a human **can** scan an extension."""
    api.replies[("POST", RUN_PATH)] = (202, {"task_id": "task-1", "status": "queued"})

    result = run("run", "--no-wait", "--extension-dir", "C:/extensions/my-ext")

    assert result.exit_code == 0
    assert api.routes() == [
        ("POST", RUN_PATH, {**DEFAULT_BODY, "extension_dir": "C:/extensions/my-ext"})
    ]


def test_run_409_shows_the_blocked_message_verbatim(api):
    """A policy ``409`` is ``TargetBlockedDetail``: its ``message``, not a code."""
    api.replies[("POST", RUN_PATH)] = (
        409,
        {"detail": {"reason": "scope_off", "message": BLOCKED_MESSAGE, "urls": []}},
    )

    result = run("run")

    assert (result.exit_code, result.output) == (1, f"{BLOCKED_MESSAGE}\n")
    assert "Traceback" not in result.output
    assert api.routes() == [("POST", RUN_PATH, DEFAULT_BODY)]


def test_run_failed_task_shows_the_server_error_and_exits_1(api):
    api.replies[("POST", RUN_PATH)] = (202, {"task_id": "task-1", "status": "queued"})
    api.replies[("GET", TASK_PATH)] = [
        (200, {"task_id": "task-1", "status": "queued"}),
        (200, {"task_id": "task-1", "status": "failed", "error": "Traffic engine not available"}),
    ]

    result = run("run", "--poll-interval", "0.01")

    assert result.exit_code == 1
    assert "Traffic engine not available" in result.output
    assert "Traceback" not in result.output


def test_run_cancelled_task_without_error_exits_1(api):
    api.replies[("POST", RUN_PATH)] = (202, {"task_id": "task-1", "status": "queued"})
    api.replies[("GET", TASK_PATH)] = (200, {"task_id": "task-1", "status": "cancelled"})

    result = run("run", "--poll-interval", "0.01")

    assert result.exit_code == 1
    assert result.output == "Run cancelled without a server message.\n"


def test_run_without_task_result_falls_back_to_the_map(api):
    """A task that carries no result reads the summary from the map endpoint."""
    api.replies[("POST", RUN_PATH)] = (202, {"task_id": "task-1", "status": "queued"})
    api.replies[("GET", TASK_PATH)] = (
        200,
        {"task_id": "task-1", "status": "completed", "result": None},
    )
    api.replies[("GET", MAP_PATH)] = (
        200,
        {"has_run": True, "run_id": "run-1", "summary": SUMMARY,
         "endpoints": [], "ghost_fields": [], "chunks": [],
         "websockets": [], "boundaries": []},
    )

    result = run("run", "--poll-interval", "0.01")

    assert result.exit_code == 0
    assert api.routes()[:2] == [
        ("POST", RUN_PATH, DEFAULT_BODY),
        ("GET", TASK_PATH, None),
    ]
    assert api.seen[2]["method"] == "GET" and api.seen[2]["path"] == MAP_PATH
    assert api.seen[2]["query"] == {"section": "summary"}
    assert result.output == EXPECTED_SUMMARY


# ------------------------------------------------------------------------- map


def test_map_table_without_a_run_says_so_in_words(api):
    """No run yet: a sentence, never a table of fake zeros."""
    api.replies[("GET", MAP_PATH)] = (200, EMPTY_MAP)

    result = run("map")

    assert (result.exit_code, result.output) == (
        0,
        "No cartographer map recorded for this session yet — "
        "run 'pwnproxy cartographer run' first.\n",
    )


def test_map_json_without_a_run_is_the_verbatim_body(api):
    api.replies[("GET", MAP_PATH)] = (200, EMPTY_MAP)

    result = run("map", "--format", "json")

    assert result.exit_code == 0
    assert result.output == json.dumps(EMPTY_MAP, indent=2) + "\n"


def test_map_table_and_json_render_the_same_populated_dict(api):
    """Scenario «Los tres transportes entregan el mismo mapa»: one dict in,
    the JSON body verbatim out, the table as its readable projection."""
    api.replies[("GET", MAP_PATH)] = (200, MAP_WITH_RUN)

    table = run("map", "--format", "table")
    json_result = run("map", "--format", "json")

    assert table.exit_code == json_result.exit_code == 0
    # One GET per invocation, same route and same (default) params.
    assert len(api.seen) == 2
    assert all(r["path"] == MAP_PATH for r in api.seen)
    assert all(r["query"] == {"section": "all", "limit": "100", "offset": "0"} for r in api.seen)

    # JSON: the server dict, verbatim.
    assert json_result.output == json.dumps(MAP_WITH_RUN, indent=2) + "\n"

    # Table: the summary block first, then one block per populated section.
    lines = table.output.splitlines()
    assert table.output.startswith(EXPECTED_SUMMARY)
    assert "Endpoints (2)" in lines
    assert "Ghost fields (1)" in lines
    assert "Chunks (1)" in lines
    assert "WebSockets (1)" in lines
    assert "Boundaries (1)" in lines

    endpoint_rows = [line for line in lines if "/admin/purge" in line or "/internal/debug" in line]
    assert len(endpoint_rows) == 2
    assert any("shadow" in line and "high" in line and "POST" in line for line in endpoint_rows)
    assert any("blocked" in line and "medium" in line and "GET" in line for line in endpoint_rows)

    ghost_row = next(line for line in lines if "is_admin" in line)
    assert "unsent_entity_field" in ghost_row
    assert "PATCH" in ghost_row and "/v1/me" in ghost_row
    assert "boolean" in ghost_row

    chunk_row = next(line for line in lines if "chunk-7.js" in line)
    assert "chunk-7" in chunk_row and "8" in chunk_row and "none" in chunk_row

    websocket_header = next(line for line in lines if line.strip().startswith("scheme"))
    assert "asset" in websocket_header
    websocket_row = next(line for line in lines if "live/{channel}" in line)
    assert "wss" in websocket_row and "cookie" in websocket_row
    assert "subscribe, ping" in websocket_row
    assert "main.js" in websocket_row  # asset column

    boundary_header = next(line for line in lines if line.strip().startswith("type"))
    assert "asset" in boundary_header
    boundary_row = next(line for line in lines if "postmessage" in line)
    assert "onParent" in boundary_row and "high" in boundary_row
    assert "main.js" in boundary_row  # asset column
    # war_exposed/forwards_to_ipc/nullable risk are yes; checks_origin is no.
    assert boundary_row.count("yes") == 3 and "no" in boundary_row

    # Internal ids and raw snippets never reach the table.
    assert not re.search(r"\b42\b", table.output)
    assert not re.search(r"\b43\b", table.output)
    assert not re.search(r"\b12345\b", table.output)
    assert "sample_" not in table.output
    assert "snippet" not in table.output


def test_short_asset_is_a_readable_bounded_projection():
    """The pure truncation contract of the ``asset`` table column."""
    assert cli._short_asset(None) == "-"
    assert cli._short_asset("") == "-"
    assert cli._short_asset("   ") == "-"
    assert cli._short_asset("main.js") == "main.js"
    # A long URL keeps ``host/.../<tail>`` within the bound.
    long_url = (
        "https://cdn.app.example.com/static/js/build/chunks/"
        "vendor/charting-library.bundle.min.js"
    )
    short = cli._short_asset(long_url)
    assert len(short) == 56
    assert short.startswith("cdn.app.example.com/...")
    assert short.endswith("charting-library.bundle.min.js")
    # A long relative path keeps ``...<tail>``.
    long_rel = "vendor/" + "deep/" * 20 + "charting-library.bundle.min.js"
    short_rel = cli._short_asset(long_rel)
    assert len(short_rel) == 56
    assert short_rel.startswith("...")
    assert short_rel.endswith("charting-library.bundle.min.js")


def test_map_table_truncates_long_assets_while_json_keeps_them(api):
    """Tables show a readable bounded asset; JSON keeps the server dict intact."""
    long_url = (
        "https://cdn.app.example.com/static/js/build/chunks/"
        "vendor/charting-library.bundle.min.js"
    )
    long_rel = "vendor/" + "deep/" * 20 + "charting-library.bundle.min.js"
    long_map = {
        "has_run": True,
        "run_id": "run-1",
        "summary": SUMMARY,
        "endpoints": [],
        "ghost_fields": [],
        "chunks": [],
        "websockets": [
            {
                "scheme": "wss",
                "url_template": "wss://app.test/live/{channel}",
                "source_asset": long_url,
                "inband_actions": ["ping"],
                "auth_mode": "cookie",
            },
        ],
        "boundaries": [
            {
                "boundary_type": "postmessage",
                "source_asset": long_rel,
                "offset": 7,
                "callback_name": "onMsg",
                "callback_resolved_hops": 0,
                "war_exposed": True,
                "checks_origin": False,
                "forwards_to_ipc": False,
                "nullable_strict_equality_risk": False,
                "risk": "high",
            },
        ],
    }
    api.replies[("GET", MAP_PATH)] = (200, long_map)

    table = run("map", "--format", "table")
    json_result = run("map", "--format", "json")

    assert table.exit_code == json_result.exit_code == 0
    # Table: readable truncation; the full values never reach it.
    assert "cdn.app.example.com/..." in table.output
    assert "charting-library.bundle.min.js" in table.output
    assert long_url not in table.output
    assert long_rel not in table.output
    websocket_row = next(line for line in table.output.splitlines() if "live/{channel}" in line)
    assert "cdn.app.example.com/..." in websocket_row
    boundary_row = next(line for line in table.output.splitlines() if "postmessage" in line)
    assert "..." in boundary_row and "onMsg" in boundary_row
    # JSON: the server dict verbatim, assets complete.
    assert json_result.output == json.dumps(long_map, indent=2) + "\n"


def test_map_sends_the_filters_as_query_params(api):
    api.replies[("GET", MAP_PATH)] = (200, EMPTY_MAP)

    result = run(
        "map",
        "--section", "endpoints",
        "--risk", "high",
        "--host", "api.app.test",
        "--limit", "10",
        "--offset", "5",
        "--run-id", "run-9",
    )

    assert result.exit_code == 0
    assert api.seen[0]["query"] == {
        "section": "endpoints",
        "risk": "high",
        "host": "api.app.test",
        "limit": "10",
        "offset": "5",
        "run_id": "run-9",
    }


#: Map with categories, grouped candidate hosts and the eight category counters.
MAP_WITH_CATEGORIES = {
    "has_run": True,
    "run_id": "run-1",
    "summary": SUMMARY,
    "endpoints": [
        {
            "kind": "shadow",
            "method": "GET",
            "host": "app.acme.example",
            "path_template": "/api/items",
            "risk": "medium",
            "category": "in_scope",
            "host_source": "page",
            "candidate_hosts": ["app.acme.example", "acme.saashost.test"],
            "can_target": True,
            "required_gates": [],
            "hit_count": 0,
        },
        {
            "kind": "blocked",
            "method": "GET",
            "host": "single.example.test",
            "path_template": "/api/one",
            "risk": "high",
            "category": "third_party",
            "host_source": "literal",
            "candidate_hosts": ["single.example.test"],
            "can_target": False,
            "required_gates": [],
            "hit_count": 1,
        },
    ],
    "ghost_fields": [],
    "chunks": [],
    "websockets": [],
    "boundaries": [],
    "category_counts": {
        "in_scope": 1,
        "related": 0,
        "unknown": 0,
        "third_party": 2,
        "static": 1,
        "noise": 1,
        "out_of_scope": 0,
        "unconfirmed": 0,
    },
}


def test_map_sends_category_and_include_hidden_as_query_params(api):
    api.replies[("GET", MAP_PATH)] = (200, EMPTY_MAP)

    result = run("map", "--category", "third_party", "--include-hidden")

    assert result.exit_code == 0
    assert api.seen[0]["query"] == {
        "section": "all",
        "limit": "100",
        "offset": "0",
        "category": "third_party",
        "include_hidden": "true",
    }


def test_map_sends_kind_only_when_passed(api):
    api.replies[("GET", MAP_PATH)] = (200, EMPTY_MAP)

    with_kind = run("map", "--kind", "blocked")
    without_kind = run("map")

    assert with_kind.exit_code == 0
    assert without_kind.exit_code == 0
    assert api.seen[0]["query"] == {
        "section": "all",
        "limit": "100",
        "offset": "0",
        "kind": "blocked",
    }
    assert api.seen[1]["query"] == {"section": "all", "limit": "100", "offset": "0"}


def test_map_kind_rejects_unknown_values_with_the_server_message(api):
    """Same contract as ``--category``: the CLI forwards the value and prints
    the server's 400 message without a traceback."""
    detail = "kind must be one of: shadow, blocked, observed"
    api.replies[("GET", MAP_PATH)] = (400, {"detail": detail})

    result = run("map", "--kind", "banana")

    assert result.exit_code == 1
    assert result.output == f"{detail}\n"
    assert "Traceback" not in result.output
    assert api.seen[0]["query"]["kind"] == "banana"


def test_map_sends_observed_as_a_kind(api):
    """The third kind travels like any other: the server validates it."""
    api.replies[("GET", MAP_PATH)] = (200, EMPTY_MAP)

    result = run("map", "--kind", "observed")

    assert result.exit_code == 0
    assert api.seen[0]["query"] == {
        "section": "all",
        "limit": "100",
        "offset": "0",
        "kind": "observed",
    }


def test_map_hidden_line_counts_unconfirmed_with_the_other_hidden_categories(api):
    payload = {
        **MAP_WITH_CATEGORIES,
        "category_counts": {
            "in_scope": 1,
            "related": 0,
            "unknown": 0,
            "third_party": 2,
            "static": 1,
            "noise": 1,
            "out_of_scope": 0,
            "unconfirmed": 3,
        },
    }
    api.replies[("GET", MAP_PATH)] = (200, payload)

    table = run("map", "--format", "table")

    assert table.exit_code == 0
    assert (
        "Hidden endpoints: 7 (third_party 2, static 1, noise 1, unconfirmed 3)"
        in table.output.splitlines()
    )


def test_map_table_shows_category_column_hidden_count_and_candidate_suffix(api):
    api.replies[("GET", MAP_PATH)] = (200, MAP_WITH_CATEGORIES)

    table = run("map", "--format", "table")

    assert table.exit_code == 0
    lines = table.output.splitlines()
    endpoint_header = next(line for line in lines if line.strip().startswith("kind"))
    assert "category" in endpoint_header.split()
    grouped_row = next(line for line in lines if "/api/items" in line)
    assert "in_scope" in grouped_row
    # Two candidates -> primary host plus "+1"; one candidate -> no suffix.
    assert "app.acme.example +1" in grouped_row
    single_row = next(line for line in lines if "/api/one" in line)
    assert "single.example.test" in single_row
    assert "+0" not in single_row and "+1" not in single_row
    assert "Hidden endpoints: 4 (third_party 2, static 1, noise 1)" in lines


def test_map_table_without_category_counts_prints_no_hidden_line(api):
    """An older server without ``category_counts`` renders without a fake zero."""
    api.replies[("GET", MAP_PATH)] = (200, MAP_WITH_RUN)

    table = run("map", "--format", "table")

    assert table.exit_code == 0
    assert "Hidden endpoints" not in table.output


#: Map whose endpoint rows carry the ``access_varies`` flag: one route got in
#: sometimes and was denied others, one never varies.
MAP_WITH_ACCESS = {
    **MAP_WITH_CATEGORIES,
    "endpoints": [
        {
            "kind": "observed",
            "method": "GET",
            "host": "app.acme.example",
            "path_template": "/api/me",
            "risk": "medium",
            "category": "in_scope",
            "host_source": "literal",
            "candidate_hosts": ["app.acme.example"],
            "can_target": True,
            "required_gates": [],
            "hit_count": 2,
            "access_varies": True,
        },
        {
            "kind": "blocked",
            "method": "GET",
            "host": "app.acme.example",
            "path_template": "/api/admin",
            "risk": "high",
            "category": "in_scope",
            "host_source": "literal",
            "candidate_hosts": ["app.acme.example"],
            "can_target": True,
            "required_gates": [],
            "hit_count": 1,
            "access_varies": False,
        },
    ],
}


def test_map_table_access_column_appears_only_when_a_row_varies(api):
    """The ``access`` column exists because a row carries the flag: the varying
    route says ``varies``, the steady one stays empty."""
    api.replies[("GET", MAP_PATH)] = (200, MAP_WITH_ACCESS)

    table = run("map", "--format", "table")

    assert table.exit_code == 0
    lines = table.output.splitlines()
    endpoint_header = next(line for line in lines if line.strip().startswith("kind"))
    assert "access" in endpoint_header.split()
    varies_row = next(line for line in lines if "/api/me" in line)
    assert "varies" in varies_row
    steady_row = next(line for line in lines if "/api/admin" in line)
    assert "varies" not in steady_row


def test_map_table_without_access_varies_has_no_access_column(api):
    """An older answer whose rows carry no ``access_varies`` never grows the
    dead column (same rule as ``discarded``)."""
    api.replies[("GET", MAP_PATH)] = (200, MAP_WITH_CATEGORIES)

    table = run("map", "--format", "table")

    assert table.exit_code == 0
    lines = table.output.splitlines()
    endpoint_header = next(line for line in lines if line.strip().startswith("kind"))
    assert "access" not in endpoint_header.split()


#: A run summary of the new format: the three counters the update added.
SUMMARY_WITH_OBSERVED = {
    **SUMMARY,
    "observed_endpoints_count": 3,
    "unconfirmed_endpoints_count": 1,
    "traffic_rows_dropped": 12,
}


def test_run_summary_reports_observed_unconfirmed_and_dropped(api):
    """The counters the run recorded join the ``Endpoints:`` line, and the
    traffic budget cut gets its own line."""
    api.replies[("POST", RUN_PATH)] = (202, {"task_id": "task-1", "status": "queued"})
    api.replies[("GET", TASK_PATH)] = (
        200,
        {"task_id": "task-1", "status": "completed", "result": SUMMARY_WITH_OBSERVED},
    )

    result = run("run", "--poll-interval", "0.01")

    assert result.exit_code == 0
    lines = result.output.splitlines()
    assert f"{'Endpoints:':<22}4 shadow, 2 blocked, 3 observed, 1 unconfirmed" in lines
    assert f"{'Routes left out:':<22}12" in lines


def test_run_summary_of_an_old_run_says_nothing_about_the_new_counters(api):
    """The fixture ``SUMMARY`` predates the update (no keys at all): the
    ``Endpoints:`` line keeps its two counts and no dropped line appears —
    the same assertion :func:`EXPECTED_SUMMARY` makes over the whole block."""
    api.replies[("POST", RUN_PATH)] = (202, {"task_id": "task-1", "status": "queued"})
    api.replies[("GET", TASK_PATH)] = (
        200,
        {"task_id": "task-1", "status": "completed", "result": SUMMARY},
    )

    result = run("run", "--poll-interval", "0.01")

    assert result.exit_code == 0
    lines = result.output.splitlines()
    assert f"{'Endpoints:':<22}4 shadow, 2 blocked" in lines
    assert not any(line.startswith("Routes left out:") for line in lines)


def test_map_json_with_hidden_categories_is_the_verbatim_body(api):
    api.replies[("GET", MAP_PATH)] = (200, MAP_WITH_CATEGORIES)

    result = run("map", "--format", "json", "--include-hidden")

    assert result.exit_code == 0
    assert result.output == json.dumps(MAP_WITH_CATEGORIES, indent=2) + "\n"
    assert api.seen[0]["query"]["include_hidden"] == "true"


def test_map_invalid_category_reports_the_server_message_without_traceback(api):
    detail = (
        "category must be one of: in_scope, related, unknown, third_party, "
        "static, noise, out_of_scope"
    )
    api.replies[("GET", MAP_PATH)] = (400, {"detail": detail})

    result = run("map", "--category", "banana")

    assert result.exit_code == 1
    assert result.output == f"{detail}\n"
    assert "Traceback" not in result.output
    assert api.seen[0]["query"]["category"] == "banana"


def test_map_rejects_an_unknown_format(api):
    api.replies[("GET", MAP_PATH)] = (200, EMPTY_MAP)

    result = run("map", "--format", "yaml")

    assert result.exit_code == 1
    assert "--format must be 'table' or 'json'" in result.output
    assert api.seen == []

# ------------------------------------------------------------- D19 (J2c) map
#
# The consumers say what the server publishes and never recompute what is
# discarded: the CLI shows the count lines, the optional ``discarded`` column
# and the ``discards`` sub-command over the API's own envelope.

DISCARDS_PATH = "/api/v1/cartographer/discards"


def test_map_include_discarded_travels_as_a_query_param(api):
    api.replies[("GET", MAP_PATH)] = (200, EMPTY_MAP)

    result = run("map", "--include-discarded")

    assert result.exit_code == 0
    assert api.seen[0]["query"] == {
        "section": "all",
        "limit": "100",
        "offset": "0",
        "include_discarded": "true",
    }


def test_map_json_with_discarded_rows_is_the_verbatim_body(api):
    """JSON keeps the server dict untouched, including its discarded fields."""
    body = {
        **MAP_WITH_CATEGORIES,
        "discarded_count": 1,
        "discarded_new_count": 1,
        "discarded_ghost_fields_count": 0,
        "endpoints": [
            {**MAP_WITH_CATEGORIES["endpoints"][0], "discarded": True},
            MAP_WITH_CATEGORIES["endpoints"][1],
        ],
    }
    api.replies[("GET", MAP_PATH)] = (200, body)

    result = run("map", "--format", "json", "--include-discarded")

    assert result.exit_code == 0
    assert result.output == json.dumps(body, indent=2) + "\n"


def _map_with_discard_counts(**counts) -> dict:
    return {**MAP_WITH_RUN, **counts}


def test_map_discard_count_lines_follow_the_hidden_line(api):
    api.replies[("GET", MAP_PATH)] = (
        200,
        _map_with_discard_counts(
            category_counts={"in_scope": 2, "third_party": 1},
            discarded_count=42,
            discarded_new_count=3,
            discarded_ghost_fields_count=2,
        ),
    )

    result = run("map", "--include-discarded")

    assert result.exit_code == 0
    lines = result.output.splitlines()
    hidden_index = lines.index("Hidden endpoints: 1 (third_party 1)")
    assert lines[hidden_index + 1 : hidden_index + 3] == [
        "Discarded endpoints: 42 (3 new since the decision)",
        "Discarded ghost fields: 2",
    ]


def test_map_discard_new_count_zero_has_no_suffix(api):
    api.replies[("GET", MAP_PATH)] = (
        200,
        _map_with_discard_counts(
            discarded_count=42,
            discarded_new_count=0,
            discarded_ghost_fields_count=0,
        ),
    )

    result = run("map", "--include-discarded")

    assert result.exit_code == 0
    assert "Discarded endpoints: 42\n" in result.output
    assert "new since the decision" not in result.output
    assert "Discarded ghost fields" not in result.output


def test_map_discard_new_count_null_says_unknown(api):
    api.replies[("GET", MAP_PATH)] = (
        200,
        _map_with_discard_counts(
            discarded_count=42,
            discarded_new_count=None,
            discarded_ghost_fields_count=2,
        ),
    )

    result = run("map", "--include-discarded")

    assert result.exit_code == 0
    assert (
        "Discarded endpoints: 42 (new since the decision: unknown)\n" in result.output
    )
    assert "Discarded ghost fields: 2\n" in result.output


def test_map_without_discard_counts_prints_no_discard_line(api):
    """Absent or zero counters stay silent, like the hidden-categories line."""
    api.replies[("GET", MAP_PATH)] = (
        200,
        _map_with_discard_counts(
            discarded_count=0,
            discarded_new_count=3,
            discarded_ghost_fields_count=0,
        ),
    )

    result = run("map", "--format", "table")
    assert result.exit_code == 0
    assert "Discarded" not in result.output

    api.replies[("GET", MAP_PATH)] = (200, MAP_WITH_RUN)
    legacy = run("map", "--format", "table")
    assert legacy.exit_code == 0
    assert "Discarded" not in legacy.output


def test_map_discarded_column_only_when_a_row_is_marked(api):
    api.replies[("GET", MAP_PATH)] = (
        200,
        {
            **MAP_WITH_CATEGORIES,
            "endpoints": [
                {**MAP_WITH_CATEGORIES["endpoints"][0], "discarded": True},
                {**MAP_WITH_CATEGORIES["endpoints"][1], "discarded": False},
            ],
        },
    )

    result = run("map", "--include-discarded")

    assert result.exit_code == 0
    lines = result.output.splitlines()
    header = next(line for line in lines if line.strip().startswith("kind"))
    assert re.split(r" {2,}", header.strip())[-1] == "discarded"
    marked_row = next(line for line in lines if "/api/items" in line)
    plain_row = next(line for line in lines if "/api/one" in line)
    assert re.split(r" {2,}", marked_row.strip())[-1] == "yes"
    assert re.split(r" {2,}", plain_row.strip())[-1] == "no"


def test_map_discarded_column_absent_when_no_row_is_marked(api):
    api.replies[("GET", MAP_PATH)] = (
        200,
        {
            **MAP_WITH_CATEGORIES,
            "endpoints": [
                {**MAP_WITH_CATEGORIES["endpoints"][0], "discarded": False},
                MAP_WITH_CATEGORIES["endpoints"][1],
            ],
        },
    )

    result = run("map", "--include-discarded")

    assert result.exit_code == 0
    header = next(
        line for line in result.output.splitlines() if line.strip().startswith("kind")
    )
    assert "discarded" not in header.split()


def test_map_ghost_fields_discarded_column_only_when_marked(api):
    ghost = MAP_WITH_RUN["ghost_fields"][0]
    api.replies[("GET", MAP_PATH)] = (
        200,
        {**MAP_WITH_RUN, "ghost_fields": [{**ghost, "discarded": True}]},
    )

    marked = run("map", "--include-discarded")
    assert marked.exit_code == 0
    header = next(
        line
        for line in marked.output.splitlines()
        if line.strip().startswith("direction")
    )
    cells = re.split(r" {2,}", header.strip())
    assert cells == ["direction", "risk", "field", "write", "read", "type", "discarded"]
    row = next(line for line in marked.output.splitlines() if "is_admin" in line)
    assert re.split(r" {2,}", row.strip())[-1] == "yes"

    api.replies[("GET", MAP_PATH)] = (200, MAP_WITH_RUN)
    unmarked = run("map", "--include-discarded")
    assert unmarked.exit_code == 0
    header = next(
        line
        for line in unmarked.output.splitlines()
        if line.strip().startswith("direction")
    )
    assert "discarded" not in header.split()


# -------------------------------------------------------- D19 (J2c) discards


def _discard_item(**overrides) -> dict:
    item = {
        "id": 7,
        "host": "app.acme.example",
        "path_prefix": "/static",
        "node": "in_scope|app.acme.example|/static",
        "reason": "static_content",
        "reason_label": "Static content",
        "detail": "",
        "status": "active",
        "created_by": "user",
        "created_at": "2026-12-27T10:00:00+00:00",
        "decided_by": "user",
        "decided_at": "2026-12-27T10:05:00+00:00",
        "rows_at_decision": 42,
        "endpoint_count": 42,
        "shared_count": 0,
        "risk_counts": {"high": 1, "medium": 41, "low": 0},
        "new_since_count": 0,
        "can_confirm": False,
        "can_reject": False,
        "can_revoke": True,
    }
    item.update(overrides)
    return item


def _discards_envelope(items: list[dict], **overrides) -> dict:
    envelope = {
        "reasons": [
            {"key": "static_content", "label": "Static content", "requires_detail": False},
            {"key": "other", "label": "Other", "requires_detail": True},
        ],
        "counts": {"proposed": 2, "active": 5, "rejected": 0, "revoked": 1},
        "total": len(items),
        "items": items,
    }
    envelope.update(overrides)
    return envelope


def _cells(line: str) -> list[str]:
    """Split one table line into its cells (cells never hold two spaces)."""
    return re.split(r" {2,}", line.strip())


def test_discards_list_sends_default_pagination_and_json_is_verbatim(api):
    envelope = _discards_envelope([_discard_item()])
    api.replies[("GET", DISCARDS_PATH)] = (200, envelope)

    result = run("discards", "list", "--format", "json")

    assert result.exit_code == 0
    assert api.seen[0]["method"] == "GET"
    assert api.seen[0]["query"] == {"limit": "200", "offset": "0"}
    assert result.output == json.dumps(envelope, indent=2) + "\n"


def test_discards_list_sends_status_limit_and_offset(api):
    api.replies[("GET", DISCARDS_PATH)] = (200, _discards_envelope([]))

    result = run(
        "discards", "list", "--status", "proposed", "--limit", "10", "--offset", "20"
    )

    assert result.exit_code == 0
    assert api.seen[0]["query"] == {
        "limit": "10",
        "offset": "20",
        "status": "proposed",
    }


def test_discards_list_empty_sentences(api):
    api.replies[("GET", DISCARDS_PATH)] = (200, _discards_envelope([]))

    no_filter = run("discards", "list")
    with_status = run("discards", "list", "--status", "active")

    assert (no_filter.exit_code, no_filter.output) == (
        0,
        "No discards recorded for this session.\n",
    )
    assert (with_status.exit_code, with_status.output) == (0, "No active discards.\n")


def test_discards_list_offset_past_the_end_says_the_page_is_empty(api):
    """An empty page of a non-empty session must not say there are no discards."""
    api.replies[("GET", DISCARDS_PATH)] = (
        200,
        _discards_envelope([], counts={"proposed": 2, "active": 5, "rejected": 0, "revoked": 1}, total=100),
    )

    past_end = run("discards", "list", "--offset", "200")
    filtered = run("discards", "list", "--status", "active", "--offset", "200")

    assert (past_end.exit_code, past_end.output) == (
        0,
        "No discards on this page (100 in total).\n",
    )
    assert (filtered.exit_code, filtered.output) == (
        0,
        "No discards on this page (100 in total).\n",
    )
    assert api.seen[0]["query"] == {"limit": "200", "offset": "200"}
    assert api.seen[1]["query"] == {
        "limit": "200",
        "offset": "200",
        "status": "active",
    }


def test_discards_list_table_renders_counts_columns_and_cells(api):
    items = [
        _discard_item(
            id=12,
            status="proposed",
            created_by="agent",
            path_prefix="/static",
            endpoint_count=42,
            shared_count=5,
            risk_counts={"high": 1, "medium": 41, "low": 0},
            new_since_count=None,
            reason="static_content",
            reason_label="Static content",
        ),
        _discard_item(
            id=9,
            status="active",
            host="app.acme.example",
            path_prefix="",
            endpoint_count=3,
            shared_count=0,
            risk_counts={"low": 3},
            new_since_count=2,
            reason="dead_route",
            reason_label="Dead route",
            detail="Confirmed with the owner on 26/12",
        ),
        _discard_item(
            id=8,
            status="active",
            host="app.acme.example",
            path_prefix="/api/legacy",
            endpoint_count=1,
            risk_counts={"high": 1},
            new_since_count=None,
            reason="already_tested",
            reason_label="Already tested",
        ),
        _discard_item(
            id=4,
            status="rejected",
            host="",
            path_prefix="/admin",
            endpoint_count=0,
            risk_counts={},
            new_since_count=5,
            reason="telemetry",
            reason_label="Telemetry",
            created_by="agent",
        ),
    ]
    api.replies[("GET", DISCARDS_PATH)] = (200, _discards_envelope(items))

    result = run("discards", "list")

    assert result.exit_code == 0
    lines = result.output.splitlines()
    assert lines[0] == "Proposed: 2  Active: 5  Rejected: 0  Revoked: 1"
    assert _cells(lines[1]) == [
        "id",
        "status",
        "branch",
        "hides",
        "shared",
        "risk",
        "new",
        "reason",
        "by",
    ]
    rows = [line for line in lines if re.match(r"\s+\d+\s{2}", line)]
    assert [_cells(row) for row in rows] == [
        [
            "12",
            "proposed",
            "app.acme.example/static",
            "42",
            "5",
            "high 1, medium 41",
            "-",
            "Static content",
            "agent",
        ],
        [
            "9",
            "active",
            "app.acme.example (whole host)",
            "3",
            "0",
            "low 3",
            "2",
            "Dead route",
            "user",
        ],
        [
            "8",
            "active",
            "app.acme.example/api/legacy",
            "1",
            "0",
            "high 1",
            "unknown",
            "Already tested",
            "user",
        ],
        [
            "4",
            "rejected",
            "(no host)/admin",
            "0",
            "0",
            "-",
            "-",
            "Telemetry",
            "agent",
        ],
    ]
    # The detail goes whole on its own line right under its own row.
    detail_index = lines.index("  detail: Confirmed with the owner on 26/12")
    assert lines[detail_index - 1] == rows[1]
    assert sum(1 for line in lines if line.startswith("  detail:")) == 1


def test_discards_list_pagination_hint_only_when_more_rows(api):
    api.replies[("GET", DISCARDS_PATH)] = (
        200,
        _discards_envelope([_discard_item()], total=340),
    )

    more = run("discards", "list")
    assert more.exit_code == 0
    assert more.output.splitlines()[-1] == (
        "Showing 1 of 340 - use --offset to see more"
    )

    api.replies[("GET", DISCARDS_PATH)] = (
        200,
        _discards_envelope([_discard_item()], total=1),
    )
    complete = run("discards", "list", "--offset", "0")
    assert complete.exit_code == 0
    assert "Showing" not in complete.output


def test_discards_list_without_counts_still_renders_the_table(api):
    """An answer without ``counts`` renders the table without a fake tally."""
    envelope = {"total": 1, "items": [_discard_item()]}
    api.replies[("GET", DISCARDS_PATH)] = (200, envelope)

    result = run("discards", "list")

    assert result.exit_code == 0
    lines = result.output.splitlines()
    assert lines[0].strip().startswith("id")


def test_discards_list_invalid_status_shows_the_server_message(api):
    detail = "status must be one of: proposed, active, rejected, revoked"
    api.replies[("GET", DISCARDS_PATH)] = (400, {"detail": detail})

    result = run("discards", "list", "--status", "banana")

    assert (result.exit_code, result.output) == (1, f"{detail}\n")
    assert "Traceback" not in result.output


def test_discards_confirm_sends_one_request_per_unique_id_in_order(api):
    api.replies[("POST", f"{DISCARDS_PATH}/7/decision")] = (
        200,
        _discard_item(id=7, status="active", endpoint_count=42, shared_count=0),
    )
    api.replies[("POST", f"{DISCARDS_PATH}/8/decision")] = (
        200,
        _discard_item(
            id=8,
            status="active",
            endpoint_count=3,
            shared_count=5,
            path_prefix="/api/legacy",
        ),
    )

    result = run("discards", "confirm", "7", "7", "8")

    assert result.exit_code == 0
    assert api.routes() == [
        ("POST", f"{DISCARDS_PATH}/7/decision", {"decision": "confirm"}),
        ("POST", f"{DISCARDS_PATH}/8/decision", {"decision": "confirm"}),
    ]
    assert result.output.splitlines() == [
        "Confirmed 7: app.acme.example/static - hides 42 endpoints",
        "Confirmed 8: app.acme.example/api/legacy - hides 3 endpoints "
        "(5 more stay visible under another host)",
    ]


def test_discards_reject_and_revoke_shapes(api):
    item = _discard_item(id=7, path_prefix="/static")
    api.replies[("POST", f"{DISCARDS_PATH}/7/decision")] = (
        200,
        {**item, "status": "rejected"},
    )
    api.replies[("POST", f"{DISCARDS_PATH}/7/revoke")] = (
        200,
        {**item, "status": "revoked"},
    )

    rejected = run("discards", "reject", "7")
    revoked = run("discards", "revoke", "7")

    assert rejected.exit_code == revoked.exit_code == 0
    assert rejected.output == "Rejected 7: app.acme.example/static\n"
    assert revoked.output == "Revoked 7: app.acme.example/static\n"
    assert api.routes() == [
        ("POST", f"{DISCARDS_PATH}/7/decision", {"decision": "reject"}),
        ("POST", f"{DISCARDS_PATH}/7/revoke", None),
    ]


def test_discards_confirm_404_is_that_id_and_keeps_going(api):
    api.replies[("POST", f"{DISCARDS_PATH}/7/decision")] = (
        404,
        {"detail": "Discard 7 not found"},
    )
    api.replies[("POST", f"{DISCARDS_PATH}/8/decision")] = (
        200,
        _discard_item(id=8, path_prefix="/api/legacy"),
    )

    result = run("discards", "confirm", "7", "8")

    assert result.exit_code == 1
    assert "7: Discard 7 not found" in result.stderr
    assert "Confirmed 8: app.acme.example/api/legacy - hides 42 endpoints" in result.output
    assert len(api.seen) == 2


def test_discards_confirm_409_object_detail_is_that_id_and_keeps_going(api):
    conflict = {
        "reason": "not_proposed",
        "message": "This discard is no longer waiting for a decision",
        "discard_id": 7,
    }
    api.replies[("POST", f"{DISCARDS_PATH}/7/decision")] = (
        409,
        {"detail": conflict},
    )
    api.replies[("POST", f"{DISCARDS_PATH}/8/decision")] = (
        200,
        _discard_item(id=8),
    )

    result = run("discards", "confirm", "7", "8")

    assert result.exit_code == 1
    assert f"7: {conflict['message']}" in result.output
    assert "Confirmed 8:" in result.output
    assert len(api.seen) == 2


def test_discards_409_with_string_detail_aborts_without_requesting_the_rest(api):
    api.replies[("POST", f"{DISCARDS_PATH}/7/decision")] = (
        409,
        {"detail": "The active session has no cartographer engine"},
    )
    api.replies[("POST", f"{DISCARDS_PATH}/8/decision")] = (200, _discard_item(id=8))

    result = run("discards", "confirm", "7", "8")

    assert result.exit_code == 1
    assert "7: The active session has no cartographer engine" in result.output
    assert "Confirmed 8" not in result.output
    assert [r["path"] for r in api.seen] == [f"{DISCARDS_PATH}/7/decision"]


@pytest.mark.parametrize(
    ("status", "detail"),
    [
        (403, "This action requires the full token scope"),
        (500, "Internal Server Error"),
        (503, "The API has no token configured"),
    ],
)
def test_discards_token_or_server_error_aborts_the_batch(api, status, detail):
    api.replies[("POST", f"{DISCARDS_PATH}/1/revoke")] = (status, {"detail": detail})
    api.replies[("POST", f"{DISCARDS_PATH}/2/revoke")] = (
        200,
        _discard_item(id=2),
    )

    result = run("discards", "revoke", "1", "2")

    assert result.exit_code == 1
    assert detail in result.output
    assert "Revoked 2" not in result.output
    assert [r["path"] for r in api.seen] == [f"{DISCARDS_PATH}/1/revoke"]


def test_discards_connection_error_aborts_without_traceback(tmp_path, monkeypatch):
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    write_token("full", FULL_TOKEN)

    def refuse(request):
        raise httpx.ConnectError("connection refused", request=request)

    def transport_client(**kwargs):
        return create_sync_api_client(transport=httpx.MockTransport(refuse), **kwargs)

    monkeypatch.setattr(cli, "create_sync_api_client", transport_client)

    result = run("discards", "confirm", "1", "2")

    assert result.exit_code == 1
    assert "Cannot reach the pwnproxy API" in result.output
    assert "Traceback" not in result.output


# ------------------------------------------------- D19 (J2c) hostile output


def test_map_table_sanitizes_every_cell_while_json_keeps_escapes(api):
    hostile = "/api/x\x1b[2J\x1b]0;title\x07\nnext\u202e.txt"
    body = {
        **MAP_WITH_RUN,
        "endpoints": [
            {
                **MAP_WITH_RUN["endpoints"][0],
                "path_template": hostile,
                "host": "app.acme.example",
            }
        ],
        "ghost_fields": [],
        "chunks": [],
        "websockets": [],
        "boundaries": [],
    }
    api.replies[("GET", MAP_PATH)] = (200, body)

    table = run("map", "--format", "table")
    as_json = run("map", "--format", "json")

    assert table.exit_code == 0
    assert "\x1b" not in table.output
    assert "\x07" not in table.output
    assert "\u202e" not in table.output
    row = next(line for line in table.output.splitlines() if "/api/x" in line)
    assert "[2J" in row and "next.txt" in row
    assert "0;title" in row
    assert as_json.exit_code == 0
    assert json.loads(as_json.output)["endpoints"][0]["path_template"] == hostile
    assert "\\u001b" in as_json.output


def test_map_llm_note_is_sanitized_outside_the_tables(api):
    body = {
        **MAP_WITH_RUN,
        "summary": {
            **SUMMARY,
            "llm_note": "degraded\x1b[31m\nbecause \u202e the provider timed out",
        },
    }
    api.replies[("GET", MAP_PATH)] = (200, body)

    result = run("map", "--format", "table")

    assert result.exit_code == 0
    note = next(line for line in result.output.splitlines() if line.startswith("LLM note:"))
    assert note == "LLM note:             degraded[31m because the provider timed out"
    assert "\x1b" not in result.output and "\u202e" not in result.output


def test_discards_table_and_detail_are_sanitized(api):
    hostile_host = "app\u202e.acme\x1b[31m.example"
    hostile_detail = "line one\x1b[2K\nline two\t\u200bend"
    api.replies[("GET", DISCARDS_PATH)] = (
        200,
        _discards_envelope(
            [
                _discard_item(host=hostile_host, detail=hostile_detail),
            ]
        ),
    )

    result = run("discards", "list")

    assert result.exit_code == 0
    assert "\x1b" not in result.output
    assert "\u202e" not in result.output
    assert "\u200b" not in result.output
    row = next(line for line in result.output.splitlines() if "acme" in line)
    assert "app.acme" in row and "[31m.example/static" in row
    detail_line = next(
        line for line in result.output.splitlines() if line.startswith("  detail:")
    )
    assert detail_line == "  detail: line one[2K line two end"


def test_discards_error_message_is_sanitized(api):
    api.replies[("GET", DISCARDS_PATH)] = (
        400,
        {"detail": "bad status\x1b[2J\nwith newline"},
    )

    result = run("discards", "list", "--status", "banana")

    assert result.exit_code == 1
    assert result.output == "bad status[2J with newline\n"


def test_discards_success_branch_is_sanitized(api):
    api.replies[("POST", f"{DISCARDS_PATH}/7/revoke")] = (
        200,
        _discard_item(id=7, host="app.acme\x1b[2J.example", path_prefix="/static"),
    )

    result = run("discards", "revoke", "7")

    assert result.exit_code == 0
    assert result.output == "Revoked 7: app.acme[2J.example/static\n"

# ---------------------------------------------------------------- tested signal


def test_map_sends_tested_only_when_passed(api):
    """``--tested`` travels as ``tested=true|false``; absent means unfiltered."""
    api.replies[("GET", MAP_PATH)] = (200, EMPTY_MAP)

    without = run("map")
    with_true = run("map", "--tested", "true")
    with_false = run("map", "--tested", "FALSE")

    assert without.exit_code == 0
    assert with_true.exit_code == 0
    assert with_false.exit_code == 0
    assert api.seen[0]["query"] == {
        "section": "all",
        "limit": "100",
        "offset": "0",
    }
    assert api.seen[1]["query"] == {
        "section": "all",
        "limit": "100",
        "offset": "0",
        "tested": "true",
    }
    assert api.seen[2]["query"] == {
        "section": "all",
        "limit": "100",
        "offset": "0",
        "tested": "false",
    }


def test_map_tested_rejects_other_values_without_calling_the_api(api):
    """Anything but true/false fails locally: no request is made."""
    result = run("map", "--tested", "banana")

    assert result.exit_code == 2
    assert result.output.strip().endswith("--tested must be true or false")
    assert api.seen == []


#: A map response where one row carries the probe record, plus the envelope
#: trio the published shape adds (tested_count/since/truncated).
MAP_WITH_TESTED = {
    **MAP_WITH_RUN,
    "endpoints": [
        {
            **MAP_WITH_RUN["endpoints"][0],
            "tested": {
                "tools": ["scan", "repeater"],
                "count": 7,
                "last_status": 500,
                "last_at": "2026-12-28T10:00:00",
            },
        },
        MAP_WITH_RUN["endpoints"][1],
    ],
    "tested_count": 1,
    "tested_since": "2026-12-28T09:00:00",
    "tested_truncated": True,
}


def test_map_table_shows_the_tested_column_and_words_lines(api):
    """Rows carry ``tested`` in words; the count line prints for a positive
    count; an incomplete record says so in words."""
    api.replies[("GET", MAP_PATH)] = (200, MAP_WITH_TESTED)

    result = run("map")

    assert result.exit_code == 0
    header = next(
        line for line in result.output.splitlines() if line.startswith("  kind")
    )
    assert "tested" in header.split()
    probed_row = next(
        line for line in result.output.splitlines() if "/admin/purge" in line
    )
    assert "scan+repeater x7 (500)" in probed_row
    plain_row = next(
        line for line in result.output.splitlines() if "/internal/debug" in line
    )
    # The untested row's tested cell is empty, so the line ends on the path.
    assert plain_row.endswith("/internal/debug")
    assert (
        "Tested endpoints: 1 (recording since 2026-12-28 09:00 UTC)"
        in result.output.splitlines()
    )
    assert (
        "Probe record incomplete: new probes were dropped at the "
        "per-session cap." in result.output
    )


def test_map_table_without_the_published_fields_grows_no_dead_column(api):
    """An older response (no ``tested`` field anywhere) renders exactly as
    before: no column, no count line — never a fake zero."""
    api.replies[("GET", MAP_PATH)] = (200, MAP_WITH_RUN)

    result = run("map")

    assert result.exit_code == 0
    header = next(
        line for line in result.output.splitlines() if line.startswith("  kind")
    )
    assert "tested" not in header.split()
    assert "Tested endpoints:" not in result.output
    assert "Probe record incomplete" not in result.output


def test_map_json_keeps_the_tested_payload_verbatim(api):
    api.replies[("GET", MAP_PATH)] = (200, MAP_WITH_TESTED)

    result = run("map", "--format", "json")

    assert result.exit_code == 0
    assert json.loads(result.output) == MAP_WITH_TESTED


def test_count_line_says_when_recording_started(api):
    """The count line carries the record's start: ``(recording since ...)``
    rendered from the ISO ``tested_since`` in UTC."""
    api.replies[("GET", MAP_PATH)] = (
        200,
        {**MAP_WITH_TESTED, "tested_truncated": False},
    )

    result = run("map")

    assert result.exit_code == 0
    assert (
        "Tested endpoints: 1 (recording since 2026-12-28 09:00 UTC)"
        in result.output.splitlines()
    )


def test_an_aware_timestamp_renders_in_utc(api):
    api.replies[("GET", MAP_PATH)] = (
        200,
        {
            **MAP_WITH_TESTED,
            "tested_since": "2026-12-28T09:00:00+02:00",
            "tested_truncated": False,
        },
    )

    result = run("map")

    assert result.exit_code == 0
    assert (
        "Tested endpoints: 1 (recording since 2026-12-28 07:00 UTC)"
        in result.output.splitlines()
    )


def test_without_a_valid_date_the_line_is_only_the_number(api):
    """No ``tested_since`` at all, or one that does not parse: the bare
    count — never a broken date, never a fake one."""
    for since in (None, "not-a-date", ""):
        payload = {**MAP_WITH_TESTED, "tested_truncated": False}
        if since is None:
            payload.pop("tested_since")
        else:
            payload["tested_since"] = since
        api.replies[("GET", MAP_PATH)] = (200, payload)

        result = run("map")

        assert result.exit_code == 0
        assert "Tested endpoints: 1" in result.output.splitlines(), since
        assert "recording since" not in result.output, since
