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


#: Map with categories, grouped candidate hosts and the seven category counters.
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