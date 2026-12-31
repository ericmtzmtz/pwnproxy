"""Surgical flow search (GET /api/v1/flows) and flow replay (POST /api/v1/repeater/replay-flow).

Expected values come from the contract: filters substring/exact, LIKE
wildcards escaped, replay answer never carries request Cookie/Authorization.
"""

import asyncio
import json
import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.store import TaskStore
from pwnproxy.shared.db import Base as CoreBase
from pwnproxy.shared.db import FlowRecord
from pwnproxy.shared.hooks import HookBus
from pwnproxy.shared.task_model import create_task_engine, init_task_db
from pwnproxy.transport.rest.app import app

#: Secrets planted in the flow: they travel on the wire, never in a response.
SECRET_COOKIE = "session=SECRET-COOKIE-VALUE"
SECRET_AUTH = "Bearer SECRET-TOKEN-VALUE"

#: A captured body that is not valid UTF-8 (gzip magic, invalid sequences, a
#: NUL): replaying it must resend these exact bytes, never a lossy decode.
BINARY_BODY = b"\x1f\x8b\x08\x00\xff\xfe\x00\x80gzip-ish\x00"

SEEDED_FLOWS = [
    # id 1 — the authenticated JSON flow used by every replay test.
    dict(method="GET", url="http://studio.arc.io/api/orders/10", status_code=200,
         request_headers={"Host": "studio.arc.io", "Cookie": SECRET_COOKIE, "Authorization": SECRET_AUTH,
                          "Content-Type": "application/json"},
         request_body=b'{"data": {"urlId": "own-42"}, "note": "keep"}'),
    dict(method="POST", url="http://studio.arc.io/api/orders", status_code=401,
         request_headers={"Host": "studio.arc.io"}, request_body=b'{"a": 1}'),
    dict(method="GET", url="http://api.arc.io/api/sandbox?x=1", status_code=403, request_headers={}),
    # id 4 — the host string lives in the PATH, not the hostname: host
    # filters must not match it. id 5/6 — literal `%`: an unescaped LIKE would
    # turn `%25` into a wildcard and match flow 6 too.
    dict(method="GET", url="http://example.com/studio.arc.io/docs", status_code=200, request_headers={}),
    dict(method="GET", url="http://static.example.com/pct/50%25-off", status_code=200, request_headers={}),
    dict(method="GET", url="http://static.example.com/pct/50X25-off", status_code=200, request_headers={}),
    dict(method="GET", url="http://example.com/raw", status_code=200, request_headers={},  # binary body
         request_body=BINARY_BODY),
]


@pytest.fixture
def scene(api_client):
    """API app with a seeded traffic DB, a real TaskStore and a mock session manager."""
    app.state.hook_bus = HookBus()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        traffic_engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tmp) / 'traffic.db'}")
        task_engine = create_task_engine(str(tmp))

        async def _init():
            async with traffic_engine.begin() as conn:
                await conn.run_sync(CoreBase.metadata.create_all)
            await init_task_db(task_engine)

        asyncio.run(_init())
        task_store = TaskStore(task_engine)
        asyncio.run(task_store.init())

        session_mgr = MagicMock()
        session_mgr.active_name = "default"
        session_mgr.task_store = task_store
        # Replay requires the strict scope gate for every token: enable the
        # scope with the seeded flows' hosts (and the url-override mirror).
        session_mgr.scope = ScopeConfig({
            "enabled": True,
            "in_scope": ["*.arc.io", "mirror.example.org", "example.com"],
        })
        session_mgr.get_traffic_engine.return_value = traffic_engine
        app.state.session_manager = session_mgr

        factory = sessionmaker(traffic_engine, class_=AsyncSession, expire_on_commit=False)

        async def _seed():
            async with factory() as session:
                for row in SEEDED_FLOWS:
                    session.add(FlowRecord(
                        method=row["method"], url=row["url"], status_code=row["status_code"],
                        request_headers=row["request_headers"], request_body=row.get("request_body"),
                        response_headers={}, response_body=None, timestamp=datetime.utcnow(),
                    ))
                await session.commit()

        asyncio.run(_seed())

        with api_client(app) as client:
            yield client

        asyncio.run(traffic_engine.dispose())
        asyncio.run(task_engine.dispose())


def _mock_engine(captured: list, resp_text: str = "RESPONSE-OK"):
    """A RepeaterEngine stand-in that records what would go on the wire."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"content-type": "text/plain"}
    mock_resp.text = resp_text
    engine = MagicMock()
    engine.send = AsyncMock(side_effect=lambda parsed: captured.append(parsed) or mock_resp)
    engine.close = AsyncMock()
    return engine


class TestFlowSearch:
    def test_host_matches_hostname_substring_case_insensitive(self, scene):
        data = scene.get("/api/v1/flows?host=STUDIO.ARC.IO").json()
        assert [f["id"] for f in data] == [2, 1]  # both flows live on studio.arc.io
        data = scene.get("/api/v1/flows?host=arc.io").json()
        assert [f["id"] for f in data] == [3, 2, 1]

    def test_host_never_matches_through_the_path(self, scene):
        # Flow 4 carries "studio.arc.io" in its path but its host is example.com.
        data = scene.get("/api/v1/flows?host=studio.arc.io").json()
        assert [f["id"] for f in data] == [2, 1]
        assert 4 not in [f["id"] for f in data]

    def test_path_contains_case_insensitive(self, scene):
        data = scene.get("/api/v1/flows?path_contains=/API/SANDBOX").json()
        assert [f["id"] for f in data] == [3]

    def test_path_contains_escapes_percent_literally(self, scene):
        # Unescaped, "%" would be a LIKE wildcard and flow 6 would match too.
        data = scene.get("/api/v1/flows", params={"path_contains": "50%25-off"}).json()
        assert [f["id"] for f in data] == [5]

    def test_method_filter_is_exact_case_insensitive(self, scene):
        data = scene.get("/api/v1/flows?method=post").json()
        assert [f["id"] for f in data] == [2]

    def test_status_code_filter_exact(self, scene):
        assert [f["id"] for f in scene.get("/api/v1/flows?status_code=401").json()] == [2]
        assert [f["id"] for f in scene.get("/api/v1/flows?status_code=403").json()] == [3]

    def test_filters_combine_with_each_other(self, scene):
        data = scene.get("/api/v1/flows?host=arc.io&method=GET&status_code=403").json()
        assert [f["id"] for f in data] == [3]

    def test_filters_combine_with_limit_offset(self, scene):
        data = scene.get("/api/v1/flows?host=arc.io&limit=2&offset=0").json()
        assert [f["id"] for f in data] == [3, 2]

    def test_unfiltered_contract_unchanged(self, scene):
        data = scene.get("/api/v1/flows?limit=2").json()
        assert [f["id"] for f in data] == [7, 6]  # newest first, as before
        data = scene.get("/api/v1/flows?since_id=5").json()
        assert [f["id"] for f in data] == [6, 7]  # ascending, as before

    def test_since_id_combines_with_filters(self, scene):
        data = scene.get("/api/v1/flows?since_id=3&status_code=200").json()
        assert [f["id"] for f in data] == [4, 5, 6, 7]


class TestFlowSearchNewFilters:
    """``q``, ``status_class`` and ``before_id``: the Proxy page contract."""

    def test_q_matches_url_substring_case_insensitive(self, scene):
        # q covers the whole URL: host, path or query.
        assert [f["id"] for f in scene.get("/api/v1/flows", params={"q": "ARC.IO"}).json()] == [
            4, 3, 2, 1,
        ]
        assert [f["id"] for f in scene.get("/api/v1/flows", params={"q": "/api/sandbox"}).json()] == [3]
        assert [f["id"] for f in scene.get("/api/v1/flows", params={"q": "x=1"}).json()] == [3]

    def test_q_escapes_like_wildcards_literally(self, scene):
        # Flow 6 carries 50X25: an unescaped "%" would match it too.
        data = scene.get("/api/v1/flows", params={"q": "50%25-off"}).json()
        assert [f["id"] for f in data] == [5]
        # A literal underscore must not become the single-character wildcard.
        assert scene.get("/api/v1/flows", params={"q": "_"}).json() == []
        # A literal backslash round-trips as itself.
        assert scene.get("/api/v1/flows", params={"q": "\\"}).json() == []

    def test_status_class_bands(self, scene):
        assert [f["id"] for f in scene.get("/api/v1/flows?status_class=4").json()] == [3, 2]
        assert [f["id"] for f in scene.get("/api/v1/flows?status_class=2").json()] == [7, 6, 5, 4, 1]
        assert scene.get("/api/v1/flows?status_class=3").json() == []

    @pytest.mark.parametrize("value", ["1", "6", "0", "20", "-", "abc", ""])
    def test_status_class_rejects_any_other_value(self, scene, value):
        r = scene.get("/api/v1/flows", params={"status_class": value})
        assert r.status_code == 422

    def test_before_id_pages_older_without_gaps_or_repeats(self, scene):
        first = scene.get("/api/v1/flows?limit=3").json()
        assert [f["id"] for f in first] == [7, 6, 5]
        second = scene.get("/api/v1/flows?limit=3&before_id=5").json()
        assert [f["id"] for f in second] == [4, 3, 2]
        third = scene.get("/api/v1/flows?limit=3&before_id=2").json()
        assert [f["id"] for f in third] == [1]
        assert scene.get("/api/v1/flows?limit=3&before_id=1").json() == []
        walked = [f["id"] for page in (first, second, third) for f in page]
        assert walked == [7, 6, 5, 4, 3, 2, 1]
        assert len(set(walked)) == len(walked)

    def test_before_id_combines_with_every_other_filter(self, scene):
        data = scene.get("/api/v1/flows?before_id=7&status_class=2&q=example.com&limit=20").json()
        assert [f["id"] for f in data] == [6, 5, 4]

    def test_before_id_combines_with_the_host_python_confirmation(self, scene):
        kwargs = {"host": "arc.io", "before_id": 3, "limit": 1}
        assert [f["id"] for f in scene.get("/api/v1/flows", params=kwargs).json()] == [2]
        kwargs["before_id"] = 2
        assert [f["id"] for f in scene.get("/api/v1/flows", params=kwargs).json()] == [1]
        kwargs["before_id"] = 1
        assert scene.get("/api/v1/flows", params=kwargs).json() == []

    def test_new_filters_combine_with_limit_offset(self, scene):
        # example.com flows are 7, 6, 5, 4 (ids 1-3 live elsewhere).
        data = scene.get("/api/v1/flows?q=example.com&limit=2&offset=1").json()
        assert [f["id"] for f in data] == [6, 5]

    def test_since_id_combines_with_new_filters(self, scene):
        data = scene.get("/api/v1/flows?since_id=2&status_class=2&q=example.com").json()
        assert [f["id"] for f in data] == [4, 5, 6, 7]

    def test_since_id_with_before_id_is_422(self, scene):
        r = scene.get("/api/v1/flows?since_id=3&before_id=7")
        assert r.status_code == 422


class TestFlowListIncludeBodies:
    """``include_bodies=false``: a list page without the payload columns.

    The contract: identical rows (same ids, same order, same every other
    field) as the default, with request/response headers and bodies reported
    as ``null``; and the SQL never reads those columns from the database.
    """

    #: The payload columns a summary list must not select.
    PAYLOAD_COLUMNS = ("request_headers", "request_body", "response_headers", "response_body")

    @staticmethod
    def _selected_columns(sql: str) -> set[str]:
        """Column names of a ``SELECT flows.<col>, ... FROM flows ...``."""
        head = sql.split(" FROM ", 1)[0]
        return {part.strip().split(".")[-1] for part in head[len("SELECT "):].split(",")}

    #: Query shapes that reach every branch of the endpoint: the plain page,
    #: the host walk done in Python, the since_id branch, before_id, q and
    #: status_class.
    BRANCHES = (
        {"limit": 100},
        {"limit": 2, "offset": 1},
        {"host": "arc.io"},
        {"host": "arc.io", "limit": 1, "offset": 1},
        {"since_id": 2},
        {"since_id": 2, "host": "example.com"},
        {"before_id": 6, "limit": 3},
        {"q": "example.com", "before_id": 7},
        {"status_class": 2, "limit": 2},
        {"q": "arc.io", "method": "GET", "status_class": 2},
    )

    def test_every_branch_keeps_the_rows_and_nulls_only_the_payload(self, scene):
        for params in self.BRANCHES:
            full = scene.get("/api/v1/flows", params=params).json()
            bare = scene.get("/api/v1/flows", params={**params, "include_bodies": "false"}).json()
            assert [f["id"] for f in bare] == [f["id"] for f in full], params
            assert len(bare) > 0, f"params {params} must not be empty"
            for a, b in zip(full, bare, strict=True):
                masked = {
                    **a,
                    "request_headers": None,
                    "request_body": None,
                    "response_headers": None,
                    "response_body": None,
                }
                assert b == masked, params

    def test_a_row_with_a_body_comes_back_null_not_empty(self, scene):
        # Flow 1 has a JSON request body and flow 7 a binary one: the list
        # says null ("not loaded"), which is a different answer from "".
        full = scene.get("/api/v1/flows?limit=100").json()
        by_id = {f["id"]: f for f in full}
        assert by_id[1]["request_body"] == '{"data": {"urlId": "own-42"}, "note": "keep"}'
        assert by_id[1]["request_headers"]["Cookie"] == SECRET_COOKIE
        bare = scene.get("/api/v1/flows?limit=100&include_bodies=false").json()
        assert [f["request_body"] for f in bare if f["id"] in (1, 7)] == [None, None]
        assert [f["request_headers"] for f in bare if f["id"] == 1] == [None]

    def test_the_default_answer_is_unchanged(self, scene):
        # No parameter at all is the full flow, bodies and headers included.
        data = scene.get("/api/v1/flows?limit=1").json()
        assert len(data) == 1
        row = data[0]
        assert row["id"] == 7
        assert row["request_headers"] == {}
        assert row["request_body"] == BINARY_BODY.decode("utf-8", errors="replace")
        assert row["response_headers"] == {}
        assert row["response_body"] is None

    def test_the_sql_never_selects_the_payload_columns(self, scene):
        import importlib

        traffic_mod = importlib.import_module("pwnproxy.transport.rest.traffic")
        seen: list[str] = []
        real_execute = traffic_mod.AsyncSession.execute

        async def spy(self, statement, *args, **kwargs):
            seen.append(str(statement))
            return await real_execute(self, statement, *args, **kwargs)

        with patch.object(traffic_mod.AsyncSession, "execute", spy):
            for params in self.BRANCHES:
                seen.clear()
                scene.get("/api/v1/flows", params={**params, "include_bodies": "false"})
                flow_queries = [sql for sql in seen if sql.lstrip().startswith("SELECT flows.")]
                assert flow_queries, params
                for sql in flow_queries:
                    selected = self._selected_columns(sql)
                    assert selected, (params, sql)
                    assert selected.isdisjoint(self.PAYLOAD_COLUMNS), (params, sql)
                    assert {"id", "url", "status_code"} <= selected, params

    def test_without_the_flag_the_sql_still_selects_the_whole_row(self, scene):
        import importlib

        traffic_mod = importlib.import_module("pwnproxy.transport.rest.traffic")
        seen: list[str] = []
        real_execute = traffic_mod.AsyncSession.execute

        async def spy(self, statement, *args, **kwargs):
            seen.append(str(statement))
            return await real_execute(self, statement, *args, **kwargs)

        with patch.object(traffic_mod.AsyncSession, "execute", spy):
            scene.get("/api/v1/flows?limit=100")
        flow_queries = [sql for sql in seen if sql.lstrip().startswith("SELECT flows.")]
        assert len(flow_queries) == 1
        assert set(self.PAYLOAD_COLUMNS) <= self._selected_columns(flow_queries[0])


class TestFlowCommentTableEnsuredOnce:
    """`create_all` is idempotent but was run on every flow request; it now
    runs once per engine."""

    def test_repeated_flow_requests_create_the_table_only_once(self, scene):
        import importlib

        traffic_mod = importlib.import_module("pwnproxy.transport.rest.traffic")
        traffic_mod._COMMENT_TABLE_ENSURED.discard(
            scene.app.state.session_manager.get_traffic_engine.return_value
        )
        # Record the create_all calls: the helper goes through
        # `engine.begin()` -> `conn.run_sync(Base.metadata.create_all)`.
        from sqlalchemy.ext.asyncio import AsyncConnection

        calls: list[str] = []
        real_run_sync = AsyncConnection.run_sync

        async def spy(conn_self, fn, *args, **kwargs):
            calls.append(getattr(fn, "__name__", str(fn)))
            return await real_run_sync(conn_self, fn, *args, **kwargs)

        with patch.object(AsyncConnection, "run_sync", spy):
            for _ in range(3):
                assert scene.get("/api/v1/flows?limit=1").status_code == 200
            assert scene.get("/api/v1/flows/1").status_code == 200
        assert calls.count("create_all") == 1

    def test_a_fresh_engine_is_ensured_again(self, scene):
        import importlib

        traffic_mod = importlib.import_module("pwnproxy.transport.rest.traffic")
        engine = scene.app.state.session_manager.get_traffic_engine.return_value
        traffic_mod._COMMENT_TABLE_ENSURED.discard(engine)
        assert scene.get("/api/v1/flows?limit=1").status_code == 200
        assert engine in traffic_mod._COMMENT_TABLE_ENSURED


class TestReplayFlow:
    def _replay(self, scene, captured, payload, resp_text="RESPONSE-OK"):
        with patch("pwnproxy.transport.rest.flow_replay.RepeaterEngine",
                   return_value=_mock_engine(captured, resp_text)):
            return scene.post("/api/v1/repeater/replay-flow", json=payload)

    def test_path_override_keeps_session_headers_and_host(self, scene):
        captured: list = []
        r = self._replay(scene, captured, {"flow_id": 1, "path": "/api/orders/11"})
        assert r.status_code == 200
        sent = captured[0]
        assert sent["url"] == "http://studio.arc.io/api/orders/11"
        assert sent["method"] == "GET"
        assert sent["headers"]["Cookie"] == SECRET_COOKIE
        assert sent["headers"]["Authorization"] == SECRET_AUTH
        # httpx recomputes these; a stale copy would break the wire request.
        assert "Host" not in sent["headers"]
        assert "Content-Length" not in sent["headers"]
        body = r.json()
        assert body["url_sent"] == "http://studio.arc.io/api/orders/11"
        assert body["method_sent"] == "GET"
        assert body["status_code"] == 200
        assert body["body"] == "RESPONSE-OK"
        assert body["body_truncated"] is False
        assert body["task_id"]
        assert isinstance(body["elapsed_ms"], (int, float))

    def test_header_overrides_none_strips_auth_cookies(self, scene):
        captured: list = []
        r = self._replay(scene, captured, {
            "flow_id": 1,
            "header_overrides": {"authorization": None, "Cookie": None},
        })
        assert r.status_code == 200
        keys = {k.lower() for k in captured[0]["headers"]}
        assert "authorization" not in keys
        assert "cookie" not in keys

    def test_header_overrides_string_adds_header(self, scene):
        captured: list = []
        r = self._replay(scene, captured, {
            "flow_id": 1, "header_overrides": {"Origin": "https://mirror.example.org"},
        })
        assert r.status_code == 200
        assert captured[0]["headers"]["Origin"] == "https://mirror.example.org"

    def test_json_patch_simple_key(self, scene):
        captured: list = []
        r = self._replay(scene, captured, {"flow_id": 1, "json_patch": {"isPro": True}})
        assert r.status_code == 200
        assert json.loads(captured[0]["body"]) == {
            "data": {"urlId": "own-42"}, "note": "keep", "isPro": True,
        }
        assert captured[0]["headers"]["Content-Type"] == "application/json"

    def test_json_patch_dotted_key_creates_nested_dicts(self, scene):
        captured: list = []
        r = self._replay(scene, captured, {"flow_id": 1, "json_patch": {"data.urlId": "victim"}})
        assert r.status_code == 200
        patched = json.loads(captured[0]["body"])
        assert patched["data"]["urlId"] == "victim"
        assert patched["note"] == "keep"

    def test_json_patch_body_literal_replacement(self, scene):
        captured: list = []
        r = self._replay(scene, captured, {"flow_id": 2, "body": "literal=1"})
        assert r.status_code == 200
        assert captured[0]["body"] == "literal=1"
        assert captured[0]["method"] == "POST"

    def test_method_override_is_uppercased(self, scene):
        captured: list = []
        r = self._replay(scene, captured, {"flow_id": 1, "method": "delete"})
        assert r.status_code == 200
        assert r.json()["method_sent"] == "DELETE"
        assert captured[0]["method"] == "DELETE"

    def test_url_override_and_validation(self, scene):
        captured: list = []
        r = self._replay(scene, captured, {"flow_id": 1, "url": "https://mirror.example.org/x"})
        assert r.status_code == 200
        assert captured[0]["url"] == "https://mirror.example.org/x"
        r = scene.post("/api/v1/repeater/replay-flow", json={"flow_id": 1, "url": "ftp://x/"})
        assert r.status_code == 422

    def test_url_and_path_are_mutually_exclusive(self, scene):
        r = scene.post("/api/v1/repeater/replay-flow", json={
            "flow_id": 1, "url": "http://other.example/x", "path": "/y",
        })
        assert r.status_code == 422

    def test_json_patch_and_body_are_mutually_exclusive(self, scene):
        r = scene.post("/api/v1/repeater/replay-flow", json={
            "flow_id": 1, "json_patch": {"isPro": True}, "body": "x",
        })
        assert r.status_code == 422

    def test_json_patch_needs_json_object_body(self, scene):
        r = scene.post("/api/v1/repeater/replay-flow", json={"flow_id": 7, "json_patch": {"a": 1}})
        assert r.status_code == 422
        r = scene.post("/api/v1/repeater/replay-flow", json={"flow_id": 3, "json_patch": {"a": 1}})
        assert r.status_code == 422

    def test_missing_flow_is_404(self, scene):
        captured: list = []
        r = self._replay(scene, captured, {"flow_id": 9999})
        assert r.status_code == 404
        assert captured == []

    def test_response_never_leaks_request_secrets(self, scene):
        captured: list = []
        r = self._replay(scene, captured, {"flow_id": 1, "path": "/api/orders/11"})
        assert r.status_code == 200
        assert SECRET_COOKIE not in r.text
        assert SECRET_AUTH not in r.text
        assert "SECRET-COOKIE-VALUE" not in r.text
        assert "SECRET-TOKEN-VALUE" not in r.text

    def test_body_truncated_at_8kb(self, scene):
        captured: list = []
        r = self._replay(scene, captured, {"flow_id": 1}, resp_text="A" * 9000)
        body = r.json()
        assert body["body_truncated"] is True
        assert len(body["body"]) == 8192

    def test_save_tab_stores_raw_request(self, scene, monkeypatch):
        # The package re-exports the router under this name; the module object
        # (where the helpers live) comes from sys.modules via import_module.
        import importlib

        flow_replay_mod = importlib.import_module("pwnproxy.transport.rest.flow_replay")
        saved: dict = {}
        captured: list = []
        monkeypatch.setattr(flow_replay_mod, "_get_session_name",
                            lambda request: "tactical-tab-test")
        monkeypatch.setattr(flow_replay_mod, "_save_tabs",
                            lambda name, tabs: saved.update(tabs))
        r = self._replay(scene, captured, {
            "flow_id": 1, "path": "/api/orders/11", "save_tab": True, "tab_name": "idor-proof",
        })
        assert r.status_code == 200
        tab = next(iter(saved.values()))
        assert tab["name"] == "idor-proof"
        assert tab["raw_request"].startswith("GET http://studio.arc.io/api/orders/11 HTTP/1.1")
        assert "Host: studio.arc.io" in tab["raw_request"]
        assert SECRET_COOKIE in tab["raw_request"]  # the tab is for the human, on the wire

    def test_a_binary_captured_body_is_resent_byte_for_byte(self, scene):
        captured: list = []
        r = self._replay(scene, captured, {"flow_id": 7})
        assert (r.status_code, captured[0]["body"]) == (200, BINARY_BODY)

    def test_a_binary_body_saved_as_a_tab_is_marked_base64(self, scene, monkeypatch):
        import base64
        import importlib

        flow_replay_mod = importlib.import_module("pwnproxy.transport.rest.flow_replay")
        saved: dict = {}
        captured: list = []
        monkeypatch.setattr(flow_replay_mod, "_get_session_name",
                            lambda request: "tactical-tab-test")
        monkeypatch.setattr(flow_replay_mod, "_save_tabs",
                            lambda name, tabs: saved.update(tabs))
        r = self._replay(scene, captured, {"flow_id": 7, "save_tab": True})
        # Other save_tab tests share the tab store: pick this replay's tab.
        tab = next(t for t in saved.values() if t["name"] == "replay-flow-7")
        head, _, body = tab["raw_request"].partition("\r\n\r\n")
        assert (r.status_code, "X-Pwnproxy-Body-Base64: true" in head,
                base64.b64decode(body)) == (200, True, BINARY_BODY)


#: Another login captured on the same origin as flow 1 (studio.arc.io), with
#: its own cookie and bearer token: the F10 session_flow_id borrows these
#: values and never the template's.
OTHER_COOKIE = "session=OTHER-COOKIE-VALUE"
OTHER_AUTH = "Bearer OTHER-TOKEN-VALUE"
SESSION_FLOWS = [
    # id 8 — same origin (studio.arc.io), another user's session.
    dict(method="GET", url="http://studio.arc.io/api/me", status_code=200,
         request_headers={"Host": "studio.arc.io", "Cookie": OTHER_COOKIE, "Authorization": OTHER_AUTH}),
    # id 9 — same origin, no Cookie/Authorization at all.
    dict(method="GET", url="http://studio.arc.io/api/public", status_code=200,
         request_headers={"Host": "studio.arc.io"}),
    # id 10 — same host but a different port: not the same origin.
    dict(method="GET", url="http://studio.arc.io:8080/api/me", status_code=200,
         request_headers={"Cookie": OTHER_COOKIE}),
    # id 11 — only a lowercase Authorization (casing must not hide it).
    dict(method="GET", url="http://studio.arc.io/api/me2", status_code=200,
         request_headers={"authorization": "Bearer LOWER-CASE-VALUE"}),
]


@pytest.fixture
def session_scene(scene):
    """The replay scene plus the extra session-carrying flows (ids 8-11)."""
    traffic_engine = app.state.session_manager.get_traffic_engine.return_value
    factory = sessionmaker(traffic_engine, class_=AsyncSession, expire_on_commit=False)

    async def _seed():
        async with factory() as session:
            for row in SESSION_FLOWS:
                session.add(FlowRecord(
                    method=row["method"], url=row["url"], status_code=row["status_code"],
                    request_headers=row["request_headers"], request_body=row.get("request_body"),
                    response_headers={}, response_body=None, timestamp=datetime.utcnow(),
                ))
            await session.commit()

    asyncio.run(_seed())
    return scene


class TestReplaySessionFlow:
    """F10: replay_flow(session_flow_id) uses another flow's session, same origin only."""

    def _replay(self, scene, captured, payload, resp_text="RESPONSE-OK"):
        with patch("pwnproxy.transport.rest.flow_replay.RepeaterEngine",
                   return_value=_mock_engine(captured, resp_text)):
            return scene.post("/api/v1/repeater/replay-flow", json=payload)

    def _task(self, scene, task_id):
        r = scene.get(f"/api/v1/tasks/{task_id}")
        assert r.status_code == 200
        return r.json()

    def test_session_flow_id_sends_other_flows_cookie_not_the_templates(self, session_scene):
        captured: list = []
        r = self._replay(session_scene, captured, {"flow_id": 1, "path": "/api/orders/11",
                                                    "session_flow_id": 8})
        assert r.status_code == 200
        sent = captured[0]
        assert sent["headers"]["Cookie"] == OTHER_COOKIE
        assert sent["headers"]["Authorization"] == OTHER_AUTH
        assert "SECRET-COOKIE-VALUE" not in json.dumps(sent["headers"])
        assert "SECRET-TOKEN-VALUE" not in json.dumps(sent["headers"])
        body = r.json()
        assert body["session_flow_id"] == 8
        # The values never reach the answer.
        assert OTHER_COOKIE not in r.text
        assert OTHER_AUTH not in r.text

    def test_without_session_flow_id_the_template_session_is_used(self, session_scene):
        captured: list = []
        r = self._replay(session_scene, captured, {"flow_id": 1})
        assert r.status_code == 200
        assert captured[0]["headers"]["Cookie"] == SECRET_COOKIE
        assert r.json()["session_flow_id"] == 1

    def test_lowercase_authorization_in_the_session_flow_is_used(self, session_scene):
        captured: list = []
        r = self._replay(session_scene, captured, {"flow_id": 1, "session_flow_id": 11})
        assert r.status_code == 200
        keys = {k.lower(): v for k, v in captured[0]["headers"].items()}
        assert keys["authorization"] == "Bearer LOWER-CASE-VALUE"
        assert "cookie" not in keys  # flow 1's cookie was dropped, flow 11 has none

    def test_header_overrides_apply_after_the_session_swap(self, session_scene):
        captured: list = []
        r = self._replay(session_scene, captured, {
            "flow_id": 1, "session_flow_id": 8,
            "header_overrides": {"Cookie": "session=OVERRIDE-VALUE"},
        })
        assert r.status_code == 200
        assert captured[0]["headers"]["Cookie"] == "session=OVERRIDE-VALUE"
        assert captured[0]["headers"]["Authorization"] == OTHER_AUTH

    def test_other_flow_on_another_origin_is_422_without_sending(self, session_scene):
        captured: list = []
        r = self._replay(session_scene, captured, {"flow_id": 1, "session_flow_id": 3})
        assert (r.status_code, captured) == (422, [])
        assert "same origin" in r.json()["detail"]

    def test_other_flow_on_another_port_is_422(self, session_scene):
        captured: list = []
        r = self._replay(session_scene, captured, {"flow_id": 1, "session_flow_id": 10})
        assert (r.status_code, captured) == (422, [])

    def test_nonexistent_session_flow_is_404_without_sending(self, session_scene):
        captured: list = []
        r = self._replay(session_scene, captured, {"flow_id": 1, "session_flow_id": 9999})
        assert (r.status_code, r.json()["detail"], captured) == (404, "Session flow not found", [])

    def test_session_flow_without_credentials_is_422_without_sending(self, session_scene):
        captured: list = []
        r = self._replay(session_scene, captured, {"flow_id": 1, "session_flow_id": 9})
        assert (r.status_code, captured) == (422, [])
        assert r.json()["detail"] == "session_flow_id flow carries no Cookie or Authorization to send"

    def test_session_flow_id_below_one_is_422(self, session_scene):
        r = session_scene.post("/api/v1/repeater/replay-flow", json={"flow_id": 1, "session_flow_id": 0})
        assert r.status_code == 422

    def test_invalid_port_in_url_is_422_not_a_crash(self, session_scene):
        # ``urlparse(...).port`` raises ValueError on a non-numeric/out-of-range
        # port: _origin_key must answer None (=> 422) instead of a 500.
        import importlib

        flow_replay_mod = importlib.import_module("pwnproxy.transport.rest.flow_replay")
        assert flow_replay_mod._origin_key("http://host:notaport/x") is None
        assert flow_replay_mod._origin_key("http://host:99999/x") is None
        captured: list = []
        r = self._replay(session_scene, captured, {
            "flow_id": 1, "url": "http://studio.arc.io:notaport/x", "session_flow_id": 8,
        })
        assert (r.status_code, captured) == (422, [])

    def test_out_of_scope_final_url_is_refused_before_the_session_flow_is_read(self, session_scene):
        # Flow 1 + an out-of-scope url override: the scope gate must win over a
        # nonexistent session_flow_id (no credential read, nothing sent).
        captured: list = []
        r = self._replay(session_scene, captured, {
            "flow_id": 1, "url": "http://evil.invalid/x", "session_flow_id": 9999,
        })
        assert (r.status_code, captured) == (422, [])
        assert r.json()["detail"]["reason"] == "out_of_scope"

    def test_task_params_record_what_was_sent_not_secrets(self, session_scene):
        captured: list = []
        r = self._replay(session_scene, captured, {"flow_id": 1, "method": "post",
                                                    "path": "/api/orders/11",
                                                    "session_flow_id": 8})
        assert r.status_code == 200
        task_id = r.json()["task_id"]
        task = self._task(session_scene, task_id)
        assert task["type"] == "repeater"
        assert task["config"] == {
            "source": "replay_flow",
            "flow_id": 1,
            "method_sent": "POST",
            "url_sent": "http://studio.arc.io/api/orders/11",
            "session_flow_id": 8,
        }
        raw = json.dumps(task)
        for secret in (SECRET_COOKIE, SECRET_AUTH, OTHER_COOKIE, OTHER_AUTH, "SECRET-", "OTHER-"):
            assert secret not in raw

    def test_url_sent_in_task_params_has_no_query_string(self, session_scene):
        captured: list = []
        r = self._replay(session_scene, captured, {
            "flow_id": 3, "path": "/api/sandbox?token=QUERY-SECRET", "session_flow_id": 3,
        })
        assert r.status_code == 200
        task = self._task(session_scene, r.json()["task_id"])
        assert task["config"]["url_sent"] == "http://api.arc.io/api/sandbox"
        assert "QUERY-SECRET" not in json.dumps(task)