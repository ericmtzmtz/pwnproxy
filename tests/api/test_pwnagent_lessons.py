"""REST contract tests for the lesson memory (D7, task 4.4).

Eight routes under ``/api/v1/pwnagent/lessons`` over the GLOBAL ``memory.db``
(:mod:`pwnproxy.transport.rest.pwnagent_lessons`): reads accept any token and
propose accepts the ``agent`` scope (it is how the agent remembers); activate,
edit, archive and delete need ``full`` (403 for an ``agent`` token, and the
lesson's status does not move). Error order mirrors the siblings: body ``422``
first (a malformed body beats the ``403``), then ``403``, ``404`` and the
service's ``422`` refusals (a secret, an in-scope host, a ``target_fact``
without host/session).
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.pwnagent.memory import LessonService, LessonStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/pwnagent/lessons"
AGENT_TOKEN = "test-agent-token-lessons-7f3a1c"


@pytest.fixture
def lessons_app(api_client, tmp_path):
    """The real API app over a fresh global lesson store."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'memory.db').as_posix()}")
    storage = LessonStorage(engine)
    service = LessonService(storage)
    manager = SimpleNamespace(
        has_active_session=True,
        active_name="demo",
        scope=ScopeConfig({"enabled": True, "in_scope": ["https://api.example.test/*"]}),
    )
    app.state.lesson_storage = storage
    app.state.lesson_service = service
    app.state.session_manager = manager
    with api_client(app) as client:
        yield SimpleNamespace(
            client=client, storage=storage, service=service, engine=engine, manager=manager
        )
    asyncio.run(engine.dispose())
    for attribute in ("lesson_storage", "lesson_service", "session_manager"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


def _propose(client, **body):
    payload = {"kind": "technique", "text": "a safe lesson", **body}
    return client.post(BASE, json=payload)


def _activated_item(lessons_app, **body):
    response = _propose(lessons_app.client, **body)
    assert response.status_code == 201, response.text
    item = response.json()
    activated = lessons_app.client.post(f"{BASE}/{item['id']}/activate")
    assert activated.status_code == 200, activated.text
    return item


def _activated(lessons_app, **body):
    return _activated_item(lessons_app, **body)["id"]


class TestGates:
    def test_no_token_is_401(self, lessons_app):
        response = TestClient(app).get(BASE)
        assert (response.status_code, response.json()) == (
            401,
            {"detail": "Missing or invalid API token"},
        )

    def test_agent_token_can_recall_but_cannot_activate(self, lessons_app, agent_headers):
        created = _propose(lessons_app.client)
        assert created.status_code == 201, created.text
        lesson_id = created.json()["id"]
        response = lessons_app.client.post(
            f"{BASE}/{lesson_id}/activate", headers=agent_headers
        )
        assert (response.status_code, response.json()) == (
            403,
            {"detail": "This token does not grant access to this resource"},
        )
        assert lessons_app.client.get(f"{BASE}/{lesson_id}").json()["status"] == "proposed"

    @pytest.mark.parametrize(
        "method,suffix,body",
        [
            ("patch", "", {"text": "edited by agent"}),
            ("post", "/archive", None),
            ("delete", "", None),
        ],
    )
    def test_agent_token_cannot_edit_archive_or_delete(
        self, lessons_app, agent_headers, method, suffix, body
    ):
        lesson_id = _activated(lessons_app)
        client_method = getattr(lessons_app.client, method)
        kwargs = {"headers": agent_headers}
        if body is not None:
            kwargs["json"] = body
        response = client_method(f"{BASE}/{lesson_id}{suffix}", **kwargs)
        assert (response.status_code, response.json()) == (
            403,
            {"detail": "This token does not grant access to this resource"},
        )

    def test_agent_token_may_propose_and_recall(self, lessons_app, agent_headers):
        created = lessons_app.client.post(
            BASE,
            json={"kind": "technique", "text": "lesson the agent proposed"},
            headers=agent_headers,
        )
        assert created.status_code == 201, created.text
        assert created.json()["status"] == "proposed"
        recall = lessons_app.client.get(
            f"{BASE}/recall", params={"query": "proposed"}, headers=agent_headers
        )
        assert (recall.status_code, recall.json()) == (200, {"data": []})

    def test_the_session_in_the_body_or_query_is_not_accepted(self, lessons_app):
        # The session is the active one the server holds: a body field named
        # ``session`` is refused by the model, and a ``session`` query field is
        # not read at all (the fact of another engagement stays hidden).
        bad_body = lessons_app.client.post(
            BASE,
            json={"kind": "technique", "text": "x", "session": "other-engagement"},
        )
        assert bad_body.status_code == 422, bad_body.text
        fact = _activated(
            lessons_app,
            kind="target_fact",
            text="admin panel at /admin",
            host="shop.example.test",
        )
        assert lessons_app.client.get(f"{BASE}/{fact}").json()["session"] == "demo"
        # A query field named ``session`` is not read: with another engagement
        # active, asking for "demo" does not bring the fact back.
        lessons_app.manager.active_name = "other-engagement"
        hidden = lessons_app.client.get(f"{BASE}/recall", params={"query": "admin", "session": "demo"})
        assert hidden.json() == {"data": []}

    def test_malformed_body_is_422_before_the_403(self, lessons_app, agent_headers):
        response = lessons_app.client.patch(
            f"{BASE}/1", json={"text": ""}, headers=agent_headers
        )
        assert response.status_code == 422, response.text


class TestPropose:
    def test_propose_creates_a_proposed_lesson_with_provenance(self, lessons_app):
        response = _propose(
            lessons_app.client,
            text="always quote your payloads",
            tags=["sqli"],
            author="surface-cleaner",
            source_run="run-3",
            source_task="task-9",
        )
        assert response.status_code == 201, response.text
        item = response.json()
        assert (item["kind"], item["status"], item["tags"]) == ("technique", "proposed", ["sqli"])
        assert (item["source_run"], item["source_task"], item["author"]) == (
            "run-3",
            "task-9",
            "surface-cleaner",
        )
        assert item["use_count"] == 0
        assert lessons_app.client.get(f"{BASE}/{item['id']}").json()["uses"] == []

    def test_propose_a_secret_is_422_and_not_stored(self, lessons_app):
        response = _propose(
            lessons_app.client,
            text="Authorization: Bearer abcdef0123456789abcdef0123456789",
        )
        assert (response.status_code, response.json()) == (
            422,
            {"detail": "lesson contains a detected secret"},
        )
        assert lessons_app.client.get(BASE).json() == {"data": []}

    def test_propose_an_in_scope_host_is_422(self, lessons_app):
        response = _propose(lessons_app.client, text="works on api.example.test")
        assert response.status_code == 422, response.text
        assert "host that is in the current scope" in response.json()["detail"]

    def test_propose_target_fact_without_host_is_422(self, lessons_app):
        response = _propose(lessons_app.client, kind="target_fact")
        assert (response.status_code, response.json()) == (
            422,
            {"detail": "target_fact requires a host"},
        )

    def test_propose_target_fact_without_an_active_session_is_422(self, lessons_app):
        lessons_app.manager.active_name = None
        response = _propose(lessons_app.client, kind="target_fact", host="shop.example.test")
        assert (response.status_code, response.json()) == (
            422,
            {"detail": "target_fact requires an active session"},
        )

    def test_propose_target_fact_takes_the_active_session(self, lessons_app):
        response = _propose(lessons_app.client, kind="target_fact", host="shop.example.test")
        assert response.status_code == 201, response.text
        assert response.json()["session"] == "demo"

    def test_propose_technique_naming_the_scope_host_is_422(self, lessons_app):
        for host in ("api.example.test", "https://api.example.test/x"):
            response = _propose(lessons_app.client, text=f"try {host}")
            assert response.status_code == 422, (host, response.text)
            assert response.json()["detail"].startswith(
                "lesson names a host that is in the current scope"
            )

    def test_propose_with_hidden_characters_is_422(self, lessons_app):
        response = _propose(lessons_app.client, text="ok\u200bhidden\u202e")
        assert (response.status_code, response.json()) == (
            422,
            {"detail": "lesson contains hidden characters"},
        )

    def test_propose_with_unknown_kind_is_422(self, lessons_app):
        response = _propose(lessons_app.client, kind="bogus")
        assert response.status_code == 422, response.text

    def test_propose_with_long_text_is_422(self, lessons_app):
        response = _propose(lessons_app.client, text="x" * 1001)
        assert response.status_code == 422, response.text


class TestReads:
    def test_list_returns_every_status_and_the_source_fields(self, lessons_app):
        _activated(lessons_app, text="active lesson", source_run="run-1", source_task="task-1")
        _propose(lessons_app.client, text="proposed lesson")
        response = lessons_app.client.get(BASE)
        assert response.status_code == 200
        items = response.json()["data"]
        assert {item["status"] for item in items} == {"active", "proposed"}
        active = next(item for item in items if item["status"] == "active")
        assert (active["source_run"], active["source_task"], active["use_count"]) == (
            "run-1",
            "task-1",
            0,
        )
        # The listing carries each row's uses too (the spec's provenance).
        assert active["uses"] == []

    def test_list_filters_by_status_and_kind(self, lessons_app):
        _activated(lessons_app, text="technique on e")
        _propose(lessons_app.client, kind="preference", text="always be nice")
        assert [
            item["text"]
            for item in lessons_app.client.get(BASE, params={"status": "active"}).json()["data"]
        ] == ["technique on e"]
        assert [
            item["text"]
            for item in lessons_app.client.get(BASE, params={"kind": "preference"}).json()["data"]
        ] == ["always be nice"]

    def test_list_filters_by_text_before_paging(self, lessons_app):
        # An old match past the first page must still be found: the text
        # filter runs over every matching row before limit/offset cut.
        _propose(lessons_app.client, text="needle lesson")
        for index in range(4):
            _propose(lessons_app.client, text=f"filler lesson {index}")
        response = lessons_app.client.get(
            BASE, params={"query": "needle", "limit": 2, "offset": 0}
        )
        assert response.status_code == 200
        assert [item["text"] for item in response.json()["data"]] == ["needle lesson"]

    def test_recall_only_returns_active_and_records_the_use(self, lessons_app):
        trick = _activated(lessons_app, text="use a polyglot payload")
        _propose(lessons_app.client, text="use a proposed payload")
        response = lessons_app.client.get(
            f"{BASE}/recall",
            params={"query": "payload", "run_id": "run-2", "task_id": "task-4"},
        )
        assert response.status_code == 200, response.text
        items = response.json()["data"]
        assert [item["id"] for item in items] == [trick]
        detail = lessons_app.client.get(f"{BASE}/{trick}").json()
        assert detail["use_count"] == 1
        assert detail["uses"][0]["run_id"] == "run-2"
        assert detail["uses"][0]["task_id"] == "task-4"
        listed = lessons_app.client.get(BASE, params={"status": "active"}).json()["data"]
        assert [use["task_id"] for use in listed[0]["uses"]] == ["task-4"]

    def test_recall_isolates_target_facts_by_the_active_session(self, lessons_app):
        fact = _activated_item(
            lessons_app,
            kind="target_fact",
            text="admin panel at /admin",
            host="shop.example.test",
        )
        assert fact["session"] == "demo"
        same = lessons_app.client.get(f"{BASE}/recall", params={"query": "admin"})
        assert [item["id"] for item in same.json()["data"]] == [fact["id"]]
        lessons_app.manager.active_name = "engagement-b"
        assert lessons_app.client.get(f"{BASE}/recall", params={"query": "admin"}).json() == {
            "data": []
        }
        lessons_app.manager.active_name = None
        assert lessons_app.client.get(f"{BASE}/recall", params={"query": "admin"}).json() == {
            "data": []
        }

    def test_recall_caps_at_ten(self, lessons_app):
        for index in range(12):
            _activated(lessons_app, text=f"limit lesson {index}")
        response = lessons_app.client.get(f"{BASE}/recall", params={"query": "limit"})
        assert len(response.json()["data"]) == 10

    def test_recall_with_a_hostile_query_never_500s(self, lessons_app):
        _activated(lessons_app, text="a normal lesson")
        for hostile in ('"unterminated', "NEAR(x, 2)", "text:x", "x*", "-", "!!!"):
            response = lessons_app.client.get(f"{BASE}/recall", params={"query": hostile})
            assert response.status_code == 200, (hostile, response.text)

    def test_get_unknown_lesson_is_404(self, lessons_app):
        response = lessons_app.client.get(f"{BASE}/9999")
        assert (response.status_code, response.json()) == (404, {"detail": "Lesson not found"})

    def test_agent_token_sees_only_active_visible_lessons(self, lessons_app, agent_headers):
        # The MCP agent token must not see a proposed lesson nor a target_fact
        # of another engagement: the listing hides them and the detail is 404.
        active = _activated(lessons_app, text="an active technique")
        proposed = _propose(lessons_app.client, text="a proposed lesson").json()["id"]
        fact_here = _activated(
            lessons_app,
            kind="target_fact",
            text="fact of demo",
            host="shop.example.test",
        )
        lessons_app.manager.active_name = "other"
        fact_elsewhere = _activated(
            lessons_app,
            kind="target_fact",
            text="fact of other",
            host="shop.example.test",
        )
        visible = lessons_app.client.get(BASE, headers=agent_headers)
        assert [item["id"] for item in visible.json()["data"]] == [fact_elsewhere, active]
        for hidden in (proposed, fact_here):
            detail = lessons_app.client.get(f"{BASE}/{hidden}", headers=agent_headers)
            assert (detail.status_code, detail.json()) == (404, {"detail": "Lesson not found"})
        assert lessons_app.client.get(f"{BASE}/{fact_elsewhere}", headers=agent_headers).status_code == 200
        # A full token (a person) still sees everything.
        assert len(lessons_app.client.get(BASE).json()["data"]) == 4
        assert lessons_app.client.get(f"{BASE}/{proposed}").status_code == 200

    def test_agent_token_list_filters_status_like_full(self, lessons_app, agent_headers):
        active = _activated(lessons_app, text="an active technique")
        _propose(lessons_app.client, text="a proposed lesson")
        response = lessons_app.client.get(
            BASE, params={"status": "active"}, headers=agent_headers
        )
        assert [item["id"] for item in response.json()["data"]] == [active]


class TestWrites:
    def test_activate_moves_proposed_to_active(self, lessons_app):
        lesson_id = _propose(lessons_app.client).json()["id"]
        response = lessons_app.client.post(f"{BASE}/{lesson_id}/activate")
        assert response.status_code == 200, response.text
        assert (response.json()["status"], response.json()["approved_by"]) == ("active", "human")

    def test_activate_unknown_lesson_is_404(self, lessons_app):
        response = lessons_app.client.post(f"{BASE}/9999/activate")
        assert (response.status_code, response.json()) == (404, {"detail": "Lesson not found"})

    def test_activate_revalidates_and_refuses_a_secret(self, lessons_app):
        lesson_id = _propose(lessons_app.client).json()["id"]
        response = lessons_app.client.patch(
            f"{BASE}/{lesson_id}",
            json={"text": "Authorization: Bearer abcdef0123456789abcdef0123456789"},
        )
        assert (response.status_code, response.json()) == (
            422,
            {"detail": "lesson contains a detected secret"},
        )

    def test_edit_updates_text_and_tags(self, lessons_app):
        lesson_id = _propose(lessons_app.client).json()["id"]
        response = lessons_app.client.patch(
            f"{BASE}/{lesson_id}", json={"text": "the edited lesson", "tags": ["new"]}
        )
        assert response.status_code == 200, response.text
        assert (response.json()["text"], response.json()["tags"]) == ("the edited lesson", ["new"])

    def test_edit_a_technique_to_target_fact_takes_the_active_session(self, lessons_app):
        lesson_id = _propose(lessons_app.client, text="a technique").json()["id"]
        response = lessons_app.client.patch(
            f"{BASE}/{lesson_id}",
            json={"kind": "target_fact", "host": "shop.example.test"},
        )
        assert response.status_code == 200, response.text
        assert (response.json()["kind"], response.json()["session"]) == ("target_fact", "demo")

    def test_edit_a_technique_to_target_fact_without_active_session_is_422(self, lessons_app):
        lesson_id = _propose(lessons_app.client, text="a technique").json()["id"]
        lessons_app.manager.active_name = None
        response = lessons_app.client.patch(
            f"{BASE}/{lesson_id}",
            json={"kind": "target_fact", "host": "shop.example.test"},
        )
        assert (response.status_code, response.json()) == (
            422,
            {"detail": "target_fact requires an active session"},
        )

    def test_edit_with_hidden_characters_is_422(self, lessons_app):
        lesson_id = _propose(lessons_app.client, text="a technique").json()["id"]
        response = lessons_app.client.patch(
            f"{BASE}/{lesson_id}", json={"text": "clean\u200btext"}
        )
        assert (response.status_code, response.json()) == (
            422,
            {"detail": "lesson contains hidden characters"},
        )

    def test_edit_without_fields_is_422(self, lessons_app):
        lesson_id = _propose(lessons_app.client).json()["id"]
        response = lessons_app.client.patch(f"{BASE}/{lesson_id}", json={})
        assert response.status_code == 422, response.text

    def test_edit_unknown_lesson_is_404(self, lessons_app):
        response = lessons_app.client.patch(f"{BASE}/9999", json={"text": "nope"})
        assert (response.status_code, response.json()) == (404, {"detail": "Lesson not found"})

    def test_archive_removes_it_from_recall(self, lessons_app):
        lesson_id = _activated(lessons_app, text="a lesson to archive")
        response = lessons_app.client.post(f"{BASE}/{lesson_id}/archive")
        assert (response.status_code, response.json()["status"]) == (200, "archived")
        recall = lessons_app.client.get(f"{BASE}/recall", params={"query": "archive"})
        assert recall.json() == {"data": []}

    def test_archive_unknown_lesson_is_404(self, lessons_app):
        response = lessons_app.client.post(f"{BASE}/9999/archive")
        assert (response.status_code, response.json()) == (404, {"detail": "Lesson not found"})

    def test_delete_removes_it_from_listing_and_search(self, lessons_app):
        lesson_id = _activated(lessons_app, text="a lesson to delete")
        response = lessons_app.client.delete(f"{BASE}/{lesson_id}")
        assert (response.status_code, response.content) == (204, b"")
        assert lessons_app.client.get(BASE).json() == {"data": []}
        recall = lessons_app.client.get(f"{BASE}/recall", params={"query": "delete"})
        assert recall.json() == {"data": []}
        assert lessons_app.client.get(f"{BASE}/{lesson_id}").status_code == 404

    def test_delete_unknown_lesson_is_404(self, lessons_app):
        response = lessons_app.client.delete(f"{BASE}/9999")
        assert (response.status_code, response.json()) == (404, {"detail": "Lesson not found"})
