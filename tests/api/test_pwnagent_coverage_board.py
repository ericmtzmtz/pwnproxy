"""REST contract of Lot 2 (``contracts/board-api.md`` sections 3, 4).

- ``POST /board`` accepts ``acceptance`` (bare texts, 1..6, server ids
  ``c1..cN``) and ``review`` (default false); the published task carries the
  contract shape (``kind``, ``acceptance``, ``criteria_result``, ``result``,
  ``candidate_id``, ``review``, ``verdict``, ``verdict_reasons``).
- ``PATCH /board/{id}`` is ``422`` for the write-forbidden fields (``kind``,
  ``parent_id``, ``depth``, ``proposal``, ``result``, ``review``, ``verdict``)
  and reads ``reason`` only with ``status: "discarded"`` (1..500 chars).
- ``GET /coverage`` answers the server-computed coverage; without a map it is
  ``available: false`` with its reason and null hosts/gaps -- never ``0 %``;
  an unknown ``run_id`` is ``404``; any token may read it.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.storage import PwnAgentStorage
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/pwnagent"


@pytest.fixture
def pwnagent_app(api_client, tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")

    async def _init() -> None:
        await HuntStorage(engine).create_table()
        await PwnAgentStorage(engine).create_table()

    asyncio.run(_init())
    sm = MagicMock()
    sm.has_active_session = True
    sm.active_name = "demo"
    sm.get_hunt_engine.return_value = engine
    sm.get_cartographer_engine.return_value = None
    sm.scope = ScopeConfig({"enabled": True, "in_scope": ["*"]})
    app.state.session_manager = sm
    with api_client(app) as client:
        yield SimpleNamespace(client=client, sm=sm, engine=engine, tmp_path=tmp_path)
    asyncio.run(engine.dispose())
    for attribute in ("session_manager", "hunt_engine", "cartographer_engine"):
        if hasattr(app.state, attribute):
            delattr(app.state, attribute)


def _kick(client) -> str:
    response = client.post(f"{BASE}/kick", json={"goal": "probe the shop"})
    assert response.status_code == 201, response.text
    return response.json()["run"]["id"]


class TestBoardCreateContract:
    def test_create_with_acceptance_texts_and_review_publishes_contract_shape(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)
        created = client.post(
            f"{BASE}/board",
            json={
                "title": "probe /orders",
                "role": "pentest-discovery",
                "acceptance": ["A second account reads the record", "The read is logged"],
                "review": True,
            },
        )
        assert created.status_code == 201, created.text
        task = created.json()
        assert (
            task["kind"],
            task["acceptance"],
            task["criteria_result"],
            task["result"],
            task["candidate_id"],
            task["review"],
            task["review_requested"],
            task["verdict"],
            task["verdict_reasons"],
            task["run_id"],
        ) == (
            "work",
            [
                {"id": "c1", "text": "A second account reads the record"},
                {"id": "c2", "text": "The read is logged"},
            ],
            None,
            None,
            None,
            None,
            True,
            None,
            None,
            run_id,
        )
        listed = client.get(f"{BASE}/board", params={"run_id": run_id}).json()
        assert listed == {"data": [task]}

    def test_acceptance_defaults_to_null_review_false(self, pwnagent_app):
        client = pwnagent_app.client
        _kick(client)
        task = client.post(
            f"{BASE}/board", json={"title": "t", "role": "pentest-discovery"}
        ).json()
        assert (task["acceptance"], task["review_requested"], task["kind"]) == (None, False, "work")

    @pytest.mark.parametrize(
        ("acceptance", "fragment"),
        [
            ([], "acceptance must hold 1 to 6 texts"),
            (["x"] * 7, "List should have at most 6 items after validation, not 7"),
            (["ok", "   "], "acceptance[1] must be a non-empty text"),
            (["x" * 301], "acceptance[0].text exceeds 300 characters"),
        ],
    )
    def test_invalid_acceptance_is_422(self, pwnagent_app, acceptance, fragment):
        client = pwnagent_app.client
        _kick(client)
        response = client.post(
            f"{BASE}/board",
            json={"title": "t", "role": "pentest-discovery", "acceptance": acceptance},
        )
        assert response.status_code == 422, response.text
        assert fragment in response.text

    def test_unknown_field_is_422(self, pwnagent_app):
        """Write-forbidden fields of the contract are not accepted on create."""
        client = pwnagent_app.client
        _kick(client)
        for field, value in (
            ("kind", "review"),
            ("result", "candidate"),
            ("parent_id", "x"),
        ):
            response = client.post(
                f"{BASE}/board",
                json={"title": "t", "role": "pentest-discovery", field: value},
            )
            assert response.status_code == 422, (field, response.text)


class TestBoardPatchContract:
    @pytest.mark.parametrize(
        "field",
        ["kind", "parent_id", "depth", "proposal", "result", "review", "verdict"],
    )
    def test_write_forbidden_fields_are_422(self, pwnagent_app, field):
        client = pwnagent_app.client
        _kick(client)
        task = client.post(
            f"{BASE}/board", json={"title": "t", "role": "pentest-discovery"}
        ).json()
        response = client.patch(f"{BASE}/board/{task['id']}", json={field: "x"})
        assert response.status_code == 422, response.text

    def test_reason_only_with_discarded_status_and_bounded(self, pwnagent_app):
        client = pwnagent_app.client
        _kick(client)
        task = client.post(
            f"{BASE}/board", json={"title": "t", "role": "pentest-discovery"}
        ).json()
        reason_on_other_status = client.patch(
            f"{BASE}/board/{task['id']}", json={"status": "in_progress", "reason": "nope"}
        )
        assert reason_on_other_status.status_code == 422
        too_long = client.patch(
            f"{BASE}/board/{task['id']}", json={"status": "discarded", "reason": "x" * 501}
        )
        assert too_long.status_code == 422
        empty = client.patch(
            f"{BASE}/board/{task['id']}", json={"status": "discarded", "reason": ""}
        )
        assert empty.status_code == 422
        ok = client.patch(
            f"{BASE}/board/{task['id']}", json={"status": "discarded", "reason": "duplicate"}
        )
        assert (ok.status_code, ok.json()["status"]) == (200, "discarded")


class TestCoverageRoute:
    def test_without_a_map_answers_not_available_never_zero_percent(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)
        response = client.get(f"{BASE}/coverage", params={"run_id": run_id})
        assert response.status_code == 200, response.text
        assert response.json() == {
            "run_id": run_id,
            "available": False,
            "reason": "No application map for this session",
            "hosts": None,
            "gaps": None,
            "gaps_total": None,
        }

    def test_unknown_run_is_404(self, pwnagent_app):
        client = pwnagent_app.client
        _kick(client)
        response = client.get(f"{BASE}/coverage", params={"run_id": "nope"})
        assert response.status_code == 404

    def test_run_id_omitted_means_the_active_run(self, pwnagent_app):
        client = pwnagent_app.client
        run_id = _kick(client)
        response = client.get(f"{BASE}/coverage")
        assert (response.status_code, response.json()["run_id"]) == (200, run_id)
