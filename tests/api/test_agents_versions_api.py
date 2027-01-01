"""Contract tests for role version compare/restore (task 8.1, contract v2).

Contract: ``openspec/changes/pwnagent-framework-gaps/contracts/role-versions-api.md``
(v2).  The load-bearing rules under test:

- §0 when a version is born: creating a role saves its v1 photo; every
  ``PUT /{key}`` bumps; a skill or tool write bumps ONCE, only when it
  changes something, in the same transaction; opening a database reconciles
  a missing or drifted photo and a healthy database writes nothing.
- §1 diff: ``GET /{key}/versions/diff?from=N&to=current`` -- the shape, the
  ``state`` of the CURRENT role whatever ``to`` is, per-entry and root
  ``restorable``, ``available: false`` for a tool the registry no longer
  knows, a tool row of ``deny`` equal to no row.
- §2 restore: ``expected_state`` guards against a concurrent change
  (``409 role_changed``, nothing written, the role and history untouched),
  the content being replaced is saved as its own version first
  (``saved_current_as``), ``409 nothing_to_restore`` writes no version,
  ``enabled`` is never restored, unknown-tool grants are skipped and
  reported, tools the target did not grant go back to ``deny``.

Every test runs against a throwaway ``agents.db`` under ``tmp_path`` (the
suite's home guard already moved ``HOME``/``USERPROFILE``/``PWNPROXY_CONFIG_DIR``
to a temp dir before any product import).
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.agents.storage import AgentORM, AgentsStorage
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.transport.rest.app import app

BASE = "/api/v1/agents"
AGENT_TOKEN = "test-agent-token-agents-versions-7b2d9f4c1e"


@pytest.fixture
def catalog(api_client, tmp_path):
    """A fresh global catalog with one seeded role and its v1 photo."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'agents.db').as_posix()}")
    storage = AgentsStorage(engine)

    async def _seed() -> None:
        await storage.create_table()
        await storage.create_agent(
            "demo",
            name="Demo",
            description="demo role",
            system_prompt="v1 prompt",
            version=1,
            tools={"search_flows": "allow"},
            skills=[
                {"name": "first skill", "content": "do the thing", "enabled": True, "position": 0}
            ],
        )

    asyncio.run(_seed())
    app.state.agents_storage = storage
    with api_client(app) as client:
        yield SimpleNamespace(client=client, storage=storage, engine=engine)
    asyncio.run(engine.dispose())
    if hasattr(app.state, "agents_storage"):
        delattr(app.state, "agents_storage")


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    """Headers of an ``agent`` token written to a temporary config dir."""
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


def _detail(client, key: str = "demo") -> dict:
    response = client.get(f"{BASE}/{key}")
    assert response.status_code == 200, response.text
    return response.json()


def _diff(client, from_version: int | str, to: str | int = "current", key: str = "demo"):
    return client.get(f"{BASE}/{key}/versions/diff", params={"from": from_version, "to": to})


class TestVersionBirth:
    """Contract §0: create, skill and tool writes, and reconciling on open."""

    def test_create_records_the_version_1_photo(self, catalog):
        versions = catalog.client.get(f"{BASE}/demo/versions").json()["data"]
        assert [(v["version"], v["created_by"]) for v in versions] == [(1, "create")]
        snapshot = json.loads(asyncio.run(catalog.storage.get_version("demo", 1)).snapshot)
        assert (
            snapshot["version"],
            snapshot["name"],
            snapshot["system_prompt"],
            snapshot["tools"],
            [s["name"] for s in snapshot["skills"]],
        ) == (1, "Demo", "v1 prompt", {"search_flows": "allow"}, ["first skill"])

    def test_skill_edit_bumps_exactly_one_version(self, catalog):
        client = catalog.client
        skill_id = _detail(client)["skills"][0]["id"]
        before = [v["version"] for v in client.get(f"{BASE}/demo/versions").json()["data"]]
        edited = client.put(f"{BASE}/demo/skills/{skill_id}", json={"content": "edited content"})
        after = [v["version"] for v in client.get(f"{BASE}/demo/versions").json()["data"]]
        assert (edited.status_code, before, after) == (200, [1], [1, 2])
        snapshot = json.loads(asyncio.run(catalog.storage.get_version("demo", 2)).snapshot)
        assert snapshot["skills"] == [
            {"name": "first skill", "content": "edited content", "enabled": True, "position": 0}
        ]

    def test_identical_skill_edit_creates_no_version(self, catalog):
        client = catalog.client
        skill = _detail(client)["skills"][0]
        saved = client.put(
            f"{BASE}/demo/skills/{skill['id']}",
            json={"content": skill["content"], "name": skill["name"], "position": skill["position"]},
        )
        versions = [v["version"] for v in client.get(f"{BASE}/demo/versions").json()["data"]]
        assert (saved.status_code, versions) == (200, [1])

    def test_multi_tool_save_creates_one_version_only_when_something_changed(self, catalog):
        client = catalog.client
        changed = client.put(
            f"{BASE}/demo/tools",
            json=[
                {"tool": "search_flows", "mode": "ask"},
                {"tool": "get_flow", "mode": "allow"},
            ],
        )
        versions_after_change = [v["version"] for v in client.get(f"{BASE}/demo/versions").json()["data"]]
        identical = client.put(
            f"{BASE}/demo/tools",
            json=[
                {"tool": "search_flows", "mode": "ask"},
                {"tool": "get_flow", "mode": "allow"},
            ],
        )
        versions_after_identical = [
            v["version"] for v in client.get(f"{BASE}/demo/versions").json()["data"]
        ]
        assert (
            changed.status_code,
            versions_after_change,
            identical.status_code,
            versions_after_identical,
        ) == (200, [1, 2], 200, [1, 2])

    def test_deny_over_an_absent_row_is_not_a_change(self, catalog):
        client = catalog.client
        response = client.put(
            f"{BASE}/demo/tools", json=[{"tool": "get_flow", "mode": "deny"}]
        )
        versions = [v["version"] for v in client.get(f"{BASE}/demo/versions").json()["data"]]
        assert (response.status_code, versions) == (200, [1])

    def test_reconcile_on_open_adds_a_missing_current_photo_once(self, catalog, tmp_path):
        """A drifted database (photo deleted, then content changed) is fixed
        by the first open; the second open writes nothing."""
        asyncio.run(catalog.storage.create_table())

        async def _drift() -> None:
            async with catalog.storage._factory() as session:
                await session.execute(
                    update(AgentORM).where(AgentORM.key == "demo").values(system_prompt="drifted")
                )
                await session.commit()

        asyncio.run(_drift())
        # First open: the v1 photo differs from the drifted role -> reconcile
        # appends a v2 photo with created_by "reconcile" (never rewriting v1).
        reopened = AgentsStorage(create_async_engine(catalog.engine.url.render_as_string(hide_password=False)))
        asyncio.run(reopened.create_table())
        versions = asyncio.run(reopened.list_versions("demo"))
        assert [(v.version, v.created_by) for v in versions] == [(1, "create"), (2, "reconcile")]
        # Second open: healthy -> nothing new.
        reopened_again = AgentsStorage(
            create_async_engine(catalog.engine.url.render_as_string(hide_password=False))
        )
        asyncio.run(reopened_again.create_table())
        assert [v.version for v in asyncio.run(reopened_again.list_versions("demo"))] == [1, 2]

    def test_reconcile_on_open_writes_the_photo_when_the_current_version_has_none(
        self, catalog
    ):
        """A role whose current version has no photo gets it saved with that
        same number (contract §0), not a new version."""
        asyncio.run(catalog.storage.create_table())

        async def _drop_photo() -> None:
            from sqlalchemy import delete

            from pwnproxy.services.agents.storage import AgentVersionORM

            async with catalog.storage._factory() as session:
                await session.execute(delete(AgentVersionORM).where(AgentVersionORM.agent_key == "demo"))
                await session.commit()

        asyncio.run(_drop_photo())
        reopened = AgentsStorage(create_async_engine(catalog.engine.url.render_as_string(hide_password=False)))
        asyncio.run(reopened.create_table())
        versions = asyncio.run(reopened.list_versions("demo"))
        assert [(v.version, v.created_by) for v in versions] == [(1, "reconcile")]
        assert (await_sync(reopened.get_agent("demo")).version) == 1


def await_sync(coro):
    """Run a coroutine from a sync test (the REST fixture runs its own loop)."""
    return asyncio.run(coro)


class TestDiff:
    """Contract §1: the compare route."""

    def test_diff_shape_between_two_versions(self, catalog):
        client = catalog.client
        client.put(f"{BASE}/demo", json={"system_prompt": "v2 prompt"})
        client.put(f"{BASE}/demo", json={"system_prompt": "v3 prompt"})
        response = _diff(client, 1, 2)
        body = response.json()
        assert response.status_code == 200, response.text
        assert body["identical"] is False
        assert body["from"] == 1 and body["to"] == 2
        assert body["current_version"] == 3
        assert [entry["field"] for entry in body["fields"]] == ["system_prompt"]
        assert body["fields"][0]["from"] == "v1 prompt"
        assert body["fields"][0]["to"] == "v2 prompt"
        assert "--- v1" in body["fields"][0]["unified_diff"]
        assert "+++ v2" in body["fields"][0]["unified_diff"]
        assert isinstance(body["state"], str) and body["state"]

    def test_diff_to_current_is_the_default(self, catalog):
        client = catalog.client
        client.put(f"{BASE}/demo", json={"system_prompt": "v2 prompt"})
        response = client.get(f"{BASE}/demo/versions/diff", params={"from": 1})
        assert (response.status_code, response.json()["to"]) == (200, "current")
        assert response.json()["fields"][0]["to"] == "v2 prompt"

    def test_identical_versions_report_no_differences(self, catalog):
        response = _diff(catalog.client, 1, 1)
        body = response.json()
        assert response.status_code == 200
        assert (body["identical"], body["fields"], body["skills"], body["tools"]) == (
            True,
            [],
            [],
            [],
        )

    def test_state_is_of_the_current_role_even_when_to_is_another_version(self, catalog):
        client = catalog.client
        client.put(f"{BASE}/demo", json={"system_prompt": "v2 prompt"})
        client.put(f"{BASE}/demo", json={"system_prompt": "v3 prompt"})
        to_old = _diff(client, 1, 2).json()["state"]
        to_current = _diff(client, 1, "current").json()["state"]
        assert to_old == to_current

    def test_unknown_role_or_version_is_404(self, catalog):
        client = catalog.client
        missing_role = client.get(f"{BASE}/nope/versions/diff", params={"from": 1})
        missing_from = _diff(client, 99)
        missing_to = _diff(client, 1, 99)
        assert [r.status_code for r in (missing_role, missing_from, missing_to)] == [404, 404, 404]

    def test_bad_version_values_are_422(self, catalog):
        client = catalog.client
        cases = [
            client.get(f"{BASE}/demo/versions/diff", params={"from": "abc"}),
            client.get(f"{BASE}/demo/versions/diff", params={"from": 0}),
            client.get(f"{BASE}/demo/versions/diff", params={"from": -1}),
            client.get(f"{BASE}/demo/versions/diff", params={"from": 1, "to": "later"}),
            client.get(f"{BASE}/demo/versions/diff"),
        ]
        assert [r.status_code for r in cases] == [422, 422, 422, 422, 422]

    def test_agent_token_may_read_the_diff(self, catalog, agent_headers):
        client = catalog.client
        client.put(f"{BASE}/demo", json={"system_prompt": "v2 prompt"})
        response = client.get(
            f"{BASE}/demo/versions/diff",
            params={"from": 1, "to": "current"},
            headers=agent_headers,
        )
        assert response.status_code == 200

    def test_restorable_is_false_for_enabled_and_for_an_unknown_tool(self, catalog):
        """Contract §1: every entry and the root say whether restoring `from`
        would change something -- never for ``enabled``, never for a tool the
        registry no longer knows."""
        client = catalog.client
        # v2 turns the role off and grants a tool the registry will not know.
        async def _seed_unknown_grant() -> None:
            await catalog.storage.set_tools(
                "demo",
                [("ghost_tool", "allow")],
                bump=True,
                created_by="test",
            )

        client.put(f"{BASE}/demo", json={"enabled": False})
        asyncio.run(_seed_unknown_grant())
        body = _diff(client, 1, "current").json()
        by_field = {entry["field"]: entry for entry in body["fields"]}
        by_tool = {entry["tool"]: entry for entry in body["tools"]}
        assert body["restorable"] is False
        assert by_field["enabled"]["restorable"] is False
        assert by_tool["ghost_tool"] == {
            "tool": "ghost_tool",
            "from": "deny",
            "to": "allow",
            "available": False,
            "restorable": False,
        }

    def test_skill_change_is_reported_with_its_diff(self, catalog):
        client = catalog.client
        skill_id = _detail(client)["skills"][0]["id"]
        client.put(f"{BASE}/demo/skills/{skill_id}", json={"content": "edited"})
        body = _diff(client, 1, "current").json()
        assert body["skills"] == [
            {
                "name": "first skill",
                "change": "changed",
                "restorable": True,
                "from": {"content": "do the thing", "enabled": True, "position": 0},
                "to": {"content": "edited", "enabled": True, "position": 0},
                "unified_diff": (
                    "--- v1\n+++ current\n@@ -1 +1 @@\n-do the thing\n+edited"
                ),
            }
        ]

    def test_tool_grant_change_is_reported(self, catalog):
        client = catalog.client
        client.put(f"{BASE}/demo/tools", json=[{"tool": "search_flows", "mode": "ask"}])
        body = _diff(client, 1, "current").json()
        assert body["tools"] == [
            {
                "tool": "search_flows",
                "from": "allow",
                "to": "ask",
                "available": True,
                "restorable": True,
            }
        ]


class TestRestore:
    """Contract §2: the restore route."""

    def _state(self, client) -> str:
        return _diff(client, 1).json()["state"]

    def test_restore_creates_the_next_version_and_keeps_history(self, catalog):
        client = catalog.client
        client.put(f"{BASE}/demo", json={"system_prompt": "v2 prompt"})
        client.put(f"{BASE}/demo", json={"system_prompt": "v3 prompt"})
        state = self._state(client)
        restored = client.post(
            f"{BASE}/demo/versions/1/restore", json={"expected_state": state}
        )
        body = restored.json()
        assert restored.status_code == 200, restored.text
        assert (
            body["restored_from"],
            body["saved_current_as"],
            body["system_prompt"],
            body["version"],
        ) == (1, None, "v1 prompt", 4)
        assert [v["version"] for v in client.get(f"{BASE}/demo/versions").json()["data"]] == [
            1,
            2,
            3,
            4,
        ]
        # The three earlier versions are intact (a restore never rewrites).
        v3 = json.loads(asyncio.run(catalog.storage.get_version("demo", 3)).snapshot)
        assert v3["system_prompt"] == "v3 prompt"

    def test_restore_is_403_with_agent_token(self, catalog, agent_headers):
        state = self._state(catalog.client)
        response = catalog.client.post(
            f"{BASE}/demo/versions/1/restore",
            json={"expected_state": state},
            headers=agent_headers,
        )
        assert (response.status_code, response.json()) == (
            403,
            {"detail": "This token does not grant access to this resource"},
        )

    def test_restore_unknown_role_or_version_is_404(self, catalog):
        client = catalog.client
        state = self._state(client)
        unknown_role = client.post(
            f"{BASE}/nope/versions/1/restore", json={"expected_state": state}
        )
        unknown_version = client.post(
            f"{BASE}/demo/versions/99/restore", json={"expected_state": state}
        )
        assert (unknown_role.status_code, unknown_version.status_code) == (404, 404)

    def test_missing_expected_state_is_422(self, catalog):
        response = catalog.client.post(f"{BASE}/demo/versions/1/restore", json={})
        assert response.status_code == 422

    def test_stale_expected_state_is_409_role_changed_and_writes_nothing(self, catalog):
        """Contract §2: a permission changed between compare and restore."""
        client = catalog.client
        client.put(f"{BASE}/demo", json={"system_prompt": "v2 prompt"})
        state = self._state(client)
        # Someone changes a grant in between (no version bump: the state moves).
        asyncio.run(
            catalog.storage.set_tools(
                "demo", [("search_flows", "ask")], bump=True, created_by="other"
            )
        )
        before = {
            "role": _detail(client),
            "versions": client.get(f"{BASE}/demo/versions").json()["data"],
        }
        response = client.post(
            f"{BASE}/demo/versions/1/restore", json={"expected_state": state}
        )
        after = {
            "role": _detail(client),
            "versions": client.get(f"{BASE}/demo/versions").json()["data"],
        }
        assert response.status_code == 409, response.text
        assert response.json()["detail"]["reason"] == "role_changed"
        assert after == before, "a rejected restore must not change the role or its history"

    def test_stale_expected_state_after_a_skill_edit_is_409_too(self, catalog):
        client = catalog.client
        client.put(f"{BASE}/demo", json={"system_prompt": "v2 prompt"})
        state = self._state(client)
        skill_id = _detail(client)["skills"][0]["id"]
        client.put(f"{BASE}/demo/skills/{skill_id}", json={"content": "changed elsewhere"})
        response = client.post(
            f"{BASE}/demo/versions/1/restore", json={"expected_state": state}
        )
        assert (response.status_code, response.json()["detail"]["reason"]) == (
            409,
            "role_changed",
        )

    def test_restore_that_would_change_nothing_is_409_and_creates_no_version(self, catalog):
        client = catalog.client
        state = self._state(client)
        response = client.post(
            f"{BASE}/demo/versions/1/restore", json={"expected_state": state}
        )
        assert (response.status_code, response.json()["detail"]["reason"]) == (
            409,
            "nothing_to_restore",
        )
        assert [v["version"] for v in client.get(f"{BASE}/demo/versions").json()["data"]] == [1]

    def test_restore_saves_an_unsaved_current_state_first(self, catalog):
        """Contract §2: the state being replaced is kept as its own version
        when it is not already the last photo."""
        client = catalog.client
        client.put(f"{BASE}/demo", json={"system_prompt": "v2 prompt"})
        # Simulate a write that bypassed the photo (the reconcile rule in §0
        # catches this on reopen; here we assert restore still keeps it):
        # delete the v2 photo so the live state is "not in the history".
        from sqlalchemy import delete

        from pwnproxy.services.agents.storage import AgentVersionORM

        async def _drop_v2() -> None:
            async with catalog.storage._factory() as session:
                await session.execute(
                    delete(AgentVersionORM).where(
                        AgentVersionORM.agent_key == "demo", AgentVersionORM.version == 2
                    )
                )
                await session.commit()

        asyncio.run(_drop_v2())
        state = self._state(client)
        restored = client.post(
            f"{BASE}/demo/versions/1/restore", json={"expected_state": state}
        )
        body = restored.json()
        assert restored.status_code == 200, restored.text
        # The role's version stayed 2 (its photo was the row we deleted), so
        # saving the content being replaced appends version 3.
        assert body["saved_current_as"] == 3
        # The saved version is the content that was live before the restore.
        saved = json.loads(asyncio.run(catalog.storage.get_version("demo", 3)).snapshot)
        assert saved["system_prompt"] == "v2 prompt"

    def test_restore_does_not_change_enabled(self, catalog):
        client = catalog.client
        client.put(f"{BASE}/demo", json={"enabled": False})
        client.put(f"{BASE}/demo", json={"system_prompt": "v3 prompt"})
        state = self._state(client)
        restored = client.post(
            f"{BASE}/demo/versions/1/restore", json={"expected_state": state}
        )
        assert (restored.status_code, restored.json()["enabled"]) == (200, False)

    def test_restore_reports_tools_changed_and_skips_an_unknown_tool(self, catalog):
        """Contract §2: a grant for a tool the registry no longer knows is NOT
        restored and is reported in ``skipped_tools`` (here v2 asks for it)."""
        client = catalog.client
        # v2 grants search_flows ask plus a tool the registry has never known.
        asyncio.run(
            catalog.storage.set_tools(
                "demo",
                [("search_flows", "ask"), ("ghost_tool", "allow")],
                bump=True,
                created_by="t",
            )
        )
        # v3 moves search_flows back to allow, so restoring v2 changes it.
        asyncio.run(
            catalog.storage.set_tools(
                "demo", [("search_flows", "allow")], bump=True, created_by="t"
            )
        )
        state = self._state(client)
        restored = client.post(
            f"{BASE}/demo/versions/2/restore", json={"expected_state": state}
        )
        body = restored.json()
        assert restored.status_code == 200, restored.text
        assert body["tools_changed"] == [{"tool": "search_flows", "from": "allow", "to": "ask"}]
        assert body["skipped_tools"] == ["ghost_tool"]
        # The unknown tool's row is left as the database had it (the restore
        # does not write a grant for a tool the registry does not know).
        assert body["tools"] == {"search_flows": "ask", "ghost_tool": "allow"}

    def test_restore_sets_tools_the_target_lacks_back_to_deny(self, catalog):
        client = catalog.client
        # v2 grants an extra tool.
        client.put(
            f"{BASE}/demo/tools",
            json=[
                {"tool": "search_flows", "mode": "allow"},
                {"tool": "get_flow", "mode": "allow"},
            ],
        )
        state = self._state(client)
        restored = client.post(
            f"{BASE}/demo/versions/1/restore", json={"expected_state": state}
        )
        body = restored.json()
        assert restored.status_code == 200, restored.text
        assert body["tools_changed"] == [{"tool": "get_flow", "from": "allow", "to": "deny"}]
        assert body["tools"] == {"search_flows": "allow"}

    def test_restore_reinstates_the_skills_of_the_target(self, catalog):
        client = catalog.client
        skill_id = _detail(client)["skills"][0]["id"]
        client.put(f"{BASE}/demo/skills/{skill_id}", json={"content": "edited"})
        client.post(f"{BASE}/demo/skills", json={"name": "extra", "content": "more", "position": 1})
        state = self._state(client)
        restored = client.post(
            f"{BASE}/demo/versions/1/restore", json={"expected_state": state}
        )
        body = restored.json()
        assert restored.status_code == 200, restored.text
        assert [(s["name"], s["content"], s["position"]) for s in body["skills"]] == [
            ("first skill", "do the thing", 0)
        ]

    def test_restoring_a_version_missing_the_current_permissions_keeps_them(self, catalog):
        """Contract §2: the live content replaces nothing silently.  A grant
        written outside the versioning path (a raw row, as an old database or a
        bug would leave) is not in any photo; restoring an older version saves
        it as its own version first, and restoring THAT version brings the
        exact permissions back."""
        client = catalog.client
        # A raw tool row after the DB is open: no bump, no photo.
        from pwnproxy.services.agents.storage import AgentToolORM

        async def _raw_grant() -> None:
            async with catalog.storage._factory() as session:
                session.add(AgentToolORM(agent_key="demo", tool="get_flow", mode="ask"))
                await session.commit()

        asyncio.run(_raw_grant())
        state = self._state(client)
        restored = client.post(
            f"{BASE}/demo/versions/1/restore", json={"expected_state": state}
        )
        body = restored.json()
        assert restored.status_code == 200, restored.text
        assert body["saved_current_as"] == 2
        assert body["tools"] == {"search_flows": "allow"}, "v1 only granted search_flows"
        saved = json.loads(asyncio.run(catalog.storage.get_version("demo", 2)).snapshot)
        assert saved["tools"] == {"search_flows": "allow", "get_flow": "ask"}

        # Now restore the saved version: the exact permissions are recovered.
        state2 = self._state(client)
        back = client.post(
            f"{BASE}/demo/versions/2/restore", json={"expected_state": state2}
        )
        back_body = back.json()
        assert back.status_code == 200, back.text
        assert back_body["tools"] == {"search_flows": "allow", "get_flow": "ask"}

    def test_restore_after_a_permission_change_is_409_and_leaves_everything_identical(
        self, catalog
    ):
        """Contract §2 + spec scenario: the role, its skills, its permissions
        and the version history are byte-identical after the 409."""
        from sqlalchemy import select

        from pwnproxy.services.agents.storage import AgentSkillORM, AgentToolORM, AgentVersionORM

        client = catalog.client
        client.put(f"{BASE}/demo", json={"system_prompt": "v2 prompt"})
        state = self._state(client)

        async def _snapshot_rows() -> dict:
            async with catalog.storage._factory() as session:
                role = await session.get(AgentORM, "demo")
                assert role is not None
                tools = (await session.execute(select(AgentToolORM))).scalars().all()
                skills = (await session.execute(select(AgentSkillORM))).scalars().all()
                versions = (await session.execute(select(AgentVersionORM))).scalars().all()
                return {
                    "role": (
                        role.key, role.name, role.description, role.system_prompt,
                        role.model, role.llm, role.enabled, role.version, role.updated_at,
                    ),
                    "tools": sorted((t.agent_key, t.tool, t.mode) for t in tools),
                    "skills": sorted(
                        (s.id, s.agent_key, s.name, s.content, s.enabled, s.position)
                        for s in skills
                    ),
                    "versions": sorted(
                        (v.version, v.snapshot, v.created_at, v.created_by) for v in versions
                    ),
                }

        before = asyncio.run(_snapshot_rows())
        # A permission changes between compare and restore.
        asyncio.run(
            catalog.storage.set_tools("demo", [("search_flows", "ask")], bump=True, created_by="x")
        )
        after_change = asyncio.run(_snapshot_rows())

        response = client.post(
            f"{BASE}/demo/versions/1/restore", json={"expected_state": state}
        )
        after_reject = asyncio.run(_snapshot_rows())
        assert response.status_code == 409, response.text
        assert response.json()["detail"]["reason"] == "role_changed"
        assert after_reject == after_change, "the 409 must not write anything"
        # The permission change DID change the state (that is why it is 409).
        assert after_change["tools"] != before["tools"]

    def test_restore_with_content_that_no_longer_validates_is_422_and_writes_nothing(
        self, catalog
    ):
        """Contract §2: the restored content goes through the same validation
        as ``PUT``.  Here the target version's ``llm`` names an unknown effort,
        which ``PUT`` would reject with 422 before writing."""
        client = catalog.client
        # Hand-write a v2 whose llm carries an invalid effort, as an old
        # database or a hand edit could have left it.
        async def _seed_invalid_v2() -> None:
            from pwnproxy.services.agents.storage import AgentVersionORM

            async with catalog.storage._factory() as session:
                row = await session.get(AgentORM, "demo")
                assert row is not None
                await catalog.storage._insert_snapshot(session, row, 2, created_by="t")
                stored = await session.get(AgentVersionORM, ("demo", 2))
                assert stored is not None
                snapshot = json.loads(stored.snapshot)
                snapshot["llm"]["effort"] = "bogus"
                stored.snapshot = json.dumps(snapshot, sort_keys=True)
                row.version = 2
                await session.commit()

        asyncio.run(_seed_invalid_v2())
        state = self._state(client)
        response = client.post(
            f"{BASE}/demo/versions/2/restore", json={"expected_state": state}
        )
        assert response.status_code == 422, response.text
        assert _detail(client)["version"] == 2
