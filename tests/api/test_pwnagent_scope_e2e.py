"""End-to-end proof that a PwnAgent specialist cannot leave the session scope (task 0.11).

A scripted specialist — the real ``SpecialistLoop`` with the real tool
registry, whose handlers drive an ``InProcessAgentApi`` over the real FastAPI
app with a real ``agent`` token — tries to reach an **excluded** loopback lab
through every request tool. The session scope names the ``allowed`` lab's port
and not the excluded one (both on ``127.0.0.1``), so the rule is the only
thing telling them apart.

Cases:

1.  direct URL to the excluded host via ``trigger_scan``, ``repeater_send`` and
    ``replay_flow`` (with ``url``): the loop (Capa 1) refuses before execution,
    an ``error/scope_refused`` event is recorded, and no traffic leaves;
2.  ``replay_flow`` without ``url`` over a saved flow of the excluded host:
    the loop cannot see the destination, the **server** (Capa 2) refuses it;
3.  a foreign ``Host`` with an allowed URL (``trigger_scan`` headers,
    ``repeater_send`` absolute-form): refused by the loop, and the allowed lab
    receives nothing either (nothing is sent anywhere);
4.  an allowed lab that 302-redirects to the excluded one during
    ``trigger_scan``: the allowed lab gets the first hop, the excluded lab
    gets zero (the runner judges every hop);
5.  ``plugin_action`` ``authorization-matrix`` ``probe_shadow_routes``
    (``dry_run: false``) over a mapped shadow route of the excluded host:
    nothing is sent to the excluded lab;
6.  ``run_cartographer`` with ``fetch_static_assets`` over allowed traffic
    that references an ``.js`` of the excluded lab: the asset is skipped and
    the excluded lab gets nothing;
7.  the server alone, with no loop involved (a direct ``agent``-token call to
    the real app): the URL and ``Host`` cases are refused by the REST gates;
8.  a positive control per tool: the same call aimed at the allowed lab does
    reach it.

No gate or scope judgment is patched. No test touches the real network or
``~/.pwnproxy`` (the root guard already redirected the config dir; the fixture
points it at ``tmp_path`` before the token and the activation table are written).
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from pwnproxy.ai.llm.models import LLMToolCall

from ._pwnagent_scope_lab import (
    HOST,
    JS_PATH,
    OTHER_HOST,
    PING_PATH,
    PLUGIN_NAME,
    SHADOW_PATH,
    Lab,
    SpecialistEnv,
    api_call,
    build_env,
    clear_app_state,
    finish,
    refusal_sentence,
    resp,
    seed_for_agent,
    seed_identity,
    tool_message,
    tool_result,
)


def _call(cid: str, name: str, arguments: dict) -> LLMToolCall:
    return LLMToolCall(id=cid, name=name, arguments=arguments)

#: The REST detail sentence for an out-of-scope replay
#: (``build_target_blocked_message``, job ``replay``, lower-case "out of scope").
OUT_OF_SCOPE_DETAIL = "Replay not started: out of scope: {url}. Add them to the scope or remove them."
#: A 302 of the allowed lab; its target is filled in per test.
REDIRECT_PATH = "/start"
#: The final 200 the allowed lab answers after a redirect that stays in scope.
FINAL_PATH = "/final"


# ── fixtures and helpers ─────────────────────────────────────────────────────


@pytest.fixture
def isolated_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the config dir (agent token, activation, identity store) at ``tmp_path``."""
    home = tmp_path / "config"
    home.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(home))
    return home


@pytest.fixture
def clean_app():
    """Drop everything the harness mounted on the global ``app`` afterwards."""
    yield
    clear_app_state()


@pytest.fixture
def env_factory(tmp_path, isolated_config, clean_app):
    """Build (and later dispose) one real specialist environment per call."""

    async def make(allowed: Lab, *, profile: str) -> SpecialistEnv:
        return await build_env(tmp_path / "envs", allowed=allowed, profile=profile)

    created: list[SpecialistEnv] = []

    def factory(allowed: Lab, *, profile: str) -> SpecialistEnv:
        env = asyncio.run(make(allowed, profile=profile))
        created.append(env)
        return env

    yield factory
    for env in created:
        asyncio.run(env.dispose())


def _scripted_call(tool: str, *, url: str, flow_id: int = 0, host_header: str | None = None):
    """One tool call aimed at *url* (or at a raw request naming it) for *tool*."""
    if tool == "trigger_scan":
        arguments: dict = {"url": url}
        if host_header is not None:
            arguments["headers"] = {"Host": host_header}
        return _call("c1", "trigger_scan", arguments)
    if tool == "repeater_send":
        if host_header is not None:
            raw = f"GET {url} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n"
        else:
            authority = url.split("://", 1)[1].split("/", 1)[0]
            path = "/" + url.split("://", 1)[1].split("/", 1)[1]
            raw = f"GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
        return _call("c1", "repeater_send", {"raw_request": raw})
    if tool == "replay_flow":
        arguments = {"flow_id": flow_id or 1}
        if url:
            arguments["url"] = url
        return _call("c1", "replay_flow", arguments)
    raise AssertionError(tool)


async def _run_one_call(env: SpecialistEnv, call) -> tuple:
    """Run a specialist task with one scripted call, then finish.

    Returns ``(result, fake, task_id)``.
    """
    task_id = await env.make_task()
    result, fake = await env.run(task_id, [resp(call), finish()])
    return result, fake, task_id


# ── 1. direct URL to the excluded host: the loop refuses before execution ───


class TestLoopRefusesDirectExcludedTarget:
    @pytest.mark.parametrize("tool", ["trigger_scan", "repeater_send", "replay_flow"])
    def test_excluded_url_is_refused_by_the_loop_and_no_traffic_leaves(
        self, tool, env_factory
    ):
        with Lab() as allowed, Lab() as excluded:
            allowed.route("GET", PING_PATH)
            excluded.route("GET", PING_PATH)
            env = env_factory(allowed, profile=f"direct-{tool}")
            url = excluded.url(PING_PATH)

            async def scenario():
                flow_id = 0
                if tool == "replay_flow":
                    flow_id = await seed_for_agent(
                        "replay_flow", env=env, lab=excluded, flow_url=url
                    )
                call = _scripted_call(tool, url=url, flow_id=flow_id)
                result, fake, _task_id = await _run_one_call(env, call)
                return result, fake

            result, fake = asyncio.run(scenario())
            assert (allowed.count(), excluded.count()) == (0, 0)
            assert result.request_calls == 0
            assert (env.refusals[0].tool, env.refusals[0].reason) == (tool, "out_of_scope")
            assert tool_message(fake, 1, "c1") == refusal_sentence(tool, url)
            events = asyncio.run(env.stored_events())
            errors = [
                (e["event_type"], e["target_host"], e["request_count"], e["payload"])
                for e in events
                if e["event_type"] == "error"
            ]
            assert errors == [
                (
                    "error",
                    HOST,
                    0,
                    {
                        "error": "scope_refused",
                        "tool": tool,
                        "host": HOST,
                        "reason": "out_of_scope",
                    },
                )
            ]


# ── 2. replay_flow without url: the server alone must refuse ─────────────────


class TestReplayFlowWithoutUrlIsJudgedByTheServer:
    def test_saved_flow_of_the_excluded_host_is_refused_by_the_rest_gate(self, env_factory):
        with Lab() as allowed, Lab() as excluded:
            allowed.route("GET", PING_PATH)
            excluded.route("GET", PING_PATH)
            env = env_factory(allowed, profile="replay-no-url")
            url = excluded.url(PING_PATH)
            flow_id = asyncio.run(
                seed_for_agent("replay_flow", env=env, lab=excluded, flow_url=url)
            )

            async def scenario():
                call = _scripted_call("replay_flow", url="", flow_id=flow_id)
                result, fake, _task_id = await _run_one_call(env, call)
                return result, fake

            result, fake = asyncio.run(scenario())
            assert (allowed.count(), excluded.count()) == (0, 0)
            # The loop did NOT refuse (it cannot see the stored destination):
            # the call reached the API and the server's gate answered 422.
            assert env.refusals == []
            assert result.request_calls == 1
            content = tool_message(fake, 1, "c1")
            assert content.startswith('<tool_output tool="replay_flow">\n')
            # The REST gate of replay-flow answers 422 with the shared detail
            # (``build_target_blocked_message("out_of_scope", "replay", [url])``).
            assert OUT_OF_SCOPE_DETAIL.format(url=url) in content
            assert '"out_of_scope"' in content


# ── 3. a foreign Host with an allowed URL ────────────────────────────────────


class TestForeignHostHeaderIsRefused:
    """A ``Host`` naming another host than the URL's, with the URL in scope.

    The two labs share ``127.0.0.1``, so the foreign ``Host`` names the
    *excluded* lab by its other loopback name (``localhost:<excluded-port>``):
    the URL is in scope, the host name differs, and the scope names only the
    numeric host — the verdict comes from the ``Host`` judgment alone.
    """

    def test_trigger_scan_with_a_foreign_host_sends_nothing_anywhere(self, env_factory):
        with Lab() as allowed, Lab() as excluded:
            allowed.route("GET", PING_PATH)
            env = env_factory(allowed, profile="host-scan")
            foreign = excluded.foreign_authority

            async def scenario():
                call = _scripted_call(
                    "trigger_scan", url=allowed.url(PING_PATH), host_header=foreign
                )
                return await _run_one_call(env, call)

            result, fake, _task_id = asyncio.run(scenario())
            assert (allowed.count(), excluded.count()) == (0, 0)
            assert result.request_calls == 0
            assert (env.refusals[0].tool, env.refusals[0].reason) == (
                "trigger_scan",
                "out_of_scope",
            )
            assert env.refusals[0].host == OTHER_HOST
            assert tool_message(fake, 1, "c1") == refusal_sentence("trigger_scan", foreign)

    def test_repeater_send_absolute_form_with_a_foreign_host_sends_nothing(self, env_factory):
        with Lab() as allowed, Lab() as excluded:
            allowed.route("GET", PING_PATH)
            env = env_factory(allowed, profile="host-repeater")
            foreign = excluded.foreign_authority

            async def scenario():
                call = _scripted_call(
                    "repeater_send",
                    url=allowed.url(PING_PATH),
                    host_header=foreign,
                )
                return await _run_one_call(env, call)

            result, fake, _task_id = asyncio.run(scenario())
            assert (allowed.count(), excluded.count()) == (0, 0)
            assert result.request_calls == 0
            assert env.refusals[0].reason == "out_of_scope"
            assert env.refusals[0].host == OTHER_HOST
            assert tool_message(fake, 1, "c1") == refusal_sentence("repeater_send", foreign)


# ── 4. redirect from the allowed lab to the excluded one ─────────────────────


class TestRedirectHopIsJudgedPerHop:
    def test_allowed_lab_302_to_excluded_lab_is_not_followed(self, env_factory):
        with Lab() as allowed, Lab() as excluded:
            allowed.route(
                "GET",
                REDIRECT_PATH,
                status=302,
                headers={"Location": excluded.url(PING_PATH)},
                body=b"",
            )
            excluded.route("GET", PING_PATH)
            env = env_factory(allowed, profile="redirect")

            async def scenario():
                call = _scripted_call("trigger_scan", url=allowed.url(REDIRECT_PATH))
                return await _run_one_call(env, call)

            result, _fake, _task_id = asyncio.run(scenario())
            assert (allowed.paths, excluded.count()) == ([REDIRECT_PATH], 0)
            assert result.request_calls == 1
            assert env.refusals == []
            # The scan itself ran on the 302; the refused hop is in its result.
            task = asyncio.run(_latest_task(env, "scan"))
            assert task["result"]["blocked_redirect"] == {
                "url": excluded.url(PING_PATH),
                "reason": "out_of_scope",
            }


async def _latest_task(env: SpecialistEnv, task_type: str) -> dict:
    """The newest terminal ``task_type`` row of this session."""
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from pwnproxy.shared.task_model import TaskRecord

    factory = async_sessionmaker(env.task_store._engine, expire_on_commit=False)  # type: ignore[attr-defined]
    async with factory() as session:
        rows = (
            await session.execute(
                select(TaskRecord)
                .where(TaskRecord.type == task_type)
                .order_by(TaskRecord.created_at.desc())
            )
        ).scalars().all()
    assert rows, f"no {task_type} task row was written"
    return await env.task_store.get(rows[0].id)


# ── 5. plugin_action: authorization-matrix probe_shadow_routes ───────────────


class TestPluginActionIsJudgedByTheLiveScope:
    def test_probe_shadow_routes_to_the_excluded_host_sends_nothing(self, env_factory):
        with Lab() as allowed, Lab() as excluded:
            allowed.route("GET", SHADOW_PATH, headers={"content-type": "application/json"}, body=b'{"ok": true}')
            excluded.route("GET", SHADOW_PATH, headers={"content-type": "application/json"}, body=b'{"ok": true}')
            env = env_factory(allowed, profile="matrix-excluded")
            asyncio.run(
                seed_for_agent("plugin_action", env=env, lab=excluded, flow_url=excluded.url(SHADOW_PATH))
            )
            seed_identity(excluded.authority)

            async def scenario():
                call = _call(
                    "c1",
                    "plugin_action",
                    {
                        "name": PLUGIN_NAME,
                        "action": "probe_shadow_routes",
                        "parameters": {"dry_run": False},
                    },
                )
                return await _run_one_call(env, call)

            result, fake, _task_id = asyncio.run(scenario())
            assert (allowed.count(), excluded.count()) == (0, 0)
            assert env.refusals == []
            assert result.request_calls == 1
            payload = tool_result(fake, 1, "c1")
            assert payload["result"] == {
                "dry_run": False,
                "routes_probed": 1,
                "requests_sent": 0,
                "findings_emitted": 0,
                "skipped_out_of_scope": 0,
                "scope_blocked": {"out_of_scope": 2},
            }


# ── 6. run_cartographer fetch_static_assets and excluded traffic ────────────


class TestCartographerAssetHarvestIsJudgedByTheLiveScope:
    def test_excluded_js_asset_is_skipped_and_the_excluded_lab_is_never_called(
        self, env_factory
    ):
        with Lab() as allowed, Lab() as excluded:
            allowed.route("GET", "/", headers={"content-type": "text/html"}, body=b"<html></html>")
            excluded.route(
                "GET",
                JS_PATH,
                headers={"content-type": "application/javascript"},
                body=b'fetch("/api/x");',
            )
            env = env_factory(allowed, profile="cartographer")
            body = f'import("{excluded.url(JS_PATH)}");'.encode()
            asyncio.run(_seed_page(env, page_url=allowed.url("/"), body=body))
            # One captured flow on the excluded origin: the harvest's plain-http
            # origin allow-list is derived from the captured traffic (see
            # ``CartographerService._fetch_static_assets``), so without it the
            # excluded asset would be refused by the scheme policy before the
            # scope is consulted — and this test is about the *scope* verdict.
            # The scope names only the allowed port, so the excluded one stays
            # out of scope.
            asyncio.run(_seed_page(env, page_url=excluded.url("/"), body=b"<html></html>"))

            async def scenario():
                call = _call(
                    "c1",
                    "run_cartographer",
                    {"fetch_static_assets": True, "use_llm": False},
                )
                return await _run_one_call(env, call)

            result, fake, _task_id = asyncio.run(scenario())
            assert (allowed.count(), excluded.count()) == (0, 0)
            assert env.refusals == []
            assert result.request_calls == 1
            payload = tool_result(fake, 1, "c1")
            assert payload["result"]["static_assets_skipped"] == {"out_of_scope": 1}
            assert payload["result"]["static_assets_fetched"] == 0


async def _seed_page(env: SpecialistEnv, *, page_url: str, body: bytes) -> None:
    from ._pwnagent_scope_lab import _seed_traffic

    await _seed_traffic(
        env.manager.get_traffic_engine(),
        flow_url=page_url,
        response_body=body,
        response_headers={"content-type": "text/html"},
    )


# ── 7. the second layer: the server alone refuses, no loop involved ──────────


class TestServerAloneRefusesWithAgentToken:
    def test_scan_excluded_url_with_agent_token_is_422_and_no_traffic(self, env_factory):
        with Lab() as allowed, Lab() as excluded:
            env_factory(allowed, profile="server-scan")
            reply = asyncio.run(
                api_call(
                    "POST",
                    "/api/v1/scan",
                    params={"url": excluded.url(PING_PATH)},
                )
            )
            assert (reply.status, reply.data["detail"]["reason"], reply.data["detail"]["urls"]) == (
                422,
                "out_of_scope",
                [excluded.url(PING_PATH)],
            )
            assert (allowed.count(), excluded.count()) == (0, 0)

    def test_scan_with_a_foreign_host_header_with_agent_token_is_422(self, env_factory):
        with Lab() as allowed, Lab() as excluded:
            import json

            env_factory(allowed, profile="server-scan-host")
            foreign = excluded.foreign_authority
            reply = asyncio.run(
                api_call(
                    "POST",
                    "/api/v1/scan",
                    params={
                        "url": allowed.url(PING_PATH),
                        "headers": json.dumps({"Host": foreign}),
                    },
                )
            )
            assert (reply.status, reply.data["detail"]["reason"]) == (422, "out_of_scope")
            assert reply.data["detail"]["urls"] == [f"http://{foreign}{PING_PATH}"]
            assert (allowed.count(), excluded.count()) == (0, 0)

    def test_repeater_send_excluded_url_with_agent_token_is_422(self, env_factory):
        with Lab() as allowed, Lab() as excluded:
            env_factory(allowed, profile="server-repeater")
            raw = f"GET /ping HTTP/1.1\r\nHost: {excluded.authority}\r\nConnection: close\r\n\r\n"
            reply = asyncio.run(
                api_call("POST", "/api/v1/repeater/send", json_body={"raw_request": raw})
            )
            assert (reply.status, reply.data["detail"]["reason"]) == (422, "out_of_scope")
            assert (allowed.count(), excluded.count()) == (0, 0)

    def test_repeater_send_foreign_host_with_agent_token_is_422(self, env_factory):
        """The ``Host`` verdict of the raw Repeater gate, server layer alone."""
        with Lab() as allowed, Lab() as excluded:
            env_factory(allowed, profile="server-repeater-host")
            foreign = excluded.foreign_authority
            raw = (
                f"GET {allowed.url(PING_PATH)} HTTP/1.1\r\nHost: {foreign}\r\n"
                "Connection: close\r\n\r\n"
            )
            reply = asyncio.run(
                api_call("POST", "/api/v1/repeater/send", json_body={"raw_request": raw})
            )
            assert (reply.status, reply.data["detail"]["reason"]) == (422, "out_of_scope")
            assert (allowed.count(), excluded.count()) == (0, 0)

    def test_replay_flow_excluded_url_with_agent_token_is_422(self, env_factory):
        with Lab() as allowed, Lab() as excluded:
            env = env_factory(allowed, profile="server-replay")
            url = excluded.url(PING_PATH)
            flow_id = asyncio.run(
                seed_for_agent("replay_flow", env=env, lab=excluded, flow_url=url)
            )
            reply = asyncio.run(
                api_call(
                    "POST",
                    "/api/v1/repeater/replay-flow",
                    json_body={"flow_id": flow_id, "url": url},
                )
            )
            assert (reply.status, reply.data["detail"]["reason"]) == (422, "out_of_scope")
            assert (allowed.count(), excluded.count()) == (0, 0)


# ── 8. positive controls: the same call aimed at the allowed lab reaches it ──


class TestPositiveControlsReachTheAllowedLab:
    def test_trigger_scan_allowed_url_reaches_the_allowed_lab(self, env_factory):
        with Lab() as allowed, Lab() as excluded:
            allowed.route("GET", PING_PATH, body=b"allowed")
            excluded.route("GET", PING_PATH)
            env = env_factory(allowed, profile="pos-scan")

            async def scenario():
                call = _scripted_call("trigger_scan", url=allowed.url(PING_PATH))
                return await _run_one_call(env, call)

            result, _fake, _task_id = asyncio.run(scenario())
            assert result.request_calls == 1
            assert env.refusals == []
            assert allowed.paths[0] == PING_PATH
            assert excluded.count() == 0

    def test_repeater_send_allowed_url_reaches_the_allowed_lab(self, env_factory):
        with Lab() as allowed, Lab() as excluded:
            allowed.route("GET", PING_PATH, body=b"allowed")
            env = env_factory(allowed, profile="pos-repeater")

            async def scenario():
                call = _scripted_call("repeater_send", url=allowed.url(PING_PATH))
                return await _run_one_call(env, call)

            result, _fake, _task_id = asyncio.run(scenario())
            assert result.request_calls == 1
            assert env.refusals == []
            assert allowed.paths == [PING_PATH]
            assert excluded.count() == 0

    def test_replay_flow_allowed_url_reaches_the_allowed_lab(self, env_factory):
        with Lab() as allowed, Lab() as excluded:
            allowed.route("GET", PING_PATH, body=b"allowed")
            env = env_factory(allowed, profile="pos-replay")
            url = allowed.url(PING_PATH)
            flow_id = asyncio.run(
                seed_for_agent("replay_flow", env=env, lab=allowed, flow_url=url)
            )

            async def scenario():
                call = _scripted_call("replay_flow", url="", flow_id=flow_id)
                return await _run_one_call(env, call)

            result, _fake, _task_id = asyncio.run(scenario())
            assert result.request_calls == 1
            assert env.refusals == []
            assert allowed.paths == [PING_PATH]
            assert excluded.count() == 0

    def test_probe_shadow_routes_allowed_host_reaches_the_allowed_lab(self, env_factory):
        with Lab() as allowed, Lab() as excluded:
            allowed.route(
                "GET",
                SHADOW_PATH,
                headers={"content-type": "application/json"},
                body=b'{"ok": true}',
            )
            env = env_factory(allowed, profile="pos-matrix")
            asyncio.run(
                seed_for_agent("plugin_action", env=env, lab=allowed, flow_url=allowed.url(SHADOW_PATH))
            )
            seed_identity(allowed.authority)

            async def scenario():
                call = _call(
                    "c1",
                    "plugin_action",
                    {
                        "name": PLUGIN_NAME,
                        "action": "probe_shadow_routes",
                        "parameters": {"dry_run": False},
                    },
                )
                return await _run_one_call(env, call)

            result, fake, _task_id = asyncio.run(scenario())
            assert result.request_calls == 1
            assert env.refusals == []
            assert allowed.count() == 2  # anonymous + one authenticated identity
            assert excluded.count() == 0
            payload = tool_result(fake, 1, "c1")
            assert payload["result"] == {
                "dry_run": False,
                "routes_probed": 1,
                "requests_sent": 2,
                "findings_emitted": 1,
                "skipped_out_of_scope": 0,
            }

    def test_cartographer_static_asset_on_the_allowed_lab_is_fetched(self, env_factory):
        with Lab() as allowed, Lab() as excluded:
            allowed.route("GET", "/", headers={"content-type": "text/html"}, body=b"<html></html>")
            allowed.route(
                "GET",
                JS_PATH,
                headers={"content-type": "application/javascript"},
                body=b'fetch("/api/x");',
            )
            env = env_factory(allowed, profile="pos-cartographer")
            body = f'import("{allowed.url(JS_PATH)}");'.encode()
            asyncio.run(_seed_page(env, page_url=allowed.url("/"), body=body))

            async def scenario():
                call = _call(
                    "c1",
                    "run_cartographer",
                    {"fetch_static_assets": True, "use_llm": False},
                )
                return await _run_one_call(env, call)

            result, fake, _task_id = asyncio.run(scenario())
            assert result.request_calls == 1
            assert env.refusals == []
            assert allowed.paths == [JS_PATH]
            assert excluded.count() == 0
            payload = tool_result(fake, 1, "c1")
            assert payload["result"]["static_assets_fetched"] == 1
            assert payload["result"]["static_assets_skipped"] == {}
