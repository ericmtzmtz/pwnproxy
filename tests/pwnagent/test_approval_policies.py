"""Policies «everything except GET» and ``ask_person`` (design D8, task 2.8).

Covers the four rules added on top of :mod:`pwnproxy.services.pwnagent.permissions`:

1. ``except_methods`` on a policy (column, validation, exclusivity with
   ``method``, an empty list refused), which covers every call whose method is
   not in the list or cannot be determined;
2. the ``ask_person`` effect: ``allow`` < ``ask`` < ``ask_person`` < ``deny``,
   folded into ``decision="ask"`` + ``requires_person=True`` so the loop needs
   no change, and never lowered by ``max_mode`` or a hook;
3. the real method of ``replay_flow``: the stored flow's method and URL are
   read before deciding, so a GET flow is judged as GET; an unreadable flow is
   an unknown method and matches;
4. a call counts as unknown method when it overrides the method by header
   (``X-HTTP-Method-Override``/``X-HTTP-Method``/``X-Method-Override``, any
   casing), by a ``_method`` parameter (query or form/JSON body) or when it is
   a GET/HEAD with a body -- judged on the merged final request, for
   ``replay_flow`` and ``repeater_send``;
5. the judged method is the one sent: the replay route derives it the same way
   issues this function.

Expected values come from the design (D8) and the contract
(``contracts/autonomy-api.md`` §8), never from what the code returns.
"""

from __future__ import annotations

from typing import Any

import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.services.pwnagent.api_client import ApiReply
from pwnproxy.services.pwnagent.permissions import (
    AgentPoliciesStorage,
    AgentPolicyRecord,
    EffectivePermission,
    PolicyValidationError,
    calculate_effective_permission,
    validate_policy,
)
from pwnproxy.services.pwnagent.request_method import (
    repeater_send_method,
    replay_flow_method,
)
from pwnproxy.services.pwnagent.tool_contract import ToolDefinition
from pwnproxy.services.pwnagent.tools import (
    ReplayFlowArgs,
    build_tool_registry,
    repeater_send_targets,
    replay_flow_targets,
)

pytestmark = pytest.mark.asyncio

ROLE = "exploit-validator"
TOOL = "replay_flow"
DECISION_ALLOW = "allow"


def _tool(*, name: str = TOOL, targets=None, server_judged: str | None = None) -> ToolDefinition:
    return ToolDefinition(
        name=name,
        description="test tool",
        args_model=ReplayFlowArgs,
        tool_class="request",
        targets=targets,
        server_judged=server_judged,
        handler=None,
    )


def _replay_tool() -> ToolDefinition:
    return _tool(
        targets=replay_flow_targets,
        server_judged="Replays a stored flow: without a url override the destination is server-owned",
    )


def _policy(
    *,
    id: int = 1,
    role: str | None = ROLE,
    tool: str | None = TOOL,
    host_glob: str | None = None,
    method: str | None = None,
    except_methods: tuple[str, ...] | None = None,
    effect: str = "deny",
    reason: str = "",
    enabled: bool = True,
) -> AgentPolicyRecord:
    return AgentPolicyRecord(
        id=id,
        role=role,
        tool=tool,
        host_glob=host_glob,
        method=method,
        except_methods=except_methods,
        effect=effect,
        reason=reason,
        enabled=enabled,
    )


class _RoleModes:
    def __init__(self, modes: dict[tuple[str, str], str] | None = None) -> None:
        self._modes = modes or {(ROLE, TOOL): "allow", (ROLE, "repeater_send"): "allow"}

    async def __call__(self, role: str, tool: str) -> str:
        return self._modes.get((role, tool), "deny")


# ── validation ───────────────────────────────────────────────────────────────


class TestExceptMethodsValidation:
    def test_except_methods_is_a_filter_accepted_alone(self) -> None:
        policy = validate_policy(tool=TOOL, except_methods=["get"], effect="ask")
        assert policy.except_methods == ("GET",)
        assert policy.method is None

    def test_items_are_uppercased_and_deduplicated(self) -> None:
        policy = validate_policy(except_methods=["get", "GET", " post ", "GET"], effect="deny")
        assert policy.except_methods == ("GET", "POST")

    def test_except_methods_with_method_is_rejected(self) -> None:
        with pytest.raises(PolicyValidationError, match="mutually exclusive"):
            validate_policy(method="GET", except_methods=["POST"])

    def test_empty_except_methods_is_rejected(self) -> None:
        with pytest.raises(PolicyValidationError, match="must not be empty"):
            validate_policy(except_methods=[])

    @pytest.mark.parametrize("bad", ["P0ST", "P OST", "G3T", "x" * 17])
    def test_each_item_is_validated_like_method(self, bad: str) -> None:
        with pytest.raises(PolicyValidationError, match="except_methods must be an HTTP method token"):
            validate_policy(except_methods=[bad], effect="deny")

    def test_a_blank_item_is_rejected(self) -> None:
        with pytest.raises(PolicyValidationError, match="list of HTTP method tokens"):
            validate_policy(except_methods=["  "], effect="deny")

    def test_a_non_string_item_is_rejected(self) -> None:
        with pytest.raises(PolicyValidationError, match="list of HTTP method tokens"):
            validate_policy(except_methods=[123], effect="deny")  # type: ignore[list-item]

    def test_non_list_is_rejected(self) -> None:
        with pytest.raises(PolicyValidationError, match="list of HTTP method tokens"):
            validate_policy(except_methods="GET", effect="deny")  # type: ignore[arg-type]

    def test_effect_ask_person_is_accepted(self) -> None:
        assert validate_policy(tool=TOOL, effect="ask_person").effect == "ask_person"


# ── storage and the additive migration ───────────────────────────────────────


@pytest_asyncio.fixture
async def engine(tmp_path):
    db_path = tmp_path / "agents.db"
    eng: AsyncEngine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")
    yield eng
    await eng.dispose()


class TestStorageAndMigration:
    async def test_except_methods_round_trips(self, engine: AsyncEngine) -> None:
        storage = AgentPoliciesStorage(engine)
        created = await storage.create_policy(
            validate_policy(tool=TOOL, except_methods=["get"], effect="ask", reason="all but GET")
        )
        assert created.as_dict()["except_methods"] == ["GET"]
        fetched = await storage.get_policy(created.id)
        assert fetched is not None
        assert fetched.as_dict()["except_methods"] == ["GET"]
        updated = await storage.update_policy(
            created.id, validate_policy(tool=TOOL, except_methods=["get", "head"], effect="deny")
        )
        assert updated is not None
        assert updated.as_dict()["except_methods"] == ["GET", "HEAD"]

    async def test_an_old_agent_policies_table_keeps_its_rows(self, tmp_path) -> None:
        """An old table without the column gains it and keeps its rows."""
        old_db = tmp_path / "old.db"
        old_engine = create_async_engine(f"sqlite+aiosqlite:///{old_db.as_posix()}")
        async with old_engine.begin() as conn:
            await conn.execute(
                text(
                    "CREATE TABLE agent_policies ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, role TEXT, tool TEXT, "
                    "host_glob TEXT, method TEXT, effect TEXT DEFAULT 'deny', "
                    "reason TEXT DEFAULT '', enabled BOOLEAN DEFAULT 1)"
                )
            )
            await conn.execute(
                text(
                    "INSERT INTO agent_policies (role, tool, host_glob, method, effect, reason, enabled)"
                    " VALUES ('exploit-validator', 'replay_flow', NULL, 'POST', 'ask', 'old row', 1)"
                )
            )

        # The policy store alone must migrate the old table: nobody opened the
        # role catalog (AgentsStorage) first.
        storage = AgentPoliciesStorage(old_engine)
        rows = await storage.list_policies()
        assert [(r.id, r.role, r.method, r.effect, r.except_methods) for r in rows] == [
            (1, "exploit-validator", "POST", "ask", None)
        ]
        updated = await storage.update_policy(
            1, validate_policy(tool=TOOL, except_methods=["GET"], effect="ask")
        )
        assert updated is not None
        assert updated.except_methods == ("GET",)
        assert [r.id for r in await storage.list_policies()] == [1]
        async with old_engine.connect() as conn:
            names = {
                row[1]
                for row in (await conn.execute(text("PRAGMA table_info('agent_policies')"))).fetchall()
            }
        assert "except_methods" in names
        await old_engine.dispose()


# ── effective permission: except_methods, host_glob, method ────────────────────


_FLOW_POST = {
    "method": "POST",
    "url": "https://shop.example.test/api/cart",
    "request_headers": {"Host": "shop.example.test", "Content-Type": "application/json"},
    "request_body": '{"qty": 1}',
}
_FLOW_GET = {
    "method": "GET",
    "url": "https://shop.example.test/api/orders",
    "request_headers": {"Host": "shop.example.test"},
    "request_body": None,
}


def _reader(flows: dict[int, dict[str, Any]]):
    def read(flow_id: Any) -> dict[str, Any] | None:
        return flows.get(int(flow_id))

    return read


class TestExceptMethodsMatching:
    async def test_except_methods_get_covers_a_post_flow(self) -> None:
        result = await calculate_effective_permission(
            _replay_tool(),
            ReplayFlowArgs(flow_id=1),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[_policy(except_methods=("GET",), effect="ask", reason="everything but GET")],
            flow_reader=_reader({1: _FLOW_POST}),
        )
        assert result == EffectivePermission(
            decision="ask",
            source="policy",
            source_id="1",
            reason="everything but GET",
            policy_id=1,
            hook_name=None,
            requires_person=False,
            method="POST",
            url="https://shop.example.test/api/cart",
        )

    async def test_except_methods_get_does_not_cover_a_stored_get_flow(self) -> None:
        result = await calculate_effective_permission(
            _replay_tool(),
            ReplayFlowArgs(flow_id=1),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[_policy(except_methods=("GET",), effect="ask")],
            flow_reader=_reader({1: _FLOW_GET}),
        )
        assert result == EffectivePermission(
            decision="allow",
            source="role",
            source_id=None,
            reason=None,
            method="GET",
            url="https://shop.example.test/api/orders",
        )

    async def test_explicit_method_argument_wins_over_the_flow(self) -> None:
        """A GET flow replayed with an explicit ``method='POST'`` is a POST."""
        result = await calculate_effective_permission(
            _replay_tool(),
            ReplayFlowArgs(flow_id=1, method="post"),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[_policy(except_methods=("GET",), effect="ask")],
            flow_reader=_reader({1: _FLOW_GET}),
        )
        assert result.decision == "ask"
        assert result.source == "policy"

    async def test_unreadable_flow_matches_except_methods(self) -> None:
        """A flow the server cannot read (missing / reader error) is unknown method."""
        result = await calculate_effective_permission(
            _replay_tool(),
            ReplayFlowArgs(flow_id=999),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[_policy(except_methods=("GET",), effect="ask")],
            flow_reader=_reader({}),
        )
        assert result.decision == "ask"
        assert result.source == "policy"

    async def test_reader_that_raises_is_also_unknown_method(self) -> None:
        def boom(flow_id: Any) -> dict[str, Any]:
            raise RuntimeError("db down")

        result = await calculate_effective_permission(
            _replay_tool(),
            ReplayFlowArgs(flow_id=1),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[_policy(except_methods=("GET",), effect="ask")],
            flow_reader=boom,
        )
        assert result.decision == "ask"

    async def test_host_glob_on_another_host_does_not_cover(self) -> None:
        result = await calculate_effective_permission(
            _replay_tool(),
            ReplayFlowArgs(flow_id=1),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[_policy(host_glob="*.other.test", except_methods=("GET",), effect="ask")],
            flow_reader=_reader({1: _FLOW_POST}),
        )
        assert result.decision == "allow"

    async def test_host_glob_and_method_must_match_the_same_target(self) -> None:
        # The stored flow's URL host is shop.example.test; the Host override
        # names a different host that the pattern matches, but the method is
        # GET (excluded) so the policy does not cover it.
        result = await calculate_effective_permission(
            _replay_tool(),
            ReplayFlowArgs(flow_id=1, header_overrides={"Host": "evil.other.test"}),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[_policy(host_glob="*.other.test", except_methods=("GET",), effect="ask")],
            flow_reader=_reader({1: _FLOW_GET}),
        )
        assert result.decision == "allow"


# ── ask_person effect and the fold ─────────────────────────────────────────


class TestAskPersonFold:
    async def test_deny_beats_ask_person(self) -> None:
        result = await calculate_effective_permission(
            _tool(targets=replay_flow_targets),
            ReplayFlowArgs(flow_id=1, url="https://shop.example.test/a", method="POST"),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[
                _policy(id=1, tool=TOOL, effect="ask_person", reason="person"),
                _policy(id=2, tool=TOOL, effect="deny", reason="deny"),
            ],
        )
        assert (result.decision, result.policy_id, result.requires_person) == ("deny", 2, False)

    async def test_ask_person_beats_ask(self) -> None:
        result = await calculate_effective_permission(
            _tool(targets=replay_flow_targets),
            ReplayFlowArgs(flow_id=1, url="https://shop.example.test/a", method="POST"),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[
                _policy(id=1, tool=TOOL, effect="ask", reason="ask"),
                _policy(id=2, tool=TOOL, effect="ask_person", reason="person"),
            ],
        )
        assert (result.decision, result.policy_id, result.requires_person) == (
            "ask",
            2,
            True,
        )
        assert result.source == "policy"

    async def test_ask_person_is_not_lowered_by_max_mode(self) -> None:
        result = await calculate_effective_permission(
            _tool(targets=replay_flow_targets),
            ReplayFlowArgs(flow_id=1, url="https://shop.example.test/a", method="POST"),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[_policy(id=1, tool=TOOL, effect="ask_person")],
            max_mode="ask",
        )
        assert (result.decision, result.requires_person, result.source) == ("ask", True, "policy")

    async def test_ask_person_is_not_lowered_by_a_hook(self) -> None:
        async def hooks(event):
            return ("allow", None)

        result = await calculate_effective_permission(
            _tool(targets=replay_flow_targets),
            ReplayFlowArgs(flow_id=1, url="https://shop.example.test/a", method="POST"),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[_policy(id=1, tool=TOOL, effect="ask_person")],
            consult_hooks=hooks,
        )
        assert (result.decision, result.requires_person, result.source) == ("ask", True, "policy")


# ── unknown method: overrides, _method parameter, GET with a body ────────────


def _flux(**overrides: Any) -> dict[str, Any]:
    flow = {
        "method": "GET",
        "url": "https://shop.example.test/a",
        "request_headers": {"Host": "shop.example.test"},
        "request_body": None,
    }
    flow.update(overrides)
    return flow


class TestUnknownMethod:
    @pytest.mark.parametrize(
        "header",
        ["X-HTTP-Method-Override", "x-http-method-override", "X-HTTP-Method", "X-Method-Override"],
    )
    async def test_override_header_marks_the_method_unknown(self, header: str) -> None:
        result = await calculate_effective_permission(
            _replay_tool(),
            ReplayFlowArgs(flow_id=1, header_overrides={header: "POST"}),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[_policy(except_methods=("GET",), effect="ask", reason="not GET")],
            flow_reader=_reader({1: _flux()}),
        )
        assert (result.decision, result.policy_id) == ("ask", 1)

    async def test_method_override_in_the_stored_flow_counts_too(self) -> None:
        flow = _flux(request_headers={"Host": "shop.example.test", "X-HTTP-Method-Override": "POST"})
        merged = await replay_flow_method(ReplayFlowArgs(flow_id=1), flow_reader=_reader({1: flow}))
        assert (merged.method, merged.ambiguous) == (None, True)

    async def test_method_in_the_query_marks_the_method_unknown(self) -> None:
        result = await calculate_effective_permission(
            _replay_tool(),
            ReplayFlowArgs(flow_id=1, url="https://shop.example.test/a?_method=DELETE"),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[_policy(except_methods=("GET",), effect="ask")],
            flow_reader=_reader({1: _flux()}),
        )
        assert result.decision == "ask"

    async def test_method_in_a_form_body_marks_the_method_unknown(self) -> None:
        flow = _flux(request_headers={"Host": "shop.example.test", "Content-Type": "application/x-www-form-urlencoded"})
        merged = await replay_flow_method(
            ReplayFlowArgs(flow_id=1, body="_method=DELETE&x=1"), flow_reader=_reader({1: flow})
        )
        assert (merged.method, merged.ambiguous) == (None, True)

    async def test_method_in_a_json_body_marks_the_method_unknown(self) -> None:
        flow = _flux(
            method="POST",
            request_headers={"Host": "shop.example.test", "Content-Type": "application/json"},
        )
        merged = await replay_flow_method(
            ReplayFlowArgs(flow_id=1, body='{"_method": "DELETE"}'), flow_reader=_reader({1: flow})
        )
        assert (merged.method, merged.ambiguous) == (None, True)

    async def test_get_with_a_body_marks_the_method_unknown(self) -> None:
        flow = _flux(request_headers={"Host": "shop.example.test", "Content-Type": "application/json"})
        merged = await replay_flow_method(
            ReplayFlowArgs(flow_id=1, body="{}"), flow_reader=_reader({1: flow})
        )
        assert (merged.method, merged.ambiguous) == (None, True)

    async def test_head_with_a_body_is_unknown_too(self) -> None:
        flow = _flux(method="HEAD", request_body="x")
        merged = await replay_flow_method(ReplayFlowArgs(flow_id=1), flow_reader=_reader({1: flow}))
        assert (merged.method, merged.ambiguous) == (None, True)

    async def test_repeater_send_override_header_is_unknown(self) -> None:
        args = type("Args", (), {"raw_request": "GET /a HTTP/1.1\r\nHost: x.test\r\nX-HTTP-Method-Override: POST\r\n\r\n"})()
        merged = await repeater_send_method(args)
        assert (merged.method, merged.ambiguous) == (None, True)

    async def test_repeater_send_method_param_and_get_body_are_unknown(self) -> None:
        raw_form = "GET /a?x=1 HTTP/1.1\r\nHost: x.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n_method=DELETE"
        merged = await repeater_send_method(type("Args", (), {"raw_request": raw_form})())
        assert (merged.method, merged.ambiguous) == (None, True)
        raw_body = "GET /a HTTP/1.1\r\nHost: x.test\r\n\r\nbody"
        merged2 = await repeater_send_method(type("Args", (), {"raw_request": raw_body})())
        assert (merged2.method, merged2.ambiguous) == (None, True)


# ── unknown method hardens BOTH method and except_methods filters ────────────


class TestUnknownMethodHardens:
    """A ``deny``/``ask`` on a method (or ``except_methods``) is never skipped by
    an unknown method: an override header, a ``_method`` parameter, a GET/HEAD
    with a body or an unreadable stored flow all count as covered."""

    async def test_deny_delete_matches_a_post_that_overrides_its_method(self) -> None:
        raw = "POST /a HTTP/1.1\r\nHost: shop.example.test\r\nX-HTTP-Method-Override: DELETE\r\n\r\n"
        args = type("Args", (), {"raw_request": raw})()
        result = await calculate_effective_permission(
            _tool(name="repeater_send", targets=repeater_send_targets),
            args,
            role=ROLE,
            tool="repeater_send",
            get_role_mode=_RoleModes(),
            policies=[
                _policy(id=1, tool="repeater_send", method="DELETE", effect="deny", reason="no DELETE")
            ],
        )
        assert (result.decision, result.policy_id, result.source) == ("deny", 1, "policy")

    async def test_deny_delete_matches_a_replay_whose_flow_is_unreadable(self) -> None:
        result = await calculate_effective_permission(
            _replay_tool(),
            ReplayFlowArgs(flow_id=404),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[_policy(id=1, tool=TOOL, method="DELETE", effect="deny", reason="no DELETE")],
            flow_reader=_reader({}),
        )
        assert (result.decision, result.policy_id) == ("deny", 1)

    async def test_deny_with_a_method_filter_matches_a_get_flow_with_a_body(self) -> None:
        flow = _flux(request_headers={"Host": "shop.example.test", "Content-Type": "application/json"})
        result = await calculate_effective_permission(
            _replay_tool(),
            ReplayFlowArgs(flow_id=1, body="{}"),
            role=ROLE,
            tool=TOOL,
            get_role_mode=_RoleModes(),
            policies=[_policy(id=1, tool=TOOL, method="DELETE", effect="deny")],
            flow_reader=_reader({1: flow}),
        )
        assert (result.decision, result.policy_id) == ("deny", 1)

    async def test_deny_with_a_method_filter_on_another_host_does_not_match(self) -> None:
        raw = "POST /a HTTP/1.1\r\nHost: shop.example.test\r\nX-HTTP-Method-Override: DELETE\r\n\r\n"
        args = type("Args", (), {"raw_request": raw})()
        result = await calculate_effective_permission(
            _tool(name="repeater_send", targets=repeater_send_targets),
            args,
            role=ROLE,
            tool="repeater_send",
            get_role_mode=_RoleModes(),
            policies=[
                _policy(
                    id=1,
                    tool="repeater_send",
                    host_glob="*.other.test",
                    method="DELETE",
                    effect="deny",
                )
            ],
        )
        assert result == EffectivePermission(
            decision="allow",
            source="role",
            source_id=None,
            reason=None,
            method=None,  # an override header makes the method unknown
            url="http://shop.example.test/a",
        )

    async def test_deny_except_methods_matches_an_unknown_method(self) -> None:
        # ``except_methods`` ["GET"] covers every non-GET; an unknown method is
        # not known to be GET, so the policy covers it.
        raw = "POST /a HTTP/1.1\r\nHost: shop.example.test\r\nX-HTTP-Method-Override: DELETE\r\n\r\n"
        args = type("Args", (), {"raw_request": raw})()
        result = await calculate_effective_permission(
            _tool(name="repeater_send", targets=repeater_send_targets),
            args,
            role=ROLE,
            tool="repeater_send",
            get_role_mode=_RoleModes(),
            policies=[
                _policy(id=1, tool="repeater_send", except_methods=("GET",), effect="deny")
            ],
        )
        assert (result.decision, result.policy_id) == ("deny", 1)


# ── the flow reader is per registry, never a process global ────────────────────


class _Api:
    """Minimal AgentApi for the registry reader test."""

    def __init__(self, flows: dict[str, dict[str, Any]] | None = None, *, boom: bool = False):
        self._flows = flows or {}
        self._boom = boom

    async def call(self, method, path, *, params=None, json=None):
        if self._boom:
            raise AssertionError("this API must never be called")
        if method == "GET" and path.startswith("/api/v1/flows/"):
            flow_id = path.rsplit("/", 1)[-1]
            if flow_id in self._flows:
                return ApiReply(status=200, data=self._flows[flow_id])
            return ApiReply(status=404, data={"detail": "not found"})
        raise AssertionError(f"unexpected API call: {method} {path}")


class TestFlowReaderIsPerRegistry:
    async def test_a_second_registry_with_a_broken_api_does_not_break_the_first(self) -> None:
        real = build_tool_registry(_Api({"7": dict(_FLOW_GET)}), wait_s=0)
        # A names-only API (transport/rest/agents.py, pwnagent.py) builds another
        # registry in the same process; it must not replace the first one's reader.
        build_tool_registry(_Api(boom=True), wait_s=0)

        result = await calculate_effective_permission(
            real["replay_flow"],
            ReplayFlowArgs(flow_id=7),
            role=ROLE,
            tool="replay_flow",
            get_role_mode=_RoleModes(),
            policies=[_policy(id=1, tool="replay_flow", except_methods=("GET",), effect="ask")],
        )
        assert result == EffectivePermission(
            decision="allow",
            source="role",
            source_id=None,
            reason=None,
            method="GET",
            url="https://shop.example.test/api/orders",
        )

    async def test_the_definition_carries_the_reader_and_it_is_not_published(self) -> None:
        registry = build_tool_registry(_Api({"7": dict(_FLOW_GET)}), wait_s=0)
        definition = registry["replay_flow"]
        assert callable(definition.flow_reader)
        assert registry["repeater_send"].flow_reader is None
        # The reader is server-side only: never a field of the args model.
        assert "flow_reader" not in ReplayFlowArgs.model_fields
        assert "flow_reader" not in definition.args_model.model_json_schema()["properties"]
