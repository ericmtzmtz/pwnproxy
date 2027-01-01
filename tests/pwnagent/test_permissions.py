"""Hardening policies and the ONE effective-permission function (tasks 3.2, 3.3).

Expected values come from the spec ``agent-lifecycle-policies`` and the module
docstrings: policies only ever HARDEN (``deny`` > ``ask`` > ``allow``), a
policy with no filter or ``effect: allow`` is refused, ``host_glob``/``method``
are judged against the call's real targets, a blind call matches any
host/method filter, and ``max_mode`` only caps an ``allow`` at ``ask``.
"""

from __future__ import annotations

from dataclasses import dataclass

import pytest
import pytest_asyncio
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from pwnproxy.services.agents.storage import AgentsStorage
from pwnproxy.services.pwnagent import lifecycle
from pwnproxy.services.pwnagent.permissions import (
    AgentPoliciesStorage,
    AgentPolicyRecord,
    EffectivePermission,
    PolicyValidationError,
    ToolCallTarget,
    calculate_effective_permission,
    call_method,
    call_targets,
    fold_decision,
    validate_policy,
)
from pwnproxy.services.pwnagent.tool_contract import ToolDefinition
from pwnproxy.services.pwnagent.tools import (
    RepeaterSendArgs,
    ReplayFlowArgs,
    TriggerScanArgs,
    repeater_send_targets,
    replay_flow_targets,
    trigger_scan_targets,
)

pytestmark = pytest.mark.asyncio


class _UrlArgs(BaseModel):
    url: str


def _tool(
    *,
    name: str = "trigger_scan",
    tool_class: str = "request",
    targets=None,
    server_judged: str | None = None,
) -> ToolDefinition:
    return ToolDefinition(
        name=name,
        description="test tool",
        args_model=TriggerScanArgs,
        tool_class=tool_class,  # type: ignore[arg-type]
        targets=targets,
        server_judged=server_judged,
        handler=None,
    )


def _policy(
    *,
    id: int = 1,
    role: str | None = None,
    tool: str | None = None,
    host_glob: str | None = None,
    method: str | None = None,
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
        effect=effect,
        reason=reason,
        enabled=enabled,
    )


@dataclass
class _RoleModes:
    """Fake ``get_tool_mode``: maps ``(role, tool) -> mode`` (missing is deny)."""

    modes: dict[tuple[str, str], str]

    async def __call__(self, role: str, tool: str) -> str:
        return self.modes.get((role, tool), "deny")


# ── validate_policy ─────────────────────────────────────────────────────────


class TestValidatePolicy:
    def test_minimal_tool_policy_is_accepted(self) -> None:
        result = validate_policy(tool="repeater_send", effect="deny", reason="no POSTs")
        assert result.role is None
        assert result.tool == "repeater_send"
        assert result.host_glob is None
        assert result.method is None
        assert result.effect == "deny"
        assert result.reason == "no POSTs"
        assert result.enabled is True

    def test_method_is_uppercased_and_stripped(self) -> None:
        assert validate_policy(method=" post ").method == "POST"

    def test_no_filter_is_rejected(self) -> None:
        with pytest.raises(PolicyValidationError, match="at least one filter"):
            validate_policy(effect="deny")

    def test_blank_filters_count_as_no_filter(self) -> None:
        with pytest.raises(PolicyValidationError, match="at least one filter"):
            validate_policy(role="   ", tool="", host_glob=None, effect="deny")

    @pytest.mark.parametrize("effect", ["allow", "ALLOW", "", "maybe"])
    def test_effect_allow_or_unknown_is_rejected(self, effect: str) -> None:
        with pytest.raises(PolicyValidationError, match="effect must be 'ask', 'ask_person' or 'deny'"):
            validate_policy(tool="repeater_send", effect=effect)

    @pytest.mark.parametrize("method", ["P0ST", "P OST", "G3T", "x" * 17])
    def test_bad_method_is_rejected(self, method: str) -> None:
        with pytest.raises(PolicyValidationError, match="method must be an HTTP method token"):
            validate_policy(method=method, effect="deny")

    def test_reason_over_limit_is_rejected(self) -> None:
        with pytest.raises(PolicyValidationError, match="reason exceeds 500 characters"):
            validate_policy(tool="repeater_send", reason="x" * 501)

    def test_host_glob_over_limit_is_rejected(self) -> None:
        with pytest.raises(PolicyValidationError, match="host_glob exceeds 253 characters"):
            validate_policy(host_glob="a" * 254, effect="deny")

    def test_valid_ask_policy_is_accepted(self) -> None:
        assert validate_policy(host_glob="*.example.com", effect="ask").effect == "ask"

    def test_host_glob_is_lowercased_and_dot_stripped(self) -> None:
        assert validate_policy(host_glob="Pay.Example.Test.", effect="deny").host_glob == "pay.example.test"

    @pytest.mark.parametrize(
        "host_glob",
        [
            "https://pay.example.test",
            "pay.example.test:8443",
            "pay.example.test/path",
            "pay example.test",
            "pay.example.test?x=1",
            "user@pay.example.test",
        ],
    )
    def test_host_glob_with_scheme_port_path_or_space_is_rejected(self, host_glob: str) -> None:
        with pytest.raises(PolicyValidationError):
            validate_policy(host_glob=host_glob, effect="deny")


# ── AgentPoliciesStorage (additive table on agents.db) ─────────────────────


@pytest_asyncio.fixture
async def engine(tmp_path):
    db_path = tmp_path / "agents.db"
    eng: AsyncEngine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    yield eng
    await eng.dispose()


class TestPoliciesStorage:
    async def test_create_list_update_delete_round_trip(self, engine: AsyncEngine) -> None:
        storage = AgentPoliciesStorage(engine)

        created = await storage.create_policy(validate_policy(tool="repeater_send", reason="r1"))
        assert created.id == 1
        assert created.as_dict() == {
            "id": 1,
            "role": None,
            "tool": "repeater_send",
            "host_glob": None,
            "method": None,
            "except_methods": None,
            "effect": "deny",
            "reason": "r1",
            "enabled": True,
        }

        second = await storage.create_policy(validate_policy(role="api-audit", effect="ask"))
        assert second.id == 2

        assert [p.id for p in await storage.list_policies()] == [1, 2]
        assert [p.id for p in await storage.list_policies(enabled_only=True)] == [1, 2]

        updated = await storage.update_policy(1, validate_policy(tool="repeater_send", enabled=False))
        assert updated is not None
        assert updated.enabled is False
        assert [p.id for p in await storage.list_policies(enabled_only=True)] == [2]

        assert await storage.delete_policy(2) is True
        assert await storage.delete_policy(2) is False
        assert await storage.get_policy(2) is None
        assert [p.id for p in await storage.list_policies()] == [1]

    async def test_update_of_unknown_id_returns_none(self, engine: AsyncEngine) -> None:
        storage = AgentPoliciesStorage(engine)
        assert await storage.update_policy(999, validate_policy(tool="x")) is None

    async def test_existing_agents_db_gains_the_policies_table_additively(
        self, engine: AsyncEngine
    ) -> None:
        # Build a role-catalog database the "old" way (no policies table yet).
        agents = AgentsStorage(engine)
        await agents.create_table()
        await agents.create_agent(
            "api-audit", name="API Audit", description="d", system_prompt="p"
        )
        kept = await agents.get_agent("api-audit")
        assert kept is not None
        assert kept.key == "api-audit"

        # Opening the SAME db with the policies storage adds the table and
        # leaves the existing rows untouched.
        policies = AgentPoliciesStorage(engine)
        assert await policies.list_policies() == []
        kept_after = await agents.get_agent("api-audit")
        assert kept_after is not None
        assert kept_after.key == "api-audit"


# ── call_targets / matching ─────────────────────────────────────────────────


class TestCallTargets:
    async def test_trigger_scan_targets_use_url_and_host_header(self) -> None:
        definition = _tool(targets=trigger_scan_targets)
        args = TriggerScanArgs(url="https://example.com/a", method="GET")
        targets, blindness = call_targets(definition, args)
        assert blindness == "known"
        assert targets == (
            ToolCallTarget(url="https://example.com/a", host_header=None, method="GET"),
        )

    async def test_replay_flow_without_url_is_blind(self) -> None:
        definition = _tool(
            name="replay_flow",
            targets=replay_flow_targets,
            server_judged="only the server knows the stored flow's destination",
        )
        args = ReplayFlowArgs(flow_id=1)
        assert call_targets(definition, args) == ((), "blind")

    async def test_repeater_send_reads_method_from_the_raw_request_line(self) -> None:
        definition = _tool(name="repeater_send", targets=repeater_send_targets)
        args = RepeaterSendArgs(
            raw_request="POST /submit HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        targets, blindness = call_targets(definition, args)
        assert blindness == "known"
        assert targets[0].method == "POST"
        assert call_method(args) is None  # no method field on these args

    async def test_local_tool_is_local_not_blind(self) -> None:
        """A local tool sends no traffic: it is not a HOST/METHOD-policy match."""
        definition = _tool(name="list_findings", tool_class="local", targets=None)
        assert call_targets(definition, _UrlArgs(url="https://x")) == ((), "local")

    async def test_an_extractor_that_raises_is_blind(self) -> None:
        def boom(model):
            raise ValueError("nope")

        definition = _tool(targets=boom)
        assert call_targets(definition, _UrlArgs(url="https://x")) == ((), "blind")


class TestEffectivePermission:
    async def test_role_allow_with_no_policy_or_hook_is_allow(self) -> None:
        definition = _tool(targets=trigger_scan_targets)
        args = TriggerScanArgs(url="https://example.com/a")
        result = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({("api-audit", "trigger_scan"): "allow"}),
        )
        assert result == EffectivePermission(
            decision="allow",
            source="role",
            source_id=None,
            reason=None,
            method="GET",
            url="https://example.com/a",
        )
        assert result.hardened is False

    async def test_missing_role_row_is_deny(self) -> None:
        definition = _tool(targets=trigger_scan_targets)
        args = TriggerScanArgs(url="https://example.com/a")
        result = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({}),  # no row
        )
        assert result.decision == "deny"
        assert result.source == "role"
        assert result.reason == "tool not permitted for this role"

    async def test_a_raising_role_reader_is_a_storage_error_deny(self) -> None:
        definition = _tool(targets=trigger_scan_targets)
        args = TriggerScanArgs(url="https://example.com/a")

        def broken(role: str, tool: str) -> str:
            raise RuntimeError("db down")

        result = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=broken,  # type: ignore[arg-type]
        )
        assert result.decision == "deny"
        assert result.source == "storage_error"
        assert result.source_id is None

    @pytest.mark.parametrize(
        ("role_mode", "policy_effect", "hook_decision", "expected_decision", "expected_source"),
        [
            ("allow", "deny", None, "deny", "policy"),
            ("allow", "ask", None, "ask", "policy"),
            ("ask", "deny", None, "deny", "policy"),
            ("ask", None, None, "ask", "role"),
            ("allow", None, "deny", "deny", "hook"),
            ("allow", None, "ask", "ask", "hook"),
            ("deny", None, None, "deny", "role"),
            ("allow", "ask", "ask", "ask", "policy"),
            ("allow", "deny", "allow", "deny", "policy"),
            ("ask", "ask", "deny", "deny", "hook"),
        ],
    )
    async def test_full_fold_table(
        self,
        role_mode: str,
        policy_effect: str | None,
        hook_decision: str | None,
        expected_decision: str,
        expected_source: str,
    ) -> None:
        definition = _tool(targets=trigger_scan_targets)
        args = TriggerScanArgs(url="https://example.com/a")
        policies = (
            [_policy(id=7, tool="trigger_scan", effect=policy_effect)] if policy_effect else []
        )

        async def consult_hooks(event):
            return (hook_decision, "h") if hook_decision else ("allow", None)

        result = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({("api-audit", "trigger_scan"): role_mode}),
            policies=policies,
            consult_hooks=consult_hooks if hook_decision else None,
        )
        assert result.decision == expected_decision
        assert result.source == expected_source

    async def test_a_policy_never_loosens_a_role_deny(self) -> None:
        definition = _tool(targets=trigger_scan_targets)
        args = TriggerScanArgs(url="https://example.com/a")
        # effect=deny is the only legal policy effect; a role deny is already strict.
        result = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({("api-audit", "trigger_scan"): "deny"}),
            policies=[_policy(id=1, tool="trigger_scan", effect="deny")],
        )
        assert result.decision == "deny"

    async def test_disabled_policy_is_skipped(self) -> None:
        definition = _tool(targets=trigger_scan_targets)
        args = TriggerScanArgs(url="https://example.com/a")
        result = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({("api-audit", "trigger_scan"): "allow"}),
            policies=[_policy(id=1, tool="trigger_scan", effect="deny", enabled=False)],
        )
        assert result.decision == "allow"
        assert result.source == "role"

    async def test_host_glob_is_case_insensitive_fnmatch(self) -> None:
        definition = _tool(targets=trigger_scan_targets)
        args = TriggerScanArgs(url="https://API.example.com/a")
        matching = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({("api-audit", "trigger_scan"): "allow"}),
            policies=[_policy(id=3, host_glob="*.example.com", effect="deny", reason="host blocked")],
        )
        assert matching.decision == "deny"
        assert matching.source == "policy"
        assert matching.policy_id == 3
        assert matching.reason == "host blocked"
        assert matching.hardened is True

        non_matching = await calculate_effective_permission(
            definition,
            TriggerScanArgs(url="https://elsewhere.test/a"),
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({("api-audit", "trigger_scan"): "allow"}),
            policies=[_policy(id=3, host_glob="*.example.com", effect="deny")],
        )
        assert non_matching.decision == "allow"

    async def test_method_filter_matches_the_call_method(self) -> None:
        definition = _tool(targets=trigger_scan_targets)
        deny_post = _policy(id=4, method="POST", effect="deny", reason="no POST")

        with_get = await calculate_effective_permission(
            definition,
            TriggerScanArgs(url="https://example.com/a", method="GET"),
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({("api-audit", "trigger_scan"): "allow"}),
            policies=[deny_post],
        )
        assert with_get.decision == "allow"

        with_post = await calculate_effective_permission(
            definition,
            TriggerScanArgs(url="https://example.com/a", method="POST"),
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({("api-audit", "trigger_scan"): "allow"}),
            policies=[deny_post],
        )
        assert with_post.decision == "deny"
        assert with_post.policy_id == 4

    async def test_blind_call_matches_any_host_or_method_policy(self) -> None:
        # replay_flow with no url is server_judged: the call cannot say where it goes.
        definition = _tool(
            name="replay_flow",
            targets=replay_flow_targets,
            server_judged="only the server knows the stored flow's destination",
        )
        result = await calculate_effective_permission(
            definition,
            ReplayFlowArgs(flow_id=1),
            role="api-audit",
            tool="replay_flow",
            get_role_mode=_RoleModes({("api-audit", "replay_flow"): "allow"}),
            policies=[_policy(id=5, host_glob="*.example.com", effect="deny", reason="scoped host")],
        )
        assert result.decision == "deny"
        assert result.policy_id == 5

    async def test_local_tool_does_not_match_a_host_or_method_policy(self) -> None:
        """A local tool sends no traffic: a host/method filter cannot reach it.

        NEW RULE (orchestrator point 1): ``{method: DELETE, deny}`` must not
        leave the agent without ``list_flows`` or ``ask_human``. Only a
        role/tool-only policy reaches a local tool.
        """
        definition = _tool(name="list_findings", tool_class="local", targets=None)
        args = _UrlArgs(url="https://example.com/a")

        by_method = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="list_findings",
            get_role_mode=_RoleModes({("api-audit", "list_findings"): "allow"}),
            policies=[_policy(id=6, method="DELETE", effect="deny", reason="no DELETE")],
        )
        assert by_method.decision == "allow"
        assert by_method.source == "role"

        by_host = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="list_findings",
            get_role_mode=_RoleModes({("api-audit", "list_findings"): "allow"}),
            policies=[_policy(id=7, host_glob="*.example.com", effect="deny", reason="scoped host")],
        )
        assert by_host.decision == "allow"

    async def test_local_tool_does_match_a_role_or_tool_only_policy(self) -> None:
        """A policy that filters only by role/tool DOES reach a local tool."""
        definition = _tool(name="list_findings", tool_class="local", targets=None)
        args = _UrlArgs(url="https://example.com/a")

        by_tool = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="list_findings",
            get_role_mode=_RoleModes({("api-audit", "list_findings"): "allow"}),
            policies=[_policy(id=8, tool="list_findings", effect="deny", reason="no listing")],
        )
        assert by_tool.decision == "deny"
        assert by_tool.policy_id == 8

        by_role = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="list_findings",
            get_role_mode=_RoleModes({("api-audit", "list_findings"): "allow"}),
            policies=[_policy(id=9, role="api-audit", effect="ask", reason="always ask")],
        )
        assert by_role.decision == "ask"
        assert by_role.policy_id == 9

    async def test_host_trailing_dot_is_the_same_host(self) -> None:
        """``pay.example.test.`` (FQDN dot) must still match ``pay.example.test``."""
        definition = _tool(targets=trigger_scan_targets)
        args = TriggerScanArgs(url="https://pay.example.test./x", method="POST")
        result = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({("api-audit", "trigger_scan"): "allow"}),
            policies=[_policy(id=10, host_glob="pay.example.test", effect="deny", reason="pay blocked")],
        )
        assert result.decision == "deny"
        assert result.policy_id == 10

    async def test_hook_name_is_clean_and_cause_in_reason(self) -> None:
        """``x:raised`` -> hook ``x``, reason carries the cause (point 9)."""
        definition = _tool(targets=trigger_scan_targets)
        args = TriggerScanArgs(url="https://example.com/a")

        async def hooks(event):
            return ("deny", "x:raised")

        result = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({("api-audit", "trigger_scan"): "allow"}),
            consult_hooks=hooks,
            hook_event={"tool": "trigger_scan"},
        )
        assert result.decision == "deny"
        assert result.hook_name == "x"
        assert result.reason == "pre_tool hook x failed (raised)"
        assert result.source_id == "x"

    async def test_a_raising_hook_is_deny(self) -> None:
        definition = _tool(targets=trigger_scan_targets)
        args = TriggerScanArgs(url="https://example.com/a")

        async def exploding_consult(event):
            raise RuntimeError("hook layer down")

        result = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({("api-audit", "trigger_scan"): "allow"}),
            consult_hooks=exploding_consult,
            hook_event={"tool": "trigger_scan"},
        )
        assert result.decision == "deny"
        assert result.source == "hook"

    async def test_max_mode_ask_caps_only_an_allow(self) -> None:
        definition = _tool(targets=trigger_scan_targets)
        args = TriggerScanArgs(url="https://example.com/a")

        capped = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({("api-audit", "trigger_scan"): "allow"}),
            max_mode="ask",
        )
        assert capped.decision == "ask"
        assert capped.source == "ceiling"
        assert capped.reason == "tool permission is capped at ask"
        assert capped.policy_id is None
        assert capped.hook_name is None

        # An explicit policy deny is not softened by the ceiling.
        still_deny = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({("api-audit", "trigger_scan"): "allow"}),
            policies=[_policy(id=2, tool="trigger_scan", effect="deny")],
            max_mode="ask",
        )
        assert still_deny.decision == "deny"
        assert still_deny.source == "policy"
        assert still_deny.policy_id == 2

    async def test_max_mode_allow_is_no_ceiling(self) -> None:
        definition = _tool(targets=trigger_scan_targets)
        args = TriggerScanArgs(url="https://example.com/a")
        result = await calculate_effective_permission(
            definition,
            args,
            role="api-audit",
            tool="trigger_scan",
            get_role_mode=_RoleModes({("api-audit", "trigger_scan"): "allow"}),
            max_mode="allow",
        )
        assert result.decision == "allow"
        assert result.source == "role"

    async def test_hook_through_lifecycle_consult(self) -> None:
        definition = _tool(targets=trigger_scan_targets)
        args = TriggerScanArgs(url="https://example.com/a")
        lifecycle.reset()
        lifecycle.subscribe("noop-hook", lifecycle.PRE_TOOL, lambda e: "ask")
        try:
            result = await calculate_effective_permission(
                definition,
                args,
                role="api-audit",
                tool="trigger_scan",
                get_role_mode=_RoleModes({("api-audit", "trigger_scan"): "allow"}),
                consult_hooks=lifecycle.consult_pre_tool,
                hook_event={"task_id": "t-1", "run_id": "r-1", "role": "api-audit", "tool": "trigger_scan"},
            )
        finally:
            lifecycle.reset()
        assert result.decision == "ask"
        assert result.source == "hook"
        assert result.hook_name == "noop-hook"
        assert result.hardened is True


class TestFoldDecision:
    def test_strictest_wins(self) -> None:
        assert fold_decision(["allow", "allow"]) == "allow"
        assert fold_decision(["allow", "ask"]) == "ask"
        assert fold_decision(["ask", "deny", "allow"]) == "deny"
