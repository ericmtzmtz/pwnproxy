"""Task 1.4 (autonomy D2): saved progress holds the conversation, not the prompt.

Covers the rules the autonomy design states for ``agent_state``:

- the saved checkpoint never stores the role prompt nor its skills, and the
  byte cap still holds;
- a checkpoint in the old format (prompt + skills + scope block) is still
  read; its old prompt is neither duplicated nor sent next to the new one;
- editing the role prompt while a task waits does not change the resumed
  task's prompt (the fixed ``role_version`` snapshot wins);
- a live tool permission change applies on resume (permissions are always read
  live, never from the snapshot);
- a missing role version falls back to the live role (same as lot 1: the
  ``on_role_snapshot_missing`` event is emitted).
"""

from __future__ import annotations

import json

import pytest
import pytest_asyncio

from pwnproxy.services.pwnagent.loop import (
    LoopLimits,
    LoopOutcome,
    ResumeInput,
    SpecialistLoop,
)
from pwnproxy.services.session.manager import ScopeConfig

from .test_loop import (
    FakeLLMClient,
    _call,
    _Env,
    _executed_names,
    _finish,
    _loop,
    _make_env,
    _registry,
    _resp,
    _test_llm_settings,
    _tool_messages,
)

pytestmark = pytest.mark.asyncio

ROLE = "api-audit"


@pytest_asyncio.fixture
async def make_env(tmp_path):
    created: list[_Env] = []

    async def factory(**kwargs) -> _Env:
        env = await _make_env(tmp_path, subdir=f"progress-{len(created)}", **kwargs)
        created.append(env)
        return env

    yield factory
    for env in created:
        await env.dispose()


@pytest.mark.asyncio
async def test_saved_progress_does_not_hold_prompt_or_skills(make_env):
    env = await make_env(
        system_prompt="SECRET-SYSTEM-PROMPT-MARKER",
        skills=[("skill-a", "SKILL-A-BODY-MARKER", True, 0)],
    )
    fake1 = FakeLLMClient(
        [_resp(calls=[_call("c1", "ask_human", {"question": "which env?"})])]
    )
    first = await _loop(env, fake1).run(env.task_id)
    assert first.outcome is LoopOutcome.NEEDS_HUMAN
    saved = await env.stored_state()
    system = saved["history"][0]["content"]
    assert "SECRET-SYSTEM-PROMPT-MARKER" not in system
    assert "SKILL-A-BODY-MARKER" not in system
    # The conversation is still there: system + user + the assistant's call.
    assert [m["role"] for m in saved["history"]] == ["system", "user", "assistant"]
    # The byte cap still holds for the saved checkpoint.
    size = len(json.dumps(saved, separators=(",", ":")).encode("utf-8"))
    assert size <= 64 * 1024


@pytest.mark.asyncio
async def test_resume_rebuilds_the_prompt_and_skills(make_env):
    env = await make_env(
        system_prompt="SECRET-SYSTEM-PROMPT-MARKER",
        skills=[("skill-a", "SKILL-A-BODY-MARKER", True, 0)],
    )
    fake1 = FakeLLMClient(
        [_resp(calls=[_call("c1", "ask_human", {"question": "which env?"})])]
    )
    await _loop(env, fake1).run(env.task_id)
    fake2 = FakeLLMClient([_resp(calls=[_finish()])])
    result = await _loop(env, fake2).run(
        env.task_id, resume=ResumeInput(kind="answer", text="staging")
    )
    assert result.outcome is LoopOutcome.DONE
    system = fake2.calls[0].messages[0].content
    assert system.count("SECRET-SYSTEM-PROMPT-MARKER") == 1
    assert system.count("SKILL-A-BODY-MARKER") == 1
    assert system.count("Scope and task:") == 1


@pytest.mark.asyncio
async def test_old_format_checkpoint_is_still_read(make_env):
    """A checkpoint saved before D2 holds the prompt + skills + scope block.

    On resume the old prompt must not appear next to the new one nor twice.
    """
    env = await make_env(
        system_prompt="NEW-PROMPT-MARKER",
        skills=[("skill-a", "NEW-SKILL-MARKER", True, 0)],
    )
    fake1 = FakeLLMClient(
        [_resp(calls=[_call("c1", "ask_human", {"question": "which env?"})])]
    )
    await _loop(env, fake1).run(env.task_id)
    saved = await env.stored_state()
    # Rewrite the stored system message as an old-format checkpoint: prompt +
    # skill + the legacy scope block, no progress marker.
    saved["history"][0]["content"] = (
        "OLD-ROLE-PROMPT-MARKER\n\n"
        "Skill old-skill:\nOLD-SKILL-BODY-MARKER\n\n"
        "Scope and task:\n- in scope: old.example.com\n"
    )
    await env.service.patch_task(env.task_id, agent_state=saved)

    fake2 = FakeLLMClient([_resp(calls=[_finish()])])
    result = await _loop(env, fake2).run(
        env.task_id, resume=ResumeInput(kind="answer", text="staging")
    )
    assert result.outcome is LoopOutcome.DONE
    system = fake2.calls[0].messages[0].content
    assert "OLD-ROLE-PROMPT-MARKER" not in system
    assert "OLD-SKILL-BODY-MARKER" not in system
    assert system.count("NEW-PROMPT-MARKER") == 1
    assert system.count("NEW-SKILL-MARKER") == 1
    assert system.count("Scope and task:") == 1


@pytest.mark.asyncio
async def test_editing_role_prompt_mid_task_does_not_change_resumed_prompt(make_env):
    env = await make_env(system_prompt="PROMPT-V1-MARKER")
    await env.agents.bump_version(ROLE)  # v2 snapshot of the v1 prompt
    task = await env.service.create_task(
        env.run_id,
        title="snapshot resume",
        role=ROLE,
        created_by="agent:orchestrator",
        role_version=2,
        host="example.com",
        budget=3,
    )
    env.task_id = task.item["id"]

    fake1 = FakeLLMClient(
        [_resp(calls=[_call("c1", "ask_human", {"question": "which env?"})])]
    )
    first = await _loop(env, fake1).run(env.task_id)
    assert first.outcome is LoopOutcome.NEEDS_HUMAN

    await env.agents.update_agent(ROLE, system_prompt="PROMPT-V2-MARKER")
    await env.agents.bump_version(ROLE)  # v3

    fake2 = FakeLLMClient([_resp(calls=[_finish()])])
    result = await _loop(env, fake2).run(
        env.task_id, resume=ResumeInput(kind="answer", text="staging")
    )
    assert result.outcome is LoopOutcome.DONE
    system = fake2.calls[0].messages[0].content
    assert system.count("PROMPT-V1-MARKER") == 1
    assert "PROMPT-V2-MARKER" not in system


@pytest.mark.asyncio
async def test_live_permission_change_applies_on_resume(make_env):
    env = await make_env()
    fake1 = FakeLLMClient(
        [
            _resp(
                calls=[
                    _call("c1", "ask_human", {"question": "which env?"}),
                    _call("c2", "search_flows", {"host": "example.com"}),
                ]
            )
        ]
    )
    first = await _loop(env, fake1).run(env.task_id)
    assert first.outcome is LoopOutcome.NEEDS_HUMAN

    # The role loses search_flows while the task waits.
    await env.agents.set_tool(ROLE, "search_flows", "deny")

    fake2 = FakeLLMClient([_resp(calls=[_finish()])])
    result = await _loop(env, fake2).run(
        env.task_id, resume=ResumeInput(kind="answer", text="staging")
    )
    assert result.outcome is LoopOutcome.DONE
    assert _executed_names(env) == []
    sent = _tool_messages(fake2.calls[0].messages)
    assert sent["c2"].content == "error: tool not permitted for this role"


@pytest.mark.asyncio
async def test_missing_version_uses_the_live_role_and_emits_event(make_env):
    env = await make_env(system_prompt="LIVE-PROMPT-MARKER")
    task = await env.service.create_task(
        env.run_id,
        title="missing snapshot",
        role=ROLE,
        created_by="agent:orchestrator",
        role_version=99,
        host="example.com",
        budget=2,
    )
    task_id = task.item["id"]
    await env.service.patch_task(task_id, status="in_progress")
    missing: list = []
    loop = SpecialistLoop(
        service=env.service,
        agents=env.agents,
        get_scope=lambda: ScopeConfig(
            {"enabled": True, "in_scope": ["example.com"], "out_of_scope": []}
        ),
        llm=FakeLLMClient([_resp(calls=[_finish()])]),
        registry=_registry(env.recorder),
        limits=LoopLimits(),
        llm_settings=_test_llm_settings(),
        on_role_snapshot_missing=missing.append,
    )
    result = await loop.run(task_id)
    assert result.outcome is LoopOutcome.DONE
    assert [(m.task_id, m.role, m.role_version) for m in missing] == [
        (task_id, ROLE, 99)
    ]
