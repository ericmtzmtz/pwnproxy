"""Run one already-claimed turn: orchestrator, then specialist loops (C2).

:func:`run_turn` owns everything between "this turn was claimed" and "the
turn's results are applied to the board": deciding whether the orchestrator
runs at all, running the specialist loops it dispatches (bounded by
``max_parallel_tasks``), re-checking that a person has not closed a task
underneath a running loop, applying each ``LoopResult`` (C2 tasks 4.3/4.4)
and adding up the turn's cost. It does NOT claim or finish the turn row,
check the brake, or enqueue follow-up turns -- the worker
(:mod:`~pwnproxy.services.pwnagent.worker`) does those.

The orchestrator is skipped only when the whole turn is automatic resume
work: trigger ``approval_decided``/``human_message``, at least one task to
resume, and every fresh human message answering a specialist's question
(one carrying a ``task_id``). Anything else is new business only the
orchestrator can judge.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from pwnproxy.ai.llm.models import LLMResponse
from pwnproxy.services.hunt.sanitize import sanitize_text, sanitize_value
from pwnproxy.services.hunt.service import (
    APPROVAL_DECIDER_ORCHESTRATOR,
    APPROVAL_DECIDER_PERSON,
    HuntApprovalConflict,
)
from pwnproxy.services.pwnagent.approval_decision import AskContext, decide_ask
from pwnproxy.services.pwnagent.brake import brake_status
from pwnproxy.services.pwnagent.config import (
    PwnAgentConfig,
    resolve_max_cost_per_task,
    resolve_max_steps,
)
from pwnproxy.services.pwnagent.contracts import role_to_hunt_role
from pwnproxy.services.pwnagent.loop import (
    LoopLimits,
    LoopOutcome,
    LoopProgress,
    LoopResult,
    PendingApproval,
    RoleSnapshotMissing,
    ScopeRefusal,
    SpecialistLoop,
)
from pwnproxy.services.pwnagent.metering import RunLimitReached, TurnCostCapReached
from pwnproxy.services.pwnagent.orchestrator import (
    OrchestratorDeps,
    host_rejection_reason,
    host_scope_refusal,
    resolve_orchestrator_request,
    run_orchestrator_turn,
)
from pwnproxy.services.pwnagent.proposals import WAITING_ACCOUNT, WAITING_APPROVAL, WAITING_QUESTION
from pwnproxy.services.pwnagent.resume import APPROVAL_QUEUE_BUSY_SUMMARY, TaskToRun, scan_tasks_to_run
from pwnproxy.services.pwnagent.review_dispatch import advance_reviews
from pwnproxy.services.pwnagent.run_limits import MODE_ASK_ME, MODE_YOLO
from pwnproxy.services.pwnagent.scan_accounting import ledger_for, scan_request_deltas
from pwnproxy.services.pwnagent.service import PwnAgentService, PwnAgentTaskNotFound
from pwnproxy.services.pwnagent.session_history import (
    SessionHistory,
    past_host_block,
    read_session_history,
)
from pwnproxy.services.pwnagent.tool_contract import AgentLLM, ToolDefinition
from pwnproxy.services.pwnagent.verification import (
    TASK_KIND_REVIEW,
    create_review_task,
)

logger = logging.getLogger(__name__)

#: Cap on a turn error string, same criterion as B1/B3 results.
MAX_ERROR_CHARS = 200


@dataclass(frozen=True)
class TurnRunResult:
    """What one claimed turn did, for the worker to finish and brake-check it."""

    failed: bool
    error: str | None  # <=200 chars, same criterion as B1/B3
    cost_usd: float | None
    cost_unknown_calls: int
    model: str | None  # last model that answered (orchestrator or loop)
    any_task_ended: bool  # >=1 applied LoopResult DONE or BLOCKED this turn
    # Task ids whose DONE/BLOCKED this turn actually applied -- the worker
    # enqueues one task_result turn per finished task (task 3.4 step 6).
    ended_task_ids: tuple[str, ...] = ()


class _CostAccumulator:
    """Known-cost sum where ``None`` never reads as free (see LLMResponse)."""

    def __init__(self) -> None:
        self.known_usd: float | None = None
        self.unknown_calls = 0
        self.model: str | None = None

    def add_response(self, response: LLMResponse) -> None:
        self.add(response.cost_usd, 1 if response.cost_usd is None else 0, response.model)

    def add(self, cost_usd: float | None, unknown_calls: int, model: str | None) -> None:
        if cost_usd is not None:
            self.known_usd = cost_usd if self.known_usd is None else self.known_usd + cost_usd
        self.unknown_calls += unknown_calls
        if model:
            self.model = model


def _truncate_error(error: str | None) -> str | None:
    if error is None:
        return None
    return sanitize_text(error)[:MAX_ERROR_CHARS]


async def _fresh_human_messages(
    service: PwnAgentService,
    *,
    run_id: str,
    trigger: str,
    trigger_ref: str | None,
    turn_id: int | None,
) -> tuple[list[dict[str, Any]], dict[int, dict[str, Any]]]:
    """Human messages this turn must account for, plus the run's message index.

    "Fresh" means posted at or after the turn row was created (coalescing
    may have grouped several human messages into one queued turn), plus the
    trigger message itself: ``post_human_message`` inserts the message and
    enqueues in one transaction, so the trigger message can share the
    turn's timestamp exactly. Without a *turn_id* (direct callers/tests),
    freshness falls back to "from the trigger message on".
    """
    messages = (await service.list_messages(run_id=run_id, limit=1000)).item["messages"]
    by_id: dict[int, dict[str, Any]] = {int(m["id"]): m for m in messages}
    fresh: dict[int, dict[str, Any]] = {}
    if turn_id is not None:
        created_at = str((await service.get_turn(turn_id)).item["created_at"])
        for message in messages:
            if message["author_kind"] == "human" and str(message["ts"]) >= created_at:
                fresh[int(message["id"])] = message
    if trigger == "human_message" and trigger_ref:
        try:
            ref_id = int(trigger_ref)
        except ValueError:
            ref_id = None
        if ref_id is not None:
            if turn_id is None:
                for message in messages:
                    if message["author_kind"] == "human" and int(message["id"]) >= ref_id:
                        fresh[int(message["id"])] = message
            ref_message = by_id.get(ref_id)
            if ref_message is not None:
                fresh[ref_id] = ref_message
    return list(fresh.values()), by_id


def _answers_task_question(message: dict[str, Any], by_id: Mapping[int, dict[str, Any]]) -> bool:
    """True when *message* replies to a ``question`` carrying a ``task_id``."""
    parent_id = message.get("in_reply_to")
    if parent_id is None:
        return False
    parent = by_id.get(int(parent_id))
    return parent is not None and parent["kind"] == "question" and parent.get("task_id") is not None


def _make_on_permission_hardened(deps: OrchestratorDeps, run_id: str, role: str):
    """One ``on_permission_hardened`` callback: one hunt event per hardening.

    Task 3.4: every call whose verdict was decided by a policy, a hook or the
    ceiling (anything but the role's own mode) leaves a ``hunt_events`` row
    naming what tightened it. ``event_type="progress"`` with the mapped hunt
    role; the payload carries the decision, its source and -- when a policy
    or a hook did it -- the policy id (:data:`policy_id`) or the hook's
    observer name (:data:`hook`). Ids and the decision only: no arguments, no
    body, no URL. A failure to record is logged: it never turns a hardening
    into a permit.
    """

    async def _on_permission_hardened(permission: Any) -> None:
        payload: dict[str, Any] = {
            "error": "permission_hardened",
            "decision": permission.decision,
            "source": permission.source,
        }
        if permission.policy_id is not None:
            payload["policy_id"] = permission.policy_id
        if permission.hook_name is not None:
            payload["hook"] = permission.hook_name
        if permission.reason:
            payload["reason"] = permission.reason
        try:
            await deps.hunt.add_client_event(
                run_id,
                role=role_to_hunt_role(role),
                event_type="progress",
                payload=payload,
            )
        except Exception:
            logger.warning(
                "on_permission_hardened failed for run %s (source=%s)",
                run_id,
                permission.source,
                exc_info=True,
            )

    return _on_permission_hardened


def _make_on_self_cleanup(deps: OrchestratorDeps, run_id: str, role: str):
    """One ``on_self_cleanup`` callback: one hunt event per approval-free cleanup.

    Same path (and same ``progress`` event type) as
    :func:`_make_on_permission_hardened`: a ``DELETE`` of a resource this run
    created with a POST was allowed without a pause, and the payload records
    ``{"reason": "self_cleanup", "tool", "created_by_task"}`` -- the task that
    created the resource, never a URL (which may carry credentials). A failure
    to record is logged and swallowed.
    """

    async def _on_self_cleanup(payload: dict[str, Any]) -> None:
        try:
            await deps.hunt.add_client_event(
                run_id,
                role=role_to_hunt_role(role),
                event_type="progress",
                payload=dict(payload),
            )
        except Exception:
            logger.warning(
                "on_self_cleanup failed for run %s (tool=%s)",
                run_id,
                payload.get("tool"),
                exc_info=True,
            )

    return _on_self_cleanup


def _make_on_progress(
    deps: OrchestratorDeps,
    run_id: str,
    to_run: TaskToRun,
    last_seen: dict[str, int],
):
    """One ``on_progress`` callback closing over one task's identity.

    The hunt ``request_count`` is real HTTP requests, not tool calls: a
    ``trigger_scan`` costs one tool call but sends as many requests as its
    coverage says (``requests_sent``), deduped per scan id across the whole
    run. Every other request-class call still counts one.
    """
    ledger = ledger_for(run_id)

    async def _on_progress(progress: LoopProgress) -> None:
        try:
            delta = progress.request_calls - last_seen.get(progress.task_id, 0)
            last_seen[progress.task_id] = progress.request_calls
            scan_calls, host_deltas = scan_request_deltas(progress.tool_outputs, ledger)
            other = max(delta - scan_calls, 0)
            for host, scan_delta in host_deltas:
                await deps.hunt.add_client_event(
                    run_id,
                    role=role_to_hunt_role(progress.role),
                    event_type="progress",
                    target_host=host or to_run.host,
                    request_count=scan_delta,
                )
            if other > 0 and to_run.host:
                await deps.hunt.add_client_event(
                    run_id,
                    role=role_to_hunt_role(progress.role),
                    event_type="progress",
                    target_host=to_run.host,
                    request_count=other,
                )
            await deps.pwnagent.post_message(
                run_id,
                author_kind="agent",
                author=progress.role,
                kind="progress",
                body=f"step {progress.step}: {', '.join(progress.tools)}",
                task_id=progress.task_id,
            )
        except Exception:
            logger.warning("on_progress failed for task %s", progress.task_id, exc_info=True)

    return _on_progress


def _make_on_role_snapshot_missing(deps: OrchestratorDeps, run_id: str):
    """One callback: a hunt ``error`` event per task that ran without a snapshot.

    Design D3 (task 1.6): a legacy task or one whose snapshot row is gone uses
    the live role instead of the version it was born with. That gap is logged
    in ``hunt_events`` (``event_type="error"``, payload carries the role and
    the role_version the task carried). A failure to record is logged: it
    never stops the task.
    """

    async def _on_role_snapshot_missing(missing: RoleSnapshotMissing) -> None:
        try:
            await deps.hunt.add_client_event(
                run_id,
                role=role_to_hunt_role(missing.role),
                event_type="error",
                payload={
                    "error": "role_snapshot_missing",
                    "role": missing.role,
                    "role_version": missing.role_version,
                },
            )
        except Exception:
            logger.warning(
                "on_role_snapshot_missing failed for task %s (role=%s)",
                missing.task_id,
                missing.role,
                exc_info=True,
            )

    return _on_role_snapshot_missing


def _make_on_scope_refused(deps: OrchestratorDeps, run_id: str):
    """One ``on_scope_refused`` callback: one hunt ``error`` event per refusal.

    Capa 1 of design D0: an agent trying to reach out of scope is recorded in
    ``hunt_events`` (``event_type="error"``, the role mapped to hunt's client
    vocabulary, the bare refused host as ``target_host``, ``request_count``
    left at 0 — nothing was sent). The payload carries only tool, host and
    reason: no path, query or header, which could carry secrets. A failure to
    record is logged: it never turns the refusal into a permit.
    """

    async def _on_scope_refused(refusal: ScopeRefusal) -> None:
        try:
            await deps.hunt.add_client_event(
                run_id,
                role=role_to_hunt_role(refusal.role),
                event_type="error",
                target_host=refusal.host or None,
                payload={
                    "error": "scope_refused",
                    "tool": refusal.tool,
                    "host": refusal.host,
                    "reason": refusal.reason,
                },
            )
        except Exception:
            logger.warning(
                "on_scope_refused failed for task %s (tool=%s)",
                refusal.task_id,
                refusal.tool,
                exc_info=True,
            )

    return _on_scope_refused


def _publish_approval(deps: OrchestratorDeps, task_id: str, events: Any) -> None:
    """Publish the hunt events of one approval change; never fails the turn.

    D14: the approval's mirrored event rows reach ``hunt.event`` exactly once
    as soon as they exist (create, decide, hand over). A missing publisher or
    a bus failure publishes nothing and never fails the turn: the store write
    is already committed.
    """
    if deps.publish_hunt_event is None:
        return
    try:
        deps.publish_hunt_event(events)
    except Exception:
        logger.warning(
            "could not publish the approval's hunt.event for task %s",
            task_id,
            exc_info=True,
        )


async def _decide_with_orchestrator(
    deps: OrchestratorDeps,
    llm: AgentLLM | None,
    *,
    run_id: str,
    to_run: TaskToRun,
    task_item: dict[str, Any],
    pending_call_name: str,
    pending_arguments: Mapping[str, Any],
    pending: PendingApproval,
    approval_id: int,
    run_mode: str | None,
    cost: _CostAccumulator | None,
) -> None:
    """Judge one orchestrator-decided approval; never approves on an error.

    The approval was already created with ``decider="orchestrator"``, the
    question posted and the task parked ``awaiting_human``. This resolves the
    orchestrator's role into a request builder (the same resolution the
    orchestrator turn uses), asks for a decision and applies it: ``approved``/
    ``rejected`` decide the row, ``person`` hands it over to a person.
    ``RunLimitReached``/``TurnCostCapReached`` from the model call propagate
    untouched: the row stays pending with ``decider="orchestrator"`` and the
    caller re-raises after applying the siblings' results.
    """
    service = deps.pwnagent
    builder, unusable = await resolve_orchestrator_request(deps, run_id)
    if builder is not None:
        # Rule 4: a role that exists but is disabled is not usable either.
        orchestrator = await deps.agents.get_agent("orchestrator")
        if orchestrator is not None and not orchestrator.enabled:
            builder, unusable = None, "the orchestrator role is disabled"
    if builder is None or llm is None:
        # The orchestrator's role is unusable (disabled, or its model cannot
        # be used) or no model is wired: the request goes to a person in
        # ``ask_me``/old runs and is rejected in ``yolo`` (nobody is watching
        # there). Never approved.
        reason = unusable or "the orchestrator is unavailable"
        if run_mode == MODE_YOLO:
            change = await deps.hunt.decide_approval(
                approval_id,
                decision="rejected",
                decided_by=APPROVAL_DECIDER_ORCHESTRATOR,
                decision_reason=reason,
            )
            _publish_approval(deps, to_run.task_id, change.events)
            await service.post_message(
                run_id,
                author_kind="agent",
                author="orchestrator",
                kind="text",
                body=(
                    f"Rejected: {pending_call_name} on {to_run.host or 'unknown host'} "
                    f"-- {reason}"
                ),
                task_id=to_run.task_id,
            )
            return
        change = await deps.hunt.hand_over_approval(approval_id, reason=reason)
        _publish_approval(deps, to_run.task_id, change.events)
        await service.notify_approval_handed_over(approval_id)
        return
    ctx = AskContext(
        mode=run_mode if run_mode in (MODE_ASK_ME, MODE_YOLO) else MODE_ASK_ME,
        tool=pending_call_name,
        host=to_run.host or "",
        arguments=dict(pending_arguments),
        task_question=str(task_item.get("question") or ""),
        task_role=to_run.role,
        policy_reason=pending.reason,
        method=pending.method,
        url=pending.url,
    )
    decision = await decide_ask(llm, ctx, build_request=builder)
    if cost is not None:
        for response in decision.responses:
            cost.add_response(response)
    if decision.outcome == "person":
        change = await deps.hunt.hand_over_approval(approval_id, reason=decision.reason)
        _publish_approval(deps, to_run.task_id, change.events)
        await service.notify_approval_handed_over(approval_id)
        return
    status = "approved" if decision.outcome == "approved" else "rejected"
    verb = "Approved" if status == "approved" else "Rejected"
    change = await deps.hunt.decide_approval(
        approval_id,
        decision=status,
        decided_by=APPROVAL_DECIDER_ORCHESTRATOR,
        decision_reason=decision.reason,
    )
    _publish_approval(deps, to_run.task_id, change.events)
    await service.post_message(
        run_id,
        author_kind="agent",
        author="orchestrator",
        kind="text",
        body=(
            f"{verb}: {pending_call_name} on {to_run.host or 'unknown host'} "
            f"-- {decision.reason}"
        ),
        task_id=to_run.task_id,
    )


async def _apply_result(
    deps: OrchestratorDeps,
    run_id: str,
    to_run: TaskToRun,
    result: LoopResult,
    task_item: dict[str, Any],
    *,
    llm: AgentLLM | None = None,
    cost: _CostAccumulator | None = None,
) -> bool:
    """Apply one still-current ``LoopResult``; True if it ended the task."""
    service = deps.pwnagent
    role = to_run.role
    outcome = result.outcome
    is_review = str(task_item.get("kind") or "") == TASK_KIND_REVIEW
    if outcome is LoopOutcome.DONE:
        if result.verdict is not None or is_review:
            # A review task closes with finish_review (design D5): verdict and
            # reasons are stored in their own columns, never deduced from
            # text. Its ``result`` is ALWAYS null (board contract section 1).
            # A review whose loop ended with free text arrives here with
            # ``verdict="inconclusive"`` (see ``loop``: the close has no
            # verdict of its own, the text becomes the reasons).
            await service.patch_task(
                to_run.task_id,
                status="done",
                summary=result.summary,
                verdict=result.verdict or "inconclusive",
                verdict_reasons=result.verdict_reasons or result.summary,
            )
            await service.post_message(
                run_id,
                author_kind="agent",
                author=role,
                kind="text",
                body=result.summary or "",
                task_id=to_run.task_id,
            )
            return True
        result_value = result.status
        criteria_entries: list[dict[str, Any]] | None = None
        if result.criteria is not None:
            criteria_entries = [dict(entry) for entry in result.criteria]
        # Lot 2 fix: a close in ``candidate`` names the hunt candidate it
        # belongs to. The task's own ``candidate_id`` (set by the
        # orchestrator's create_task) wins; otherwise ``finish_task``'s value
        # is stored ONLY when that candidate exists in THIS run -- never
        # another run's, and never a candidate that does not exist.
        candidate_id = task_item.get("candidate_id")
        if candidate_id is None and result.candidate_id is not None:
            if await service.candidate_exists(run_id, result.candidate_id):
                candidate_id = str(result.candidate_id)
            else:
                await service.post_message(
                    run_id,
                    author_kind="system",
                    author="verification",
                    kind="text",
                    body=(
                        f"finish_task named candidate {result.candidate_id}, which does not "
                        "exist in this run; the task is left without a candidate link."
                    ),
                    task_id=to_run.task_id,
                )
        await service.patch_task(
            to_run.task_id,
            status="done",
            summary=result.summary,
            result=result_value,
            criteria_result=criteria_entries,
            candidate_id=candidate_id,
        )
        await service.post_message(
            run_id,
            author_kind="agent",
            author=role,
            kind="text",
            body=result.summary or "",
            task_id=to_run.task_id,
        )
        # Design D5 / tasks.md 2.6: the CODE creates the independent review
        # task (always for a `candidate` close; for a `clean` close only when
        # the task was created with review_requested). Never the model. A
        # review row is itself `kind="review"` so this never recurses.
        parent = (await service.get_task(to_run.task_id)).item
        review_item, _created = await create_review_task(
            service, parent_task=parent, agents=deps.agents
        )
        if review_item is not None and review_item.get("status") == "proposed":
            await service.post_message(
                run_id,
                author_kind="system",
                author="verification",
                kind="text",
                body=f"Review requested for task {to_run.task_id}",
                task_id=review_item["id"],
            )
        return True
    if outcome is LoopOutcome.BLOCKED:
        # Contract section 1: a task closed `blocked` records `result:
        # "blocked"` in its own column (never deduced from the summary text).
        # A review's ``result`` is ALWAYS null: it is not a specialist close.
        await service.patch_task(
            to_run.task_id,
            status="blocked",
            summary=result.reason,
            result=None if is_review else "blocked",
        )
        await service.post_message(
            run_id,
            author_kind="system",
            author=role,
            kind="text",
            body=f"{role}: blocked — {result.reason or ''}",
            task_id=to_run.task_id,
        )
        return True
    if outcome is LoopOutcome.NEEDS_APPROVAL:
        pending_call = result.pending_call
        if pending_call is None:
            logger.error("task %s paused for approval without a pending call", to_run.task_id)
            return False
        sanitized_arguments = sanitize_value(dict(pending_call.arguments))
        # ``None`` is the safe side (an old loop/checkpoint): a person decides,
        # never the orchestrator (see loop._UNKNOWN_PENDING_APPROVAL).
        pending = result.pending_approval or PendingApproval(requires_person=True)
        # The run's mode decides who is asked: an old run (``run_mode=None``)
        # keeps the pre-orchestrator behaviour (a person decides), exactly as
        # ``ask_me`` does. A run whose mode is unreadable is treated the same
        # way, never as autonomous.
        try:
            run_item = (await deps.hunt.get_run(run_id)).item
        except Exception:
            logger.warning("could not read run %s mode; a person decides", run_id, exc_info=True)
            run_item = {}
        run_mode = run_item.get("run_mode")
        # Design D8: the orchestrator decides only in a mode that lets it.
        # YOLO: the orchestrator decides, and a verdict that needs a person is
        # recorded as the orchestrator's and immediately rejected (nobody is
        # watching there), never approved, so the board shows who refused it
        # and why. ``ask_me``: the orchestrator decides unless the verdict
        # needs a person, which goes to a person. Anything else -- a run with
        # no mode, an unknown mode, a mode that could not be read -- goes to a
        # person, never to the orchestrator.
        yolo_requires_person = pending.requires_person and run_mode == MODE_YOLO
        if run_mode == MODE_ASK_ME and pending.requires_person:
            decider = APPROVAL_DECIDER_PERSON
            decider_reason = pending.reason
        elif run_mode == MODE_YOLO or (
            run_mode == MODE_ASK_ME and not pending.requires_person
        ):
            decider = APPROVAL_DECIDER_ORCHESTRATOR
            decider_reason = None
        else:
            decider = APPROVAL_DECIDER_PERSON
            decider_reason = pending.reason or (
                "this run has no mode that lets the orchestrator decide"
            )
        action = {
            "method": pending_call.name,
            "host": to_run.host,
            "route_template": sanitize_text(json.dumps(sanitized_arguments, sort_keys=True, default=str))[:200],
            "reason": task_item.get("question") or "specialist requested a sensitive tool",
        }
        try:
            approval = await deps.hunt.create_approval(
                run_id, action=action, decider=decider, decider_reason=decider_reason
            )
        except HuntApprovalConflict:
            await service.patch_task(
                to_run.task_id, status="blocked", summary=APPROVAL_QUEUE_BUSY_SUMMARY
            )
            return False
        approval_id = approval.item["id"]
        _publish_approval(deps, to_run.task_id, approval.events)
        await service.post_message(
            run_id,
            author_kind="agent",
            author=role,
            kind="question",
            body=f"Needs approval: {pending_call.name} on {to_run.host or 'unknown host'}",
            payload={
                "approval_id": approval_id,
                "task_id": to_run.task_id,
                "tool": pending_call.name,
                "arguments": sanitized_arguments,
                "decider": decider,
            },
            task_id=to_run.task_id,
        )
        await service.patch_task(
            to_run.task_id, status="awaiting_human", waiting_kind=WAITING_APPROVAL
        )
        if decider != APPROVAL_DECIDER_ORCHESTRATOR:
            # A person decides it; nothing else changes from before.
            return False
        if yolo_requires_person:
            # Rule: a policy asked for a person but no person is available in
            # YOLO. Reject without calling the model -- never approve.
            reason = (
                "This request needs a person's approval and no person is available in this mode"
                + (f": {pending.reason}" if pending.reason else "")
            )
            change = await deps.hunt.decide_approval(
                approval_id,
                decision="rejected",
                decided_by=APPROVAL_DECIDER_ORCHESTRATOR,
                decision_reason=reason,
            )
            _publish_approval(deps, to_run.task_id, change.events)
            await service.post_message(
                run_id,
                author_kind="agent",
                author="orchestrator",
                kind="text",
                body=(
                    f"Rejected: {pending_call.name} on {to_run.host or 'unknown host'} "
                    f"-- {reason}"
                ),
                task_id=to_run.task_id,
            )
            return False
        await _decide_with_orchestrator(
            deps,
            llm,
            run_id=run_id,
            to_run=to_run,
            task_item=task_item,
            pending_call_name=pending_call.name,
            pending_arguments=dict(pending_call.arguments),
            pending=pending,
            approval_id=approval_id,
            run_mode=run_mode,
            cost=cost,
        )
        return False
    # NEEDS_HUMAN
    # Board contract section 2: every wait carries its explicit kind on the
    # task (``waiting_kind``: ``account`` for ``ask_human needs="account"``,
    # ``question`` for a plain question), echoed in the question's payload
    # for the account kind. Status stays ``awaiting_human``; the task is
    # never discarded nor confirmed. One path for both kinds so a stale
    # kind from an earlier wait can never survive.
    wait_kind = getattr(result, "waiting_kind", None)
    if wait_kind == WAITING_ACCOUNT:
        await service.post_message(
            run_id,
            author_kind="agent",
            author=role,
            kind="question",
            body=result.question or "",
            payload={"waiting_kind": WAITING_ACCOUNT, "task_id": to_run.task_id},
            task_id=to_run.task_id,
        )
        await service.patch_task(
            to_run.task_id, status="awaiting_human", waiting_kind=WAITING_ACCOUNT
        )
        return False
    await service.post_message(
        run_id,
        author_kind="agent",
        author=role,
        kind="question",
        body=result.question or "",
        task_id=to_run.task_id,
    )
    await service.patch_task(
        to_run.task_id, status="awaiting_human", waiting_kind=WAITING_QUESTION
    )
    return False


async def run_turn(
    deps: OrchestratorDeps,
    llm: AgentLLM,
    *,
    run_id: str,
    trigger: str,
    trigger_ref: str | None,
    limits: LoopLimits,
    max_parallel_tasks: int,
    registry: Mapping[str, ToolDefinition] | None = None,
    external_provider: Callable[[], Mapping[str, ToolDefinition]] | None = None,
    turn_id: int | None = None,
    max_steps_by_role: Mapping[str, int] | None = None,
    max_cost_by_role: Mapping[str, float] | None = None,
    brake_config: PwnAgentConfig | None = None,
) -> TurnRunResult:
    """Run the orchestrator (unless skippable) and every task to resume.

    Args:
        deps: Board service, hunt service, role catalog and the live scope
            provider (read on every decision, never copied at startup).
        llm: The (already metered, when the worker wraps it) model client.
        run_id: The run this claimed turn belongs to.
        trigger: The turn row's trigger (drives the orchestrator-skip rule).
        trigger_ref: The turn row's trigger reference (message/approval/task).
        limits: Per-task loop stops for every specialist loop this turn.
        max_parallel_tasks: How many loops may run at once (the semaphore
            bounds concurrency, never how many tasks run this turn); also
            reported to the orchestrator digest as the capacity ceiling.
        registry: The closed tool registry for the loops; ``None`` builds
            loops with an empty registry (only ``finish_task`` synthesized).
        external_provider: Provider of the LIVE external surface (D12/D13),
            asked by each loop on every step; ``None`` leaves the boot-time
            registry snapshot in force.
        turn_id: The claimed turn's id, when the caller has it -- used to
            define which human messages are "fresh" for the skip rule.
        max_steps_by_role: Optional role key -> step budget (``0`` = no step
            limit). A role present here gets that budget; every other role
            keeps ``limits.max_steps``. ``None`` (tests and callers without
            per-role budgets) keeps ``limits.max_steps`` for every role.
        max_cost_by_role: Optional role key -> per-task USD cap (the merged
            ``[pwnagent.max_cost_per_task_usd_by_role]``). A role present here
            gets :func:`resolve_max_cost_per_task`'s answer (a user entry as
            written; a factory role the user did not set never below
            ``limits.max_cost_usd``); every other role and ``None`` keep
            ``limits.max_cost_usd``.
        brake_config: The ``[pwnagent]`` limits the brake is measured against
            before dispatching reviews (design D5: a braked run leaves a
            review ``proposed`` until a person answers). ``None`` uses the
            defaults.
    """
    service = deps.pwnagent
    cost = _CostAccumulator()

    scan = await scan_tasks_to_run(service, deps.hunt, run_id=run_id)
    skip_orchestrator = False
    if trigger in ("approval_decided", "human_message") and scan:
        fresh, by_id = await _fresh_human_messages(
            service, run_id=run_id, trigger=trigger, trigger_ref=trigger_ref, turn_id=turn_id
        )
        skip_orchestrator = all(_answers_task_question(message, by_id) for message in fresh)

    if not skip_orchestrator:
        orchestrator_result = await run_orchestrator_turn(
            deps,
            llm,
            run_id=run_id,
            trigger=trigger,
            trigger_ref=trigger_ref,
            max_parallel_tasks=max_parallel_tasks,
        )
        for response in orchestrator_result.responses:
            cost.add_response(response)
        if orchestrator_result.failed:
            return TurnRunResult(
                failed=True,
                error=_truncate_error(orchestrator_result.error),
                cost_usd=cost.known_usd,
                cost_unknown_calls=cost.unknown_calls,
                model=cost.model,
                any_task_ended=False,
            )
        # The orchestrator may have changed the board: re-scan, never reuse.
        # A resume the first scan already derived for a task that is still on
        # the board (the first scan's ``approved``/``rejected``/answer, which
        # moved an ``awaiting_human`` task to ``in_progress``) must survive
        # the re-scan: the second scan sees the task ``in_progress`` with the
        # same saved ``pending`` and derives the same resume, but if the
        # board changed under it (an orchestrator action rejected or patched
        # the task) the resume is carried over by task id rather than lost.
        rescan = await scan_tasks_to_run(service, deps.hunt, run_id=run_id)
        first_by_id = {to_run.task_id: to_run for to_run in scan}
        merged: list[TaskToRun] = []
        seen_ids: set[str] = set()
        for to_run in rescan:
            previous = first_by_id.get(to_run.task_id)
            if previous is not None and previous.resume is not None and to_run.resume is None:
                to_run = TaskToRun(to_run.task_id, to_run.role, to_run.host, previous.resume)
            merged.append(to_run)
            seen_ids.add(to_run.task_id)
        for to_run in scan:
            if to_run.task_id not in seen_ids:
                merged.append(to_run)
        scan = tuple(merged)

    # Lot 2 review step (design D5): the CODE creates the missing reviews of
    # finished work, requeues reviews blocked for a missing ``reviewer`` role
    # and dispatches proposed reviews in the same turn -- run whether or not
    # the orchestrator was skipped. Dispatching is skipped while the run is
    # braked: a review stays ``proposed`` until a person answers the brake.
    brake = await brake_status(service.engine, run_id, brake_config or PwnAgentConfig())
    braked = brake.engaged or brake.due is not None
    review_changes = await advance_reviews(service, run_id, agents=deps.agents, braked=braked)

    if not skip_orchestrator or any(review_changes.values()):
        # The orchestrator and/or the review step changed the board: re-scan,
        # never reuse, carrying over a resume the first scan derived. Without
        # a change the scan from the top still stands (and a second scan would
        # re-apply its side effects).
        rescan = await scan_tasks_to_run(service, deps.hunt, run_id=run_id)
        first_by_id = {to_run.task_id: to_run for to_run in scan}
        carried: list[TaskToRun] = []
        carried_ids: set[str] = set()
        for to_run in rescan:
            previous = first_by_id.get(to_run.task_id)
            if previous is not None and previous.resume is not None and to_run.resume is None:
                to_run = TaskToRun(to_run.task_id, to_run.role, to_run.host, previous.resume)
            carried.append(to_run)
            carried_ids.add(to_run.task_id)
        for to_run in scan:
            if to_run.task_id not in carried_ids:
                carried.append(to_run)
        scan = tuple(carried)

    semaphore = asyncio.Semaphore(max(1, max_parallel_tasks))
    last_seen: dict[str, int] = {to_run.task_id: 0 for to_run in scan}

    # The session's past (what earlier runs of this session already tried) is
    # read ONCE per turn and shared by every specialist of the turn, whichever
    # of them asks first: the read is the same answer for all of them.
    history_lock = asyncio.Lock()
    history_read: asyncio.Future[SessionHistory] = asyncio.get_running_loop().create_future()

    async def _session_history() -> SessionHistory:
        async with history_lock:
            if not history_read.done():
                try:
                    history_read.set_result(
                        await read_session_history(
                            hunt=deps.hunt,
                            pwnagent=deps.pwnagent,
                            finding_reader=deps.list_finding_evidence,
                            run_id=run_id,
                        )
                    )
                except Exception:
                    logger.warning(
                        "session history could not be read this turn", exc_info=True
                    )
                    history_read.set_result(SessionHistory(lines=(), same_app=False))
            return history_read.result()

    async def _past_block(host: str | None) -> str:
        return past_host_block(await _session_history(), host=host)

    async def _run_one(to_run: TaskToRun) -> tuple[TaskToRun, LoopResult, dict[str, Any]] | None:
        async with semaphore:
            try:
                current = (await service.get_task(to_run.task_id)).item
            except PwnAgentTaskNotFound:
                logger.warning("task %s vanished before its loop could start; skipping", to_run.task_id)
                return None
            if current["status"] != "in_progress":
                logger.info(
                    "task %s is %s, no longer in_progress before its loop started; skipping",
                    to_run.task_id,
                    current["status"],
                )
                return None
            # Last gate before a specialist starts (task 0.9): the host verdict
            # is read from the scope in force NOW, so a host excluded while
            # the task waited, a scope turned off, or any dispatch path that
            # skipped the orchestrator still never starts a loop.
            host = current.get("host")
            refusal = host_scope_refusal(deps.get_scope(), str(host) if host else None)
            if refusal is not None:
                reason = host_rejection_reason("out of scope", refusal)
                logger.warning("task %s blocked: %s", to_run.task_id, reason)
                return (
                    to_run,
                    LoopResult(outcome=LoopOutcome.BLOCKED, reason=reason),
                    current,
                )
            loop_limits = limits
            if max_steps_by_role is not None and to_run.role in max_steps_by_role:
                resolved = resolve_max_steps(
                    {"max_steps": limits.max_steps, "max_steps_by_role": max_steps_by_role},
                    to_run.role,
                )
                loop_limits = replace(limits, max_steps=resolved)
            if max_cost_by_role is not None and to_run.role in max_cost_by_role:
                cost_cap = resolve_max_cost_per_task(
                    {
                        "max_cost_per_task_usd": limits.max_cost_usd,
                        "max_cost_per_task_usd_by_role": max_cost_by_role,
                    },
                    to_run.role,
                )
                loop_limits = replace(loop_limits, max_cost_usd=cost_cap)
            loop_kwargs: dict[str, Any] = {"get_past_block": _past_block}
            if deps.get_cartographer_map is not None:
                loop_kwargs["get_cartographer_map"] = deps.get_cartographer_map
            from pwnproxy.services.pwnagent.autonomy import is_run_paused

            async def _pause_requested(_run_id: str = run_id) -> bool:
                return await is_run_paused(service.engine, _run_id)

            loop = SpecialistLoop(
                service=service,
                agents=deps.agents,
                get_scope=deps.get_scope,
                llm=llm,
                registry=registry or {},
                limits=loop_limits,
                external_provider=external_provider,
                on_progress=_make_on_progress(deps, run_id, to_run, last_seen),
                on_scope_refused=_make_on_scope_refused(deps, run_id),
                get_policies=deps.get_policies,
                on_permission_hardened=_make_on_permission_hardened(deps, run_id, to_run.role),
                on_self_cleanup=_make_on_self_cleanup(deps, run_id, to_run.role),
                self_cleanup=deps.self_cleanup,
                on_role_snapshot_missing=_make_on_role_snapshot_missing(deps, run_id),
                pinned_model_fallback=deps.pinned_model_fallback,
                pause_requested=_pause_requested,
                **loop_kwargs,
            )
            try:
                result = await loop.run(to_run.task_id, resume=to_run.resume)
            except (PwnAgentTaskNotFound, ValueError):
                logger.error("loop for task %s could not start; skipping", to_run.task_id, exc_info=True)
                return None
            after = (await service.get_task(to_run.task_id)).item
            if after["status"] != "in_progress":
                logger.info(
                    "dropped stale loop result for task %s: already %s",
                    to_run.task_id,
                    after["status"],
                )
                return to_run, result, after
            return to_run, result, after

    # Every loop of the turn runs as its own task so the turn can cancel the
    # siblings and WAIT for them before it ends: a loop left running after
    # the turn is orphaned (its spend is lost and it keeps working on a turn
    # that no longer exists). The gather below still re-raises the first
    # exception (RunLimitReached, TurnCostCapReached) and every normal result
    # keeps its ``scan`` order.
    loop_tasks = [asyncio.create_task(_run_one(to_run)) for to_run in scan]
    gather_task = asyncio.gather(*loop_tasks)
    try:
        outcomes = await gather_task
    except BaseException:
        # A sibling raised (or the turn itself was cancelled): cancel the
        # siblings still running, wait for all of them, then re-raise the
        # original exception. A paused run gives its in-flight request the
        # loop's own pause grace on cancel; that is the loop's, not ours --
        # so a task the gather already cancelled (``cancelling() > 0``) is
        # NOT cancelled a second time: a second cancel would cut that grace
        # short. Only a sibling nobody has cancelled yet gets a cancel.
        for loop_task in loop_tasks:
            if not loop_task.done() and loop_task.cancelling() == 0:
                loop_task.cancel()
        await asyncio.gather(*loop_tasks, return_exceptions=True)
        raise

    ended_task_ids: list[str] = []
    # A brake exception raised while applying a result (e.g. the orchestrator's
    # decision call hit the run limit) must leave run_turn: remember the first
    # one, keep applying the remaining results so finished work of siblings is
    # not lost, then re-raise it below. The approval stays pending with its
    # orchestrator decider; the worker's recovery handles it.
    deferred_brake: BaseException | None = None
    for entry in outcomes:
        if entry is None:
            continue
        to_run, result, task_item = entry
        # The spend happened even when the result is dropped as stale.
        cost.add(result.cost_usd, result.cost_unknown_calls, result.model)
        if task_item["status"] != "in_progress":
            continue
        try:
            ended = await _apply_result(
                deps, run_id, to_run, result, task_item, llm=llm, cost=cost
            )
        except asyncio.CancelledError:
            raise
        except (RunLimitReached, TurnCostCapReached) as brake_error:
            if deferred_brake is None:
                deferred_brake = brake_error
            continue
        except Exception:
            logger.error("could not apply loop result for task %s", to_run.task_id, exc_info=True)
            continue
        if ended:
            ended_task_ids.append(to_run.task_id)
    if deferred_brake is not None:
        raise deferred_brake

    return TurnRunResult(
        failed=False,
        error=None,
        cost_usd=cost.known_usd,
        cost_unknown_calls=cost.unknown_calls,
        model=cost.model,
        any_task_ended=bool(ended_task_ids),
        ended_task_ids=tuple(ended_task_ids),
    )


__all__ = ["MAX_ERROR_CHARS", "TurnRunResult", "run_turn"]
