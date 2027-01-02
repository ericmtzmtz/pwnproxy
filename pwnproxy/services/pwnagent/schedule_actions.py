"""What a due schedule actually DOES (D9, ``tasks.md`` 6.3).

Three actions, each one calling the SAME code the REST route calls, never a
copy of its rules:

- ``turn``: enqueue a ``scheduled`` turn on the newest active run of the
  session -- the scope gate, the brake and terminal-run gates are the ones
  ``POST /pwnagent/turns``/``/kick`` already apply
  (:func:`enqueue_scheduled_turn`).
- ``kick``: open a new pwnagent run -- the target-policy scope gate and the
  active-run check are the ones ``POST /pwnagent/kick`` already applies
  (:func:`kick_scheduled_run`).
- ``cartographer``: start one cartographer pass over the active session's
  traffic -- the target gate/duplicate-run rules of ``POST /cartographer/run``
  are the ones :func:`start_scheduled_cartographer` applies through the same
  store/task runner, with its default config and the server-set
  ``enforce_scope`` mark.

Every function returns an :class:`~pwnproxy.services.pwnagent.schedules.
ExecutionResult`: ``acted=True`` with what was done, or ``acted=False`` with
the reason the clock stores in ``last_result``. Nothing here raises for the
expected refusals (no active run, braked run, scope off, a run already
active): those are outcomes, not exceptions.

**Same gates as a person (spec: ``agent-schedules``).** Each trigger respects
scope, the active run and the brakes: ``turn`` refuses with the target-policy
gate closed (scope off or no include rules) or the run braked/terminal,
``kick`` refuses with the gate closed or a run already active, and the
scheduled turn never answers a question.

**Publishing (D14).** A schedule runs with server authority: its writes go
through the same ``on_change`` listener (``make_pwnagent_on_change``) and the
same ``hunt.event`` mirror the REST routes use, so the Web tab sees a
scheduled message/turn/kick exactly like a person's. The caller passes the
session's ``hook_bus`` and name; a missing bus simply publishes nothing.

The ``scheduled`` trigger is an **automatic** one (D9): it never resets the
brake and never answers a question. The brake module's human-signal list
(``brake.py``) looks only at ``kickoff``/``manual`` turns and human messages,
so a ``scheduled`` turn does not count as a human signal, and the worker
cancels a claimed turn whose brake is engaged unless its trigger is
``human_message``.
"""

from __future__ import annotations

import logging
from typing import Any

from pwnproxy.services.hunt.contracts import HuntRunOrigin
from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.pwnagent import lifecycle
from pwnproxy.services.pwnagent.brake import brake_status
from pwnproxy.services.pwnagent.config import PwnAgentConfig
from pwnproxy.services.pwnagent.events_bus import publish_hunt_events
from pwnproxy.services.pwnagent.schedules import ExecutionResult
from pwnproxy.services.pwnagent.service import (
    PwnAgentRunTerminal,
    PwnAgentService,
)
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.target_policy import TARGET_SCOPE_OFF

logger = logging.getLogger(__name__)

#: Run statuses that count as "the active run" (same tuple the REST module's
#: ``_ACTIVE_STATUSES`` has).
ACTIVE_RUN_STATUSES: tuple[str, ...] = ("running", "awaiting_approval")

#: Refusal detail when the session has no active run.
NO_ACTIVE_RUN_REASON = "skipped: no active run"

#: Refusal detail when the run is braked (engaged or a limit due).
BRAKED_REASON = "skipped: run is braked; answer the brake question in chat first"

#: Refusal detail when the run is already terminal.
TERMINAL_RUN_REASON = "skipped: run is terminal"

#: Refusal detail when a pwnagent run is already active (kick action).
ACTIVE_RUN_EXISTS_REASON = "skipped: a pwnagent run is already active"

#: Refusal detail when the target-policy scope gate is closed.
SCOPE_OFF_REASON = "skipped: scope is off or has no targets"

#: Refusal detail when a cartographer run is already active in the session.
CARTOGRAPHER_ACTIVE_REASON = "skipped: a cartographer run is already active"

#: Refusal detail when the session has no TaskStore to dispatch through.
NO_TASK_STORE_REASON = "skipped: no task store"

#: The trigger a due ``turn`` schedule raises (D9/D11, automatic).
SCHEDULED_TRIGGER = "scheduled"


def _scope_gate_code(scope: ScopeConfig | None) -> str | None:
    """The target-policy global gate (``None`` means open)."""
    return scope.target_gate_code() if isinstance(scope, ScopeConfig) else TARGET_SCOPE_OFF


async def enqueue_scheduled_turn(
    engine: Any,
    config: PwnAgentConfig,
    *,
    run_id: str | None = None,
    scope: ScopeConfig | None = None,
    on_change: Any = None,
    hook_bus: Any = None,
    session_name: str = "",
) -> ExecutionResult:
    """Enqueue a ``scheduled`` turn on the active run, or explain why not.

    The gates are the same ones ``POST /pwnagent/turns`` (and ``/kick``'s
    scope gate) apply:

    - the target-policy scope gate must be open (spec: each trigger respects
      scope) -- a scheduled turn is self-generated activity like any other;
    - the run must exist and not be terminal (otherwise ``409`` there);
    - the brake must be neither engaged nor due -- a scheduled turn is
      automatic and must never bypass a brake (``409`` there);
    - then the turn is enqueued with ``trigger="scheduled"`` (coalesced into
      an existing queued turn by the service, as any other trigger).

    Args:
        engine: The session's hunt/pwnagent engine.
        config: The ``[pwnagent]`` limits the brake is measured against.
        run_id: Explicit run, or the newest active one of the session.
        scope: The live scope; a missing/non-``ScopeConfig`` scope fails
            closed (gate closed).
        on_change: The D14 ``on_change`` listener for the service (so a
            scheduled turn publishes ``pwnagent.turn`` like a REST one).
        hook_bus: Bus for the ``hunt.event`` mirror.
        session_name: Active session name (event payload + room tag).

    Returns:
        :class:`ExecutionResult`; ``acted`` is true only when the enqueue
        actually happened.
    """
    if _scope_gate_code(scope) is not None:
        return ExecutionResult(acted=False, detail=SCOPE_OFF_REASON)
    hunt = HuntService(engine)
    service = PwnAgentService(engine, on_change=on_change)
    resolved = run_id
    if resolved is None:
        listing = await hunt.list_runs(limit=100)
        resolved = next(
            (str(run["id"]) for run in listing.item["runs"] if run["status"] in ACTIVE_RUN_STATUSES),
            None,
        )
    if resolved is None:
        return ExecutionResult(acted=False, detail=NO_ACTIVE_RUN_REASON)
    try:
        run_change = await hunt.get_run(resolved)
    except Exception:
        return ExecutionResult(acted=False, detail=NO_ACTIVE_RUN_REASON)
    if run_change.item["status"] not in ACTIVE_RUN_STATUSES:
        return ExecutionResult(acted=False, detail=TERMINAL_RUN_REASON)
    status = await brake_status(engine, resolved, config)
    if status.engaged or status.due is not None:
        return ExecutionResult(acted=False, detail=BRAKED_REASON)
    try:
        change = await service.enqueue_turn(resolved, trigger=SCHEDULED_TRIGGER, trigger_ref=None)
    except PwnAgentRunTerminal:
        return ExecutionResult(acted=False, detail=TERMINAL_RUN_REASON)
    publish_hunt_events(
        hook_bus,
        session_id=session_name,
        events=(*run_change.events, *change.events),
    )
    turn_id = change.item.get("id")
    return ExecutionResult(acted=True, detail=f"enqueued scheduled turn {turn_id} on run {resolved}")


async def kick_scheduled_run(
    hunt: HuntService,
    *,
    engine: Any,
    scope: ScopeConfig | None,
    agents_storage: Any = None,
    on_change: Any = None,
    hook_bus: Any = None,
    session_name: str = "",
) -> ExecutionResult:
    """Open a new pwnagent run for the active session and queue its kickoff.

    The gates are the ones ``POST /pwnagent/kick`` applies: the target-policy
    scope gate must be open (scope on with at least one include rule) and
    there must be no active (``running``/``awaiting_approval``) run in the
    session. The run and its kickoff turn are written through the same
    ``on_change`` listener and published on the same topics as the route.

    The run's own copy of mode and limits is resolved from the saved defaults
    (the same resolver ``POST /pwnagent/kick`` uses): a schedule carries no
    per-run override. ``agents_storage`` is the global ``agents.db`` storage;
    ``None`` means the factory values.

    Returns:
        :class:`ExecutionResult` with the new run id when the run was created.
    """
    from pwnproxy.services.pwnagent.run_settings import resolve_run_settings

    if _scope_gate_code(scope) is not None:
        return ExecutionResult(acted=False, detail=SCOPE_OFF_REASON)
    listing = await hunt.list_runs(limit=100)
    if any(run["status"] in ACTIVE_RUN_STATUSES for run in listing.item["runs"]):
        return ExecutionResult(acted=False, detail=ACTIVE_RUN_EXISTS_REASON)
    run_mode, run_limits = await resolve_run_settings(agents_storage)
    run_change = await hunt.create_run(
        origin=HuntRunOrigin.PWNAGENT, run_mode=run_mode, run_limits=run_limits
    )
    run_id = str(run_change.item["id"])
    # DESIGN D8 (lote 3): ``run_started`` fires ONCE per pwnagent-origin run,
    # right after the commit that creates it -- the kick route emits it the
    # same way, so a scheduled kick is seen by subscribers (metrics, notices)
    # exactly like a person's.
    await lifecycle.emit(
        lifecycle.RUN_STARTED,
        {"run_id": run_id, "origin": run_change.item.get("origin"), "trigger": "scheduled"},
    )
    # Same service the route builds, over the same engine (D1: both tables
    # live in the session's one hunt.db).
    service = PwnAgentService(engine, on_change=on_change)
    turn_change = await service.enqueue_turn(run_id, trigger="kickoff", trigger_ref=None)
    publish_hunt_events(
        hook_bus,
        session_id=session_name,
        events=(*listing.events, *turn_change.events),
    )
    return ExecutionResult(acted=True, detail=f"opened run {run_id}")


class _ScheduledRequest:
    """The minimal ``Request`` shape the shared task runner reads.

    ``_launch_task_runner`` (and ``_run_cartographer``) only read
    ``request.app.state``; a scheduled cartographer has no HTTP request, so
    this stand-in gives the runner the app's ``state`` under ``.app.state``
    (the same attribute, no runner copy).
    """

    def __init__(self, app: Any) -> None:
        self.app = app


class _NonFullTokenState:
    """A stand-in ``request.state`` that reads as a non-``full`` token.

    A schedule is written by a person holding ``full`` but FIRES with nobody
    at the keyboard; :func:`~pwnproxy.transport.rest.cartographer.
    mark_cartographer_config` keys the strict harvest off ``state.scope``,
    so presenting the agent scope stamps the same ``enforce_scope`` mark a
    non-``full`` request gets (never a hand-written copy of the rule).
    """

    scope = "agent"


class _ScheduledConfigRequest:
    """The request stand-in :func:`mark_cartographer_config` reads."""

    def __init__(self) -> None:
        self.state = _NonFullTokenState()


def _scheduled_cartographer_config() -> dict[str, Any]:
    """The config a scheduled cartographer run stores.

    Values come from :class:`~pwnproxy.transport.rest.cartographer.
    CartographerRunRequest`'s own defaults (no hand-written copy), so the
    schedule starts the same pass ``POST /cartographer/run`` does with an
    empty body -- except the two server rules below:

    - ``use_llm`` stays ``False``: an automatic firing never spends on
      models unless a person asked for it (the scheduled action carries no
      LLM knob at all).
    - ``enforce_scope`` is stamped by :func:`mark_cartographer_config` as
      for any token that is not ``full``: a schedule is not a person's
      ``full`` request, so its harvest is held to the live scope.
    """
    from pwnproxy.transport.rest.cartographer import (
        CartographerRunRequest,
        mark_cartographer_config,
    )

    config = CartographerRunRequest().model_dump()
    config["use_llm"] = False
    mark_cartographer_config(_ScheduledConfigRequest(), config)  # type: ignore[arg-type]
    return config


async def start_scheduled_cartographer(
    *,
    store: Any,
    app: Any,
    session_name: str,
    scope: ScopeConfig | None,
    launch: Any,
) -> ExecutionResult:
    """Start one cartographer task for the active session.

    Mirrors ``POST /api/v1/cartographer/run``'s refusals without its HTTP
    layer: one cartographer task at a time per session and the task is
    dispatched through the same shared task runner. The pass uses
    :class:`CartographerRunRequest`'s defaults (so it fetches no static
    assets) and does not use the LLM (``use_llm`` stays ``False``: an
    automatic firing never spends on models), and it carries the
    server-set ``enforce_scope`` mark a non-``full`` token's run carries.

    Args:
        store: The session's :class:`~pwnproxy.services.session.store.
            TaskStore`.
        app: The FastAPI app; the shared runner reads ``request.app.state``
            so it is handed a tiny request stand-in wrapping this object.
        session_name: Active session name.
        scope: The live scope (kept for the caller's symmetry with the
            other actions; the scheduled pass generates no self-made traffic
            because static assets stay off).
        launch: Callable ``(task_type, config, task_id, store, request) ->
            Awaitable`` -- the shared ``_launch_task_runner``.
    """
    del scope  # fetch_static_assets stays False: no self-generated traffic
    active_statuses = ("queued", "running")
    existing = await store.list(task_type="cartographer", limit=20, session_name=session_name)
    if any(task.get("status") in active_statuses for task in existing):
        return ExecutionResult(acted=False, detail=CARTOGRAPHER_ACTIVE_REASON)
    config = _scheduled_cartographer_config()
    task_id = await store.create("cartographer", config, session_name=session_name)
    request = _ScheduledRequest(app)
    store.track(task_id, launch("cartographer", config, task_id, store, request))
    # The task id travels as its own field so a caller that must wait for the
    # run never has to parse ``detail``.
    return ExecutionResult(
        acted=True, detail=f"started cartographer task {task_id}", task_id=str(task_id)
    )


__all__ = [
    "ACTIVE_RUN_STATUSES",
    "ACTIVE_RUN_EXISTS_REASON",
    "BRAKED_REASON",
    "CARTOGRAPHER_ACTIVE_REASON",
    "NO_ACTIVE_RUN_REASON",
    "NO_TASK_STORE_REASON",
    "SCHEDULED_TRIGGER",
    "SCOPE_OFF_REASON",
    "TERMINAL_RUN_REASON",
    "enqueue_scheduled_turn",
    "kick_scheduled_run",
    "start_scheduled_cartographer",
]
