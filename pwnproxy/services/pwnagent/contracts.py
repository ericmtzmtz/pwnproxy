"""pwnagent contract: task/turn state machines and shared vocabularies.

Mirrors the pattern of :mod:`pwnproxy.services.hunt.contracts` (an explicit
legal-transition table plus a pure ``transition_*`` validator) for pwnagent's
own work-board task (D3). A hunt run keeps using the SAME ``HuntStatus``
machine (:mod:`pwnproxy.services.hunt.contracts`, untouched by this module);
pwnagent's tasks, turns, messages and participants are a separate, additive
layer over the same ``hunt_runs`` row (one engagement is still one run).

Turn state (D4) and message kind (D3/D9) are plain enums WITHOUT a generic
transition validator of their own: unlike a task, every turn transition is a
single, situation-specific write in
:class:`~pwnproxy.services.pwnagent.service.PwnAgentService` --
``enqueue_turn`` always inserts a ``queued`` row (or coalesces into an
existing one), ``claim_turn`` always moves the oldest ``queued`` turn
session-wide to ``running`` through one conditional ``UPDATE ... WHERE
state = 'queued'``, and ``finish_turn`` always moves a ``running`` turn to
``done`` or ``failed``. This is the same shape as hunt's own
``hunt_approvals.status``, which also has no ``transition_approval()`` --
only the richer, multi-path ``HuntStatus``/candidate-status machines earn a
table-driven validator.

Role mapping (D1): every pwnagent mutation that becomes a hunt client event
(through :meth:`pwnproxy.services.hunt.service.HuntService.add_client_event`)
must declare one of hunt's own, coarser ``CLIENT_ROLES`` -- not one of
pwnagent's native role-catalog keys (subagent names such as
``"pentest-discovery"``). :data:`ROLE_TO_HUNT_ROLE` is that mapping;
:func:`role_to_hunt_role` is the accessor the service actually calls -- see
its docstring for why the two deliberately behave differently on an unknown
key despite sharing the same table.
"""

from __future__ import annotations

import enum

# ── TaskStatus (D3) ──────────────────────────────────────────────────────────


class TaskStatus(str, enum.Enum):
    """Canonical states for one work-board task (D3).

    Terminal states (:data:`TERMINAL_TASK_STATES`) never leave once entered:
    any further write on a terminal task is a ``409``
    (:class:`InvalidTaskTransition`).
    """

    PROPOSED = "proposed"
    IN_PROGRESS = "in_progress"
    AWAITING_HUMAN = "awaiting_human"
    BLOCKED = "blocked"
    DONE = "done"
    DISCARDED = "discarded"


#: Legal transitions: current state -> set of allowed next states (D3 table).
_LEGAL_TASK_TRANSITIONS: dict[TaskStatus, set[TaskStatus]] = {
    TaskStatus.PROPOSED: {TaskStatus.IN_PROGRESS, TaskStatus.DISCARDED},
    TaskStatus.IN_PROGRESS: {
        TaskStatus.AWAITING_HUMAN,
        TaskStatus.BLOCKED,
        TaskStatus.DONE,
        TaskStatus.DISCARDED,
    },
    TaskStatus.AWAITING_HUMAN: {TaskStatus.IN_PROGRESS, TaskStatus.DISCARDED},
    TaskStatus.BLOCKED: {
        TaskStatus.PROPOSED,
        TaskStatus.IN_PROGRESS,
        TaskStatus.DISCARDED,
    },
    TaskStatus.DONE: set(),
    TaskStatus.DISCARDED: set(),
}

#: Terminal states: a task here never changes again (D3).
TERMINAL_TASK_STATES: frozenset[TaskStatus] = frozenset(
    {TaskStatus.DONE, TaskStatus.DISCARDED}
)


class InvalidTaskTransition(Exception):
    """Raised when a task status transition is not allowed (409 in the API)."""


def transition_task(current: TaskStatus, new_status: TaskStatus) -> TaskStatus:
    """Validate ``current -> new_status`` against the D3 table.

    Pure function: like :func:`pwnproxy.services.hunt.contracts.transition`,
    it does not mutate a model in place -- the service writes ``status`` (and
    ``closed_at``/``summary`` when the target is terminal) itself, in the
    same transaction as the rest of the change.

    Args:
        current: The task's persisted status.
        new_status: The status the caller wants to write.

    Returns:
        ``new_status``, unchanged, when the transition is legal.

    Raises:
        InvalidTaskTransition: ``current`` is terminal, or ``new_status`` is
            not one of its legal next states.
    """
    allowed = _LEGAL_TASK_TRANSITIONS.get(current, set())
    if new_status not in allowed:
        raise InvalidTaskTransition(
            f"Cannot transition task from {current.value!r} to {new_status.value!r}"
        )
    return new_status


# ── TurnState (D4) ───────────────────────────────────────────────────────────


class TurnState(str, enum.Enum):
    """One orchestrator turn's lifecycle (D4).

    No generic transition validator -- see the module docstring for why.
    Cancellation of a ``running`` turn is a flag
    (``hunt_turns.cancel_requested``, this change's own addition: D3's table
    spec does not list a column for it, see
    :mod:`pwnproxy.services.pwnagent.storage`), not a direct state write,
    since the orchestrator loop is still executing that row when the
    cancellation is requested.
    """

    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    CANCELLED = "cancelled"


#: Informational only (no ``transition_turn`` enforces this): a turn here
#: never changes again (D4).
TERMINAL_TURN_STATES: frozenset[TurnState] = frozenset(
    {TurnState.DONE, TurnState.FAILED, TurnState.CANCELLED}
)


class TriggerType(str, enum.Enum):
    """What caused an orchestrator turn to be enqueued (D3/D4)."""

    KICKOFF = "kickoff"
    HUMAN_MESSAGE = "human_message"
    APPROVAL_DECIDED = "approval_decided"
    TASK_RESULT = "task_result"
    MANUAL = "manual"
    #: A due schedule fired (D9, lot 6): an AUTOMATIC trigger -- it never
    #: resets the brake and never answers a question.
    SCHEDULED = "scheduled"
    #: A machine client posted through ``POST /pwnagent/external/messages``
    #: (D11, lot 6): AUTOMATIC too, and its message is untrusted data.
    EXTERNAL_MESSAGE = "external_message"
    #: The run supervisor woke the orchestrator: a turn ended without leaving
    #: work in the queue and the next check is due. AUTOMATIC: it is not a
    #: human signal.
    SUPERVISOR = "supervisor"


#: Triggers that count as AUTOMATIC for the brake (D9/D11): they are not a
#: human signal, so they never reset any brake measure and never answer a
#: question (the brake's own human-signal list is ``kickoff``/``manual`` plus
#: human messages). ``brake.py`` builds its "turns without a human" query
#: from this one list, so a new automatic trigger is added here and nowhere
#: else.
AUTOMATIC_TRIGGERS: frozenset[str] = frozenset(
    {
        TriggerType.TASK_RESULT.value,
        TriggerType.APPROVAL_DECIDED.value,
        TriggerType.SCHEDULED.value,
        TriggerType.EXTERNAL_MESSAGE.value,
        TriggerType.SUPERVISOR.value,
    }
)


# ── MessageKind (D3/D9) ──────────────────────────────────────────────────────


class MessageKind(str, enum.Enum):
    """``hunt_messages.kind`` (D3).

    ``payload``'s shape is validated per kind (D9); that validation is a
    later lot's concern (the REST content-validation layer, mirroring hunt's
    own division of labor) -- this module only names the vocabulary.
    """

    TEXT = "text"
    QUESTION = "question"
    CARD = "card"
    PROGRESS = "progress"
    SYSTEM = "system"


# ── Orchestrator action vocabulary (D5; names only, no parsing logic here) ──

#: The actions one orchestrator turn may emit (D5, plus ``suggest_stop`` from
#: D19 and ``relaunch_task``). Parsing an LLM's
#: tool call into one of these, and running its effects, belongs to the
#: orchestrator/turn-loop lot (``tasks.md`` sections 3-4) -- out of scope
#: here. Named individually (not only as a frozenset) so that later code can
#: reference ``ACTION_CREATE_TASK`` instead of retyping the literal string.
ACTION_CREATE_TASK = "create_task"
ACTION_DISPATCH_TASK = "dispatch_task"
ACTION_RELAUNCH_TASK = "relaunch_task"
ACTION_ASK_HUMAN = "ask_human"
ACTION_PRESENT = "present"
ACTION_UPDATE_CANDIDATE = "update_candidate"
ACTION_CLOSE_TASK = "close_task"
ACTION_NOTE = "note"
ACTION_REPLY = "reply"
ACTION_SUGGEST_STOP = "suggest_stop"
ACTION_FINISH_RUN = "finish_run"

#: Membership set for the names above (D5/D19, plus ``finish_run`` and
#: ``reply``, 1-ene-2027: the orchestrator answers the person waiting for it).
ACTION_NAMES: frozenset[str] = frozenset(
    {
        ACTION_CREATE_TASK,
        ACTION_DISPATCH_TASK,
        ACTION_RELAUNCH_TASK,
        ACTION_ASK_HUMAN,
        ACTION_PRESENT,
        ACTION_UPDATE_CANDIDATE,
        ACTION_CLOSE_TASK,
        ACTION_NOTE,
        ACTION_REPLY,
        ACTION_SUGGEST_STOP,
        ACTION_FINISH_RUN,
    }
)


# ── Hunt client-event vocabulary pwnagent may emit (D1) ─────────────────────

#: D1 (verbatim): "pwnagent escribe solo tipos del vocabulario cliente ya
#: definido (``started``, ``progress``, ``budget_spent``,
#: ``finding_candidate``, ``discarded``, ``error``) a través del servicio de
#: hunt." A proper SUBSET of hunt's own, wider
#: :data:`pwnproxy.services.hunt.contracts.CLIENT_EVENT_TYPES` (which also
#: has ``stopped_on_proof`` -- an outcome only hunt's own run-level status
#: machine produces, never a pwnagent mutation). This is the ceiling for
#: pwnagent AS A WHOLE across every lot; :class:`~pwnproxy.services.pwnagent.service.PwnAgentService`'s
#: own seven mutating methods (this lot) never produce ``started`` --  see
#: that module's docstring for exactly which method maps to which type.
PWNAGENT_EVENT_TYPES: frozenset[str] = frozenset(
    {"started", "progress", "budget_spent", "finding_candidate", "discarded", "error"}
)


# ── Role mapping: pwnagent role catalog -> hunt's CLIENT_ROLES (D1) ─────────

#: Native pwnagent role-catalog key (a subagent name) -> hunt's coarse
#: ``CLIENT_ROLES`` vocabulary (D1). Deliberately a PLAIN dict, not hidden
#: behind a ``.get``-wrapping function: indexing an unknown key with
#: ``ROLE_TO_HUNT_ROLE[key]`` raises ``KeyError`` on purpose, so a test (or
#: any other introspection) can assert the table's exact membership.
#: ``pwnproxy-scope`` (the scope-checker subagent) is intentionally absent --
#: it never emits a hunt client event.
#:
#: This is NOT the path :class:`~pwnproxy.services.pwnagent.service.PwnAgentService`
#: uses to map a live role at write time -- see :func:`role_to_hunt_role` for
#: that, and why the two deliberately behave differently on an unknown key
#: despite sharing this same table.
ROLE_TO_HUNT_ROLE: dict[str, str] = {
    "orchestrator": "orchestrator",
    "pwnproxy": "discovery",
    "pentest-discovery": "discovery",
    "api-audit": "checker",
    "web-vulns": "checker",
    "chain-builder": "chain_builder",
    "exploit-validator": "impact",
    "triage-finder": "scorer",
    "pentest-report": "reporter",
    "taxonomy-planner": "scorer",
    "surface-cleaner": "discovery",
}


def role_to_hunt_role(key: str) -> str:
    """Map a pwnagent role-catalog key to hunt's coarse client role (D1).

    This is the accessor the service actually calls before writing a
    ``hunt_events`` row through
    :meth:`pwnproxy.services.hunt.service.HuntService.add_client_event` --
    never direct indexing of :data:`ROLE_TO_HUNT_ROLE`.

    Resolves a wording tension between this change's two source documents,
    in favor of the fuller, more deliberately-reasoned one:

    - ``design.md`` D1: "Una clave de rol que no esté en la tabla ... se
      escribe con ``orchestrator`` como rol funcional; ``payload.agent_role``
      sigue llevando la clave real" -- i.e. an unknown key NEVER rejects, it
      falls back.
    - ``tasks.md`` task 2.3, a terser bullet describing the same mapping:
      "...y el rechazo de una clave desconocida" -- read in isolation this
      suggests an unknown key should raise.

    Both texts are honored, on two different access paths:
    :data:`ROLE_TO_HUNT_ROLE` stays a strict plain dict (raises ``KeyError``
    on direct indexing, exercised by this module's own tests), while THIS
    function -- the one actually used when a mutation is about to become a
    hunt client event -- never rejects. "Rechazo de una clave desconocida" is
    read as describing catalog validation against the real ``agents.db``
    role catalog (a different, not-yet-built check -- the orchestrator's own
    action-validation task, ``tasks.md`` 3.2), not as a requirement on this
    mapping table.

    Args:
        key: The role-catalog key pwnagent's own caller declared (for
            example a task's ``role`` column, or a turn's acting
            participant).

    Returns:
        The matching :data:`~pwnproxy.services.hunt.contracts.CLIENT_ROLES`
        member, or ``"orchestrator"`` when *key* has no entry in
        :data:`ROLE_TO_HUNT_ROLE`.
    """
    return ROLE_TO_HUNT_ROLE.get(key, "orchestrator")
