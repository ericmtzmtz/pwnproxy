"""REST surface of pwnagent (D13): kick, state, chat, board, turns.

Routes under ``/api/v1/pwnagent`` over the active session's ``hunt.db`` --
the SAME engine hunt itself uses, so
:class:`~pwnproxy.services.pwnagent.service.PwnAgentService` and
:class:`~pwnproxy.services.hunt.service.HuntService` are built over one
engine per request (:func:`_resolve_pwnagent_context`, mirroring
``hunt.py``'s ``_HuntContext``). This module never touches the database
directly; the two services are the single mutation points.

Error order mirrors the sibling hunt routes (``hunt.py``): body ``422``
-> session/engine ``409``/``503`` -> scope ``403`` -> not-found ``404``
-> conflict ``409``. Reads accept any token; every write needs the
``full`` token (``Depends(require_scope("full"))``), gated after the
body-shape dependency so a malformed body still answers ``422`` first.

Participant header (D10): ``X-PwnAgent-Participant: <id>`` is OPTIONAL
cooperative attribution. When present it must name an existing
participant (else ``422``) and an ``auditor`` participant is refused on
writes (``403``); when absent the write proceeds and the author is the
fixed ``"human"`` -- omitting the header skips the capability signal,
never the token gate (D10 is explicit about this being v1 honesty, not
cryptography).

Publishing (D14): pwnagent has two live channels per committed change
and both go out only after the service committed (persist first,
publish after):

1. the hunt mirror -- every ``hunt_events`` row in ``change.events``,
   on the existing ``hunt.event`` topic (:func:`_publish_hunt_events`,
   copied from ``hunt.py``);
2. pwnagent's own topic (``pwnagent.message`` / ``.board`` / ``.turn`` /
   ``.presence``) with the full ``item`` plus ``session_id`` -- wired as
   the ``on_change`` listener the service is constructed with
   (:func:`make_pwnagent_on_change`), the same builder the worker
   wiring in ``apps/api/server.py`` uses, so REST and worker writes
   publish identically. A participant join/leave has no topic of its
   own in D14's four; it publishes on ``pwnagent.presence``
   (best-effort presence telemetry), never on the chat topic.

Kick's ``goal``/``title`` have no column of their own on ``hunt_runs``:
when either is present it is posted as the run's first human chat
message and the kickoff turn's ``trigger_ref`` points at it, so the
orchestrator's digest reads the engagement goal from the chat itself.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from email.message import Message
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from pwnproxy.services.hunt.contracts import HuntRunOrigin
from pwnproxy.services.hunt.sanitize import FieldTooLarge
from pwnproxy.services.hunt.service import HuntActiveRunConflict, HuntRunNotFound, HuntService
from pwnproxy.services.pwnagent import lifecycle
from pwnproxy.services.pwnagent.api_client import ApiReply
from pwnproxy.services.pwnagent.brake import brake_status
from pwnproxy.services.pwnagent.checkers import (
    FlowIdChecker,
    FlowsSinceReader,
    RoleChecker,
    build_flow_id_checker,
    build_flows_since_reader,
    build_role_checker,
)
from pwnproxy.services.pwnagent.config import load_pwnagent_config
from pwnproxy.services.pwnagent.contracts import InvalidTaskTransition
from pwnproxy.services.pwnagent.coverage import collect_coverage
from pwnproxy.services.pwnagent.events_bus import publish_hunt_events
from pwnproxy.services.pwnagent.metrics import collect_role_metrics
from pwnproxy.services.pwnagent.proposals import ProposalRefused
from pwnproxy.services.pwnagent.service import (
    RUN_TERMINAL_DETAIL,
    ChangeKind,
    ChangeListener,
    PwnAgentChange,
    PwnAgentMessageNotFound,
    PwnAgentParticipantConflict,
    PwnAgentRunTerminal,
    PwnAgentService,
    PwnAgentTaskNotFound,
)
from pwnproxy.services.pwnagent.task_steps import list_task_steps
from pwnproxy.services.pwnagent.tool_catalog import build_tool_catalog
from pwnproxy.services.pwnagent.tools import build_tool_registry
from pwnproxy.services.pwnagent.verification import (
    AcceptanceError,
    normalize_acceptance_texts,
)
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.target_policy import (
    TARGET_SCOPE_OFF,
    build_target_blocked_message,
)
from pwnproxy.shared.bus.topics import (
    PWN_AGENT_BOARD,
    PWN_AGENT_MESSAGE,
    PWN_AGENT_PRESENCE,
    PWN_AGENT_TURN,
)
from pwnproxy.transport.rest.auth import require_scope
from pwnproxy.transport.rest.cartographer import (
    _resolve_cartographer_storage,
    _resolve_session,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/pwnagent", tags=["pwnagent"])

_NO_ENGINE_DETAIL = "Pwnagent storage engine not available"
_NO_ACTIVE_RUN_DETAIL = "No active pwnagent run — kick one first"
_ACTIVE_RUN_EXISTS_DETAIL = "A pwnagent run is already active"
_BRAKED_DETAIL = "Run is braked; answer the brake question in chat first"
_UNKNOWN_PARTICIPANT_DETAIL = "Unknown X-PwnAgent-Participant"
_AUDITOR_FORBIDDEN_DETAIL = "Participant capability does not allow writes"

#: Cooperative attribution header (D10). Optional on every write.
PARTICIPANT_HEADER = "X-PwnAgent-Participant"

#: Fixed author when the participant header is absent (D10: skip the
#: capability signal, keep the attribution honest about being unattributed).
DEFAULT_AUTHOR = "human"

#: Run statuses that count as "the active run" (D8/D13).
_ACTIVE_STATUSES = ("running", "awaiting_approval")

#: Every task status, for the state counts (D3 vocabulary, contracts.py).
_TASK_STATUSES = ("proposed", "in_progress", "awaiting_human", "blocked", "done", "discarded")

#: Query values of ``GET /board?summary=`` (contract v1, task 2c.1). Only
#: ``preview`` is a light mode today; anything else is a ``422``.
_BOARD_SUMMARY_MODES = ("preview",)

#: Characters a task summary keeps in ``preview`` mode (characters, not UTF-8
#: bytes: the cut never splits a multi-byte character).
_BOARD_SUMMARY_PREVIEW_CHARS = 300


# ── Request bodies (D13) ─────────────────────────────────────────────────────


class KickRequest(BaseModel):
    """Body of ``POST /kick`` (D13). ``goal``/``title`` optional; either becomes
    the run's first human message (see the module docstring).

    ``mode`` and ``limits`` are the run's own copy for this run only: omitted
    takes the saved default (or the factory one), a value here overrides it
    for this run. Validated in the handler against
    :mod:`pwnproxy.services.pwnagent.run_limits`; an explicit ``null``, an
    unknown mode/key or an out-of-range number answers ``422`` with
    ``{"field", "message"}`` (same shape as ``PUT /limits``) and creates no
    run.

    ``same_app`` and ``ignore_history`` are the run's own session-history
    settings (``pwnproxy.services.pwnagent.session_history``), stored on the
    run and published back on it: ``same_app`` reads earlier runs of the
    session matching every host of the same app (``host_shape``), and
    ``ignore_history`` reads no earlier run at all. Both are strict booleans
    (a non-boolean such as ``"yes"`` answers ``422``) and default to
    ``false``.
    """

    model_config = ConfigDict(extra="forbid")

    goal: str | None = Field(default=None, max_length=8192)
    title: str | None = Field(default=None, max_length=8192)
    mode: Any = None
    limits: Any = None
    same_app: bool = Field(default=False, strict=True)
    ignore_history: bool = Field(default=False, strict=True)


class ChatCreateRequest(BaseModel):
    """Body of ``POST /chat`` (D8/D13): ``text`` 1..8 KB. ``run_id`` is an
    optional explicit target; omitted means the active run."""

    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=8192)
    in_reply_to: int | None = Field(default=None, ge=1)
    run_id: str | None = Field(default=None, min_length=1)


class BoardCreateRequest(BaseModel):
    """Body of ``POST /board`` (D13, board contract section 3).

    ``run_id`` omitted means the active run. ``acceptance`` (optional here:
    it is required only on the orchestrator's own ``create_task``) is up to
    6 bare texts of at most 300 chars; the server assigns the ids ``c1..cN``.
    ``review`` (default ``false``) asks for an independent review even when
    the task closes ``clean``.
    """

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=300)
    role: str = Field(min_length=1)
    run_id: str | None = Field(default=None, min_length=1)
    host: str | None = Field(default=None, max_length=1024)
    question: str | None = Field(default=None, max_length=2048)
    budget: int | None = Field(default=None, ge=0, le=1_000_000_000)
    priority: int = Field(default=50, ge=0)
    acceptance: list[str] | None = Field(default=None, max_length=6)
    review: bool = False


class BoardPatchRequest(BaseModel):
    """Body of ``PATCH /board/{task_id}`` (D13, board contract section 3).

    Vocabulary membership is checked here (``422``); whether the
    transition is legal for the task's current status is the service's
    job (``InvalidTaskTransition``, ``409``) -- the same division of
    labor as hunt's candidates. ``reason`` (1..500 chars) only travels
    with ``status: "discarded"``; optional for a person (contract section 3).
    """

    model_config = ConfigDict(extra="forbid")

    status: Literal["proposed", "in_progress", "awaiting_human", "blocked", "done", "discarded"] | None = None
    priority: int | None = Field(default=None, ge=0)
    reason: str | None = Field(default=None, min_length=1, max_length=500)

    @model_validator(mode="after")
    def _check_something_to_patch(self) -> BoardPatchRequest:
        """An empty patch is a body error (``422``), not a no-op ``200``."""
        if self.status is None and self.priority is None:
            raise ValueError("at least one of status/priority is required")
        if self.reason is not None and self.status != "discarded":
            raise ValueError('reason is only accepted with status "discarded"')
        return self


class ProposalCreateRequest(BaseModel):
    """Body of ``POST /board/proposals`` (Lot 2b, task 2b.1).

    A specialist leaves a lead for another role. The origin task, run and
    depth are NOT in the body: the server takes the origin from ``origin_task``
    (the loop's own task id) and its run, and derives depth from the origin
    row -- a model can never claim a different origin. ``evidence_flow_ids``
    are verified against the active session's captured flows; a missing id
    refuses the whole proposal.
    """

    model_config = ConfigDict(extra="forbid")

    origin_task_id: str = Field(min_length=1, max_length=128)
    suggested_role: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=300)
    reason: str = Field(min_length=1, max_length=500)
    question: str | None = Field(default=None, max_length=2048)
    evidence_flow_ids: list[int] = Field(default_factory=list, max_length=20)
    host: str | None = Field(default=None, max_length=1024)


class TurnCreateRequest(BaseModel):
    """Body of ``POST /turns`` (D13): manual trigger, idempotent."""

    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(min_length=1)
    reason: str | None = Field(default=None, max_length=2048)


class ParticipantCreateRequest(BaseModel):
    """Body of ``POST /participants`` (D10/D13)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)


class RunLimitsChangeRequest(BaseModel):
    """Body of ``PATCH /pwnagent/runs/{run_id}/limits`` (autonomy contract section 5).

    ``limits`` is the sent subset of the five limits (validated in the handler
    against :mod:`pwnproxy.services.pwnagent.run_limits`; a bad key or value
    answers ``422`` with ``{"field", "message"}``, the same shape as
    ``PUT /limits``). ``resume`` is a strict boolean: ``true`` changes the
    limits and resumes the run as one operation. Unknown top-level keys (for
    example ``mode``: the mode of an existing run is never changed) answer
    ``422``.
    """

    model_config = ConfigDict(extra="forbid")

    limits: Any
    resume: bool = Field(default=False, strict=True)


# ── Publishing (D14): one builder, used by REST and by the worker wiring ────

_TOPIC_BY_KIND: dict[ChangeKind, str] = {
    "message": PWN_AGENT_MESSAGE,
    "task": PWN_AGENT_BOARD,
    "turn": PWN_AGENT_TURN,
    # No participant topic in D14's four: presence is the honest home for
    # a join (best-effort telemetry, never the never-drop chat channel).
    "participant": PWN_AGENT_PRESENCE,
}


def make_pwnagent_on_change(
    hook_bus: Any, session_name: str
) -> Callable[[ChangeKind, PwnAgentChange], Awaitable[None]]:
    """Build the ``on_change`` listener publishing pwnagent's own topics.

    Shared by this module's per-request services and by the worker
    wiring (``apps/api/server.py``): one mapping, one payload shape
    (``{**change.item, "session_id": session_name}`` -- the session tag
    is what ``RoomDispatcher._room_for`` keys the ``hunt:<session>``
    room on). Delivery is best effort: the service already swallows a
    listener failure, and this wrapper logs and swallows too, so a bus
    outage can never fail a committed write.
    """

    async def _listener(kind: ChangeKind, change: PwnAgentChange) -> None:
        if hook_bus is None:
            return
        try:
            hook_bus.publish(_TOPIC_BY_KIND[kind], {**change.item, "session_id": session_name})
        except Exception:
            logger.warning("pwnagent %s change could not be published", kind, exc_info=True)

    return _listener


def _publish_hunt_events(
    request: Request, *, session_id: str, events: tuple[dict[str, Any], ...]
) -> None:
    """Publish every mirrored ``hunt_events`` row on ``hunt.event`` (D5/D14).

    Delegates to
    :func:`~pwnproxy.services.pwnagent.events_bus.publish_hunt_events` (the
    one services-side publisher the worker's turn also uses, so the payload
    shape and the best-effort contract are defined once).
    """
    bus = getattr(request.app.state, "hook_bus", None)
    if bus is None:
        return
    publish_hunt_events(bus, session_id=session_id, events=events)


# ── Shared dependencies (mirrors hunt.py) ────────────────────────────────────


@dataclass(frozen=True)
class _PwnAgentContext:
    """Resolved services of one pwnagent request (session/engine passed)."""

    service: PwnAgentService
    hunt: HuntService
    session_name: str
    engine: Any
    manager: Any


def _resolve_pwnagent_context(request: Request) -> _PwnAgentContext:
    """Dependency/gate: active session + engine (``409``/``503``) and services.

    Mirrors :func:`pwnproxy.transport.rest.hunt._resolve_hunt_context`:
    the session's ``hunt.db`` engine first (pwnagent lives in the SAME
    database/engine as hunt's own tables, D1), ``app.state.hunt_engine``
    as the no-manager fallback for route-level tests. The pwnagent
    service carries the D14 ``on_change`` listener so every committed
    REST mutation also publishes its pwnagent topic, exactly like a
    worker-driven one.

    Raises:
        HTTPException: ``409`` with no active session; ``503`` when the
            hunt engine is missing.
    """
    mgr, session_name = _resolve_session(request)
    get_engine = getattr(mgr, "get_hunt_engine", None) if mgr is not None else None
    engine: Any = (
        get_engine()
        if callable(get_engine)
        else getattr(request.app.state, "hunt_engine", None)
    )
    if engine is None:
        raise HTTPException(status_code=503, detail=_NO_ENGINE_DETAIL)
    bus = getattr(request.app.state, "hook_bus", None)
    on_change: ChangeListener | None = (
        make_pwnagent_on_change(bus, session_name) if bus is not None else None
    )
    return _PwnAgentContext(
        service=PwnAgentService(
            engine,
            on_change=on_change,
            flow_id_checker=_flow_id_checker_for(mgr),
            flows_since_reader=_flows_since_reader_for(mgr),
            role_checker=_role_checker_for(request),
        ),
        hunt=HuntService(engine),
        session_name=session_name,
        engine=engine,
        manager=mgr,
    )


def _flow_id_checker_for(mgr: Any) -> FlowIdChecker | None:
    """Evidence ids for a proposal (2b.1/2b.4): this session's captured flows.

    Thin delegate to :func:`pwnproxy.services.pwnagent.checkers.build_flow_id_checker`,
    shared with the worker wiring in ``apps/api/server.py`` so the REST and
    the worker read the same traffic database the same way. ``None`` when the
    session manager exposes no real traffic engine (route-level tests with a
    stub manager): the service's own fallback applies.
    """
    return build_flow_id_checker(mgr)


def _flows_since_reader_for(mgr: Any) -> FlowsSinceReader | None:
    """Flows captured after a line was exhausted: this session's traffic.db.

    Thin delegate to :func:`pwnproxy.services.pwnagent.checkers
    .build_flows_since_reader`, shared with the worker wiring in
    ``apps/api/server.py``. ``None`` when the session manager exposes no real
    traffic engine (route-level tests with a stub manager): the service falls
    back to its own engine.
    """
    return build_flows_since_reader(mgr)


def _role_checker_for(request: Request) -> RoleChecker:
    """Whether a suggested role exists and is enabled (task 2b.1).

    Reads ``app.state.agents_storage`` (the wiring sets it), falling back to
    the default agents database when the wiring has not run (route-level
    tests). A read failure confirms nothing: the check fails closed.
    """
    storage = getattr(request.app.state, "agents_storage", None)
    if storage is None:
        from pwnproxy.services.agents.storage import AgentsStorage, default_agents_engine

        storage = AgentsStorage(default_agents_engine())
    return build_role_checker(storage)


async def _participant_for_write(
    request: Request,
    context: _PwnAgentContext = Depends(_resolve_pwnagent_context),
) -> dict[str, Any] | None:
    """Optional participant attribution gate for writes (D10).

    Absent/blank header: ``None`` (the write proceeds as ``"human"``).
    Present but unknown: ``422``. Known ``auditor``: ``403``. Runs after
    the session/engine gate (it needs the context to look the
    participant up) and before the token-scope dependency, so the
    capability signal never masks the ``409``/``503`` tier.
    """
    header = request.headers.get(PARTICIPANT_HEADER)
    if header is None or not header.strip():
        return None
    participants = (await context.service.list_participants()).item["participants"]
    match = next((p for p in participants if p["id"] == header.strip()), None)
    if match is None:
        raise HTTPException(status_code=422, detail=_UNKNOWN_PARTICIPANT_DETAIL)
    if match["cap"] == "auditor":
        raise HTTPException(status_code=403, detail=_AUDITOR_FORBIDDEN_DETAIL)
    await _mark_participant_present(request, context, match["id"])
    return match


async def _mark_participant_present(
    request: Request, context: _PwnAgentContext, participant_id: str
) -> None:
    """Refresh D16 presence for the participant a write is attributed to.

    Only the participant named by the header -- presence means "this person
    did something a moment ago", never a blanket sweep of the catalog. The
    roster lives on ``app.state.pwnagent_presence`` when the worker wiring
    installed it; without it (route-level tests, no wiring) there is simply
    nothing to mark. Best effort: a missing, broken or raising roster must
    never change the response.
    """
    presence = getattr(request.app.state, "pwnagent_presence", None)
    if presence is None:
        return
    try:
        await presence.mark_present(
            _presence_session_key(context), str(participant_id)
        )
    except Exception:
        logger.warning("pwnagent presence mark failed for participant %r", participant_id, exc_info=True)


def _presence_session_key(context: _PwnAgentContext) -> str:
    """The presence key of the request's session, qualified by its ``hunt.db``."""
    from pwnproxy.services.pwnagent.presence import session_key

    database = getattr(getattr(context.engine, "url", None), "database", None)
    return session_key(context.session_name, str(database) if database else None)


def _author_of(participant: dict[str, Any] | None) -> str:
    """The author string a write is attributed to (D10)."""
    return str(participant["id"]) if participant is not None else DEFAULT_AUTHOR


def _invalid_body_error(payload: Any) -> dict[str, Any]:
    """FastAPI's ``model_attributes_type`` error for a non-object body."""
    return {
        "type": "model_attributes_type",
        "loc": ("body",),
        "msg": "Input should be a valid dictionary or object to extract fields from",
        "input": payload,
    }


def _is_json_content_type(content_type: str | None) -> bool:
    """Whether FastAPI would parse this body as JSON (same test it uses)."""
    if not content_type:
        return True
    message = Message()
    message["content-type"] = content_type
    if message.get_content_maintype() != "application":
        return False
    subtype = message.get_content_subtype()
    return subtype == "json" or subtype.endswith("+json")


def _validate_model(data: Any, model: type[BaseModel]) -> None:
    """Raise ``RequestValidationError`` unless *data* validates as *model*."""
    if not isinstance(data, dict):
        raise RequestValidationError([_invalid_body_error(data)])
    try:
        model.model_validate(data)
    except ValidationError as exc:
        raise RequestValidationError(
            [
                {**error, "loc": ("body", *error["loc"])}
                for error in exc.errors(include_url=False)
            ]
        ) from None


def _prevalidated_body(model: type[BaseModel]):
    """Dependency: FastAPI's body ``422`` BEFORE the other dependencies run.

    Mirrors ``hunt.py``'s helper of the same name: without this, a
    ``Depends(require_scope("full"))`` would answer ``403`` for an agent
    token before a malformed body's ``422``.
    """

    async def dependency(request: Request) -> None:
        raw = await request.body()
        if not raw:
            raise RequestValidationError(
                [
                    {
                        "type": "missing",
                        "loc": ("body",),
                        "msg": "Field required",
                        "input": None,
                    }
                ]
            )
        if not _is_json_content_type(request.headers.get("content-type")):
            raise RequestValidationError([_invalid_body_error(raw)])
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return  # FastAPI already answered 422 (json_invalid)
        _validate_model(data, model)

    return dependency


def _prevalidated_optional_body(model: type[BaseModel]):
    """Like :func:`_prevalidated_body`, but an absent body is fine (kick)."""

    async def dependency(request: Request) -> None:
        raw = await request.body()
        if not raw:
            return
        if not _is_json_content_type(request.headers.get("content-type")):
            return  # FastAPI answers 422 for the optional body itself
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return
        _validate_model(data, model)

    return dependency


def _kick_storage(request: Request):
    """The global role catalog storage (same resolution as ``/api/v1/agents``)."""
    from pwnproxy.services.agents.storage import AgentsStorage, default_agents_engine

    storage = getattr(request.app.state, "agents_storage", None)
    if storage is None:
        storage = AgentsStorage(default_agents_engine())
        request.app.state.agents_storage = storage
    return storage


async def _build_model_policy(request: Request) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """``model_policy`` for a new run (task 1.7) and the unusable roles.

    Records the resolved provider/model/effort/thinking of every enabled role
    (the same resolution the loop and the published ``model_route`` use) plus
    the PwnAgent agent defaults in force at kick time. A role whose route is
    not usable is returned in the second element: the caller warns in chat
    but does not block the start. Offline: reads ``agents.db`` and the catalog
    cache only.
    """
    from pwnproxy.ai.llm.config import load_llm_config
    from pwnproxy.ai.llm.model_catalog import ModelCatalog, default_catalog
    from pwnproxy.services.agents.model_routing import build_model_route, normalize_llm

    storage = _kick_storage(request)
    settings = load_llm_config()
    override = getattr(request.app.state, "model_catalog", None)
    catalog = override if isinstance(override, ModelCatalog) else default_catalog()
    defaults_llm = await storage.get_agent_llm_defaults()
    defaults = normalize_llm(defaults_llm)
    roles: dict[str, dict[str, Any]] = {}
    unusable: list[dict[str, str]] = []
    for record in await storage.list_agents(enabled_only=True):
        role_llm = normalize_llm(record.llm)
        # Same precedence as ``_model_route_for`` in ``agents.py``: a role with
        # an explicit llm provider/model pin ignores the legacy text; a role
        # with neither falls back to translating the legacy ``model`` pin.
        has_llm_model = bool(role_llm.provider or role_llm.model)
        route = build_model_route(
            llm=role_llm,
            legacy_pin=record.model if record.model and not has_llm_model else None,
            defaults=defaults,
            settings=settings,
            catalog=catalog,
        )
        roles[record.key] = {
            "provider": route.provider,
            "model": route.model,
            "effort": route.effort,
            "thinking": route.thinking,
            "usable": route.usable,
            "reason": route.reason,
        }
        if not route.usable and (route.provider or route.model):
            unusable.append(
                {
                    "role": record.key,
                    "reason": route.reason or "Model not usable",
                }
            )
    policy: dict[str, Any] = {
        "roles": roles,
        "agent_defaults": normalize_llm(defaults_llm).as_dict(),
    }
    return policy, unusable


def _unusable_models_notice(unusable: list[dict[str, str]]) -> str:
    """The ``system`` chat message naming each unusable role and its reason."""
    lines = ["Some roles cannot use their configured model and will block when dispatched:"]
    for entry in unusable[:20]:
        lines.append(f"- {entry['role']}: {entry['reason']}")
    return "\n".join(lines)


def _scope_gate_refusal(context: _PwnAgentContext, *, job: str | None) -> str | None:
    """The scope-gate sentence, or ``None`` when the scope allows work (D15).

    The target policy's own verdict (scope on with at least one include rule),
    reworded by :func:`build_target_blocked_message`. A missing or
    non-``ScopeConfig`` scope fails closed (off). Shared by ``kick`` (``job``
    names it: "Pwnagent not started: ...") and by ``resume`` (``job=None``:
    the run had already started, so the generic server-state sentence).
    """
    scope = getattr(context.manager, "scope", None) if context.manager is not None else None
    gate = scope.target_gate_code() if isinstance(scope, ScopeConfig) else TARGET_SCOPE_OFF
    if gate is None:
        return None
    return build_target_blocked_message(gate, job=job)


def _kick_scope_gate(
    context: _PwnAgentContext = Depends(_resolve_pwnagent_context),
) -> None:
    """Kick-only global scope gate (D15): ``409`` unless the scope is on
    with at least one include rule."""
    refusal = _scope_gate_refusal(context, job="Pwnagent")
    if refusal is not None:
        raise HTTPException(status_code=409, detail=refusal)


async def _resolve_run(
    context: _PwnAgentContext, run_id: str | None
) -> tuple[str, tuple[dict[str, Any], ...]]:
    """The run a run-scoped request acts on, plus any sweep events it raised.

    An explicit *run_id* must exist in the active session
    (:class:`HuntRunNotFound`, called out as ``404`` by the caller);
    omitted means the newest active (``running``/``awaiting_approval``)
    run, else ``409`` -- D8's "sin corrida activa" for chat and state.
    """
    if run_id is not None:
        change = await context.hunt.get_run(run_id)
        return run_id, change.events
    listing = await context.hunt.list_runs(limit=100)
    for run in listing.item["runs"]:
        if run["status"] in _ACTIVE_STATUSES:
            return str(run["id"]), listing.events
    raise HTTPException(status_code=409, detail=_NO_ACTIVE_RUN_DETAIL)


# ── Tool catalog ─────────────────────────────────────────────────────────────


@router.get("/tools")
async def catalog_tools():
    """The published tool catalog (contract ``contracts/tools-catalog-api.md``).

    Any token may read it; there is no session gate and it needs no active
    session. The tools are the ones of the real registry, with the human texts
    the Web UI shows instead of copying names and prose into the browser.
    """
    registry = build_tool_registry(_CatalogNamesOnlyApi())
    return build_tool_catalog(registry).as_dict()


@router.get("/readiness")
async def readiness(request: Request):
    """Whether the ``orchestrator`` and ``reviewer`` roles are in place.

    Any valid token may read it; there is no session gate and it needs no
    active session (the role catalog is global, ``agents.db``). It only
    informs: nothing is changed or blocked. The consequence sentences and
    the status of each role are :mod:`pwnproxy.services.pwnagent.readiness`.
    """
    from pwnproxy.services.pwnagent.readiness import ROLES, readiness_report

    storage = getattr(request.app.state, "agents_storage", None)
    if storage is None:
        from pwnproxy.services.agents.storage import AgentsStorage, default_agents_engine

        storage = AgentsStorage(default_agents_engine())
    records: list[Any] = [await storage.get_agent(role) for role in ROLES]
    return {"roles": readiness_report(records)}


class _CatalogNamesOnlyApi:
    """``AgentApi`` double that only exists so the registry can be built for
    its tool NAMES and classes (the tool catalog); no handler is invoked."""

    async def call(
        self,
        method: str,
        path: str,
        *,
        params: Any = None,
        json: Any = None,
    ) -> ApiReply:
        raise AssertionError("tool registry built for names only")


# ── Kick / state ─────────────────────────────────────────────────────────────


@router.post("/kick", status_code=201)
async def kick(
    request: Request,
    body: KickRequest | None = None,
    _shape: None = Depends(_prevalidated_optional_body(KickRequest)),
    _participant: dict[str, Any] | None = Depends(_participant_for_write),
    _gate: None = Depends(_kick_scope_gate),
    _full: None = Depends(require_scope("full")),
):
    """Open a run through hunt's service and enqueue its kickoff turn (D13).

    ``409`` when the scope gate is closed or a run is already active
    (``running``/``awaiting_approval``). ``goal``/``title``, when given,
    land as the first human chat message (see the module docstring).

    Task 1.7: ``model_policy`` records the resolved provider/model/effort/
    thinking of every enabled role at kick time. A role whose model is not
    usable does not block the start; a ``system`` message names the role and
    the reason (spec: "model_policy y aviso de modelos al arrancar").
    """
    context = _resolve_pwnagent_context(request)
    # Resolve the run's own copy of mode/limits BEFORE any write: an invalid
    # value answers 422 and creates no run. Only what the body sent is
    # explicit; everything else follows the saved defaults, then the factory.
    from pwnproxy.services.pwnagent.run_limits import LimitViolation
    from pwnproxy.services.pwnagent.run_settings import UNSET, resolve_run_settings

    fields_set = body.model_fields_set if body is not None else set()
    explicit_mode = body.mode if body is not None and "mode" in fields_set else UNSET
    explicit_limits = body.limits if body is not None and "limits" in fields_set else UNSET
    try:
        run_mode, run_limits = await resolve_run_settings(
            _kick_storage(request), mode=explicit_mode, limits=explicit_limits
        )
    except LimitViolation as exc:
        raise HTTPException(
            status_code=422, detail={"field": exc.field, "message": exc.message}
        ) from None
    listing = await context.hunt.list_runs(limit=100)
    if any(run["status"] in _ACTIVE_STATUSES for run in listing.item["runs"]):
        raise HTTPException(status_code=409, detail=_ACTIVE_RUN_EXISTS_DETAIL)
    policy, unusable = await _build_model_policy(request)
    same_app = bool(body.same_app) if body is not None else False
    ignore_history = bool(body.ignore_history) if body is not None else False
    try:
        run_change = await context.hunt.create_run(
            origin=HuntRunOrigin.PWNAGENT,
            model_policy=policy,
            run_mode=run_mode,
            run_limits=run_limits,
            same_app=same_app,
            ignore_history=ignore_history,
        )
    except HuntActiveRunConflict:
        # A concurrent kick won the race between the listing and the insert
        # (pwnagent-autonomy D1: the single-active-run check is in the same
        # transaction). Same 409 string the pre-check answers.
        raise HTTPException(status_code=409, detail=_ACTIVE_RUN_EXISTS_DETAIL) from None
    run_id = str(run_change.item["id"])
    events: tuple[dict[str, Any], ...] = listing.events
    # DESIGN D8: ``run_started`` fires ONCE per pwnagent-origin run, right
    # after the commit that creates it here (not on every claimed turn: a
    # 20-turn run "starts" once).
    await lifecycle.emit(
        lifecycle.RUN_STARTED,
        {"run_id": run_id, "origin": run_change.item.get("origin"), "trigger": "kick"},
    )

    if unusable:
        try:
            notice = await context.service.post_message(
                run_id,
                author_kind="system",
                author="system",
                kind="text",
                body=_unusable_models_notice(unusable),
            )
        except FieldTooLarge:
            notice = None
        if notice is not None:
            events = (*events, *notice.events)

    trigger_ref: str | None = None
    goal_text = "\n\n".join(part for part in (body.title if body else None, body.goal if body else None) if part)
    if goal_text:
        try:
            message_change = await context.service.post_message(
                run_id,
                author_kind="human",
                author=_author_of(_participant),
                kind="text",
                body=goal_text,
            )
        except FieldTooLarge as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        trigger_ref = str(message_change.item["id"])
        events = (*events, *message_change.events)

    turn_change = await context.service.enqueue_turn(
        run_id, trigger="kickoff", trigger_ref=trigger_ref
    )
    _publish_hunt_events(
        request, session_id=context.session_name, events=(*events, *turn_change.events)
    )
    return {"run": run_change.item, "turn": turn_change.item}


@router.get("/state")
async def state(request: Request, run_id: str | None = Query(default=None)):
    """One run's snapshot for the Web tab (D13): run, task counts by
    status, pending approvals, last message id and participants.
    ``run_id`` omitted means the active run."""
    context = _resolve_pwnagent_context(request)
    try:
        resolved_id, events = await _resolve_run(context, run_id)
        approvals_change = await context.hunt.list_approvals(resolved_id)
        # get_run's item is re-read through the same call _resolve_run made
        # only when explicit; for state we need the item either way.
        run_change = await context.hunt.get_run(resolved_id)
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    tasks = (await context.service.list_tasks(resolved_id)).item["tasks"]
    counts = {status: 0 for status in _TASK_STATUSES}
    for task in tasks:
        if task["status"] in counts:
            counts[task["status"]] += 1
    recent = (await context.service.list_recent_messages(resolved_id, limit=1)).item["messages"]
    participants = (await context.service.list_participants()).item["participants"]
    from pwnproxy.services.pwnagent.autonomy import active_pwnagent_run_id, autonomy_for_run

    other_active = await active_pwnagent_run_id(context.engine, exclude=resolved_id)
    autonomy = await autonomy_for_run(
        context.engine, run_change.item, active_other_run=other_active
    )
    _publish_hunt_events(
        request,
        session_id=context.session_name,
        events=(*events, *approvals_change.events, *run_change.events),
    )
    return {
        "run": {**run_change.item, "autonomy": autonomy},
        "counts": counts,
        "pending_approvals": [
            row for row in approvals_change.item["approvals"] if row["status"] == "pending"
        ],
        "last_message_id": recent[-1]["id"] if recent else None,
        "participants": participants,
    }


# ── Chat (D8) ────────────────────────────────────────────────────────────────


@router.get("/chat")
async def list_chat(
    request: Request,
    after_id: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=200),
    run_id: str | None = Query(default=None),
):
    """Chat cursor (D8): ``{data}`` ascending by id; ``run_id`` optional."""
    context = _resolve_pwnagent_context(request)
    events: tuple[dict[str, Any], ...] = ()
    if run_id is not None:
        try:
            events = (await context.hunt.get_run(run_id)).events
        except HuntRunNotFound as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
    change = await context.service.list_messages(run_id=run_id, after_id=after_id, limit=limit)
    _publish_hunt_events(request, session_id=context.session_name, events=events)
    return {"data": change.item["messages"]}


@router.post("/chat", status_code=201)
async def post_chat(
    request: Request,
    body: ChatCreateRequest,
    _shape: None = Depends(_prevalidated_body(ChatCreateRequest)),
    _participant: dict[str, Any] | None = Depends(_participant_for_write),
    _full: None = Depends(require_scope("full")),
):
    """Post a human message and enqueue its turn, in one transaction (D8).

    ``409`` with no active run; ``404`` for an unknown run or
    ``in_reply_to``. The message and (only when newly inserted) the turn
    publish on their pwnagent topics through the service listener.
    """
    context = _resolve_pwnagent_context(request)
    sweep_events: tuple[dict[str, Any], ...] = ()
    if body.run_id is not None:
        run_id = body.run_id
    else:
        run_id, sweep_events = await _resolve_run(context, None)
    try:
        result = await context.service.post_human_message(
            run_id,
            participant=_author_of(_participant),
            text=body.text,
            in_reply_to=body.in_reply_to,
        )
    except FieldTooLarge as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (HuntRunNotFound, PwnAgentMessageNotFound) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PwnAgentRunTerminal as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _publish_hunt_events(
        request,
        session_id=context.session_name,
        events=(*sweep_events, *result.message.events, *result.turn.events),
    )
    return {"message": result.message.item, "turn": result.turn.item}


# ── Board (D3) ───────────────────────────────────────────────────────────────


def board_task_payload(
    task: dict[str, Any], *, summary_mode: str | None = None
) -> dict[str, Any]:
    """The task object EVERY board route answers (list, detail, create, patch).

    One serializer for ``GET /board``, ``GET /board/{task_id}``,
    ``POST /board`` and ``PATCH /board/{task_id}``, so no two of them can
    disagree on the shape of a task. ``summary_mode`` ``None`` keeps the
    whole summary and answers ``summary_truncated: false``; ``"preview"``
    keeps the first :data:`_BOARD_SUMMARY_PREVIEW_CHARS` characters and
    answers ``summary_truncated: true`` only when characters were actually
    cut. Does no I/O and no query: the cut is pure string work on the row the
    service already serialized. The WebSocket payload (``pwnagent.board``)
    is unaffected: it carries the service's item as-is.
    """
    summary = task.get("summary")
    truncated = False
    if (
        summary_mode == "preview"
        and isinstance(summary, str)
        and len(summary) > _BOARD_SUMMARY_PREVIEW_CHARS
    ):
        summary = summary[:_BOARD_SUMMARY_PREVIEW_CHARS]
        truncated = True
    payload: dict[str, Any] = {}
    for key, value in task.items():
        if key == "summary":
            payload["summary"] = summary
            payload["summary_truncated"] = truncated
        elif key != "summary_truncated":
            payload[key] = value
    if "summary" not in payload:
        payload["summary"] = summary
        payload["summary_truncated"] = truncated
    return payload


@router.get("/board")
async def list_board(
    request: Request,
    run_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    summary: str | None = Query(default=None),
):
    """Tasks of one run (D13): ``{data}``; ``run_id`` omitted = active run.

    ``summary=preview`` (task 2c.1) answers each task with its summary cut to
    the first :data:`_BOARD_SUMMARY_PREVIEW_CHARS` characters and
    ``summary_truncated`` saying so; any other value is a ``422``. The list
    and the detail route (``GET /board/{task_id}``) share :func:`board_task_payload`.
    """
    if summary is not None and summary not in _BOARD_SUMMARY_MODES:
        raise HTTPException(
            status_code=422,
            detail=(
                f"Invalid summary mode: {summary!r}. Expected one of: "
                f"{', '.join(_BOARD_SUMMARY_MODES)}"
            ),
        )
    context = _resolve_pwnagent_context(request)
    try:
        resolved_id, events = await _resolve_run(context, run_id)
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    change = await context.service.list_tasks(resolved_id, status=status)
    _publish_hunt_events(request, session_id=context.session_name, events=events)
    return {
        "data": [
            board_task_payload(task, summary_mode=summary)
            for task in change.item["tasks"]
        ]
    }


@router.get("/board/{task_id}")
async def read_board_task(request: Request, task_id: str):
    """One task, complete (task 2c.2): ``{data: task}``, the same object the
    list answers with the whole summary.

    ``404`` when the task does not exist in the active session's database
    (a task of another session never leaks), ``409`` without an active
    session, ``503`` without the engine. Reads accept either token.
    """
    context = _resolve_pwnagent_context(request)
    try:
        change = await context.service.get_task(task_id)
    except PwnAgentTaskNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"data": board_task_payload(change.item)}


#: Bounds of the steps route's paging: ``after`` is the last ``seq`` already
#: read (0 starts at the beginning) and ``limit`` is how many rows to answer.
_STEPS_LIMIT_MIN = 1
_STEPS_LIMIT_MAX = 200


@router.get("/board/{task_id}/steps")
async def read_board_task_steps(
    request: Request,
    task_id: str,
    after: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=_STEPS_LIMIT_MIN, le=_STEPS_LIMIT_MAX),
):
    """What the specialist did on one task: ``{data: [step], has_more}``.

    Same guards as ``GET /board/{task_id}``: ``404`` when the task does not
    exist in the active session's database (a task of another session never
    leaks), ``409`` without an active session, ``503`` without the engine,
    either token accepted. ``after`` (>= 0) is the last ``seq`` already read
    and ``limit`` (1..200) how many rows to answer; ``has_more`` says a further
    read with the last ``seq`` as ``after`` has more. A task from before the
    steps table existed answers ``{"data": [], "has_more": false}``.
    """
    context = _resolve_pwnagent_context(request)
    try:
        await context.service.get_task(task_id)
    except PwnAgentTaskNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    rows = await list_task_steps(
        context.service.engine, task_id, after=after, limit=limit + 1
    )
    has_more = len(rows) > limit
    return {"data": rows[:limit], "has_more": has_more}


@router.post("/board", status_code=201)
async def create_board_task(
    request: Request,
    body: BoardCreateRequest,
    _shape: None = Depends(_prevalidated_body(BoardCreateRequest)),
    _participant: dict[str, Any] | None = Depends(_participant_for_write),
    _full: None = Depends(require_scope("full")),
):
    """Propose a board task, ``status: proposed`` (D13).

    ``created_by`` is the participant header's id when present, else the
    fixed ``"human"`` (D10 cooperative attribution; the service accepts
    any free-form creator string).
    """
    context = _resolve_pwnagent_context(request)
    sweep_events: tuple[dict[str, Any], ...] = ()
    if body.run_id is not None:
        run_id = body.run_id
    else:
        run_id, sweep_events = await _resolve_run(context, None)
    normalized_acceptance = None
    if body.acceptance is not None:
        try:
            normalized_acceptance = normalize_acceptance_texts(body.acceptance)
        except AcceptanceError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        change = await context.service.create_task(
            run_id,
            title=body.title,
            role=body.role,
            created_by=_author_of(_participant),
            host=body.host,
            question=body.question,
            budget=body.budget,
            priority=body.priority,
            acceptance=normalized_acceptance,
            review_requested=body.review,
        )
    except FieldTooLarge as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PwnAgentRunTerminal as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _publish_hunt_events(
        request, session_id=context.session_name, events=(*sweep_events, *change.events)
    )
    return board_task_payload(change.item)


@router.patch("/board/{task_id}")
async def patch_board_task(
    request: Request,
    task_id: str,
    body: BoardPatchRequest,
    _shape: None = Depends(_prevalidated_body(BoardPatchRequest)),
    _participant: dict[str, Any] | None = Depends(_participant_for_write),
    _full: None = Depends(require_scope("full")),
):
    """Transition and/or reprioritize a task (D13); illegal move ``409``."""
    context = _resolve_pwnagent_context(request)
    try:
        change = await context.service.patch_task(
            task_id,
            status=body.status,
            priority=body.priority,
            discard_reason=body.reason,
        )
    except PwnAgentTaskNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (InvalidTaskTransition, PwnAgentRunTerminal) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return board_task_payload(change.item)


@router.post("/board/{task_id}/redispatch")
async def redispatch_board_task(
    request: Request,
    task_id: str,
    _participant: dict[str, Any] | None = Depends(_participant_for_write),
    _full: None = Depends(require_scope("full")),
):
    """Relaunch a ``blocked`` task: ``blocked -> proposed``, progress kept.

    Token ``full``. No body. Answers ``200 {"task": ...}`` (the same task object
    every board route serializes, now ``proposed`` with ``agent_state`` kept).
    When the run is active (``running``/``awaiting_approval``) a ``manual``
    turn is queued, the same one a chat message queues today; when the run is
    paused the task is left ready and no turn is queued (resume continues it).

    Errors: ``404`` unknown task; ``409`` ``{code, text}`` -- ``not_blocked``
    (the task is not ``blocked``) or ``run_closed`` (its run ended); ``403``
    without the ``full`` token; ``409`` without an active session (the sibling
    routes' gate).
    """
    from pwnproxy.services.pwnagent.redispatch import RedispatchRefused

    context = _resolve_pwnagent_context(request)
    try:
        change = await context.service.redispatch_task(task_id)
    except PwnAgentTaskNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RedispatchRefused as exc:
        raise HTTPException(status_code=409, detail=exc.detail()) from exc
    run_id = str(change.item["run_id"])
    run_change = await context.hunt.get_run(run_id)
    events: list[dict[str, Any]] = [*change.events, *run_change.events]
    if run_change.item["status"] in _ACTIVE_STATUSES:
        try:
            turn_change = await context.service.enqueue_turn(
                run_id, trigger="manual", trigger_ref=task_id
            )
        except PwnAgentRunTerminal:
            turn_change = None
        if turn_change is not None:
            events.extend(turn_change.events)
    _publish_hunt_events(request, session_id=context.session_name, events=tuple(events))
    return {"task": board_task_payload(change.item)}


@router.post("/board/proposals", status_code=201)
async def create_board_proposal(
    request: Request,
    body: ProposalCreateRequest,
    _shape: None = Depends(_prevalidated_body(ProposalCreateRequest)),
):
    """A specialist leaves a lead: a ``proposed`` task for another role (2b.1).

    Deliberately NOT behind ``require_scope("full")``: this is the one write
    a specialist tool performs, with its own ``agent`` token (the same
    exception hunt's candidate routes carry). The server takes origin task,
    run and depth from ``origin_task_id``; all server-enforced limits
    (duplicates, depth, 5 per task, per-run cap, evidence ids, assignable
    role) live in :meth:`PwnAgentService.propose_task` and answer ``409``
    when a limit holds; nothing is written on a refusal.

    A lead is never a dispatch and never a turn: it lands on the board as
    ``proposed`` for the orchestrator to decide on the next ``task_result``.
    """
    context = _resolve_pwnagent_context(request)
    try:
        origin = (await context.service.get_task(body.origin_task_id)).item
    except PwnAgentTaskNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    try:
        change = await context.service.propose_task(
            str(origin["run_id"]),
            origin_task_id=body.origin_task_id,
            suggested_role=body.suggested_role,
            title=body.title,
            reason=body.reason,
            question=body.question,
            evidence_flow_ids=body.evidence_flow_ids,
            host=body.host,
        )
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PwnAgentRunTerminal as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ProposalRefused as exc:
        raise HTTPException(status_code=409, detail=exc.as_dict()) from exc
    except FieldTooLarge as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _publish_hunt_events(request, session_id=context.session_name, events=change.events)
    return change.item


# ── Coverage (D6) ────────────────────────────────────────────────────────────


@router.get("/coverage")
async def get_coverage(
    request: Request,
    run_id: str | None = Query(default=None),
):
    """Server-computed coverage of a run (design D6, board contract section 4).

    Any token may read it. ``run_id`` omitted = the active run; an unknown
    ``run_id`` is ``404``. Without an application map the answer is
    ``available: false`` with its reason and ``hosts``/``gaps``/``gaps_total``
    at ``null`` -- never ``0 %``.
    """
    context = _resolve_pwnagent_context(request)
    try:
        resolved_id, events = await _resolve_run(context, run_id)
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    scope = getattr(context.manager, "scope", None) if context.manager is not None else None
    scope_config = scope if isinstance(scope, ScopeConfig) else ScopeConfig()
    try:
        cartographer_storage, _session_name = _resolve_cartographer_storage(request)
    except HTTPException:
        # No cartographer engine/session: treat it as "no map" (no data),
        # never as a 503 that would hide the run's coverage answer.
        cartographer_storage = None
    result = await collect_coverage(
        context.service, cartographer_storage, scope_config, run_id=resolved_id
    )
    _publish_hunt_events(request, session_id=context.session_name, events=events)
    return result


# ── Metrics per role (D17) ────────────────────────────────────────────────────


@router.get("/metrics")
async def get_metrics(
    request: Request,
    run_id: str | None = Query(default=None),
):
    """Per-role metrics of a run (design D17, board contract section 5).

    Any token may read it, like every other read route. ``run_id`` has the
    same rules as ``/state`` and ``/coverage``: omitted means the active run
    (``409`` when there is none), an unknown one is ``404``. A value that
    cannot be computed is ``null``, never ``0`` (a role with no reviewed
    task has ``refuted_percent: null``; a role with no ledger row of this
    run has ``cost: null`` and ``cost_unknown_calls: null``).

    The per-role cost is read from the usage ledger by run id (the id the
    loop and the orchestrator stamp on every request); a ledger that cannot
    be read is logged and answers null, never ``500``.
    """
    context = _resolve_pwnagent_context(request)
    try:
        resolved_id, events = await _resolve_run(context, run_id)
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    result = await collect_role_metrics(context.service, run_id=resolved_id)
    _publish_hunt_events(request, session_id=context.session_name, events=events)
    return result


# ── Turns (D4) ───────────────────────────────────────────────────────────────


@router.post("/turns", status_code=202)
async def enqueue_manual_turn(
    request: Request,
    body: TurnCreateRequest,
    _shape: None = Depends(_prevalidated_body(TurnCreateRequest)),
    _participant: dict[str, Any] | None = Depends(_participant_for_write),
    _full: None = Depends(require_scope("full")),
):
    """Enqueue a ``manual`` turn (D13): idempotent by coalescing.

    ``409`` only when the run is terminal or braked: a brake is answered
    in chat, not bypassed with "sigue" (D4/D15) -- so besides the
    service's own terminal guard this route re-checks
    :func:`~pwnproxy.services.pwnagent.brake.brake_status` (engaged, or
    a limit merely due) before enqueueing.
    """
    context = _resolve_pwnagent_context(request)
    try:
        run_change = await context.hunt.get_run(body.run_id)
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if run_change.item["status"] not in _ACTIVE_STATUSES:
        raise HTTPException(status_code=409, detail=RUN_TERMINAL_DETAIL)
    status = await brake_status(context.engine, body.run_id, load_pwnagent_config())
    if status.engaged or status.due is not None:
        raise HTTPException(status_code=409, detail=_BRAKED_DETAIL)
    try:
        change = await context.service.enqueue_turn(
            body.run_id, trigger="manual", trigger_ref=body.reason
        )
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PwnAgentRunTerminal as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _publish_hunt_events(
        request, session_id=context.session_name, events=(*run_change.events, *change.events)
    )
    return {"turn": change.item}


@router.get("/turns")
async def list_turns(
    request: Request,
    run_id: str | None = Query(default=None),
):
    """Turns of one run (D13): ``{data}``; ``run_id`` omitted = active run."""
    context = _resolve_pwnagent_context(request)
    try:
        resolved_id, events = await _resolve_run(context, run_id)
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    change = await context.service.list_turns(resolved_id)
    _publish_hunt_events(request, session_id=context.session_name, events=events)
    return {"data": change.item["turns"]}


# ── Pause / resume (pwnagent-autonomy, contract section 4) ───────────────────


def _pause_conflict(exc: Any) -> HTTPException:
    """Map a :class:`autonomy.PauseRefused` to its ``409`` ``{code, text}``."""
    return HTTPException(status_code=409, detail=exc.detail())


async def _resume_outcome(context: _PwnAgentContext, run_id: str) -> dict[str, Any]:
    """Run the resume service for *run_id* with the route's own arguments.

    The single place both ``POST /runs/{run_id}/resume`` and
    ``PATCH /runs/{run_id}/limits`` (``resume: true``) go through, so the
    scope gate and the service are wired the same way in both. Answers the
    outcome dict of :func:`autonomy.resume_run` (``run``, ``events``,
    ``resume_change``); the caller maps the errors.
    """
    from pwnproxy.services.pwnagent.autonomy import resume_run as _resume_run

    return await _resume_run(
        context.engine,
        run_id,
        scope_gate=lambda: _scope_gate_refusal(context, job=None),
        service=context.service,
    )


@router.post("/runs/{run_id}/pause")
async def pause_run(
    request: Request,
    run_id: str,
    _participant: dict[str, Any] | None = Depends(_participant_for_write),
    _full: None = Depends(require_scope("full")),
):
    """Pause a pwnagent run (contract section 4, task 1.2).

    Token ``full``. No body. Answers ``200 {run}``: the run carries
    ``status: paused`` and its ``autonomy`` object, whose ``state`` is
    ``pausing`` while the in-flight turn has not been cut yet or ``paused``
    when nothing was in flight. Repeating it answers the same item.

    The pause takes effect at each specialist's current step: the in-flight
    model call is cut, an already-sent request has up to 10 s to record its
    response, and the run's background tasks (scans, Cartographer, plugin
    actions) are cancelled. A paused run allows kicking or resuming another
    one, keeps its tasks and progress, and resumes from the checkpoint.

    Errors: ``404`` unknown run; ``409`` ``{code, text}`` --
    ``run_closed`` (terminal run), ``external_run`` (not opened by PwnAgent);
    ``403`` without the ``full`` token.
    """
    from pwnproxy.services.pwnagent.autonomy import PauseRefused
    from pwnproxy.services.pwnagent.autonomy import pause_run as _pause_run

    context = _resolve_pwnagent_context(request)
    task_store = getattr(request.app.state, "task_store", None)
    if task_store is None and context.manager is not None:
        task_store = getattr(context.manager, "task_store", None)
    try:
        outcome = await _pause_run(
            context.engine,
            run_id,
            task_store=task_store,
            service=context.service,
        )
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PauseRefused as exc:
        raise _pause_conflict(exc) from None
    _publish_hunt_events(
        request, session_id=context.session_name, events=outcome["events"]
    )
    return {"run": outcome["run"]}


@router.post("/runs/{run_id}/resume")
async def resume_run(
    request: Request,
    run_id: str,
    _participant: dict[str, Any] | None = Depends(_participant_for_write),
    _full: None = Depends(require_scope("full")),
):
    """Resume a paused pwnagent run (contract section 4, task 1.2).

    Token ``full``. No body. Answers ``200 {run}`` with the run's
    ``autonomy`` object. Already active: idempotent (the same item, nothing
    enqueued). Resume during ``pausing`` cancels the pause: when the worker
    had not cut the turn yet the turn keeps running, and when the cut had
    already begun that turn ends ``cancelled`` ("run paused") and a new turn
    continues the same tasks from their checkpoint -- no work is lost.
    Otherwise the run goes back to ``awaiting_approval`` if a pending approval
    remains, else ``running``, and a turn continues the tasks kept
    ``in_progress`` from their checkpoint.

    Errors: ``404`` unknown run; ``409`` ``{code, text}`` --
    ``run_closed``, ``external_run``, ``other_run_active`` (with
    ``detail.run_id`` naming the active run), ``scope_disabled`` (the session
    scope is off or has no include rule: the same gate ``kick`` applies; not
    checked when the run is already active); ``403`` without ``full``.
    """
    from pwnproxy.services.pwnagent.autonomy import PauseRefused

    context = _resolve_pwnagent_context(request)
    try:
        outcome = await _resume_outcome(context, run_id)
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PauseRefused as exc:
        raise _pause_conflict(exc) from None
    _publish_hunt_events(
        request, session_id=context.session_name, events=outcome["events"]
    )
    return {"run": outcome["run"]}


@router.patch("/runs/{run_id}/limits")
async def change_run_limits_route(
    request: Request,
    run_id: str,
    body: RunLimitsChangeRequest,
    _shape: None = Depends(_prevalidated_body(RunLimitsChangeRequest)),
    _participant: dict[str, Any] | None = Depends(_participant_for_write),
    _full: None = Depends(require_scope("full")),
):
    """Change some limits of an existing pwnagent run (contract section 5).

    Token ``full``. Body ``{"limits": {...}, "resume": false}``: ``limits`` is a
    non-empty object of limit key to number, merged into the run's own saved
    copy (keys not sent keep their value) and never touching its ``mode``;
    ``resume`` is a strict boolean. Answers ``200 {run}`` -- the same item the
    pause/resume routes answer (its ``autonomy`` carries the new ``limits``).

    ``resume: true`` changes the limits and resumes the run in one operation:
    the limits are written first and then the resume route's own service call
    runs. If the resume is refused or fails, the limits this call changed go
    back to their previous values (a key another writer changed meanwhile is
    left alone) and the error is the one the resume would answer.

    Errors: ``422`` ``{field, message}`` for a bad sent value, an empty
    ``limits`` object, a limit not greater than what the run already used, a
    non-boolean ``resume`` or an unknown key (``mode`` among them); ``404``
    unknown run; ``409`` ``{code, text}`` -- ``external_run``, ``run_closed``,
    ``no_limits`` (from the limits change), or ``other_run_active`` /
    ``scope_disabled`` (from the resume); ``403`` without ``full``.
    """
    from pwnproxy.services.pwnagent.autonomy import PauseRefused
    from pwnproxy.services.pwnagent.run_limits import LimitViolation
    from pwnproxy.services.pwnagent.run_limits_change import (
        RunLimitsRefused,
        _apply_run_limits,
        restore_run_limits,
    )

    context = _resolve_pwnagent_context(request)
    try:
        previous, written = await _apply_run_limits(context.engine, run_id, body.limits)
    except HuntRunNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RunLimitsRefused as exc:
        raise HTTPException(status_code=409, detail=exc.detail()) from exc
    except LimitViolation as exc:
        raise HTTPException(
            status_code=422, detail={"field": exc.field, "message": exc.message}
        ) from exc

    events: tuple[dict[str, Any], ...] = ()
    if body.resume:
        try:
            outcome = await _resume_outcome(context, run_id)
        except Exception as exc:  # noqa: BLE001 - re-raised after the undo below
            # The limits are already written and the resume did not happen:
            # put back what this call changed (a key another writer changed
            # meanwhile is left alone) and re-raise the resume's own error.
            await restore_run_limits(context.engine, run_id, previous, written)
            if isinstance(exc, PauseRefused):
                raise _pause_conflict(exc) from None
            if isinstance(exc, HuntRunNotFound):
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            raise
        events = outcome["events"]
        item = outcome["run"]
    else:
        from pwnproxy.services.pwnagent.autonomy import _with_autonomy

        run_change = await context.hunt.get_run(run_id)
        events = run_change.events
        item = await _with_autonomy(context.engine, run_change.item)

    _publish_hunt_events(request, session_id=context.session_name, events=events)
    return {"run": item}


# ── Participants (D10) ───────────────────────────────────────────────────────


@router.post("/participants", status_code=201)
async def create_participant(
    request: Request,
    body: ParticipantCreateRequest,
    _shape: None = Depends(_prevalidated_body(ParticipantCreateRequest)),
    _participant: dict[str, Any] | None = Depends(_participant_for_write),
    _full: None = Depends(require_scope("full")),
):
    """Add a session participant (D13): first is ``owner``, rest ``tester``;
    a duplicate name is ``409``. Answers exactly ``{id, name, cap}``."""
    context = _resolve_pwnagent_context(request)
    try:
        change = await context.service.create_participant(body.name)
    except PwnAgentParticipantConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "id": change.item["id"],
        "name": change.item["name"],
        "cap": change.item["cap"],
    }
