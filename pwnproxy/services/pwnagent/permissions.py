"""Effective tool permission and policies for pwnagent (design D8, tasks 3.2/3.3).

Two halves:

1. **Policy storage** (``agent_policies`` in the global ``agents.db``, next to
   the role catalog): rows ``{role?, tool?, host_glob?, method?, effect,
   reason, enabled}`` with ``effect`` in ``ask``/``deny``. A row with no
   filter at all is rejected (:class:`PolicyValidationError`, the REST layer
   answers ``422``). Policies are data, never code.
2. **The ONE effective-permission function** (:func:`calculate_effective_permission`).
   The loop calls it for a fresh call (``_process_calls``) and again for a
   paused call that resumes after a human approval (``_resume_pending``): the
   same function, the same order, so an approval already given never rescues a
   call that is ``deny`` now (a policy created while the call waited, a
   permission removed from the role, a hook that turned into ``deny``).

Order: ``deny`` > ``ask`` > ``allow``. The effective permission is the
strictest of:

- the role mode for the tool (``agent_tools``, missing row = ``deny``);
- every ENABLED policy that covers the call (its ``effect``);
- every ``pre_tool`` hook verdict;
- an optional per-tool ceiling (``max_mode``, below).

Nothing can RAISE a decision: a hook returning ``allow`` never overrides a role
``deny``, and a policy with ``effect: ask`` never lowers a ``deny``. A hook
that raises, returns an unknown value, or a storage read that raises, is
``deny`` (fail closed).

The per-tool ceiling (``max_mode: "ask" | "allow"``)
---------------------------------------------------

``max_mode`` is the cap for tools that cannot be trusted on their own (lot 7
uses it: an external/MCP tool without ``trusted = true`` can at best be
``ask``). It is applied INSIDE :func:`calculate_effective_permission`, after
the strictest of mode/policies/hooks: a ceiling can only lower ``allow`` to
``ask`` (``max_mode="ask"``) or leave it; ``max_mode="allow"`` is no ceiling.
It never raises anything: an effective ``ask`` or ``deny`` stays as is.

How a policy covers a call
--------------------------

Each non-``None`` field of the policy is one filter and ALL given filters must
match. ``role``/``tool`` compare exactly (a policy without ``role`` covers
every role, without ``tool`` every tool). ``host_glob`` and ``method`` are
judged against the REAL targets of the call, as read from the tool registry's
``targets`` extractor (``RequestTarget``: the URL, and the literal ``Host``
header when it differs):

- a policy asking for a host or a method matches when at least one target
  matches (the call could reach it);
- the host of a target is the URL's host, or the ``Host`` header's host when
  the request carries one that differs (both are values the request can make
  the server act on); the trailing dot of an FQDN is stripped on both sides
  (``pay.example.test.`` is the same host as ``pay.example.test``);
- ``host_glob`` is a case-insensitive ``fnmatch`` pattern (``*``, ``?``,
  ``[seq]``) over the host only -- a pattern with a scheme, port, path or
  whitespace is rejected at validation time (``422``), because it would never
  match anything and the author would think the target was protected;
- ``method`` is case-insensitive (``POST`` == ``post``);
- **a ``local`` tool never matches a host or method filter.** It sends no
  traffic, so a policy that asks for ``host_glob``/``method`` does not reach
  it (a policy that only filters by ``role``/``tool`` DOES reach it);
- for a ``request`` tool, when the call does not let anyone know its target or
  method -- a ``server_judged`` tool whose extractor returns an empty tuple, or
  an extractor that RAISES (unreadable arguments) -- a policy that asks for
  that field is treated as MATCHING: the safe reading is to harden
  (``ask``/``deny``), never to skip.
"""

from __future__ import annotations

import asyncio
import fnmatch
import logging
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import Boolean, Integer, String, Text, delete, select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker
from sqlalchemy.orm import Mapped, mapped_column

from pwnproxy.services.agents.storage import AgentsBase
from pwnproxy.services.pwnagent.tool_contract import RequestTarget, ToolDefinition
from pwnproxy.services.session.host_judgment import host_part, url_host

logger = logging.getLogger(__name__)

#: Policy effects allowed (``allow`` is rejected: a policy only hardens).
POLICY_EFFECTS: frozenset[str] = frozenset({"ask", "deny"})

#: Order, most strict first (same fold as lifecycle's hooks).
DECISION_ORDER: dict[str, int] = {"allow": 0, "ask": 1, "deny": 2}

#: Maximum length of a policy reason (plain text, never echoed into the tool).
MAX_REASON_CHARS = 500
#: Maximum length of any policy filter.
MAX_FILTER_CHARS = 253


class PolicyValidationError(ValueError):
    """A policy row is invalid (the REST layer answers ``422``)."""


# ── ORM ──────────────────────────────────────────────────────────────────────


class AgentPolicyORM(AgentsBase):
    """One hardening policy for the role catalog: ``agent_policies`` table.

    Lives in the global ``agents.db`` (same metadata as the role tables, so
    ``AgentsBase.metadata.create_all`` creates it on an existing database too;
    a purely ADDITIVE new table, no existing table is touched).
    """

    __tablename__ = "agent_policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    #: ``None`` = any role.
    role: Mapped[str | None] = mapped_column(String(60), nullable=True, default=None)
    #: ``None`` = any tool.
    tool: Mapped[str | None] = mapped_column(String(120), nullable=True, default=None)
    #: Case-insensitive fnmatch pattern over the target host; ``None`` = any host.
    host_glob: Mapped[str | None] = mapped_column(String(253), nullable=True, default=None)
    #: HTTP method, case-insensitive; ``None`` = any method.
    method: Mapped[str | None] = mapped_column(String(16), nullable=True, default=None)
    effect: Mapped[str] = mapped_column(String(10), default="deny")
    reason: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


@dataclass(frozen=True)
class AgentPolicyRecord:
    """Read-model for one ``agent_policies`` row."""

    id: int
    role: str | None
    tool: str | None
    host_glob: str | None
    method: str | None
    effect: str
    reason: str
    enabled: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "role": self.role,
            "tool": self.tool,
            "host_glob": self.host_glob,
            "method": self.method,
            "effect": self.effect,
            "reason": self.reason,
            "enabled": self.enabled,
        }


@dataclass(frozen=True)
class PolicyInput:
    """Validated input of one policy create/replace."""

    role: str | None = None
    tool: str | None = None
    host_glob: str | None = None
    method: str | None = None
    effect: str = "deny"
    reason: str = ""
    enabled: bool = True


def _clean_optional(value: Any, name: str) -> str | None:
    """Strip a filter; blank -> ``None``; reject non-str or over-long values."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise PolicyValidationError(f"{name} must be a string")
    text_value = value.strip()
    if not text_value:
        return None
    if len(text_value) > MAX_FILTER_CHARS:
        raise PolicyValidationError(f"{name} exceeds {MAX_FILTER_CHARS} characters")
    return text_value


def validate_host_glob(value: str) -> str:
    """Reject a ``host_glob`` that is not a host-only pattern; return it stripped.

    The policy compares the pattern against the host alone (lowercased, trailing
    dot dropped), so a value carrying a scheme, a port, a path, a query or any
    whitespace could NEVER match -- and the author would believe the target was
    protected. Refuse it instead: ``PolicyValidationError`` (``422``).
    """
    if any(ch.isspace() for ch in value):
        raise PolicyValidationError("host_glob must be a host pattern: no whitespace")
    lowered = value.lower()
    if "://" in lowered or lowered.startswith("/"):
        raise PolicyValidationError(
            "host_glob must be a host pattern: no scheme or path (for example *.example.test)"
        )
    if any(ch in value for ch in "/?#@[]"):
        raise PolicyValidationError(
            "host_glob must be a host pattern: no scheme, port, path or query "
            "(for example *.example.test)"
        )
    if ":" in value:
        raise PolicyValidationError(
            "host_glob must be a host pattern: no port (for example *.example.test)"
        )
    return _normalize_host(value)


def validate_policy(
    *,
    role: str | None = None,
    tool: str | None = None,
    host_glob: str | None = None,
    method: str | None = None,
    effect: str = "deny",
    reason: str | None = "",
    enabled: bool = True,
) -> PolicyInput:
    """Validate and normalize one policy; raise :class:`PolicyValidationError`.

    Rules (spec ``agent-lifecycle-policies``):
    - at least ONE filter (role, tool, host_glob, method);
    - ``effect`` only ``ask``/``deny``;
    - ``method`` a lowercase HTTP token (letters, up to 16 chars);
    - ``host_glob`` is a host-only pattern: no scheme, port, path or spaces
      (``https://pay.example.test`` would never match and the author would
      think the target was protected);
    - ``reason`` up to :data:`MAX_REASON_CHARS` chars.
    """
    role_value = _clean_optional(role, "role")
    tool_value = _clean_optional(tool, "tool")
    host_value = _clean_optional(host_glob, "host_glob")
    method_value = _clean_optional(method, "method")
    if role_value is None and tool_value is None and host_value is None and method_value is None:
        raise PolicyValidationError(
            "a policy needs at least one filter: role, tool, host_glob or method"
        )
    if not isinstance(effect, str) or effect not in POLICY_EFFECTS:
        raise PolicyValidationError("effect must be 'ask' or 'deny'")
    if host_value is not None:
        host_value = validate_host_glob(host_value)
    if method_value is not None:
        if not method_value.isalpha() or len(method_value) > 16:
            raise PolicyValidationError("method must be an HTTP method token (letters, up to 16 chars)")
        method_value = method_value.upper()
    if reason is None:
        reason_value = ""
    elif not isinstance(reason, str):
        raise PolicyValidationError("reason must be a string")
    else:
        reason_value = reason.strip()
    if len(reason_value) > MAX_REASON_CHARS:
        raise PolicyValidationError(f"reason exceeds {MAX_REASON_CHARS} characters")
    return PolicyInput(
        role=role_value,
        tool=tool_value,
        host_glob=host_value,
        method=method_value,
        effect=effect,
        reason=reason_value,
        enabled=bool(enabled),
    )


def _policy_record(row: AgentPolicyORM) -> AgentPolicyRecord:
    return AgentPolicyRecord(
        id=row.id,
        role=row.role,
        tool=row.tool,
        host_glob=row.host_glob,
        method=row.method,
        effect=row.effect,
        reason=row.reason,
        enabled=row.enabled,
    )


class AgentPoliciesStorage:
    """CRUD over ``agent_policies`` in the global ``agents.db``.

    One instance per engine, next to :class:`AgentsStorage`; table creation is
    lazy and idempotent over :class:`~pwnproxy.services.agents.storage.AgentsBase`
    metadata (the role tables' own metadata), so an existing database gains
    the new table with an additive ``CREATE TABLE IF NOT EXISTS`` pass only.
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine
        self._factory = async_sessionmaker(engine, expire_on_commit=False)
        self._ready = False
        self._lock = asyncio.Lock()

    @property
    def engine(self) -> AsyncEngine:
        return self._engine

    async def create_table(self) -> None:
        """Create ``agent_policies`` when missing. Idempotent, additive."""
        if self._ready:
            return
        async with self._lock:
            if not self._ready:
                async with self._engine.begin() as conn:
                    await conn.run_sync(AgentsBase.metadata.create_all)
                self._ready = True

    async def list_policies(self, *, enabled_only: bool = False) -> list[AgentPolicyRecord]:
        """Every policy, ordered by id (``enabled_only`` skips disabled ones)."""
        await self.create_table()
        async with self._factory() as session:
            stmt = select(AgentPolicyORM).order_by(AgentPolicyORM.id)
            if enabled_only:
                stmt = stmt.where(AgentPolicyORM.enabled.is_(True))
            rows = (await session.execute(stmt)).scalars().all()
            return [_policy_record(row) for row in rows]

    async def get_policy(self, policy_id: int) -> AgentPolicyRecord | None:
        """One policy by id, or ``None``."""
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentPolicyORM, policy_id)
            return _policy_record(row) if row is not None else None

    async def create_policy(self, policy: PolicyInput) -> AgentPolicyRecord:
        """Insert one validated policy and return the stored row."""
        await self.create_table()
        async with self._factory() as session:
            row = AgentPolicyORM(
                role=policy.role,
                tool=policy.tool,
                host_glob=policy.host_glob,
                method=policy.method,
                effect=policy.effect,
                reason=policy.reason,
                enabled=policy.enabled,
            )
            session.add(row)
            await session.commit()
            await session.refresh(row)
            return _policy_record(row)

    async def update_policy(self, policy_id: int, policy: PolicyInput) -> AgentPolicyRecord | None:
        """Replace every field of policy *policy_id*; ``None`` when unknown."""
        await self.create_table()
        async with self._factory() as session:
            row = await session.get(AgentPolicyORM, policy_id)
            if row is None:
                return None
            row.role = policy.role
            row.tool = policy.tool
            row.host_glob = policy.host_glob
            row.method = policy.method
            row.effect = policy.effect
            row.reason = policy.reason
            row.enabled = policy.enabled
            await session.commit()
            await session.refresh(row)
            return _policy_record(row)

    async def delete_policy(self, policy_id: int) -> bool:
        """Delete one policy; ``False`` when it does not exist."""
        await self.create_table()
        async with self._factory() as session:
            result = await session.execute(delete(AgentPolicyORM).where(AgentPolicyORM.id == policy_id))
            await session.commit()
            return bool(getattr(result, "rowcount", 0))


# ── Effective permission (the ONE function) ─────────────────────────────────


@dataclass(frozen=True)
class ToolCallTarget:
    """One where-and-how of a call: the values a policy's host/method filter sees."""

    url: str = ""
    host_header: str | None = None
    method: str | None = None


@dataclass(frozen=True)
class EffectivePermission:
    """The folded answer for one call.

    ``decision`` is what the loop acts on (``deny`` -> tool message with
    ``reason``, ``ask`` -> pause for approval, ``allow`` -> execute).
    ``source`` names WHAT decided the strictest term: ``role``, ``policy``,
    ``hook``, ``ceiling``, or ``storage_error``; ``source_id`` is the policy
    id (as text) or the hook's observer name; ``reason`` is human-readable
    text for the model/event.

    ``hardened`` is True when the strictest term is NOT the role's own mode:
    what ``hunt_events`` records (task 3.4) names the policy (``policy_id``)
    or the hook (``hook_name``) that tightened the call.
    """

    decision: Literal["allow", "ask", "deny"]
    source: Literal["role", "policy", "hook", "ceiling", "storage_error"]
    source_id: str | None = None
    reason: str | None = None
    policy_id: int | None = None
    hook_name: str | None = None

    @property
    def hardened(self) -> bool:
        """True when the strictest term is not the role's own mode."""
        return self.source in ("policy", "hook", "ceiling")


@dataclass(frozen=True)
class _Candidate:
    """One term of the fold: its decision, its source and its human reason."""

    decision: str
    source: Literal["role", "policy", "hook", "ceiling", "storage_error"]
    policy_id: int | None = None
    reason: str | None = None
    hook_name: str | None = None


#: Suffixes ``consult_pre_tool`` appends to an observer's name when it failed.
_HOOK_CAUSES: frozenset[str] = frozenset({"raised", "invalid"})


def _split_hook_reason(reason: str | None) -> tuple[str | None, str | None]:
    """Split a ``pre_tool`` reason into ``(observer name, failure cause)``.

    ``consult_pre_tool`` returns the observer's name for a real verdict and
    ``name:raised`` / ``name:invalid`` when the hook raised or returned
    garbage. The name is the identity to record in ``hook``; the suffix is the
    cause, which belongs in ``reason``.
    """
    if not reason:
        return None, None
    name, sep, tail = reason.rpartition(":")
    if sep and tail in _HOOK_CAUSES and name:
        return name, tail
    return reason, None


def _normalize_host(host: str) -> str:
    """Lowercase a host and drop its trailing dot (``pay.test.`` == ``pay.test``)."""
    return host.strip().rstrip(".").lower()


def _host_candidates(target: ToolCallTarget) -> tuple[str, ...]:
    """Hosts a target can address: the URL host and, if given, the ``Host`` host.

    Each host is normalized with :func:`_normalize_host` so the trailing FQDN
    dot (``pay.example.test.``) is the same host as ``pay.example.test``.
    """
    hosts: list[str] = []
    url_h = _normalize_host(url_host(target.url)) if target.url else ""
    if url_h:
        hosts.append(url_h)
    if target.host_header and target.host_header.strip():
        header_h = _normalize_host(host_part(target.host_header))
        if header_h and header_h not in hosts:
            hosts.append(header_h)
    return tuple(hosts)


def call_method(validated: Any) -> str | None:
    """The HTTP method the validated arguments name, uppercased, or ``None``.

    Reads an optional ``method`` attribute of the argument model: the
    ``request`` tools of the registry carry one (``trigger_scan``,
    ``replay_flow``) so the policy's ``method`` filter can compare against
    it. ``repeater_send`` does not: its method lives in the raw request
    line, which :func:`call_targets` reads through the tool's own extractor
    view.
    """
    raw = getattr(validated, "method", None)
    if isinstance(raw, str) and raw.strip():
        return raw.strip().upper()
    return None


def _raw_request_method(validated: Any) -> str | None:
    """Method of a ``repeater_send`` call, read from its raw request line.

    Reuses the Repeater's own parser (``services/repeater/parser``) so the
    policy sees the same method the REST gate and the HTTP client derive. An
    unparseable request yields ``None`` (the loop's scope gate already fails
    closed on it with ``invalid_target``); a ``method`` policy then matches,
    which is the safe reading.
    """
    raw_request = getattr(validated, "raw_request", None)
    if not isinstance(raw_request, str) or not raw_request:
        return None
    try:
        from pwnproxy.services.repeater.parser import parse_raw_request

        parsed = parse_raw_request(raw_request)
    except Exception:
        logger.debug("could not read the method of a raw request; policy matching is blind", exc_info=True)
        return None
    method = parsed.get("method") if isinstance(parsed, dict) else None
    if isinstance(method, str) and method.strip():
        return method.strip().upper()
    return None


#: How much a call tells a host/method policy about its destination.
#:
#: ``"blind"``: a ``request`` tool whose extractor returned nothing
#: (``server_judged``) or RAISED -- the safe reading is to harden.
#: ``"local"``: a ``local`` tool -- it sends no traffic, so a host/method
#: filter does NOT reach it (a role/tool-only policy still does).
_TargetsBlindness = Literal["known", "blind", "local"]


def call_targets(
    definition: ToolDefinition, validated: Any
) -> tuple[tuple[ToolCallTarget, ...], _TargetsBlindness]:
    """Read the policy view of a call's destination.

    Returns ``(targets, blindness)``:

    - ``"known"``: a ``request`` tool whose targets were read; a
      ``host_glob``/``method`` policy is judged against them;
    - ``"blind"``: a ``request`` tool whose extractor returned nothing
      (``server_judged``) or RAISED; any ``host_glob``/``method`` policy
      matches (hardening is the safe reading, never skipping the policy);
    - ``"local"``: a ``local`` tool; it sends no traffic, so a policy with a
      host or method filter does NOT match it (only role/tool filters can).

    Every target carries the method the call will use: the arguments' own
    ``method`` field when the tool has one (``TriggerScanArgs`` /
    ``ReplayFlowArgs``), or the raw request line's method for
    ``repeater_send`` (read with the Repeater's own parser). Without either,
    ``method`` stays ``None`` and a ``method`` policy matches (blind for
    method).
    """
    if definition.tool_class != "request" or definition.targets is None:
        return (), "local"
    try:
        raw: tuple[RequestTarget, ...] = definition.targets(validated)
    except Exception:
        logger.debug("target extractor for %s raised; policy matching is blind", definition.name, exc_info=True)
        return (), "blind"
    if not raw:
        return (), "blind"
    method = call_method(validated)
    if method is None:
        method = _raw_request_method(validated)
    coerced = tuple(
        ToolCallTarget(url=t.url, host_header=t.host_header, method=method) for t in raw
    )
    return coerced, "known"


def _policy_matches(
    policy: AgentPolicyRecord,
    *,
    role: str,
    tool: str,
    targets: Sequence[ToolCallTarget],
    blindness: _TargetsBlindness,
    method: str | None,
) -> bool:
    """True when *policy* covers this call (ALL of its filters must match).

    ``role`` and ``tool`` compare exactly. ``host_glob`` and ``method`` are
    judged against the targets: a policy matches when AT LEAST ONE target
    matches both of them together (one target's host with that same target's
    method), which is the only reading that cannot be gamed by pairing the
    host of target A with the method of target B.

    A ``local`` tool never matches a host or method filter (it sends no
    traffic). A ``blind`` ``request`` call, or one that names no method,
    matches any ``host_glob``/``method`` filter: the safe reading hardens, it
    never skips the policy.
    """
    if not policy.enabled:
        return False
    if policy.role is not None and policy.role != role:
        return False
    if policy.tool is not None and policy.tool != tool:
        return False
    if policy.host_glob is None and policy.method is None:
        return True
    if blindness == "local":
        # A local tool sends no traffic: a host/method filter cannot reach it.
        return False
    if blindness == "blind" or not targets:
        return True
    pattern = _normalize_host(policy.host_glob) if policy.host_glob is not None else None
    wanted_method = policy.method.upper() if policy.method is not None else None
    for target in targets:
        if wanted_method is not None:
            target_method = target.method or method
            if target_method is None:
                return True  # cannot know the method: harden
            if target_method.upper() != wanted_method:
                continue
        if pattern is not None and not any(
            fnmatch.fnmatchcase(host, pattern) for host in _host_candidates(target)
        ):
            continue
        return True
    return False


def fold_decision(decisions: Sequence[str]) -> str:
    """The strictest of *decisions* (``deny`` > ``ask`` > ``allow``)."""
    best = "allow"
    for decision in decisions:
        if DECISION_ORDER.get(decision, 2) > DECISION_ORDER[best]:
            best = decision
    return best


def _fold_candidates(candidates: Sequence[_Candidate]) -> _Candidate:
    """The strictest candidate; ties keep the FIRST one (deterministic order)."""
    best = candidates[0]
    for candidate in candidates[1:]:
        if DECISION_ORDER.get(candidate.decision, 2) > DECISION_ORDER[best.decision]:
            best = candidate
    return best


async def calculate_effective_permission(
    definition: ToolDefinition,
    validated: Any,
    *,
    role: str,
    tool: str,
    get_role_mode: Callable[[str, str], Any],
    policies: Sequence[AgentPolicyRecord] = (),
    consult_hooks: Callable[[Mapping[str, Any]], Any] | None = None,
    hook_event: Mapping[str, Any] | None = None,
    max_mode: Literal["ask", "allow"] | None = None,
) -> EffectivePermission:
    """The ONE effective-permission function (tasks 3.3 + the lot-7 ceiling).

    Called by the specialist loop for a fresh call and AGAIN when a paused call
    resumes after a human approval: same inputs, same fold, so an approval
    already given never rescues a call that is ``deny`` now.

    Reads exactly three sources, all at call time:

    1. the role mode (:meth:`AgentsStorage.get_tool_mode`, a missing row or a
       read that raises is ``deny``);
    2. every enabled policy that covers the call (role + tool equality,
       ``host_glob``/``method`` against the call's real targets);
    3. every ``pre_tool`` hook, through :func:`lifecycle.consult_pre_tool`
       (a raising hook, an invalid verdict or a failing consultation is
       ``deny``).

    Then ``max_mode`` caps the result: ``"ask"`` turns an ``allow`` into
    ``ask``; anything already at ``ask``/``deny`` is untouched, and
    ``"allow"`` (or ``None``) is no ceiling. Nothing can ever raise a
    decision: a hook or policy that allows leaves a role ``deny`` in place.

    Args:
        definition: The tool being called.
        validated: Its validated arguments (fed to ``definition.targets``).
        role: Role key of the calling task.
        tool: Tool name (same as ``definition.name``).
        get_role_mode: ``role, tool -> mode`` reader (``AgentsStorage.get_tool_mode``).
            May be sync or async; a call that raises is ``deny``.
        policies: Policies to fold in (disabled rows are skipped here too).
        consult_hooks: ``event_data -> (decision, reason)``, normally
            :func:`lifecycle.consult_pre_tool`. A raise is ``deny``.
        hook_event: The ``pre_tool`` event data (ids/types only).
        max_mode: Optional per-tool ceiling (lot 7): ``"ask"`` caps an
            ``allow`` at ``ask``; ``"allow"`` (or None) is no ceiling.

    Returns:
        :class:`EffectivePermission` with the strictest decision and its source.
    """
    targets, blindness = call_targets(definition, validated)
    method = call_method(validated)

    # 1) Role mode (a missing row is ``deny`` -- the catalog is opt-in).
    try:
        raw_mode = get_role_mode(role, tool)
        if asyncio.iscoroutine(raw_mode):
            raw_mode = await raw_mode
        role_mode = raw_mode if isinstance(raw_mode, str) and raw_mode in DECISION_ORDER else "deny"
    except Exception:
        logger.warning("reading the role mode for %s/%s failed; denying", role, tool, exc_info=True)
        return EffectivePermission(
            decision="deny", source="storage_error", reason="could not read the role permission"
        )
    candidates: list[_Candidate] = [_Candidate(decision=role_mode, source="role")]
    if role_mode != "allow":
        candidates[0] = _Candidate(
            decision=role_mode,
            source="role",
            reason="tool not permitted for this role" if role_mode == "deny" else None,
        )

    # 2) Policies covering the call.
    for policy in policies:
        if not _policy_matches(
            policy, role=role, tool=tool, targets=targets, blindness=blindness, method=method
        ):
            continue
        candidates.append(
            _Candidate(
                decision=policy.effect,
                source="policy",
                policy_id=policy.id,
                reason=policy.reason or f"policy {policy.id}",
            )
        )

    # 3) pre_tool hooks (fail closed).
    if consult_hooks is not None:
        try:
            hook_result = consult_hooks(hook_event or {})
            if asyncio.iscoroutine(hook_result):
                hook_result = await hook_result
        except Exception:
            logger.warning("pre_tool consultation failed for %s/%s; denying", role, tool, exc_info=True)
            hook_decision, hook_reason = "deny", "pre_tool hooks failed"
        else:
            hook_decision = "allow"
            hook_reason = None
            if isinstance(hook_result, tuple) and len(hook_result) == 2:
                raw_decision, raw_reason = hook_result
                if isinstance(raw_decision, str) and raw_decision in DECISION_ORDER:
                    hook_decision = raw_decision
                else:
                    hook_decision = "deny"
                    raw_reason = None
                hook_reason = raw_reason if isinstance(raw_reason, str) else None
            else:
                hook_decision = "deny"
        if hook_decision != "allow":
            # ``consult_pre_tool`` names the deciding hook as ``observer`` and
            # appends ``:raised`` / ``:invalid`` when that hook failed instead
            # of returning a verdict. Keep the NAME clean in ``hook_name`` and
            # the cause in ``reason`` (the same split the payload carries).
            hook_name, cause = _split_hook_reason(hook_reason)
            if cause is not None:
                reason_text = f"pre_tool hook {hook_name} failed ({cause})"
            elif hook_name is not None:
                reason_text = f"pre_tool hook {hook_name} refused"
            else:
                reason_text = "pre_tool hook refused"
            candidates.append(
                _Candidate(
                    decision=hook_decision,
                    source="hook",
                    hook_name=hook_name,
                    reason=reason_text,
                )
            )

    # 4) Fold: the strictest wins; ties keep the FIRST term seen (role, then
    # policy, then hook) so the source is deterministic.
    best = _fold_candidates(candidates)
    decision = best.decision
    source = best.source
    policy_id = best.policy_id
    hook_name = best.hook_name
    reason_text = best.reason

    # 5) Per-tool ceiling (lot 7): only lowers an ``allow`` to ``ask``.
    if max_mode == "ask" and decision == "allow":
        decision = "ask"
        source = "ceiling"
        policy_id = None
        hook_name = None
        reason_text = "tool permission is capped at ask"

    return EffectivePermission(
        decision=decision,  # type: ignore[arg-type]  # validated membership above
        source=source,  # type: ignore[arg-type]
        source_id=str(policy_id) if policy_id is not None else hook_name,
        reason=reason_text,
        policy_id=policy_id,
        hook_name=hook_name,
    )


__all__ = [
    "DECISION_ORDER",
    "MAX_FILTER_CHARS",
    "MAX_REASON_CHARS",
    "POLICY_EFFECTS",
    "AgentPoliciesStorage",
    "AgentPolicyORM",
    "AgentPolicyRecord",
    "EffectivePermission",
    "PolicyInput",
    "PolicyValidationError",
    "ToolCallTarget",
    "calculate_effective_permission",
    "call_targets",
    "fold_decision",
    "validate_policy",
]
