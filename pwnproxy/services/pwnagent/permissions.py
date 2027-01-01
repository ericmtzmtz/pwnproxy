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
import json
import logging
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import Boolean, Integer, String, Text, delete, select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker
from sqlalchemy.orm import Mapped, mapped_column

from pwnproxy.services.agents.storage import AgentsBase, AgentsStorage
from pwnproxy.services.pwnagent.request_method import (
    RequestMethod,
    repeater_send_method,
    replay_flow_method,
)
from pwnproxy.services.pwnagent.tool_contract import RequestTarget, ToolDefinition
from pwnproxy.services.session.host_judgment import host_part, url_host

logger = logging.getLogger(__name__)

#: Policy effects allowed (``allow`` is rejected: a policy only hardens).
POLICY_EFFECTS: frozenset[str] = frozenset({"ask", "ask_person", "deny"})

#: Order, most strict first (same fold as lifecycle's hooks).
#: ``ask_person`` is stricter than ``ask`` (it goes to a person even in an
#: autonomous run) and softer than ``deny``.
DECISION_ORDER: dict[str, int] = {"allow": 0, "ask": 1, "ask_person": 2, "deny": 3}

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
    #: Design D8 «everything except»: a JSON list of uppercased HTTP methods;
    #: ``None`` = not a method-exclusion policy. Covers every call whose method
    #: is NOT in the list or cannot be determined. Exclusive with ``method``.
    except_methods: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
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
    except_methods: tuple[str, ...] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "role": self.role,
            "tool": self.tool,
            "host_glob": self.host_glob,
            "method": self.method,
            "except_methods": list(self.except_methods) if self.except_methods is not None else None,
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
    except_methods: tuple[str, ...] | None = None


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


def _method_token(value: str, *, name: str) -> str:
    """One HTTP method filter: letters only, at most 16 chars, uppercased."""
    if not value.isalpha() or len(value) > 16:
        raise PolicyValidationError(f"{name} must be an HTTP method token (letters, up to 16 chars)")
    return value.upper()


def validate_policy(
    *,
    role: str | None = None,
    tool: str | None = None,
    host_glob: str | None = None,
    method: str | None = None,
    except_methods: Sequence[str] | None = None,
    effect: str = "deny",
    reason: str | None = "",
    enabled: bool = True,
) -> PolicyInput:
    """Validate and normalize one policy; raise :class:`PolicyValidationError`.

    Rules (spec ``agent-lifecycle-policies`` + design D8):
    - at least ONE filter (role, tool, host_glob, method, except_methods);
    - ``effect`` only ``ask``/``ask_person``/``deny``;
    - ``method`` a method token (letters, up to 16 chars);
    - ``except_methods`` a NON-EMPTY list of method tokens, exclusive with
      ``method``; uppercased and deduplicated (first occurrence order);
    - ``host_glob`` is a host-only pattern: no scheme, port, path or spaces
      (``https://pay.example.test`` would never match and the author would
      think the target was protected);
    - ``reason`` up to :data:`MAX_REASON_CHARS` chars.
    """
    role_value = _clean_optional(role, "role")
    tool_value = _clean_optional(tool, "tool")
    host_value = _clean_optional(host_glob, "host_glob")
    method_value = _clean_optional(method, "method")
    except_value = _clean_except_methods(except_methods)
    if (
        role_value is None
        and tool_value is None
        and host_value is None
        and method_value is None
        and except_value is None
    ):
        raise PolicyValidationError(
            "a policy needs at least one filter: role, tool, host_glob, method or except_methods"
        )
    if not isinstance(effect, str) or effect not in POLICY_EFFECTS:
        raise PolicyValidationError("effect must be 'ask', 'ask_person' or 'deny'")
    if host_value is not None:
        host_value = validate_host_glob(host_value)
    if method_value is not None:
        method_value = _method_token(method_value, name="method")
    if method_value is not None and except_value is not None:
        raise PolicyValidationError("method and except_methods are mutually exclusive")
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
        except_methods=except_value,
    )


def _clean_except_methods(value: Sequence[str] | None) -> tuple[str, ...] | None:
    """Validate the ``except_methods`` list: non-empty, tokens only, deduplicated.

    ``None`` means the policy is not a method-exclusion one. A non-list, an
    empty list, a blank or non-token item all raise: a list that looks like a
    protection and would never match is refused (same rule as ``host_glob``).
    """
    if value is None:
        return None
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise PolicyValidationError("except_methods must be a list of HTTP method tokens")
    if not value:
        raise PolicyValidationError("except_methods must not be empty (use method for one method)")
    methods: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise PolicyValidationError("except_methods must be a list of HTTP method tokens")
        token = _method_token(item.strip(), name="except_methods")
        if token not in methods:
            methods.append(token)
    return tuple(methods)


def _decode_except_methods(raw: str | None) -> tuple[str, ...] | None:
    """Read the stored JSON list back (``None`` when absent or unreadable)."""
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        logger.warning("unreadable except_methods column; treating the policy as a method exclusion")
        return None
    if not isinstance(data, list):
        return None
    return tuple(str(item).upper() for item in data if isinstance(item, str) and item.strip())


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
        except_methods=_decode_except_methods(row.except_methods),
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
        """Create ``agent_policies`` and apply the additive migration.

        Delegates to :meth:`AgentsStorage.create_table` so an old ``agents.db``
        whose ``agent_policies`` table predates ``except_methods`` gains the
        column even when nobody opened the role catalog first. Idempotent.
        """
        if self._ready:
            return
        async with self._lock:
            if not self._ready:
                await AgentsStorage(self._engine).create_table()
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
                except_methods=(
                    json.dumps(list(policy.except_methods))
                    if policy.except_methods is not None
                    else None
                ),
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
            row.except_methods = (
                json.dumps(list(policy.except_methods)) if policy.except_methods is not None else None
            )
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

    ``requires_person`` (design D8) is True when the winning term is an
    ``ask_person`` policy: the question always goes to a person, even in an
    autonomous run. ``decision`` stays ``"ask"`` so the loop needs no change
    today (every ask already pauses for a person); task 2.12 reads the field.

    ``method`` and ``url`` are the request AS RESOLVED by the same
    :class:`_CallView` the verdict was folded from (never a second read of
    the stored flow): ``method`` is the view's method, ``None`` when it is
    ambiguous or unknown; ``url`` is the first target's URL, ``None`` when the
    call named no target. A local tool has both ``None``. They are what the
    approver needs to answer the pause without reading the flow again.
    """

    decision: Literal["allow", "ask", "deny"]
    source: Literal["role", "policy", "hook", "ceiling", "storage_error"]
    source_id: str | None = None
    reason: str | None = None
    policy_id: int | None = None
    hook_name: str | None = None
    requires_person: bool = False
    method: str | None = None
    url: str | None = None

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
    #: True when this term's decision is an ``ask_person`` (design D8).
    requires_person: bool = False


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


def _flow_reader_for(definition: ToolDefinition) -> Any:
    """The reader used to read a replay's stored flow: the tool definition's own
    (set by :func:`~pwnproxy.services.pwnagent.tools.build_tool_registry`)."""
    return getattr(definition, "flow_reader", None)


@dataclass(frozen=True)
class _CallView:
    """What the policy fold knows about one call's destination and method."""

    targets: tuple[ToolCallTarget, ...] = ()
    blindness: _TargetsBlindness = "local"
    method: str | None = None
    hosts: tuple[str, ...] = ()
    #: True when the request is ambiguous (override header/parameter or a
    #: GET/HEAD with a body): the method counts as unknown (design D8).
    ambiguous: bool = False

    @property
    def url(self) -> str | None:
        """The first target's URL, or ``None`` when the call names none."""
        return self.targets[0].url or None if self.targets else None


def _read_call_view(definition: ToolDefinition, validated: Any) -> _CallView:
    """The synchronous view: the arguments' own method plus the targets.

    Anything that needs the stored flow (``replay_flow`` without a ``method``
    or ``url`` argument) is filled by :func:`_resolve_call_view`.
    """
    if definition.tool_class != "request" or definition.targets is None:
        return _CallView()
    try:
        raw: tuple[RequestTarget, ...] = definition.targets(validated)
    except Exception:
        logger.debug("target extractor for %s raised; policy matching is blind", definition.name, exc_info=True)
        return _CallView(blindness="blind")
    if not raw:
        return _CallView(blindness="blind")
    method = call_method(validated)
    if method is None:
        method = _raw_request_method(validated)
    targets = tuple(
        ToolCallTarget(url=t.url, host_header=t.host_header, method=method) for t in raw
    )
    return _CallView(targets=targets, blindness="known", method=method)


async def _resolve_call_view(
    definition: ToolDefinition, validated: Any, flow_reader: Any = None
) -> _CallView:
    """The view that judges policies: the arguments PLUS the merged final request.

    ``replay_flow`` without an explicit ``method``/``url`` reads the stored
    flow (method, URL, inner headers and body) before deciding, and both
    ``replay_flow`` and ``repeater_send`` treat an override header, a
    ``_method`` parameter or a GET/HEAD with a body as an UNKNOWN method
    (:func:`~pwnproxy.services.pwnagent.request_method.replay_flow_method`,
    repeated on every judgement, so an approved call that resumes is judged
    against the same method it will send).
    """
    view = _read_call_view(definition, validated)
    if definition.tool_class != "request":
        return view
    name = definition.name
    if name == "replay_flow":
        merged = await replay_flow_method(
            validated, flow_reader=flow_reader or _flow_reader_for(definition)
        )
    elif name == "repeater_send":
        merged = await repeater_send_method(validated)
    else:
        return view
    return _merge_view(view, merged)


def _merge_view(view: _CallView, merged: RequestMethod) -> _CallView:
    """Combine the arguments' view with the merged final request's method.

    The targets stay the arguments' own when the extractor read them (the
    loop's scope gate reads the same extractor); the method and the hosts come
    from the merged final request, because those are what the replay sends.
    When the arguments named no target (``replay_flow`` without ``url``) the
    stored flow's URL and hosts become the target, so a ``host_glob`` filter
    sees the real host instead of matching blind.
    """
    method = None if merged.ambiguous else merged.method
    targets = view.targets
    blindness = view.blindness
    if blindness != "known" and (merged.hosts or merged.url):
        if merged.hosts:
            targets = tuple(
                ToolCallTarget(url=merged.url or "", host_header=host, method=None)
                for host in merged.hosts
            )
        else:
            targets = (ToolCallTarget(url=merged.url or "", host_header=None, method=None),)
        blindness = "known"
    coerced = tuple(
        ToolCallTarget(url=t.url, host_header=t.host_header, method=method) for t in targets
    )
    return _CallView(
        targets=coerced,
        blindness=blindness,
        method=method,
        hosts=merged.hosts,
        ambiguous=merged.ambiguous,
    )


async def call_targets_async(
    definition: ToolDefinition, validated: Any, *, flow_reader: Any = None
) -> tuple[tuple[ToolCallTarget, ...], _TargetsBlindness]:
    """:func:`call_targets`, with the stored flow of a replay read first."""
    view = await _resolve_call_view(definition, validated, flow_reader)
    return view.targets, view.blindness


def call_targets(
    definition: ToolDefinition, validated: Any
) -> tuple[tuple[ToolCallTarget, ...], _TargetsBlindness]:
    """Read the (synchronous) policy view of a call's destination.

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
    method). The stored flow of a ``replay_flow`` is read by the async
    judgement (:func:`calculate_effective_permission`); this helper stays for
    callers that only need the arguments' own view.
    """
    view = _read_call_view(definition, validated)
    return view.targets, view.blindness


def _policy_matches(
    policy: AgentPolicyRecord,
    *,
    role: str,
    tool: str,
    targets: Sequence[ToolCallTarget],
    blindness: _TargetsBlindness,
    method: str | None,
    hosts: tuple[str, ...] = (),
    ambiguous: bool = False,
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

    ``except_methods`` (design D8) counts as a method filter: the policy covers
    every call whose method is NOT in the list or cannot be determined (an
    ambiguous request -- override header, ``_method`` parameter or a GET/HEAD
    with a body -- is an unknown method). An empty list never matches.
    """
    if not policy.enabled:
        return False
    if policy.role is not None and policy.role != role:
        return False
    if policy.tool is not None and policy.tool != tool:
        return False
    if (
        policy.host_glob is None
        and policy.method is None
        and policy.except_methods is None
    ):
        return True
    if blindness == "local":
        # A local tool sends no traffic: a host/method filter cannot reach it.
        return False
    if blindness == "blind" or not targets:
        # The destination is unknown: any host/method filter matches (the safe
        # reading hardens, it never skips the policy).
        return True
    pattern = _normalize_host(policy.host_glob) if policy.host_glob is not None else None
    wanted_method = policy.method.upper() if policy.method is not None else None
    except_set = (
        {item.upper() for item in policy.except_methods}
        if policy.except_methods is not None
        else None
    )
    if except_set is not None and not except_set:
        return False  # an empty exclusion list never matches anything
    # The method is unknown: an override header, a ``_method`` parameter, a
    # GET/HEAD with a body, an unreadable stored flow or a call that names no
    # method. The host filter still has to match, and then BOTH ``method`` and
    # ``except_methods`` count the call as covered (the safe reading hardens,
    # it never skips the policy).
    method_unknown = ambiguous or (method is None and not any(t.method is not None for t in targets))
    for target in targets:
        target_hosts = _host_candidates(target)
        if not target_hosts and hosts:
            target_hosts = hosts
        if pattern is not None and not any(
            fnmatch.fnmatchcase(host, pattern) for host in target_hosts
        ):
            continue
        if method_unknown:
            return True
        target_method = target.method if target.method is not None else method
        if target_method is None:
            return True
        if wanted_method is not None and target_method.upper() != wanted_method:
            continue
        if except_set is not None and target_method.upper() in except_set:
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
    flow_reader: Any = None,
) -> EffectivePermission:
    """The ONE effective-permission function (tasks 3.3 + the lot-7 ceiling).

    Called by the specialist loop for a fresh call and AGAIN when a paused call
    resumes after a human approval: same inputs, same fold, so an approval
    already given never rescues a call that is ``deny`` now.

    Reads exactly three sources, all at call time:

    1. the role mode (:meth:`AgentsStorage.get_tool_mode`, a missing row or a
       read that raises is ``deny``);
    2. every enabled policy that covers the call (role + tool equality,
       ``host_glob``/``method``/``except_methods`` against the call's real
       targets);
    3. every ``pre_tool`` hook, through :func:`lifecycle.consult_pre_tool`
       (a raising hook, an invalid verdict or a failing consultation is
       ``deny``).

    Then ``max_mode`` caps the result: ``"ask"`` turns an ``allow`` into
    ``ask``; anything already at ``ask``/``ask_person``/``deny`` is untouched,
    and ``"allow"`` (or ``None``) is no ceiling. Nothing can ever raise a
    decision: a hook or policy that allows leaves a role ``deny`` in place,
    and an ``ask_person`` stays ``ask_person`` (it becomes ``decision="ask"``
    with ``requires_person=True``).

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
        flow_reader: ``flow_id -> flow mapping | None`` used to read the stored
            flow of a ``replay_flow`` call before judging it (design D8). May be
            sync or async. Without it the replay's method is unknown and a
            method/``except_methods`` policy matches (the safe reading).

    Returns:
        :class:`EffectivePermission` with the strictest decision and its source.
    """
    view = await _resolve_call_view(definition, validated, flow_reader)
    targets = view.targets
    blindness = view.blindness
    method = view.method
    ambiguous = view.ambiguous
    hosts = view.hosts
    resolved_url = view.url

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
            policy,
            role=role,
            tool=tool,
            targets=targets,
            blindness=blindness,
            method=method,
            hosts=hosts,
            ambiguous=ambiguous,
        ):
            continue
        candidates.append(
            _Candidate(
                decision=policy.effect,
                source="policy",
                policy_id=policy.id,
                reason=policy.reason or f"policy {policy.id}",
                requires_person=policy.effect == "ask_person",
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
    # policy, then hook) so the source is deterministic. ``ask_person`` is
    # stricter than ``ask`` and softer than ``deny``.
    best = _fold_candidates(candidates)
    folded = best.decision
    source = best.source
    policy_id = best.policy_id
    hook_name = best.hook_name
    reason_text = best.reason
    requires_person = folded == "ask_person"

    # 5) Per-tool ceiling (lot 7): only lowers an ``allow`` to ``ask``.
    if max_mode == "ask" and folded == "allow":
        folded = "ask"
        source = "ceiling"
        policy_id = None
        hook_name = None
        reason_text = "tool permission is capped at ask"

    # The loop acts on ``allow``/``ask``/``deny``; ``ask_person`` reaches it as
    # ``ask`` with ``requires_person`` True (task 2.12 will read the flag).
    decision = "ask" if folded == "ask_person" else folded

    return EffectivePermission(
        decision=decision,  # type: ignore[arg-type]  # validated membership above
        source=source,  # type: ignore[arg-type]
        source_id=str(policy_id) if policy_id is not None else hook_name,
        reason=reason_text,
        policy_id=policy_id,
        hook_name=hook_name,
        requires_person=requires_person,
        method=method,
        url=resolved_url,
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
    "call_targets_async",
    "fold_decision",
    "validate_policy",
]
