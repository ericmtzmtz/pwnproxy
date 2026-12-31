"""In-process lifecycle events for pwnagent (design D8, task 3.1).

A process-wide registry of observers, modelled on
:mod:`pwnproxy.services.hunt.hooks` (a ``dict`` keyed by observer name, sync
or async callables, a no-op unregister). Seven events exist:

``run_started``, ``message_received``, ``task_created``, ``pre_tool``,
``post_tool``, ``task_finished`` and ``turn_finished``.

Subscribe / unsubscribe
-----------------------

.. code-block:: python

    from pwnproxy.services.pwnagent import lifecycle

    async def on_task_finished(event: lifecycle.LifecycleEvent) -> None:
        ...

    lifecycle.subscribe("notifications", "task_finished", on_task_finished)
    lifecycle.unsubscribe("notifications", "task_finished")
    lifecycle.unsubscribe_all("notifications")   # drop every event of one observer

Registering the same observer name twice REPLACES the previous callable (same
rule as hunt's ``register_run_hooks``: an app reload re-registers
idempotently). One observer name may listen to several events. ``subscribed``
is a diagnostics/tests helper; ``reset`` clears the whole registry (tests).

Ordering, failures and commits
------------------------------

Observers run **after the commit**: every emit site in this codebase calls
:func:`emit` only once the row it describes is durable (the loop's
``post_tool`` after the tool ran and the checkpoint was written; the
service's ``task_created``/``message_received`` after ``commit()``; the turn's
``turn_finished``/``task_finished`` after the task/turn rows are written).
``run_started`` fires **once per pwnagent-origin run**, right after the commit
that creates it (the kick): NOT on every claimed turn (a 20-turn run starts
once), so a subscriber counting runs is not miscounted.

- **Observers never raise into the caller.** A failing (or non-JSON-able)
  observer is logged with :func:`logging.Logger.exception` and the next one
  still runs; the emitting task continues with its own result.
- **``pre_tool`` is the one decision event.** :func:`consult_pre_tool`
  collects every registered hook's verdict; the effective answer is the most
  strict of them, in the order ``deny`` > ``ask`` > ``allow`` (see
  :func:`~pwnproxy.services.pwnagent.permissions.calculate_effective_permission`,
  the one function that folds them together with the role mode and the
  policies). A hook that raises, returns something other than one of the
  three modes, or is not callable counts as ``deny`` and logs the reason.

Event payloads: exact contents
------------------------------

Every event carries identifiers, a type and nothing else. **Never** an HTTP
body, an HTTP header, a URL with query string, a tool argument value, a chat
message body or any credential: a subscriber (notifications, lot 5; metrics,
lot 8) may ship these fields over the network, so the contract is "ids and
types only". Each event is a :class:`LifecycleEvent` whose ``data`` is a
frozen mapping with exactly these keys:

=================  ==========================================================================
event              ``data`` keys
=================  ==========================================================================
``run_started``    ``run_id`` (str), ``origin`` (str, hunt run origin), ``trigger`` (str)
``message_received``  ``run_id`` (str or None), ``message_id`` (int), ``author_kind``
                   (``"human"``/``"agent"``/``"system"``/``"external"``), ``kind``
                   (``"text"``/``"question"``/``"card"``/``"progress"``/``"system"``),
                   ``author`` (participant name, role key or ``"system"``)
``task_created``   ``run_id`` (str), ``task_id`` (str), ``role`` (role key),
                   ``created_by`` (participant name or ``"agent:orchestrator"``)
``pre_tool``       ``task_id`` (str), ``run_id`` (str), ``role`` (role key), ``tool``
                   (tool name) -- sent to hook observers; the verdict is their return
                   value, not part of the event
``post_tool``      ``task_id`` (str), ``run_id`` (str), ``role`` (role key), ``tool``
                   (tool name), ``ok`` (bool: the handler returned ``ToolResult.ok``;
                   False when it raised or the call was refused/denied)
``task_finished``  ``run_id`` (str), ``task_id`` (str), ``role`` (role key), ``status``
                   (final task status: ``done``/``discarded``/``blocked``)
``turn_finished``  ``run_id`` (str), ``turn_id`` (int), ``state``
                   (``done``/``failed``/``cancelled``), ``cost_usd`` (float or None),
                   ``cost_unknown_calls`` (int), ``model`` (str or None)
=================  ==========================================================================

The loop additionally emits ``post_tool`` with ``ok=False`` when a call was
**refused before the handler ran**: denied by permissions, or refused by the
session scope gate. The tool never ran, so a post-event lets metrics count
refusals without a second vocabulary. ``pre_tool`` is not emitted from the
loop directly -- :func:`consult_pre_tool` runs the hooks as part of computing
the effective permission.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Literal

logger = logging.getLogger(__name__)

#: The seven lifecycle events (design D8, spec ``agent-lifecycle-policies``).
RUN_STARTED = "run_started"
MESSAGE_RECEIVED = "message_received"
TASK_CREATED = "task_created"
PRE_TOOL = "pre_tool"
POST_TOOL = "post_tool"
TASK_FINISHED = "task_finished"
TURN_FINISHED = "turn_finished"

#: All event names, as a membership set (``emit`` rejects anything else).
EVENT_NAMES: frozenset[str] = frozenset(
    {
        RUN_STARTED,
        MESSAGE_RECEIVED,
        TASK_CREATED,
        PRE_TOOL,
        POST_TOOL,
        TASK_FINISHED,
        TURN_FINISHED,
    }
)

#: ``pre_tool`` hook verdicts, most strict first.
PreToolDecision = Literal["deny", "ask", "allow"]
PRE_TOOL_DECISIONS: frozenset[str] = frozenset({"deny", "ask", "allow"})


@dataclass(frozen=True)
class LifecycleEvent:
    """One emitted lifecycle event: its name and its ids/types-only payload."""

    name: str
    data: Mapping[str, Any] = field(default_factory=dict)


#: Observer signature: ``(event) -> None | Awaitable[None]``.
Observer = Callable[[LifecycleEvent], "Any | Awaitable[Any]"]
#: ``pre_tool`` hook signature: ``(event) -> PreToolDecision | Awaitable[...]``.
PreToolHook = Callable[[LifecycleEvent], "str | Awaitable[str]"]

_REGISTRY: dict[str, dict[str, Callable[..., Any]]] = {}


def subscribe(observer: str, event: str, fn: Observer | PreToolHook) -> None:
    """Register *fn* for *event* under *observer* (replaces a previous one).

    Args:
        observer: Observer name (for example ``"notifications"`` or
            ``"metrics"``). Registering the same name for the same event again
            replaces the previous callable.
        event: One of :data:`EVENT_NAMES`.
        fn: Callable taking a :class:`LifecycleEvent`. Sync or async.

    Raises:
        ValueError: *event* is not a lifecycle event name, or *fn* is not
            callable.
    """
    if event not in EVENT_NAMES:
        raise ValueError(f"unknown lifecycle event {event!r}; expected one of {sorted(EVENT_NAMES)}")
    if not callable(fn):
        raise ValueError(f"observer for {event!r} must be callable")
    _REGISTRY.setdefault(event, {})[observer] = fn


def unsubscribe(observer: str, event: str) -> None:
    """Remove *observer*'s callable for *event* (no-op when not registered)."""
    handlers = _REGISTRY.get(event)
    if handlers is not None:
        handlers.pop(observer, None)


def unsubscribe_all(observer: str) -> None:
    """Remove *observer* from every event (no-op when not registered)."""
    for handlers in _REGISTRY.values():
        handlers.pop(observer, None)


def reset() -> None:
    """Drop every observer of every event (tests / process teardown)."""
    _REGISTRY.clear()


def subscribed() -> dict[str, tuple[str, ...]]:
    """``{event: (observer names, ...)}`` for events with at least one observer."""
    return {event: tuple(handlers) for event, handlers in _REGISTRY.items() if handlers}


async def _call_maybe_async(fn: Callable[..., Any], event: LifecycleEvent) -> Any:
    result = fn(event)
    if inspect.isawaitable(result):
        return await result
    return result


async def emit(name: str, data: Mapping[str, Any]) -> None:
    """Fire an observer event: call every subscriber, never raise.

    A subscriber that raises is logged and skipped; the next one still runs.
    Callers invoke this only AFTER their write committed.

    Args:
        name: One of :data:`EVENT_NAMES`; *any* name is accepted at runtime
            (a typo simply reaches nobody) so an emit site can never blow up
            the task it reports on.
        data: The ids/types-only mapping described in the module docstring.
    """
    handlers = list(_REGISTRY.get(name, {}).values())
    if not handlers:
        return
    event = LifecycleEvent(name=name, data=MappingProxyType(dict(data)))
    for fn in handlers:
        try:
            await _call_maybe_async(fn, event)
        except Exception:
            logger.exception("lifecycle observer for %s failed", name)


async def consult_pre_tool(data: Mapping[str, Any]) -> tuple[PreToolDecision, str | None]:
    """Ask every ``pre_tool`` hook; return the strictest verdict and a reason.

    Never raises. A hook that raises, returns something other than ``allow``,
    ``ask`` or ``deny``, or was registered as a non-callable counts as
    ``deny`` (fail closed) with a reason naming it. Every hook is consulted
    (no short-circuit) so the reason can name the first ``deny``; the fold is
    in :func:`~pwnproxy.services.pwnagent.permissions.calculate_effective_permission`,
    which re-applies the same order.
    """
    handlers = _REGISTRY.get(PRE_TOOL, {})
    if not handlers:
        return "allow", None
    event = LifecycleEvent(name=PRE_TOOL, data=MappingProxyType(dict(data)))
    decided: PreToolDecision = "allow"
    reason: str | None = None
    for observer, fn in list(handlers.items()):
        verdict_obj: Any
        try:
            verdict_obj = await _call_maybe_async(fn, event)
        except Exception as exc:
            logger.warning(
                "pre_tool hook %r raised; denying the call (%s)", observer, type(exc).__name__, exc_info=True
            )
            verdict: PreToolDecision = "deny"
            verdict_reason = f"{observer}:raised"
        else:
            if not isinstance(verdict_obj, str) or verdict_obj not in PRE_TOOL_DECISIONS:
                logger.warning(
                    "pre_tool hook %r returned %r; denying the call", observer, verdict_obj
                )
                verdict = "deny"
                verdict_reason = f"{observer}:invalid"
            else:
                verdict = verdict_obj  # type: ignore[assignment]  # membership checked just above
                verdict_reason = observer
        if _STRICTNESS[verdict] > _STRICTNESS[decided]:
            decided = verdict
            reason = verdict_reason
    return decided, reason


_STRICTNESS: dict[str, int] = {"allow": 0, "ask": 1, "deny": 2}


__all__ = [
    "EVENT_NAMES",
    "MESSAGE_RECEIVED",
    "POST_TOOL",
    "PRE_TOOL",
    "PRE_TOOL_DECISIONS",
    "PreToolDecision",
    "RUN_STARTED",
    "TASK_CREATED",
    "TASK_FINISHED",
    "TURN_FINISHED",
    "LifecycleEvent",
    "consult_pre_tool",
    "emit",
    "reset",
    "subscribe",
    "subscribed",
    "unsubscribe",
    "unsubscribe_all",
]
