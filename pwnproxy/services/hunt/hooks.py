"""In-process lifecycle hooks for a hunt run's close and abandonment (D12).

hunt exposes a per-process registry of hooks so a consumer in the SAME
process — today only ``pwnagent`` (its own design D17) — can participate in a
run's close and abandonment without hunt knowing anything about the
consumer's own tables. hunt remains the only writer of ``hunt_runs``: hooks
react to a change already decided, they never decide it.

Registering under the same ``name`` replaces the previous registration, so a
consumer re-registering after an app reload is idempotent. Hooks are
consulted/run once, at app lifespan scope (not per session): a hook resolves
the active session itself, exactly like the hunt service does, at call time.

Only same-process: there are no hooks between processes or through Redis.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

#: ``can_abandon(run_id) -> bool`` (sync or async). Consulted by the lazy
#: abandonment sweep (D3.1) only while a run is ``running`` and already past
#: ``HUNT_STALE_MINUTES``. ``False`` vetoes the abandonment of that run.
CanAbandonHook = Callable[[str], "bool | Awaitable[bool]"]

#: ``on_close(conn, run_id, status)``: runs inside the SAME write transaction
#: and connection as ``POST /close``, after the status write and the
#: pending-approval cancellation. Sync or async.
OnCloseHook = Callable[[Any, str, str], "None | Awaitable[None]"]

#: ``on_abandon(conn, run_id)``: runs inside the SAME write transaction and
#: connection as the abandonment. Sync or async.
OnAbandonHook = Callable[[Any, str], "None | Awaitable[None]"]


@dataclass(frozen=True)
class _RunHooks:
    """One consumer's registered hooks (any may be ``None``)."""

    name: str
    can_abandon: CanAbandonHook | None = None
    on_close: OnCloseHook | None = None
    on_abandon: OnAbandonHook | None = None


_REGISTRY: dict[str, _RunHooks] = {}


def register_run_hooks(
    name: str,
    *,
    can_abandon: CanAbandonHook | None = None,
    on_close: OnCloseHook | None = None,
    on_abandon: OnAbandonHook | None = None,
) -> None:
    """Register (or replace) one consumer's lifecycle hooks (D12).

    Args:
        name: Consumer name (for example ``"pwnagent"``). Re-registering
            under the same name replaces the previous hooks — idempotent
            across an app restart/reload.
        can_abandon: Consulted by the lazy abandonment sweep (D3.1) while a
            run is ``running`` and already past ``HUNT_STALE_MINUTES``.
        on_close: Runs inside the ``POST /close`` transaction, after the
            status write and the pending-approval cancellation.
        on_abandon: Runs inside the abandonment transaction.
    """
    _REGISTRY[name] = _RunHooks(
        name=name, can_abandon=can_abandon, on_close=on_close, on_abandon=on_abandon
    )


def unregister_run_hooks(name: str) -> None:
    """Remove a consumer's hooks, if registered (no-op otherwise)."""
    _REGISTRY.pop(name, None)


def registered_names() -> tuple[str, ...]:
    """Names currently registered (diagnostics/tests only)."""
    return tuple(_REGISTRY)


async def _call_maybe_async(fn: Callable[..., Any], *args: Any) -> Any:
    """Call ``fn`` and await its result when it returns an awaitable."""
    result = fn(*args)
    if inspect.isawaitable(result):
        return await result
    return result


async def consult_can_abandon(run_id: str) -> bool:
    """Whether every registered ``can_abandon`` hook allows abandoning *run_id*.

    Every hook is consulted — there is no short-circuit, so every consumer is
    asked even after one vetoes. A ``False`` return OR a raised exception from
    ANY hook vetoes the abandonment (fail-closed: a broken hook never lets a
    live run quietly go away).

    Args:
        run_id: The run the lazy sweep (D3.1) wants to abandon.

    Returns:
        ``True`` only if every registered ``can_abandon`` hook returned
        ``True`` (or none are registered).
    """
    vetoed = False
    for hooks in list(_REGISTRY.values()):
        if hooks.can_abandon is None:
            continue
        try:
            allowed = await _call_maybe_async(hooks.can_abandon, run_id)
        except Exception:
            logger.warning(
                "can_abandon hook %r raised; vetoing abandonment of run %s",
                hooks.name,
                run_id,
                exc_info=True,
            )
            vetoed = True
            continue
        if not allowed:
            vetoed = True
    return not vetoed


async def run_on_close(conn: Any, run_id: str, status: str) -> None:
    """Run every registered ``on_close`` hook inside the close transaction.

    Propagates the first exception raised so the caller's transaction rolls
    back (D12: "si lanza, el cierre se revierte").
    """
    for hooks in list(_REGISTRY.values()):
        if hooks.on_close is not None:
            await _call_maybe_async(hooks.on_close, conn, run_id, status)


async def run_on_abandon(conn: Any, run_id: str) -> None:
    """Run every registered ``on_abandon`` hook inside the abandon transaction.

    Propagates the first exception raised so the caller's transaction rolls
    back (D12: "si lanza, el abandono se revierte y se reintenta").
    """
    for hooks in list(_REGISTRY.values()):
        if hooks.on_abandon is not None:
            await _call_maybe_async(hooks.on_abandon, conn, run_id)
