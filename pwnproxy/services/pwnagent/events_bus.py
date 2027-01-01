"""Publish mirrored ``hunt_events`` rows on the ``hunt.event`` topic (D14).

The one services-side publisher: every piece of the pwnagent service layer
that mirrors a ``hunt_events`` row (a REST route, a schedule action, the
turn that stops a task for an approval) publishes it through
:func:`publish_hunt_events`, so the payload shape and the best-effort
contract are defined in one place and no caller imports the transport layer
to reach the bus.

Payload shape: ``{"session_id": session_id, **event}`` -- the session tag is
what ``RoomDispatcher._room_for`` keys the ``hunt:<session>`` room on, and
the event row itself carries ``event_type``/``run_id``/``payload`` (the
``hunt.event`` contract in ``pwnproxy/shared/bus/topics.py``).

Contract: best effort. A ``None`` bus publishes nothing, and a bus that
raises is logged and swallowed: the committed change the event announces
stands, and a bus outage can never fail the operation that produced it.
"""

from __future__ import annotations

import logging
from typing import Any

from pwnproxy.shared.bus.topics import HUNT_EVENT

logger = logging.getLogger(__name__)


def publish_hunt_events(
    hook_bus: Any, *, session_id: str, events: tuple[dict[str, Any], ...]
) -> None:
    """Publish every mirrored ``hunt_events`` row on ``hunt.event`` (D14).

    Args:
        hook_bus: The session's ``HookBus`` (or anything with the same
            ``publish(topic, data)`` shape), or ``None``: a missing bus
            simply publishes nothing.
        session_id: The active session name, tagged onto every payload.
        events: The rows to announce, oldest first.
    """
    if hook_bus is None:
        return
    for event in events:
        try:
            hook_bus.publish(HUNT_EVENT, {"session_id": session_id, **event})
        except Exception:
            logger.warning("hunt.event could not be published", exc_info=True)
