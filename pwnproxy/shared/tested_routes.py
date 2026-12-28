"""Process-wide note of the routes that got an answered probe.

The cartographer answers "what have I not tested yet?" from a record of every
request that was sent *in order to test a route* and received an HTTP
response (any status). Three send sites feed it — the scanner replayer, the
Repeater engine and the Intruder engine — by calling :func:`record_tested`
once the response arrives. The destination that persists the note lives one
layer up (:mod:`pwnproxy.services.cartographer.route_tests`) and is
registered by the process entry point (``pwnproxy start``) through
:func:`set_sink`; this module must stay a pure floor (``shared/`` never
imports ``services/``).

Without a registered sink — the standalone ``pwnproxy scan url`` CLI has no
session to record against — :func:`record_tested` does nothing. Recording
must never raise, delay or change a send: every failure inside the sink is
swallowed here.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)

#: What a sink receives per answered probe: ``(tool, method, url, status,
#: body)``. ``tool`` is ``"scan"``, ``"repeater"`` or ``"intruder"``;
#: ``url`` is the absolute URL the probe pointed at; ``body`` is the request
#: body as ``str``/``bytes``/``None`` and is used by the sink ONLY to derive
#: the GraphQL/RPC operation key — never stored.
TestedRouteSink = Callable[[str, str, str, int, Any], None]

_sink: TestedRouteSink | None = None


def set_sink(sink: TestedRouteSink | None) -> None:
    """Register (or, with ``None``, unregister) the route-test destination.

    One sink per process: the session layer installs it at startup and
    removes it at shutdown. Replacing an existing sink is allowed (a test
    suite, or a re-install, swaps destinations without leaving the old one
    wired).
    """
    global _sink
    _sink = sink


def get_sink() -> TestedRouteSink | None:
    """The registered sink, or ``None`` when nothing records route tests."""
    return _sink


def record_tested(
    tool: str,
    method: str,
    url: str,
    status: int,
    body: Any | None = None,
) -> None:
    """Note that *url* got an answered probe from *tool*.

    Callers must have received an HTTP response (any status) — a send that
    got nothing was not a test of the route. Never raises and never blocks:
    with no sink registered the call is a no-op, and a sink that fails is
    logged and dropped so a broken recorder can never break a send.
    """
    sink = _sink
    if sink is None:
        return
    try:
        sink(tool, method, url, status, body)
    except Exception:  # a broken recorder must never break the send
        logger.debug("route-test recording failed", exc_info=True)


__all__ = ["TestedRouteSink", "get_sink", "record_tested", "set_sink"]
