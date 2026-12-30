"""OpenAPI declaration of the strict scope-gate refusal, shared by four routes.

``POST /repeater/send``, ``POST /repeater/replay-flow``, ``POST /intruder/run``
and ``POST /tasks`` (an ``intruder`` task) all pass the same
:func:`~pwnproxy.transport.rest.crawler.enforce_single_target_policy` gate and
answer the same ``409``/``422`` with a ``TargetBlockedDetail``. The declaration
lives here **once**, so the four routes cannot drift apart in ``/docs``:
import :data:`SCOPE_GATE_RESPONSES` and pass it as ``responses=``.
"""

from typing import Any

from pwnproxy.transport.rest.crawler import TargetBlockedDetail

#: OpenAPI declaration of the scope-gate refusal for the routes that enforce it.
SCOPE_GATE_RESPONSES: dict[int | str, dict[str, Any]] = {
    409: {
        "model": TargetBlockedDetail,
        "description": (
            "Session scope gate closed (scope off or no include rules): "
            "`detail` is a TargetBlockedDetail with the display-ready message."
        ),
    },
    422: {
        "model": TargetBlockedDetail,
        "description": (
            "Target URL out of scope: `detail` is a TargetBlockedDetail "
            "(`reason` out_of_scope, `urls` lists the offending URL)."
        ),
    },
}

__all__ = ["SCOPE_GATE_RESPONSES"]
