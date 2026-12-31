"""Target policy: the single rule for what self-generated traffic may touch.

Eric's rule (10-dic-2026): **nothing starts without the scope on and at least
one include rule**, and every URL the tool will touch on its own (active
crawler seeds, discovered URLs reused as seeds, bruteforce base URLs and their
probes, passive discovery) must be in scope. This module owns the *vocabulary*
of that decision — reason codes, job display names and the sentences built
from them — so no layer (REST API, crawler worker, engine, strategies, Web UI,
CLI, MCP, TUI) re-implements the rule or rewords the rejection.

The verdicts themselves live on ``ScopeConfig``
(:meth:`~pwnproxy.services.session.manager.ScopeConfig.target_gate_code`,
``target_allowed``, ``target_blocked_reason``, ``targets_blocked``); capture,
history and intercept start-up keep using ``is_in_scope`` and are not part of
this policy.

Who gets the gate, by token (all of it lives in
``pwnproxy.transport.rest``):

- ``POST /repeater/send`` in standard (httpx) mode: **every** token except a
  ``full`` one; a ``full`` token gets **no** scope check at all in this mode and
  no ``Host`` verdict either.
- ``POST /repeater/send`` in ``wire_mode="raw_http1"``: the same for any token
  but ``full``; a ``full`` token *does* keep its own ``is_in_scope`` check there
  and is refused ``409`` (never ``422``).
- ``POST /interceptor/forward/{id}/edited``: a ``full``-only route, and a
  ``full`` token gets the URL and ``Host`` verdict as ``409``
  (``interceptor.py::_check_target``).
- ``POST /api/v1/cartographer/capture``: a ``full``-only route and the strict
  policy, so every token it lets through is judged with ``409``/``422``.
- ``POST /scan`` and ``POST /tasks`` with ``type="scan"``: ``agent`` only
  (task 0.1 of ``pwnagent-framework-gaps``); a ``full`` token stays exempt (a
  person typing a target: decisión 24-nov-2026).
- ``POST /repeater/replay-flow`` and ``POST /intruder/run`` (plus ``POST
  /tasks`` with ``type="intruder"``): every token (``full`` included), per
  payload too.

Codes (strict policy): ``409`` when the gate is closed (``scope_off`` or
``scope_no_rules``, or the live scope cannot be read), ``422`` when the URL or a
``Host`` value is ``out_of_scope``. Both carry the same ``TargetBlockedDetail``.
A scope that is off, or has no include rule, refuses everything.

The ``Host`` header is judged exactly like the URL: as ``<url scheme>://<Host><url
path>`` through the same ``target_blocked_reason`` (
:mod:`pwnproxy.services.session.host_judgment`). The only exception is a
``Host`` that is a live, freshly minted OOB DNS canary (``<token>.<dns domain>``
via ``POST /api/v1/oob/canary``). Redirects of an agent scan, static assets of
an agent cartographer run and the two stateful actions of authorization-matrix
(``probe_shadow_routes``, ``probe_ghost_fields``) are judged against the live
scope too; each of those is described where it lives.
"""

from __future__ import annotations

from collections.abc import Sequence

#: Reason codes — the contract published in the API ``detail`` of
#: ``POST /crawler/start`` / ``POST /bruteforce/start`` and in the
#: ``crawl.blocked`` event.
TARGET_SCOPE_OFF = "scope_off"
TARGET_SCOPE_NO_RULES = "scope_no_rules"
TARGET_OUT_OF_SCOPE = "out_of_scope"

#: Display name per job type, used in the rejection sentences.
TARGET_JOB_LABELS = {
    "crawl": "Crawl",
    "bruteforce": "Brute force",
    "repeater": "Repeater",
    "intruder": "Intruder",
    "replay": "Replay",
    "scan": "Scan",
    "cartographer_capture": "Capture",
}

#: One lowercase sentence per reason code. The job form prefixes it with
#: ``"<job> not started: "``; the generic form (what ``GET /api/v1/workers``
#: publishes) is the same sentence capitalized. ``{urls}`` is filled with the
#: offending URLs joined by ", ".
_TARGET_MESSAGES = {
    TARGET_SCOPE_OFF: "the scope is off. Turn the scope on and add at least one target.",
    TARGET_SCOPE_NO_RULES: "the scope has no include rules. Add at least one target.",
    TARGET_OUT_OF_SCOPE: "out of scope: {urls}. Add them to the scope or remove them.",
}


def build_target_blocked_message(
    reason: str,
    job: str | None = None,
    urls: Sequence[str] = (),
) -> str:
    """Build the display sentence for a target-policy rejection.

    The server owns the wording; every client shows this text verbatim and
    never maps ``reason`` codes to sentences itself.

    Args:
        reason: One of :data:`TARGET_SCOPE_OFF`, :data:`TARGET_SCOPE_NO_RULES`,
            :data:`TARGET_OUT_OF_SCOPE`.
        job: Optional job display name (e.g. ``"Crawl"``, ``"Brute force"`` —
            see :data:`TARGET_JOB_LABELS`). With it the sentence reads
            ``"<job> not started: <sentence>"``; without it the generic
            server-state form is returned (same sentence, capitalized).
        urls: URLs out of scope; only ``TARGET_OUT_OF_SCOPE`` uses them. An
            empty list falls back to ``"some URLs"`` so the sentence still
            reads well (the code path is defensive: rejections always carry
            the offending URLs).

    Returns:
        The sentence ready to display.

    Raises:
        ValueError: On an unknown reason code — a contract bug, not a runtime
            state; fail loudly instead of shipping a wrong sentence.
    """
    if reason not in _TARGET_MESSAGES:
        raise ValueError(f"Unknown target-policy reason: {reason!r}")
    body = _TARGET_MESSAGES[reason].format(urls=", ".join(urls) or "some URLs")
    if job:
        return f"{job} not started: {body}"
    return body[0].upper() + body[1:]