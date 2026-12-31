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
history and intercept deliberately keep using ``is_in_scope`` and are not part
of this policy. ``POST /scan`` and ``POST /tasks`` with ``type="scan"`` stay
exempt only for a ``full`` token (a person typing a target: decisión
24-nov-2026); since task 0.1 of ``pwnagent-framework-gaps`` a non-``full``
token (``agent``, driven by an LLM) passes the same gate as every other job,
including the ``Host`` verdict of :mod:`pwnproxy.services.session.host_judgment`.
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