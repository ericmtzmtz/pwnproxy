"""The operator-facing texts of the ``header-pollution`` scanner, in one module.

Same rule as the rest of the product: English (the core's language), in words, never a
credential, never a captured header value and never a promise. The evidence says **what
was observed** - which occurrence of the duplicated header the server used, what changed
in the response, or that two identical requests got different answers through a cache -
and leaves the impact to the human triage.

This module holds text only: no imports from the detector, so it can be read as the
single list of what an operator will see.
"""

from __future__ import annotations

#: How the evidence names the winning value when the marker came back.
WINNER_LAST_VALUE = "the last value"

#: How the evidence names it when the response changed but the winner is not visible.
WINNER_NOT_OBSERVABLE = "a value that could not be told apart"

#: What a cache finding names instead of a parameter: there is no parameter to name, and
#: naming one would mislead the triage.
CACHE_KEY_NAME = "(cache key)"


def duplicated_header(name: str, marker: str) -> str:
    """The ``payload`` of a header-pollution finding: the shape that was sent.

    The captured value is redacted (``<value>``) because a header routinely carries a
    token or a session; the marker is ours and is kept, because it is what the evidence
    talks about.
    """
    return f"{name}: <value>; {name}: <value>{marker}"


def identical_replay() -> str:
    """The ``payload`` of a cache finding: the captured request, sent twice as captured.

    Nothing of the request is reproduced here - not the URL query, not the headers -
    because a finding is persisted and displayed and the captured request carries the
    operator's own credentials.
    """
    return "the captured request, sent twice with no transform"


def status_changed(before: int | None, after: int | None) -> str:
    """One observation: the HTTP status differs between the two rounds."""
    return f"the status changed from {before} to {after}"


def body_changed() -> str:
    """One observation: the response body differs between the two rounds."""
    return "the response body changed"


def marker_in_body(marker: str) -> str:
    """One observation: the second (marker) value came back in the body."""
    return f"the marker '{marker}' appeared in the body"


def marker_in_headers(marker: str) -> str:
    """One observation: the second (marker) value came back in a response header."""
    return f"the marker '{marker}' appeared in a response header"


def evidence(header: str, winner: str, observations: list[str]) -> str:
    """One legible line of a header-pollution finding.

    Args:
        header: Name of the duplicated header.
        winner: :data:`WINNER_LAST_VALUE` or :data:`WINNER_NOT_OBSERVABLE`.
        observations: Phrases built by the helpers above (never empty).

    Returns:
        The ``evidence`` field of the finding.
    """
    return (
        f"Header '{header}' (header) was sent twice and the response changed: the server "
        f"used {winner}. Observed: {', '.join(observations)}."
    )


def cache_headers_seen(age: str, x_cache: str, via: str, *status_headers: tuple[str, str]) -> str:
    """The cache evidence, named header by header (only the ones that came back).

    ``status_headers`` carries the extra cache-status declarations that put a cache in
    front (``CF-Cache-Status`` and friends) as ``(name, value)`` pairs, so an evidence
    line never shows empty parentheses when one of them was the signal.
    """
    seen = [
        f"{name}: {value}"
        for name, value in (
            *(("Age", age), ("X-Cache", x_cache), ("Via", via)),
            *status_headers,
        )
        if value
    ]
    return ", ".join(seen)


def cache_evidence(observations: list[str], cache_headers: str) -> str:
    """One legible line of a web-cache-poisoning finding.

    Args:
        observations: What differed between the two identical replays.
        cache_headers: The cache headers both answers carried.

    Returns:
        The ``evidence`` field of the finding: what was sent, what was seen.
    """
    return (
        "Two identical replays of the captured request, both served through a cache "
        f"({cache_headers}), returned different responses: {', '.join(observations)}. "
        "The cache key depends on something the client controls."
    )


def cache_not_repeated(cache_headers: str) -> str:
    """The sentence that marks a cache signal as weak: the second pair did not repeat it."""
    return (
        "A second pair of identical replays did not reproduce it, so this is a weak "
        f"signal for review, not a confirmed cache defect (cache headers seen: {cache_headers})."
    )
