"""The operator-facing texts of the pollution scanners, in one module.

Same rule as the rest of the product: English (the core's language), in words, never a
credential, never an original parameter value and never a promise. The evidence of a
finding says **what was observed** - which value of the duplicated parameter the server
used and what changed in the response - and leaves the impact to the human triage.

This module holds text only: no imports from the detectors, so it can be read as the
single list of what an operator will see.
"""

from __future__ import annotations

#: How the evidence names the winning value when the marker came back.
WINNER_LAST_VALUE = "the last value"

#: How the evidence names it when the response changed but the winner is not visible.
WINNER_NOT_OBSERVABLE = "a value that could not be told apart"


def duplicated_parameter(name: str, marker: str) -> str:
    """The ``payload`` of an HPP finding: the shape that was sent.

    The captured value is redacted (``<value>``) because a query parameter routinely
    carries a token and the finding is persisted and displayed; the marker is ours and
    is kept, because it is what the evidence talks about.
    """
    return f"{name}=<value>&{name}=<value>{marker}"


def status_changed(before: int | None, after: int | None) -> str:
    """One observation: the HTTP status differs between control and probe."""
    return f"the status changed from {before} to {after}"


def body_changed() -> str:
    """One observation: the response body differs between control and probe."""
    return "the response body changed"


def marker_in_body(marker: str) -> str:
    """One observation: the second (marker) value came back in the body."""
    return f"the marker '{marker}' appeared in the body"


def marker_in_headers(marker: str) -> str:
    """One observation: the second (marker) value came back in a response header."""
    return f"the marker '{marker}' appeared in a response header"


def evidence(parameter: str, location: str, winner: str, observations: list[str]) -> str:
    """One legible line: the parameter, which value won and what was observed.

    Args:
        parameter: Name of the duplicated parameter.
        location: ``query`` or ``body``.
        winner: :data:`WINNER_LAST_VALUE` or :data:`WINNER_NOT_OBSERVABLE`.
        observations: Phrases built by the helpers above (never empty).

    Returns:
        The ``evidence`` field of the finding.
    """
    return (
        f"Parameter '{parameter}' ({location}) was sent twice and the response changed: "
        f"the server used {winner}. Observed: {', '.join(observations)}."
    )


# --- Glass-box coverage: why a flow sent nothing ----------------------------------


def no_testable_parameters() -> str:
    """Why ``hpp`` sends nothing for a request without a probeable parameter."""
    return "no testable parameter found in the request; the hpp scanner sent nothing for this flow"


def parameters_already_probed() -> str:
    """Why ``hpp`` sends nothing when every parameter was already probed this session."""
    return (
        "every parameter of this endpoint was already probed in this plugin session; "
        "nothing was sent for this flow"
    )


def no_candidate_headers() -> str:
    """Why ``header-pollution`` sends nothing for a request without candidate headers."""
    return (
        "the request carries none of the configured headers; "
        "the header-pollution scanner sent nothing for this flow"
    )


def nothing_left_to_probe() -> str:
    """Why ``header-pollution`` sends nothing when the endpoint has nothing new to probe."""
    return (
        "this endpoint was already probed in this plugin session and no cache step remains; "
        "the header-pollution scanner sent nothing for this flow"
    )
