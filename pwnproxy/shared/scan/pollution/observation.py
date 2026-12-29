"""What the two responses of one parameter (or header) are compared on.

The differential is deliberately small and deterministic: **status**, a **hash of the
body**, and whether the **marker** (the second value of the duplicated parameter or
header) came back in the body or in a response header. Nothing else is read, nothing
is stored: the body is hashed and dropped, which is also why a leak of the target's
data through the evidence is impossible by construction.

Two rounds are the whole confirmation rule: :meth:`Differential.repeated` is true only
when a second probe produced *exactly* the same observation (status, hash and both
marker flags), so a page that changes between identical requests (a nonce, a timestamp)
can never be reported as a deterministic differential.

Both pollution scanners share this comparison on purpose: one rule, two detectors.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

import httpx

#: The value that won was the second one (the marker came back): last-value-wins.
WINNER_SECOND = "second"

#: The response changed but the winning value is not observable in it.
WINNER_UNKNOWN = "unknown"


@dataclass(frozen=True)
class Observation:
    """What one replay response looked like, without keeping the body.

    Attributes:
        status: HTTP status code (``None`` when the response carried none).
        body_hash: SHA-256 of the response content.
        marker_in_body: Whether the marker text appears in the body.
        marker_in_headers: Whether the marker text appears in a response header value.
    """

    status: int | None
    body_hash: str
    marker_in_body: bool
    marker_in_headers: bool

    @property
    def marker_seen(self) -> bool:
        """Whether the marker came back anywhere in the response."""
        return self.marker_in_body or self.marker_in_headers


def observe(response: httpx.Response, marker: str) -> Observation:
    """Summarise one response; the body is consumed and not kept.

    Args:
        response: What the core's client returned for one replay.
        marker: The random marker the probe round sent, or ``""`` for the control
            round (there is nothing to look for, and an empty marker would match
            everything).

    Returns:
        The observation compared by :func:`compare`.
    """
    content = response.content or b""
    headers = response.headers or {}
    return Observation(
        status=response.status_code,
        body_hash=hashlib.sha256(content).hexdigest(),
        marker_in_body=bool(marker) and marker in content.decode("utf-8", "replace"),
        marker_in_headers=bool(marker) and any(marker in str(value) for value in headers.values()),
    )


@dataclass(frozen=True)
class Differential:
    """The observable difference between the control round and the probe round.

    Attributes:
        winner: :data:`WINNER_SECOND` when the marker came back, else
            :data:`WINNER_UNKNOWN`.
        control: Observation of the round that sent the value twice.
        probe: Observation of the round that sent the value and its marker.
    """

    winner: str
    control: Observation
    probe: Observation

    @property
    def status_changed(self) -> bool:
        """Whether the control and the probe answered with different statuses."""
        return self.control.status != self.probe.status

    @property
    def body_changed(self) -> bool:
        """Whether the control and the probe answered with different bodies."""
        return self.control.body_hash != self.probe.body_hash

    def repeated(self, again: Observation) -> bool:
        """Whether a second probe round observed the same thing, bit for bit."""
        return again == self.probe


def compare(control: Observation, probe: Observation) -> Differential | None:
    """Return the differential of one probe, or ``None`` when nothing changed.

    Args:
        control: Observation of ``name=v&name=v`` (or the header sent twice).
        probe: Observation of ``name=v&name=vMARKER`` (or the marked pair).

    Returns:
        ``None`` when both rounds are indistinguishable (the control without a
        differential); otherwise the difference to report.
    """
    if control == probe:
        return None
    winner = WINNER_SECOND if probe.marker_seen else WINNER_UNKNOWN
    return Differential(winner=winner, control=control, probe=probe)
