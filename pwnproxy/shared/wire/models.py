"""Public data contracts of the raw wire transport (change ``raw-wire-transport``).

Pure dataclasses: no I/O, no imports from anywhere else in ``pwnproxy``.
The in-memory response an operator inspects during a probe is NEVER
redacted; redaction happens only at output boundaries through
:func:`pwnproxy.shared.wire.redaction.redact_wire`.
"""

from __future__ import annotations

from dataclasses import dataclass

#: Reason carried by :class:`ScopeViolationError` when the target fails the
#: scope gate. Same vocabulary as the reason codes published by the session
#: target policy (``out_of_scope``), so every layer words rejections alike.
REASON_OUT_OF_SCOPE = "out_of_scope"

#: Ports implied by a scheme when a target does not spell one out.
DEFAULT_PORTS = {"http": 80, "https": 443}


class ScopeViolationError(Exception):
    """Raised BEFORE any socket opens when the target is outside session scope.

    The API/MCP layers translate this into their structured ``409`` target-blocked
    detail verbatim; the message here stays plain on purpose.
    """

    def __init__(self, target_url: str, reason: str = REASON_OUT_OF_SCOPE) -> None:
        self.target_url = target_url
        self.reason = reason
        super().__init__(f"target {target_url!r} refused: {reason}")


@dataclass
class RawWireTarget:
    """Where a probe connects: scheme + host + port.

    ``url`` is the string handed to the scope checker; it keeps the port only
    when it is not the scheme default, mirroring what operators type in scope
    rules and what ``urlparse``-based matchers expect.
    """

    scheme: str
    host: str
    port: int

    @property
    def url(self) -> str:
        if self.port == DEFAULT_PORTS.get(self.scheme):
            return f"{self.scheme}://{self.host}"
        return f"{self.scheme}://{self.host}:{self.port}"


@dataclass
class RawWireRequest:
    """Exact bytes for the wire plus the probe-tuning knobs of one request.

    ``raw_bytes`` reaches the socket untouched: no header rewriting, no length
    recomputation. The pause/canary fields implement the early-response CL.0
    check (design D4): flush up to ``pause_offset``, hold ``pause_ms`` watching
    for an answer, then either abort (zero orphan bytes) or send ``filler_bytes``
    (benign padding) or the withheld remainder of ``raw_bytes``.
    """

    raw_bytes: bytes
    pause_offset: int | None = None
    pause_ms: int = 0
    detect_early_response: bool = False
    abort_on_early_response: bool = True
    filler_bytes: bytes = b""
    read_timeout_s: float = 5.0
    connect_timeout_s: float = 5.0


@dataclass
class RawWireResponse:
    """What the server actually answered, parsed permissively.

    ``timed_out_stage`` names the phase that ran out of time (``"connect"``
    while establishing TCP/TLS/CONNECT, ``"read"`` while waiting for or
    framing the response) or ``None`` when nothing timed out. ``bytes_written``
    counts payload bytes written AFTER the pause flush — the orphan-byte
    counter of the canary: zero when the client aborted on an early response.
    ``ttfb_ms``/``total_ms`` are measured from the first byte written.
    """

    status_code: int | None
    raw_headers: list[tuple[str, str]]
    body: bytes
    ttfb_ms: float
    total_ms: float
    early_response_detected: bool = False
    timed_out_stage: str | None = None
    protocol: str = "http/1.1"
    bytes_written: int = 0


@dataclass
class RawWirePairResult:
    """Outcome of two requests sent over ONE dedicated socket (keep-alive pair).

    ``connection_reused`` is true when both responses were captured on the same
    socket in order. A server that splits or mis-sequences the pair is reported
    through the mismatching responses, never through an exception.
    """

    first: RawWireResponse
    second: RawWireResponse
    connection_reused: bool


@dataclass
class FramingComparisonResult:
    """Both reactions of the benign framing-acceptance check (design D4).

    ``divergent`` marks permissive/discrepant parser behaviour: the obfuscated
    ``Transfer-Encoding`` variant was accepted where the identical unobfuscated
    control was rejected (or handled differently). Every request is fully
    terminated chunked, so neither branch ever leaves bytes on the wire.
    """

    obfuscated: RawWireResponse
    control: RawWireResponse
    divergent: bool
