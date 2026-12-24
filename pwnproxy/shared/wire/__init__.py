"""Public raw-wire transport facade (change ``raw-wire-transport``, lote A).

Everything a plugin bridge, the Repeater raw mode or the MCP ``raw_send``
tool needs lives here: dedicated-socket HTTP/1.1 and HTTP/2 clients with a
mandatory scope gate, benign desync canaries and boundary redaction. The
``shared/`` layer never imports ``plugins/`` — consumers above (the plugin
bridge, transport, apps) wire this facade; scoring/desync logic itself lives
in the private ``pwnproxy-pro`` (design D9).
"""

from pwnproxy.shared.wire.framing import (
    CHUNK_TERMINATOR,
    CONTROL_TE_LINE,
    OBFUSCATED_TE_LINE,
    build_chunked_request,
    check_benign_framing_acceptance,
)
from pwnproxy.shared.wire.h2_client import RawH2Client
from pwnproxy.shared.wire.http1_client import RawHttp1Client
from pwnproxy.shared.wire.models import (
    REASON_OUT_OF_SCOPE,
    FramingComparisonResult,
    RawWirePairResult,
    RawWireRequest,
    RawWireResponse,
    RawWireTarget,
    ScopeViolationError,
)
from pwnproxy.shared.wire.redaction import redact_headers, redact_wire

__all__ = [
    "CHUNK_TERMINATOR",
    "CONTROL_TE_LINE",
    "OBFUSCATED_TE_LINE",
    "REASON_OUT_OF_SCOPE",
    "FramingComparisonResult",
    "RawH2Client",
    "RawHttp1Client",
    "RawWirePairResult",
    "RawWireRequest",
    "RawWireResponse",
    "RawWireTarget",
    "ScopeViolationError",
    "build_chunked_request",
    "check_benign_framing_acceptance",
    "redact_headers",
    "redact_wire",
]
