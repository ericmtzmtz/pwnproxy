"""Benign framing-acceptance comparison (design D4, task A.5).

Both requests are fully terminated chunked entities: the final chunk
``0\\r\\n\\r\\n`` with **zero bytes behind it**, so the check can never poison a
socket nor smuggle a second request — the request completes and closes no
matter how the server parses it. What the check measures is whether a server
treats a minor ``Transfer-Encoding`` obfuscation differently from the
identical unobfuscated control: permissive/discrepant parsers accept one and
reject (or handle differently) the other, and that divergence is the signal.

Each branch runs through :meth:`RawHttp1Client.send_single`, i.e. its own
dedicated socket that is closed when the branch finishes.
"""

from __future__ import annotations

from pwnproxy.shared.wire.http1_client import RawHttp1Client
from pwnproxy.shared.wire.models import (
    DEFAULT_PORTS,
    FramingComparisonResult,
    RawWireRequest,
    RawWireTarget,
)

#: The terminating chunk sequence: a complete, empty chunked entity.
CHUNK_TERMINATOR = b"0\r\n\r\n"

#: Canonical header line (the control).
CONTROL_TE_LINE = "Transfer-Encoding: chunked"

#: Minor obfuscation: header-name case variation plus trailing whitespace in
#: the value — both legal-ish trivia that strict parsers normalize and
#: buggy/discrepant ones mishandle. Never changes what a correct parser sees.
OBFUSCATED_TE_LINE = "TRANSFER-ENCODING: chunked\t"


def build_chunked_request(
    host_header: str,
    *,
    te_line: str,
    path: str = "/",
    method: str = "POST",
    body: bytes = CHUNK_TERMINATOR,
) -> bytes:
    """One fully-terminated chunked request carrying *te_line* verbatim.

    The body defaults to the empty chunked entity (terminator only, nothing
    after it). Whatever *body* is, it is appended as-is: callers must keep it
    terminated so the "no trailing bytes" rule of the check holds.
    """
    head = (
        f"{method} {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"{te_line}\r\n"
        f"\r\n"
    )
    return head.encode("latin-1") + body


def _authority_header(target: RawWireTarget) -> str:
    if target.port == DEFAULT_PORTS.get(target.scheme):
        return target.host
    return f"{target.host}:{target.port}"


def _reaction_signature(response) -> tuple[object, ...]:
    """What "acceptance" means for the comparison: status + how the read ended."""
    return (response.status_code, response.timed_out_stage)


async def check_benign_framing_acceptance(
    client: RawHttp1Client,
    target: RawWireTarget,
    *,
    path: str = "/",
    read_timeout_s: float = 5.0,
    te_obfuscated: str = OBFUSCATED_TE_LINE,
    te_control: str = CONTROL_TE_LINE,
) -> FramingComparisonResult:
    """Send the obfuscated variant, then the control; record both reactions.

    Both requests go through ``send_single`` (dedicated socket each) and are
    byte-for-byte identical except for the ``Transfer-Encoding`` line. The
    result carries both responses and ``divergent`` — true when their reaction
    signatures differ, which is what flags a permissive/discrepant parser.
    """
    authority = _authority_header(target)
    obfuscated = await client.send_single(
        target,
        RawWireRequest(
            build_chunked_request(authority, te_line=te_obfuscated, path=path),
            read_timeout_s=read_timeout_s,
        ),
    )
    control = await client.send_single(
        target,
        RawWireRequest(
            build_chunked_request(authority, te_line=te_control, path=path),
            read_timeout_s=read_timeout_s,
        ),
    )
    divergent = _reaction_signature(obfuscated) != _reaction_signature(control)
    return FramingComparisonResult(
        obfuscated=obfuscated, control=control, divergent=divergent
    )
