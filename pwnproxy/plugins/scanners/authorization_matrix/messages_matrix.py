"""Messages of the live matrix session: ready, idle, halted, summary, evidence.

They share the family's two rules (no credential, no marker value, only labels, counts
and paths), so the operator-facing text stays reviewable in one module.

The summary is unconditional on purpose: "0 finding(s) emitted" is **stated**, never
implied by silence.
"""

from __future__ import annotations

from collections.abc import Sequence


def method_omitted(method: str, endpoint: str) -> str:
    """A request that changes state was counted instead of replayed."""
    return (
        f"{method} {endpoint} is not replayed: the live matrix only sends GET, HEAD and OPTIONS. "
        "The request is counted per endpoint in the matrix summary, "
        "so no state-changing request left this machine."
    )


def methods_omitted_summary(total: int, endpoints: int) -> str:
    """Totals of the requests the live matrix refused to send."""
    plural = "endpoint" if endpoints == 1 else "endpoints"
    return (
        f"{total} request(s) over {endpoints} {plural} were not replayed because they can change "
        "state; the per-endpoint counts were logged as each endpoint was first seen."
    )


def matrix_ready(identities: int, authenticated: int) -> str:
    """The live matrix is loaded and ready to replay flows."""
    return (
        f"Live authorization matrix ready: {identities} identities ({authenticated} authenticated). "
        "Only GET, HEAD and OPTIONS are replayed, and only towards the hosts each identity "
        "declares, each request once per session."
    )


def matrix_idle(identities: int) -> str:
    """Fewer than two identities: the live matrix has nothing to cross."""
    return (
        f"The live authorization matrix is idle: {identities} identities are registered and it "
        "needs the anonymous one plus at least one authenticated identity of the same tenant "
        "(see 'pwnproxy identity add'). The proxy and the other scanners keep working."
    )


def matrix_halted(cells: int) -> str:
    """No authenticated attacker is alive: the matrix stops replaying."""
    return (
        f"The live authorization matrix stopped replaying after {cells} inconclusive cell(s): no "
        "authenticated identity is alive. Register a fresh one with 'pwnproxy identity add', "
        "then the matrix picks it up on the next flow. The proxy keeps running."
    )


def matrix_host_ignored(host: str) -> str:
    """A flow went to a host no authenticated identity declares."""
    return (
        f"Flows towards '{host}' are ignored: no authenticated identity declares that host, so "
        f"the matrix sends nothing there (not even as the anonymous identity). Add it with "
        f"'pwnproxy identity add-host <label> --host {host}' if it is in scope."
    )


# --- Glass-box coverage: why a flow was not replayed


def matrix_flow_halted() -> str:
    """Why no flow is replayed once the matrix has halted."""
    return (
        "the live authorization matrix is halted: no authenticated attacker identity is "
        "alive; nothing was replayed for this flow"
    )


def matrix_flow_idle() -> str:
    """Why no flow is replayed while the identity set is too small to run."""
    return (
        "the live authorization matrix is idle: it needs the anonymous identity plus at "
        "least one authenticated identity; nothing was replayed for this flow"
    )


def flow_unknown_origin() -> str:
    """Why a flow whose credentials match no stored identity is not replayed."""
    return (
        "the flow carries credentials of no stored identity of this host; it was skipped "
        "as an unknown origin and nothing was replayed"
    )


def flow_static_resource() -> str:
    """Why a static resource is not replayed."""
    return (
        "the request is a static resource; the live matrix does not replay static "
        "resources and nothing was sent for this flow"
    )


def flow_baseline_not_usable() -> str:
    """Why a capture without a ``2xx`` baseline is not replayed."""
    return (
        "the captured response is not a 2xx baseline; there is nothing to compare "
        "against, so the flow was not replayed"
    )


def flow_already_replayed() -> str:
    """Why a repeated request is not replayed again."""
    return (
        "this request was already replayed in this session; nothing was sent again "
        "for this flow"
    )


def flow_no_attacker() -> str:
    """Why a flow with no attacker identity other than the origin is not replayed."""
    return (
        "no attacker identity other than the origin is alive for this host; nothing "
        "was replayed for this flow"
    )


def matrix_summary(
    *,
    flows_seen: int,
    flows_replayed: int,
    cells: int,
    findings: int,
    degraded: int,
    verdicts: dict[str, int],
    unknown_origin: int,
    omitted: int,
    host_skipped: int,
    expired: Sequence[str],
) -> str:
    """What the plugin session saw and concluded, as one line for the log.

    The live matrix has no job to print a summary at the end of, so this is the
    operator's only explicit answer to "did it find anything?": zero findings are
    **stated**, never implied by silence. Counts only - no endpoint, no credential.
    """
    breakdown = ", ".join(f"{verdict} {count}" for verdict, count in sorted(verdicts.items())) or "none"
    expired_note = ", ".join(expired) if expired else "none"
    return (
        f"Live authorization matrix summary: {flows_seen} flow(s) seen, {flows_replayed} replayed, "
        f"{cells} cell(s) evaluated ({breakdown}); {findings} finding(s) emitted, {degraded} "
        "degraded cell(s) not reported (same shape, no seeded marker); "
        f"{host_skipped} flow(s) ignored because no identity declares their host, "
        f"{unknown_origin} flow(s) skipped as unknown origin, {omitted} state-changing request(s) "
        f"not sent; expired identities: {expired_note}."
    )


def matrix_evidence(
    *,
    endpoint: str,
    method: str,
    origin_label: str,
    attacker_label: str,
    attacker_status: int,
    baseline_status: int,
    markers_matched: int,
    markers_checked: int,
    body_format: str,
    body_bytes: int,
) -> str:
    """One legible line of evidence: labels, statuses and counts, never a secret.

    The seeded marker's value is deliberately absent: the operator knows which one
    they seeded, and the evidence has to be safe to paste into a report.
    """
    if markers_checked:
        marker_note = f"{markers_matched} of {markers_checked} seeded marker(s) of '{origin_label}' present"
    else:
        marker_note = f"no seeded marker on '{origin_label}' (same response shape only)"
    return (
        f"{method} {endpoint}: identity '{attacker_label}' received {attacker_status} where the "
        f"captured baseline of '{origin_label}' was {baseline_status}; {marker_note} "
        f"({body_format}, {body_bytes} bytes)."
    )
