"""The confirmation rule: what a replayed cell proves.

One rule, in this order, and nothing else:

0. a WAF / bot-management block page on the baseline -> ``not_applicable`` with
   ``kind="baseline"`` (nothing comparable to leak); on the attacker ->
   ``inconclusive`` with ``kind="blocked"``: an intermediary answered, the request
   never reached the application, so the cell is not ``protected`` and no finding
   can be emitted;
1. the attacker received ``401``/``403`` -> ``protected``: that is the *correct*
   behaviour of the application, not a finding;
2. anything but a ``2xx`` -> ``not_applicable`` (5xx, 404, redirect chains: nothing
   to conclude);
3. a **seeded marker** of the origin identity appears in the attacker's body ->
   ``leak`` with ``confidence="confirmed"``: only identity A owns that literal, so B
   is reading A's data;
4. an empty or generic body -> ``not_applicable`` with ``confidence="tentative"``:
   there is nothing in it to leak;
5. the body keeps the shape of the baseline (JSON by path/type, text by signature)
   but no marker -> ``leak`` with ``confidence="inferred"``. **It is not reported as
   a finding** (a ``200`` that looks like a leak may be public data); it is
   counted as a degraded cell so the operator can decide whether to seed markers;
6. any other body -> ``not_applicable``.

A non-JSON body can therefore never be confirmed on its own: rule 5 caps it at
``inferred``, and only rule 3 (a marker) can promote it.

The vocabulary of the *verdict* is ``leak``, ``protected``, ``inconclusive``,
``not_applicable``; ``confidence`` carries the nuance and :attr:`CellVerdict.reported`
says whether a finding is emitted.

The block-page check is the core's own heuristic
(:func:`pwnproxy.shared.scan.waf.looks_like_block_page`): it only counts an error
status (``>= 400``), so the application's own ``403 {"detail": "denied"}`` keeps
counting as a real denial.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from pwnproxy.plugins.scanners.authorization_matrix.diff import DiffResult, compare
from pwnproxy.shared.scan.waf import looks_like_block_page

#: Statuses that mean "the application said no" (the correct behaviour).
DENIED_STATUSES = frozenset({401, 403})

#: Bodies that say nothing about ownership.
GENERIC_BODIES = frozenset({"", "{}", "[]", "null", "true", "false", '{"ok":true}', '{"status":"ok"}'})

LEAK = "leak"
PROTECTED = "protected"
INCONCLUSIVE = "inconclusive"
NOT_APPLICABLE = "not_applicable"

CONFIRMED = "confirmed"
INFERRED = "inferred"
TENTATIVE = "tentative"


@dataclass(frozen=True)
class ResponseSnapshot:
    """What the matrix keeps of one HTTP response.

    Attributes:
        status: HTTP status code.
        body: Response body as bytes (``b""`` when the client gave none).
        content_type: ``Content-Type`` header, lower-cased, without parameters.
    """

    status: int
    body: bytes = b""
    content_type: str = ""

    @property
    def body_bytes(self) -> int:
        """Size of the body as it arrived."""
        return len(self.body)

    @property
    def is_success(self) -> bool:
        """Whether the response is a ``2xx``."""
        return 200 <= self.status < 300

    def is_block_page(self) -> bool:
        """Whether this response is a WAF / bot-management block page."""
        return looks_like_block_page(self.status, self.body.decode("utf-8", "replace"))


@dataclass(frozen=True)
class CellVerdict:
    """Verdict of one cell ``(flow, A->B)``.

    Attributes:
        verdict: ``leak``, ``protected``, ``inconclusive`` or ``not_applicable``.
        confidence: ``confirmed``/``inferred``/``tentative``, or ``""`` when the
            cell produced no comparable evidence.
        kind: Reason slug (``marker``, ``shape``, ``signature``, ``generic``,
            ``denied``, ``blocked``, ``status``, ``baseline``, ``no-response``,
            ``expired-identity``, ``refresh-failed``, ``different``).
        markers_checked: Seeded markers of the origin identity that were looked for.
        markers_matched: How many of them appeared in the attacker's body.
        diff: Structural comparison, when one was computed.
    """

    verdict: str
    confidence: str = ""
    kind: str = ""
    markers_checked: int = 0
    markers_matched: int = 0
    diff: DiffResult | None = None

    @property
    def reported(self) -> bool:
        """Whether this cell becomes a finding: only a marker-confirmed leak."""
        return self.verdict == LEAK and self.confidence == CONFIRMED


def is_generic(body: bytes) -> bool:
    """Whether ``body`` says nothing about ownership (empty or a tiny stub)."""
    text = body.decode("utf-8", "replace").strip()
    return text.lower().replace(" ", "") in GENERIC_BODIES


def evaluate(
    baseline: ResponseSnapshot,
    attacker: ResponseSnapshot,
    markers: Sequence[str],
) -> CellVerdict:
    """Apply the confirmation rule to one cell.

    Args:
        baseline: Response the origin identity received (the captured flow).
        attacker: Response the attacker identity received on the replay.
        markers: Values only the origin identity owns (its seeded markers).

    Returns:
        The cell verdict; :attr:`CellVerdict.reported` decides whether a finding is
        emitted for it.
    """
    if baseline.is_block_page():
        return CellVerdict(verdict=NOT_APPLICABLE, kind="baseline")
    if attacker.is_block_page():
        return CellVerdict(verdict=INCONCLUSIVE, kind="blocked")
    if attacker.status in DENIED_STATUSES:
        return CellVerdict(verdict=PROTECTED, kind="denied")
    if not attacker.is_success:
        return CellVerdict(verdict=NOT_APPLICABLE, kind="status")
    if not baseline.is_success:
        return CellVerdict(verdict=NOT_APPLICABLE, kind="baseline")
    checked = [marker for marker in markers if marker]
    matched = _matched_markers(attacker.body, checked)
    if matched:
        return CellVerdict(
            verdict=LEAK,
            confidence=CONFIRMED,
            kind="marker",
            markers_checked=len(checked),
            markers_matched=matched,
        )
    if is_generic(attacker.body):
        return CellVerdict(
            verdict=NOT_APPLICABLE,
            confidence=TENTATIVE,
            kind="generic",
            markers_checked=len(checked),
        )
    difference = compare(baseline.body, attacker.body)
    if difference.same_shape:
        return CellVerdict(
            verdict=LEAK,
            confidence=INFERRED,
            kind="shape" if difference.body_format == "json" else "signature",
            markers_checked=len(checked),
            diff=difference,
        )
    return CellVerdict(
        verdict=NOT_APPLICABLE,
        kind="different",
        markers_checked=len(checked),
        diff=difference,
    )


def _matched_markers(body: bytes, markers: Sequence[str]) -> int:
    """How many seeded markers appear verbatim in ``body``."""
    text = body.decode("utf-8", "replace")
    return sum(1 for marker in markers if marker and marker in text)
