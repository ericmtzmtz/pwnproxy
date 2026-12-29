"""LFI detection stages for DetectionChain.

SimpleStage: Simple Local File Inclusion detection (LSBF).
PHPWrapperStage: PHP wrapper-based LFI detection.
LfiOOBStage: Out-of-Band LFI detection via callback canary.

SimpleStage and PHPWrapperStage follow the §7 "Text evidence and baseline"
rule shared with command injection (``docs/plugin-architecture.md``): a
``confirmed`` finding requires

1. a **text** response — a captured flow whose content type is binary
   (PDF/image/archive) skips the whole flow without sending a single request;
2. a signature group that is **not already in the baseline** — the body
   captured by the proxy, or one clean request per injection point reused for
   every payload (``shared/scan/baseline.py``); no baseline ⇒ skip (fail
   closed);
3. specific signatures — see ``plugins/scanners/lfi/signatures.py`` (groups of
   co-occurring patterns; base64 blobs decoded and checked for real PHP code).

LfiOOBStage confirms via an out-of-band callback (canary), not body text, so
the content-type/baseline rule does not apply to it.
"""

from __future__ import annotations

import logging

from pwnproxy.shared.canary import get_registry
from pwnproxy.shared.http_server import get_server
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.baseline import fetch_response_baseline
from pwnproxy.shared.scan.content_types import (
    header_value,
    is_known_binary,
    response_is_textual,
)
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer, _serialize_request, serialize_response
from pwnproxy.shared.scan.stage import DetectionDepth, DetectionStage, StageResult

logger = logging.getLogger(__name__)


class _TextEvidenceLfiStage(DetectionStage):
    """Shared execute() for the text-evidence LFI stages.

    Subclasses set ``technique`` (the Finding technique label) and keep the
    injected-data constructor contract (replayer, payloads, matcher,
    evasion_level) — the matcher comes from the plugin, never imported here.
    """

    #: Finding technique reported when this stage confirms.
    technique = "path-traversal"

    def __init__(
        self,
        replayer: RequestReplayer,
        payloads: list,
        matcher,
        evasion_level: str = "none",
    ):
        """Create the stage.

        Args:
            replayer: HTTP replayer used for the clean and injected requests.
            payloads: Objects with a ``.value`` attribute (payload strings).
            matcher: Callable ``(body, baseline="") -> (os_type, evidence)``
                owned by the scanner plugin; ``os_type is None`` means no
                specific new content matched.
            evasion_level: Evasion profile name (``none``/``light``/``aggressive``).
        """
        self._replayer = replayer
        self._payloads = payloads
        self._matcher = matcher
        self._evasion = evasion_level

    async def execute(self, flow: Flow, injection_points: list[InjectionPoint]) -> StageResult:
        """Run the stage over every injection point of one flow.

        Args:
            flow: The captured flow (its response, when present, is the
                baseline; a binary captured response skips the flow).
            injection_points: Points extracted from ``flow``.

        Returns:
            StageResult with at most one finding per injection point.
        """
        findings: list[Finding] = []
        confirmed: set[tuple] = set()

        # A binary response cannot contain included-file text, so a captured
        # PDF / image / archive is skipped without a single extra request.
        captured_type = header_value(flow.response_headers, "content-type")
        if is_known_binary(captured_type):
            logger.info(
                "%s: captured response of %s is binary (%s) — skipping",
                type(self).__name__, flow.url, captured_type,
            )
            return StageResult(findings=findings, confirmed_points=confirmed)

        for point in injection_points:
            if self._deadline_exceeded():
                break

            baseline = await fetch_response_baseline(self._replayer, flow, point)
            if baseline is None:
                # No usable baseline -> cannot attribute file contents to the payload.
                logger.info(
                    "%s: no baseline for %s — skipping (fail closed)",
                    type(self).__name__, point.key,
                )
                continue
            baseline_text, baseline_textual = baseline
            if not baseline_textual:
                logger.info(
                    "%s: baseline of %s is not text — skipping",
                    type(self).__name__, point.key,
                )
                continue

            for payload in self._payloads:
                try:
                    resp = await self._replayer.replay(
                        point, payload.value,
                        timeout=5.0, evasion_level=self._evasion,
                    )
                    if resp is None:
                        continue
                    # A binary answer to a payload (file download endpoint)
                    # is never comparable included-file text.
                    if not response_is_textual(resp):
                        logger.info(
                            "%s: binary response to payload at %s — skipping",
                            type(self).__name__, point.key,
                        )
                        continue

                    body = resp.text or ""
                    os_type, evidence = self._matcher.match(body, baseline=baseline_text)
                    if os_type is None:
                        continue
                    # Defence in depth: if the representative evidence is
                    # literally part of the baseline, the content was already
                    # served without the payload (a detector that ignored the
                    # baseline would have said otherwise) — fail closed.
                    if evidence and evidence in baseline_text:
                        logger.info(
                            "%s: evidence already in baseline of %s — not attributable",
                            type(self).__name__, point.key,
                        )
                        continue

                    req = self._replayer.build_payload_request(
                        point, payload.value, evasion_level=self._evasion,
                    )
                    findings.append(Finding(
                        scanner="lfi",
                        url=point.url,
                        method=point.method,
                        param_name=point.name,
                        param_location=point.location,
                        technique=self.technique,
                        severity="high",
                        confidence="confirmed",
                        payload=payload.value,
                        evidence=(evidence or "")[:500],
                        extra={"os": os_type},
                        request_data=_serialize_request(req),
                        response_data=serialize_response(resp),
                    ))
                    confirmed.add(_point_key(point))
                    break
                except Exception as e:
                    logger.debug(f"LFI stage error ({type(self).__name__}): {e}")

        return StageResult(findings=findings, confirmed_points=confirmed)


class SimpleStage(_TextEvidenceLfiStage):
    """Simple LFI detection using raw payload probes."""

    order = 0
    min_depth = DetectionDepth.FAST
    capability = "lfi-simple"
    technique = "path-traversal"


class PHPWrapperStage(_TextEvidenceLfiStage):
    """LFI detection using PHP wrappers (php://filter, php://input, etc.)."""

    order = 1
    min_depth = DetectionDepth.FAST
    capability = "lfi-php-wrapper"
    technique = "php-wrapper"


class LfiOOBStage(DetectionStage):
    """Out-of-Band LFI detection via callback canary.

    LIMITATION (openspec ``oob-public-address``, "Out of scope"): appending
    ``?OOB=<url>`` to a path-traversal payload does NOT, by itself, make the
    target's OS or application open an outbound connection — there is no
    log-poisoning or URL-fetching wrapper involved. Pointing the payloads at
    the real callback server URL keeps this stage consistent with the other
    OOB stages, but does NOT make the technique sound: a confirmed finding
    still requires something on the target side to actually fetch the URL.
    Do not report this stage as a working LFI-OOB channel on its own.

    Fail-closed when the callback server is not running: no payloads are
    sent, no finding is emitted, and the skip is visible in
    ``StageResult.errors``.
    """

    order = 2
    min_depth = DetectionDepth.DEEP
    capability = "lfi-oob"

    def __init__(self, replayer: RequestReplayer, evasion_level: str = "none"):
        self._replayer = replayer
        self._evasion = evasion_level

    async def execute(self, flow: Flow, injection_points: list[InjectionPoint]) -> StageResult:
        findings: list[Finding] = []
        confirmed: set[tuple] = set()

        server = await get_server()
        if not server.is_running:
            logger.debug("LfiOOBStage: callback server not running, fail-closed")
            return StageResult(
                findings=findings,
                confirmed_points=confirmed,
                errors=[
                    "OOB callback server not running — "
                    "LFI OOB confirmation skipped"
                ],
            )

        registry = get_registry()

        for point in injection_points:
            if self._deadline_exceeded():
                break
            # Use canary to trigger OOB callback
            scan_id = f"lfi-oob-{flow.id}-{point.name}"
            canary = registry.create(scan_id)
            # Real callback URL (the server decides bind vs advertised public
            # address); see the class docstring for the technique limitation
            # this does NOT fix.
            callback_url = server.get_callback_url(canary.token)

            # Payloads that send OOB data
            payloads = [
                f"../../../proc/self/environ?OOB={callback_url}",
                f"../../../var/log/apache2/access.log?OOB={callback_url}",
                f"../../../var/log/nginx/access.log?OOB={callback_url}",
                f"../../../tmp/test?OOB={callback_url}",
            ]

            for payload_text in payloads:
                resp = await self._replayer.replay(point, payload_text, timeout=10.0, evasion_level=self._evasion)
                if resp is None:
                    continue

            import asyncio
            await asyncio.sleep(2)

            hit = registry.get(canary.token)
            if hit and hit.callback_received:
                req = self._replayer.build_payload_request(point, payloads[0], evasion_level=self._evasion)
                findings.append(Finding(
                    scanner="lfi",
                    url=point.url,
                    method=point.method,
                    param_name=point.name,
                    param_location=point.location,
                    technique="oob",
                    severity="high",
                    confidence="confirmed",
                    payload=payloads[0],
                    evidence=f"OOB callback received from {hit.callback_ip}",
                    extra={"oob_token": canary.token},
                    request_data=_serialize_request(req),
                    response_data=None,  # OOB callback finding: no HTTP response evidences it
                ))
                confirmed.add(_point_key(point))

            registry.cleanup_expired()

        return StageResult(findings=findings, confirmed_points=confirmed)


def _point_key(point: InjectionPoint) -> tuple:
    return (point.method, point.host + point.path, point.name, point.location)
