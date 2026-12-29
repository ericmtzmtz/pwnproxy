"""XXE detection stages for DetectionChain.

Stages
------
- XxeErrorBasedStage:  order=0, min_depth=fast     -- external file entity
  (nonexistent path with a unique token) and a differential check against the
  clean request and to the control document (same declaration and token, not
  referenced).
- JSONMutateStage:     order=1, min_depth=standard -- convert the whole JSON
  body to XML once and apply the same differential check.
- XxeOOBStage:         order=2, min_depth=deep     -- parameter entity pointing
  at the real OOB callback server (same server SSRF uses).

Stages describe the *entity* they want (general or parameter, external URI,
referenced or only declared); ``XxeReplayer`` builds the well-formed XML
document. The JSON body point handed by the plugin is converted to XML by the
shared ``json_xml_points`` builder, used by both the JSON stage and the OOB
stage.
"""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
from dataclasses import replace
from typing import Any
from urllib.parse import urlparse

from pwnproxy.shared.canary import get_registry
from pwnproxy.shared.http_server import get_server
from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.params import (
    InjectionPoint,
    _header,
    _is_json_content_type,
    _set_header,
)
from pwnproxy.shared.scan.protocols import XMLMutableReplayer
from pwnproxy.shared.scan.replayer import RequestReplayer, _serialize_request, serialize_response
from pwnproxy.shared.scan.replayers.xxe import XxeEntity, json_to_xml
from pwnproxy.shared.scan.stage import DetectionDepth, DetectionStage, StageResult

logger = logging.getLogger(__name__)

#: Parser messages proving an external entity load was attempted (and failed
#: because the file does not exist). Only these plus the unique token count as
#: proof; generic XML errors and DOCTYPE-blocked messages never do.
EXTERNAL_ENTITY_LOAD_SIGNATURES: tuple[str, ...] = (
    "failed to load external entity",
    "error loading external entity",
    "unable to load external entity",
    "could not load external entity",
    "cannot load external entity",
    "error while loading external entity",
    "failed to open external entity",
    "cannot open external entity",
    "couldn't open external entity",
    "unable to open external entity",
    "error in processing external entity reference",
)

#: Messages meaning the server is PROTECTED (DOCTYPE/DTD blocked): these are
#: explicitly never a finding.
DTD_BLOCKED_SIGNATURES: tuple[str, ...] = (
    "doctype is not allowed",
    "dtd is prohibited",
    "doctype is prohibited",
    "doctype not allowed",
    "dtds are prohibited",
    "doctype declarations are not allowed",
)

#: Nonexistent file URI prefix: the entity is never pointed at a real file.
NONEXISTENT_FILE_PREFIX = "file:///nonexistent/pwnproxy-xxe-"


def _point_key(point: InjectionPoint) -> tuple:
    return (point.method, point.host + point.path, point.name, point.location)


def _blocked_by_dtd(text: str) -> bool:
    lowered = text.lower()
    return any(sig in lowered for sig in DTD_BLOCKED_SIGNATURES)


def _is_literal_echo(response_text: str, sent_document: str) -> bool:
    """True when the response contains the document we sent verbatim.

    Not needed for correctness any more (the control carries the same
    declaration and token, so any echo is discarded by it): this only spares
    the two control requests on servers that echo the document verbatim.
    Escaped or partial echoes are discarded by the control.
    """
    stripped = sent_document.strip()
    return bool(stripped) and stripped in response_text


def _suspicion_indicator(
    response_text: str, token: str, sent_document: str
) -> str | None:
    """Return the proof string shown by *response_text*, or None.

    A literal echo of the sent XML is not proof even when it carries the token;
    DOCTYPE/DTD-blocked signatures mean the server is protected, not vulnerable.
    """
    lowered = response_text.lower()
    if _blocked_by_dtd(response_text):
        return None
    for signature in EXTERNAL_ENTITY_LOAD_SIGNATURES:
        if signature in lowered:
            return signature
    if (
        token
        and token in response_text
        and not _is_literal_echo(response_text, sent_document)
    ):
        return token
    return None


def _has_indicator(text: str, indicator: str) -> bool:
    return indicator.lower() in text.lower()


def _control_entity(entity: XxeEntity) -> XxeEntity:
    """Same external declaration and token, never referenced.

    A vulnerable parser does not open an entity nobody uses, while any server
    that echoes the document (verbatim, escaped, inside JSON or just the
    DOCTYPE line) repeats the same declaration and token in the control.
    """
    return replace(entity, referenced=False)


class _XxeStageBase(DetectionStage):
    """Shared deadline-aware entity replay and differential confirmation."""

    def __init__(self, replayer: RequestReplayer, evasion_level: str = "none"):
        self._replayer: Any = replayer
        if not isinstance(replayer, XMLMutableReplayer):
            logger.warning(
                "XXE stage received a non-XML replayer (%s). "
                "XML mutation will not work.",
                type(replayer).__name__,
            )
        self._evasion = evasion_level

    async def _replay_entity(
        self,
        point: InjectionPoint,
        entity: XxeEntity,
        *,
        default: float = 5.0,
    ):
        """Replay *entity* bounded by the wave deadline (same rules as stage.py)."""
        rem = self._remaining()
        if rem is not None and rem <= 0:
            self._mark_starved()
            return None
        timeout = default if rem is None else max(0.05, min(default, rem))
        outer = (default + 1.0) if rem is None else rem
        try:
            return await asyncio.wait_for(
                self._replayer.replay_entity(
                    point, entity, timeout=timeout, evasion_level=self._evasion
                ),
                timeout=outer,
            )
        except TimeoutError:
            if rem is not None:
                self._mark_starved()
            return None

    async def _confirm_differential(
        self,
        *,
        payload_resp,
        sent_document: str,
        token: str,
        clean_point: InjectionPoint,
        control_point: InjectionPoint,
        entity: XxeEntity,
    ) -> str | None:
        """Confirm *payload_resp* is proof absent from clean and control replies.

        Controls are only sent once the first response is suspicious. A missing
        clean or control response leaves the proof unverified (fail-closed).
        """
        indicator = _suspicion_indicator(payload_resp.text, token, sent_document)
        if indicator is None:
            return None
        if self._deadline_exceeded():
            return None
        clean = await self._send_clean_budgeted(clean_point)
        if clean is None or _has_indicator(clean.text, indicator):
            return None
        if self._deadline_exceeded():
            return None
        control = await self._replay_entity(
            control_point, _control_entity(entity), default=5.0
        )
        if control is None or _has_indicator(control.text, indicator):
            return None
        return indicator


class XxeErrorBasedStage(_XxeStageBase):
    """Detect XXE via an external entity pointing at a nonexistent file.

    A finding requires proof the parser tried to open the entity (the unique
    token or an external-entity load failure signature appeared in the
    response), absent from both the clean request and the control document.
    """

    order = 0
    min_depth = DetectionDepth.FAST
    capability = "xxe-error-based"

    async def execute(
        self,
        flow: Flow,
        injection_points: list[InjectionPoint],
    ) -> StageResult:
        findings: list[Finding] = []
        confirmed: set[tuple] = set()

        for point in injection_points:
            if self._deadline_exceeded():
                break
            token = secrets.token_hex(8)
            entity = XxeEntity.external(
                f"{NONEXISTENT_FILE_PREFIX}{token}", name="xxe"
            )
            sent_document = self._replayer.build_document(point, entity)
            if sent_document is None:
                continue  # not a well-formed XML document: send nothing
            resp = await self._replay_entity(point, entity, default=5.0)
            if resp is None:
                continue
            indicator = await self._confirm_differential(
                payload_resp=resp,
                sent_document=sent_document,
                token=token,
                clean_point=point,
                control_point=point,
                entity=entity,
            )
            if indicator is None:
                continue
            req = self._replayer.build_entity_request(
                point, entity, evasion_level=self._evasion
            )
            findings.append(
                Finding(
                    scanner="xxe",
                    url=point.url,
                    method=point.method,
                    param_name=point.name,
                    param_location=point.location,
                    technique="xxe-error-based",
                    severity="medium",
                    confidence="tentative",
                    payload=sent_document,
                    evidence=f"External entity load attempted: {indicator[:200]}",
                    request_data=_serialize_request(req),
                    response_data=serialize_response(resp),
                )
            )
            confirmed.add(_point_key(point))

        return StageResult(findings=findings, confirmed_points=confirmed)


def _flow_host_path_headers(
    flow: Flow,
) -> tuple[str, str]:
    parsed = urlparse(flow.url)
    return parsed.netloc, parsed.path


def _json_body_point(flow: Flow, body_text: str) -> InjectionPoint:
    host, path = _flow_host_path_headers(flow)
    return InjectionPoint(
        name="json_body",
        value=body_text,
        location="body",
        flow_id=flow.id,
        method=flow.method,
        url=flow.url,
        host=host,
        path=path,
        original_headers=flow.request_headers,
        original_body=body_text,
    )


def _derived_xml_point(flow: Flow, xml_document: str) -> InjectionPoint:
    host, path = _flow_host_path_headers(flow)
    headers = dict(flow.request_headers)
    _set_header(headers, "Content-Type", "application/xml")
    return InjectionPoint(
        name="json_body",
        value=xml_document,
        location="body",
        flow_id=flow.id,
        method=flow.method,
        url=flow.url,
        host=host,
        path=path,
        original_headers=headers,
        original_body=xml_document,
    )


def json_xml_points(
    flow: Flow,
) -> tuple[InjectionPoint, InjectionPoint] | None:
    """Return the JSON body point and its XML-converted point, or None.

    Single builder shared by :class:`JSONMutateStage` and :class:`XxeOOBStage`:
    a JSON body (``application/json`` or ``+json``) is parsed and converted to
    one XML document with ``Content-Type: application/xml``; the original point
    is the clean baseline for the differential check. ``None`` when the body is
    not JSON or is not valid JSON.
    """
    content_type = _header(flow.request_headers, "content-type")
    if not _is_json_content_type(content_type) or not flow.request_body:
        return None
    body_text = flow.request_body.decode("utf-8", "replace")
    try:
        data = json.loads(body_text)
    except (ValueError, TypeError):
        return None
    return _json_body_point(flow, body_text), _derived_xml_point(
        flow, json_to_xml(data)
    )


def _xml_test_point(flow: Flow, point: InjectionPoint) -> InjectionPoint | None:
    """Point whose XML document the replayer can mutate, or None.

    A whole-body JSON point (handed by the plugin as ``json_body``) is converted
    with :func:`json_xml_points` — the same converted document the JSON stage
    tests. Any other point is returned untouched: the replayer answers ``None``
    for values that are not well-formed XML.
    """
    is_whole_body = (
        point.location == "body"
        and point.original_body is not None
        and point.value == point.original_body
    )
    if is_whole_body and _is_json_content_type(
        _header(point.original_headers, "content-type")
    ):
        converted = json_xml_points(flow)
        return converted[1] if converted is not None else None
    return point


class JSONMutateStage(_XxeStageBase):
    """Convert a JSON request body to XML once and test for XXE.

    Runs once per request (not once per JSON field), sends the whole body
    converted to XML with ``Content-Type: application/xml`` (built by
    :func:`json_xml_points`) and applies the same differential criterion as the
    error-based stage.
    """

    order = 1
    min_depth = DetectionDepth.STANDARD
    capability = "xxe-json-mutate"

    async def execute(
        self,
        flow: Flow,
        injection_points: list[InjectionPoint],
    ) -> StageResult:
        findings: list[Finding] = []
        confirmed: set[tuple] = set()
        if self._deadline_exceeded():
            return StageResult(findings=findings, confirmed_points=confirmed)
        converted = json_xml_points(flow)
        if converted is None:
            return StageResult(findings=findings, confirmed_points=confirmed)
        original, derived = converted

        token = secrets.token_hex(8)
        entity = XxeEntity.external(f"{NONEXISTENT_FILE_PREFIX}{token}", name="xxe")
        sent_document = self._replayer.build_document(derived, entity)
        if sent_document is None:
            return StageResult(findings=findings, confirmed_points=confirmed)
        resp = await self._replay_entity(derived, entity, default=5.0)
        if resp is None:
            return StageResult(findings=findings, confirmed_points=confirmed)
        indicator = await self._confirm_differential(
            payload_resp=resp,
            sent_document=sent_document,
            token=token,
            clean_point=original,
            control_point=derived,
            entity=entity,
        )
        if indicator is None:
            return StageResult(findings=findings, confirmed_points=confirmed)
        req = self._replayer.build_entity_request(
            derived, entity, evasion_level=self._evasion
        )
        findings.append(
            Finding(
                scanner="xxe",
                url=flow.url,
                method=flow.method,
                param_name="json_body",
                param_location="body",
                technique="xxe-json-mutation",
                severity="medium",
                confidence="tentative",
                payload=sent_document,
                evidence=(
                    "JSON body converted to XML triggered an external entity "
                    f"load attempt: {indicator[:200]}"
                ),
                request_data=_serialize_request(req),
                response_data=serialize_response(resp),
            )
        )
        confirmed.add(_point_key(derived))
        return StageResult(findings=findings, confirmed_points=confirmed)


async def _live_callback_server():
    """Return the running callback server, or None (fail-closed like SSRF)."""
    try:
        server = await get_server()
    except Exception:
        return None
    try:
        if server is not None and server.is_running:
            return server
    except Exception:
        return None
    return None


class XxeOOBStage(_XxeStageBase):
    """Out-of-band XXE detection via a parameter entity callback.

    Uses the real callback server (``get_server().get_callback_url``) exactly
    like the SSRF stages; when it is not running nothing is sent.
    """

    order = 2
    min_depth = DetectionDepth.DEEP
    capability = "xxe-oob"

    async def execute(
        self,
        flow: Flow,
        injection_points: list[InjectionPoint],
    ) -> StageResult:
        findings: list[Finding] = []
        confirmed: set[tuple] = set()
        server = await _live_callback_server()
        if server is None:
            logger.debug("XxeOOBStage: callback server not running, fail-closed")
            return StageResult(
                findings=findings,
                confirmed_points=confirmed,
                errors=[
                    "OOB callback server not running — "
                    "XXE OOB confirmation skipped"
                ],
            )
        registry = get_registry()

        for point in injection_points:
            if self._deadline_exceeded():
                break
            xml_point = _xml_test_point(flow, point)
            if xml_point is None:
                continue
            canary = registry.create(f"xxe-oob-{flow.id}-{xml_point.name}")
            callback_url = server.get_callback_url(canary.token)
            entity = XxeEntity.external(callback_url, name="xxe", parameter=True)
            sent_document = self._replayer.build_document(xml_point, entity)
            if sent_document is None:
                registry.cleanup_expired()
                continue
            # The response is not inspected: a dropped connection or a hung
            # server is exactly the blind case where the callback is the only
            # evidence the parser reached the entity.
            await self._replay_entity(xml_point, entity, default=10.0)
            waited = await self._sleep_budgeted(2)
            hit = registry.get(canary.token)
            if hit is not None and hit.callback_received:
                req = self._replayer.build_entity_request(
                    xml_point, entity, evasion_level=self._evasion
                )
                findings.append(
                    Finding(
                        scanner="xxe",
                        url=xml_point.url,
                        method=xml_point.method,
                        param_name=xml_point.name,
                        param_location=xml_point.location,
                        technique="xxe-oob",
                        severity="critical",
                        confidence="confirmed",
                        payload=sent_document,
                        evidence=f"OOB callback received from {hit.callback_ip}",
                        extra={
                            "oob_token": canary.token,
                            "callback_ip": hit.callback_ip,
                        },
                        request_data=_serialize_request(req),
                        response_data=None,
                    )
                )
                confirmed.add(_point_key(xml_point))
            registry.cleanup_expired()
            if not waited:
                break

        return StageResult(findings=findings, confirmed_points=confirmed)
