"""``probe_ghost_fields``: mass assignment / BOPLA, confirmed by persistence.

The cartographer maps "ghost" fields: names the write endpoints accept (or reveal)
that the read model of the same entity does not account for. This probe writes one
**benign** value into each mapped field through the captured write request and reads
the entity back:

* **Read_before** — the captured read request, replayed as-is: the baseline.
* **Write_injected** — the captured write request with the field set to a benign
  value chosen from the map's ``inferred_value_type`` (see
  :mod:`pwnproxy.plugins.scanners.authorization_matrix.stateful_values`): booleans
  inject ``true`` only when the observed value was not already ``true``, strings
  get a ``pwn_probe_`` canary, numbers get the observed value plus one (``1`` when
  the field did not come in Read_before — absent or ``null``, as with the unsent
  ghosts — and ``+1.0`` for floats), arrays get ``["pwn_probe"]`` when absent,
  ``null`` or empty; anything else is skipped. A dotted field key (``data.urlId``,
  how the cartographer emits nested fields) is injected along that exact path,
  creating the missing intermediate objects.
* **Read_after** — the captured read request again: a finding only when the field
  comes back **equal to the value written**. A ``200`` that ignores the field
  returns the baseline again and proves nothing (zero false positives).

A write the target refuses (``4xx``/``5xx``) cuts the field clean: no read-after,
no finding, nothing to restore. When a write is accepted the probe restores the
captured body best-effort; a field that could not be restored is logged by name
(the field key is a name, never a value).

The finding's ``response_data`` carries the full serialized Read_after
response (status, headers and body, like every other scanner's findings) so
triage can inspect the real body; credentials in it are redacted downstream
(``redact_response_data()``) before an AI-assisted report uses it.

Only a ``full`` token may run this action: it mutates with POST/PUT/PATCH, and
sending credentials somewhere is not an agent's call (design D23).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Sequence
from typing import Any

import httpx

from pwnproxy.plugins.core.session_reader import SessionReader
from pwnproxy.plugins.scanners.authorization_matrix import diff, stateful_scope, stateful_values
from pwnproxy.plugins.scanners.authorization_matrix import messages_stateful as messages
from pwnproxy.plugins.scanners.authorization_matrix import stateful_sender as sender
from pwnproxy.plugins.scanners.authorization_matrix.findings import SCANNER_NAME, request_data
from pwnproxy.plugins.scanners.authorization_matrix.hosts import host_key
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.scoping import scoped_identities
from pwnproxy.shared.scan import urls
from pwnproxy.shared.scan.finding import Finding
from pwnproxy.shared.scan.replayer import RequestReplayer, serialize_response

logger = logging.getLogger(__name__)

#: Technique the core stores in ``Finding.technique``.
TECHNIQUE = "mass-assignment-persisted"

#: Version of the ``extra["pro"]`` schema of this action's findings.
PRO_SCHEMA_VERSION = 1


def _attacker(identities: Sequence[TestIdentity], url: str) -> TestIdentity | None:
    """The first authenticated identity declaring ``url``'s host (``None`` when none).

    Anonymous never writes or reads here: the probe needs a credential to carry,
    and the sacred rule (design D4) is enforced one step later by the point
    builder, which refuses any host the identity does not declare.
    """
    for identity in scoped_identities(identities, host_key(url)):
        if not identity.is_anonymous:
            return identity
    return None


def _build_finding(
    *,
    ghost: Any,
    write_flow: Any,
    write_method: str,
    write_status: int,
    read_status: int,
    read_response: httpx.Response,
    point: Any,
) -> Finding:
    """The finding of one persisted ghost field (names and statuses in the
    evidence; the full serialized Read_after response in ``response_data``,
    redacted downstream by ``redact_response_data()`` before an AI-assisted
    report uses it, like every other scanner's findings)."""
    path = urls.path_of(write_flow.url)
    return Finding(
        scanner=SCANNER_NAME,
        url=write_flow.url,
        method=write_method.upper(),
        param_name=ghost.field_key,
        param_location="body",
        technique=TECHNIQUE,
        severity="high" if ghost.classification == "high" else "medium",
        confidence="confirmed",
        payload="",
        evidence=messages.ghost_field_evidence(
            host=ghost.write_host,
            path=path,
            field_key=ghost.field_key,
            method=write_method.upper(),
            status=read_status,
        ),
        extra={
            "pro": {
                "schema": PRO_SCHEMA_VERSION,
                "action": "probe_ghost_fields",
                "technique": TECHNIQUE,
                "entity_family": ghost.entity_family,
                "field_key": ghost.field_key,
                "value_type": ghost.inferred_value_type,
                "classification": ghost.classification,
                "write_status": write_status,
                "read_status": read_status,
            },
            "dedup_key": f"stateful:ghost:{ghost.entity_family}:{ghost.field_key}",
        },
        request_data=request_data(point),
        response_data=serialize_response(read_response),
    )


async def probe_ghost_fields(
    reader: SessionReader,
    identities: Sequence[TestIdentity],
    replayer: RequestReplayer,
    emit: Callable[[Finding], bool],
    *,
    host: str = "",
    field_key: str = "",
    max_fields: int = 10,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Write a benign value into the mapped ghost fields and read it back.

    Args:
        reader: The core's session window (``PluginContext.session_reader``).
        identities: Every stored identity, anonymous one included.
        replayer: The session's replayer; the only way a request leaves.
        emit: Publishes a finding (``PwnPlugin.emit_finding``); its return value is
            carried in the summary as ``findings_emitted``.
        host: Restrict the probe to the fields of one host (empty probes all).
        field_key: Probe only this field name (empty probes every mapped field).
        max_fields: Largest number of ghost fields to probe (the schema caps it).
        dry_run: Plan only: send nothing. **On by default** — this action writes.

    Returns:
        ``{"dry_run": True, "planned_fields", "hosts"}`` or
        ``{"dry_run": False, "fields_probed", "requests_sent", "findings_emitted"}``
        plus, when it happened: ``"scope_blocked"`` (``{reason: count}`` of the
        requests the live scope refused right before each send), ``"scope_off":
        True`` (the scope is off), ``"unreverted"`` (the field keys written and
        whose restore was not sent or was refused — a change left behind) and
        ``"unreverted_scope_blocked"`` (the subset left by the scope). Counts,
        hosts and field names only.
    """
    ghosts = await reader.list_ghost_fields(host=host or None)
    if field_key:
        ghosts = [ghost for ghost in ghosts if ghost.field_key == field_key]
    ghosts = ghosts[: max(1, max_fields)]

    scope = stateful_scope.ScopeLedger(reader)
    if dry_run:
        hosts = sorted({ghost.write_host for ghost in ghosts} | {ghost.read_host for ghost in ghosts})
        planned_fields = 0
        for ghost in ghosts:
            write_flow = await reader.get_flow(ghost.sample_write_flow_id) if ghost.sample_write_flow_id else None
            read_flow = await reader.get_flow(ghost.sample_read_flow_id) if ghost.sample_read_flow_id else None
            if write_flow is None or read_flow is None:
                continue  # no captured sample: no request would be sent.
            write_attacker = _attacker(identities, write_flow.url)
            read_attacker = _attacker(identities, read_flow.url)
            if write_attacker is None or read_attacker is None:
                continue  # a host no authenticated identity declares is never touched.
            # The plan is judged with the same live verdict a send would get: the
            # legs the scope refuses are counted, a field with none left is not a
            # planned field.
            read_point = sender.point_for_flow(read_flow, read_attacker)
            write_point = sender.point_for_write(
                write_flow,
                write_attacker,
                (ghost.write_method or write_flow.method or "POST").upper(),
                "{}",
            )
            planned = sum(1 for point in (read_point, write_point, read_point) if scope.counted(scope.refusal(point)))
            if planned:
                planned_fields += 1
        return {
            "dry_run": True,
            "planned_fields": planned_fields,
            "hosts": hosts,
            **scope.scope_fields(),
        }

    fields_probed = 0
    requests_sent = 0
    findings_emitted = 0
    unreverted: list[str] = []
    unreverted_scope_blocked: list[str] = []

    for ghost in ghosts:
        write_flow = await reader.get_flow(ghost.sample_write_flow_id) if ghost.sample_write_flow_id else None
        read_flow = await reader.get_flow(ghost.sample_read_flow_id) if ghost.sample_read_flow_id else None
        if write_flow is None or read_flow is None:
            continue  # no captured sample: nothing to replay, nothing sent.
        write_attacker = _attacker(identities, write_flow.url)
        read_attacker = _attacker(identities, read_flow.url)
        if write_attacker is None or read_attacker is None:
            continue  # a host no authenticated identity declares is never touched.

        read_point = sender.point_for_flow(read_flow, read_attacker)
        if not scope.counted(scope.refusal(read_point)):
            continue
        before = await sender.send(replayer, read_point)
        requests_sent += 1
        if before is None:
            continue
        before_json = diff.parse_json(before.content)
        if before_json is None:
            continue  # no JSON baseline: persistence cannot be confirmed, ever.
        before_value = stateful_values.find_key(before_json, ghost.field_key)
        injected = stateful_values.benign_value(ghost.inferred_value_type, before_value)
        if injected is stateful_values.MISSING:
            continue  # no benign value for this type/observed value.

        original = write_flow.request_body.decode("utf-8", "replace") if write_flow.request_body else None
        try:
            original_json = json.loads(original) if original else None
        except (json.JSONDecodeError, ValueError):
            original_json = None
        if not isinstance(original_json, dict):
            continue  # the captured write is not a JSON object: nothing to inject into.
        method = (ghost.write_method or write_flow.method or "POST").upper()
        body = stateful_values.inject_key(original_json, ghost.field_key, injected)
        if body is None:
            continue  # a non-object sits in the dotted path: the field is skipped, never clobbered.
        write_point = sender.point_for_write(write_flow, write_attacker, method, json.dumps(body))
        if not scope.counted(scope.refusal(write_point)):
            continue  # nothing was written, nothing to restore.

        accepted = await sender.send(replayer, write_point)
        requests_sent += 1
        if accepted is None or accepted.status_code >= 400:
            continue  # refused: the field is untouched, cut clean, nothing to restore.
        fields_probed += 1

        after_refused = not scope.counted(scope.refusal(read_point))
        after = None if after_refused else await sender.send(replayer, read_point)
        if not after_refused:
            requests_sent += 1
        # An omitted or unanswered read-after leaves the sequence incomplete: the
        # finding is not emitted from what is missing. An answered read-after
        # without the value is the normal "200 that ignores the field".
        if after is not None:
            after_value = stateful_values.find_key(diff.parse_json(after.content) or stateful_values.MISSING, ghost.field_key)
            persisted = after_value is not stateful_values.MISSING and after_value == injected
            if persisted:
                finding = _build_finding(
                    ghost=ghost,
                    write_flow=write_flow,
                    write_method=method,
                    write_status=accepted.status_code,
                    read_status=after.status_code,
                    read_response=after,
                    point=write_point,
                )
                if emit(finding):
                    findings_emitted += 1

        # The restore is judged right before it is sent too: the scope may have
        # changed since the write. When it is refused the change is left behind,
        # and the result says so out loud (never hidden in a log line only).
        restore_point = sender.point_for_write(write_flow, write_attacker, method, original)
        restore_reason = scope.refusal(restore_point)
        if restore_reason is not None:
            scope.counted(restore_reason)
            unreverted.append(ghost.field_key)
            unreverted_scope_blocked.append(ghost.field_key)
            logger.warning(
                messages.ghost_restore_scope_blocked(ghost.field_key, ghost.write_host, restore_reason)
            )
            continue
        restored = await sender.send(replayer, restore_point)
        requests_sent += 1
        if restored is None or restored.status_code >= 400:
            # Best-effort restore failed: the field key is a name, never a value.
            unreverted.append(ghost.field_key)
            logger.warning(
                "ghost field '%s' on %s was written and could not be restored",
                ghost.field_key,
                ghost.write_host,
            )

    result: dict[str, Any] = {
        "dry_run": False,
        "fields_probed": fields_probed,
        "requests_sent": requests_sent,
        "findings_emitted": findings_emitted,
    }
    if unreverted:
        result["unreverted"] = unreverted
    if unreverted_scope_blocked:
        result["unreverted_scope_blocked"] = unreverted_scope_blocked
    result.update(scope.scope_fields())
    return result
