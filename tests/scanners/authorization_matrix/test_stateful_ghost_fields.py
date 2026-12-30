"""``probe_ghost_fields``: the mass-assignment persistence probe.

Every scenario of the second requirement (the scope one is the integration test
of ``plugin.py``'s dispatch): the sequence Read_before -> Write_injected ->
Read_after runs over the in-memory targets of ``_stateful_fakes``, so "a 200
that ignores the field" and "a write that persists" are observable behaviours,
not a mock's opinion.
"""

from __future__ import annotations

import json
import re

import pytest

from pwnproxy.plugins.scanners.authorization_matrix.stateful_ghost_fields import probe_ghost_fields

from ._stateful_fakes import (
    HOST,
    READ_FLOW,
    WRITE_FLOW,
    FakeSessionReader,
    GhostTarget,
    IgnoringTarget,
    RecordingReplayer,
    RefusingTarget,
    flow,
    ghost,
    identities,
    resp,
)

pytestmark = pytest.mark.asyncio

#: The canary the string probe writes (``pwn_probe_`` + 4 hex digits).
CANARY_RE = re.compile(r"^pwn_probe_[0-9a-f]{4}$")

#: One case per inferred type: (name, read model before, type, field key).
CASES = (
    ("boolean-off", {"active": False}, "boolean", "active"),
    ("boolean-on", {"active": True}, "boolean", "active"),
    ("string", {"note": "old"}, "string", "note"),
    ("number", {"qty": 5}, "number", "qty"),
    ("number-missing", {}, "number", "qty"),
    ("number-null", {"qty": None}, "number", "qty"),
    ("number-string", {"qty": "5"}, "number", "qty"),
    ("array", {"tags": []}, "array", "tags"),
    ("array-missing", {}, "array", "tags"),
    ("array-full", {"tags": ["user"]}, "array", "tags"),
    ("object", {"meta": {}}, "object", "meta"),
    ("unknown", {"x": 1}, "unknown", "x"),
)


async def _run(before: dict, value_type: str, key: str, *, classification: str = "medium", target=None):
    """Run one field through the probe and report the writes and the summary."""
    target = target if target is not None else GhostTarget(before)
    reader = FakeSessionReader(
        ghosts=[ghost(field_key=key, inferred_value_type=value_type, classification=classification)],
        flows=[WRITE_FLOW, READ_FLOW],
    )
    replayer = RecordingReplayer(target)
    emitted: list = []
    result = await probe_ghost_fields(
        reader,
        identities("ana"),
        replayer,
        lambda finding: emitted.append(finding) or True,
        dry_run=False,
    )
    writes = [json.loads(call[0].original_body) for call in replayer.calls if call[0].method.upper() == "POST"]
    return writes, result, emitted


async def test_the_dry_run_is_the_default_mode():
    reader = FakeSessionReader(ghosts=[ghost(field_key="isAdmin")], flows=[WRITE_FLOW, READ_FLOW])
    replayer = RecordingReplayer(lambda point: resp(404, '{"error": "no"}'))
    emitted: list = []

    result = await probe_ghost_fields(reader, identities("ana"), replayer, lambda finding: emitted.append(finding) or True)

    assert (result, replayer.calls, emitted) == (
        {"dry_run": True, "planned_fields": 1, "hosts": [HOST]},
        [],
        [],
    )


async def test_the_benign_value_follows_the_inferred_type():
    observed: dict = {}
    canary = ""
    for name, before, value_type, key in CASES:
        writes, result, _ = await _run(before, value_type, key)
        observed[name] = {
            "writes": writes,
            "requests": result["requests_sent"],
            "findings": result["findings_emitted"],
        }
        if name == "string":
            canary = str(writes[0]["note"]) if writes else ""

    expected = {
        # A write is the captured body with the field set; the restore re-sends the
        # captured body untouched (best-effort restoration). An unsent ghost (the
        # read model does not carry it yet) starts at 1 for numbers and at the
        # canary for arrays; a non-numeric string or a full array is skipped.
        "boolean-off": {"writes": [{"id": 42, "active": True}, {"id": 42}], "requests": 4, "findings": 1},
        "boolean-on": {"writes": [], "requests": 1, "findings": 0},
        "number": {"writes": [{"id": 42, "qty": 6}, {"id": 42}], "requests": 4, "findings": 1},
        "number-missing": {"writes": [{"id": 42, "qty": 1}, {"id": 42}], "requests": 4, "findings": 1},
        "number-null": {"writes": [{"id": 42, "qty": 1}, {"id": 42}], "requests": 4, "findings": 1},
        "number-string": {"writes": [], "requests": 1, "findings": 0},
        "array": {"writes": [{"id": 42, "tags": ["pwn_probe"]}, {"id": 42}], "requests": 4, "findings": 1},
        "array-missing": {"writes": [{"id": 42, "tags": ["pwn_probe"]}, {"id": 42}], "requests": 4, "findings": 1},
        "array-full": {"writes": [], "requests": 1, "findings": 0},
        "object": {"writes": [], "requests": 1, "findings": 0},
        "unknown": {"writes": [], "requests": 1, "findings": 0},
    }
    string_case = observed["string"]
    assert (
        {name: value for name, value in observed.items() if name != "string"},
        CANARY_RE.match(canary) is not None,
        string_case["writes"][0]["id"],
        string_case["requests"],
        string_case["findings"],
        string_case["writes"][1],
    ) == (
        expected,
        True,
        42,
        4,
        1,
        {"id": 42},
    )


async def test_persistence_confirms_the_finding():
    observed: dict = {}
    for classification in ("high", "medium"):
        _, result, emitted = await _run({"note": "old"}, "string", "note", classification=classification)
        observed[classification] = (
            [
                (finding.technique, finding.param_name, finding.param_location, finding.severity, finding.confidence)
                for finding in emitted
            ],
            result["findings_emitted"],
            all("pwn_probe" not in finding.evidence + json.dumps(finding.extra) for finding in emitted),
        )

    assert observed == {
        "high": ([("mass-assignment-persisted", "note", "body", "high", "confirmed")], 1, True),
        "medium": ([("mass-assignment-persisted", "note", "body", "medium", "confirmed")], 1, True),
    }


async def test_a_dotted_key_is_injected_and_read_on_its_exact_path():
    """The cartographer's nested ghosts (``data.urlId``, as on ``studio.arc.io``):
    the write creates the missing intermediate object and Read_after walks the
    same dotted path back to confirm."""
    reader = FakeSessionReader(
        ghosts=[ghost(field_key="data.urlId", inferred_value_type="string", classification="high")],
        flows=[WRITE_FLOW, READ_FLOW],
    )
    target = GhostTarget({"id": 42})  # the read model does not carry `data` at all
    replayer = RecordingReplayer(target)
    emitted: list = []

    result = await probe_ghost_fields(
        reader, identities("ana"), replayer, lambda finding: emitted.append(finding) or True, dry_run=False
    )

    writes = [json.loads(call[0].original_body) for call in replayer.calls if call[0].method.upper() == "POST"]
    canary = target.writes[0]["data"]["urlId"]
    assert (
        result,
        writes,
        [(finding.technique, finding.param_name, finding.severity, finding.confidence) for finding in emitted],
        CANARY_RE.match(canary) is not None,
    ) == (
        {"dry_run": False, "fields_probed": 1, "requests_sent": 4, "findings_emitted": 1},
        [{"id": 42, "data": {"urlId": canary}}, {"id": 42}],  # injected + restore (captured body).
        [("mass-assignment-persisted", "data.urlId", "high", "confirmed")],
        True,
    )


async def test_a_scalar_in_the_dotted_path_omits_the_field():
    """A captured write carrying ``data`` as a scalar: the path cannot be walked,
    so the field is skipped — nothing is written, read or restored."""
    scalar_write = flow(1, f"https://{HOST}/api/orders", method="POST", body='{"data": 5}')
    reader = FakeSessionReader(
        ghosts=[ghost(field_key="data.urlId", inferred_value_type="string")],
        flows=[scalar_write, READ_FLOW],
    )
    replayer = RecordingReplayer(GhostTarget({}))
    emitted: list = []

    result = await probe_ghost_fields(
        reader, identities("ana"), replayer, lambda finding: emitted.append(finding) or True, dry_run=False
    )

    assert (result, [call[0].method for call in replayer.calls], emitted) == (
        {"dry_run": False, "fields_probed": 0, "requests_sent": 1, "findings_emitted": 0},
        ["GET"],  # only the baseline read went out.
        [],
    )


async def test_a_200_that_ignores_the_field_confirms_nothing():
    writes, result, emitted = await _run({"note": "old"}, "string", "note", target=IgnoringTarget({"note": "old"}))

    assert (result, emitted, len(writes)) == (
        {"dry_run": False, "fields_probed": 1, "requests_sent": 4, "findings_emitted": 0},
        [],
        2,  # the injected write and the restore: both 200, neither persisted.
    )


async def test_a_persisted_field_carries_the_full_serialized_read_response():
    """``response_data`` is the ``serialize_response()`` shape of the Read_after
    response (status, headers, body, body_truncated, length) -- the same
    evidence every other scanner stores, body included."""
    _, _, emitted = await _run({"active": False}, "boolean", "active")

    assert [finding.response_data for finding in emitted] == [
        {
            "status": 200,
            "headers": {"content-type": "application/json", "content-length": "26"},
            "body": '{"active": true, "id": 42}',
            "body_truncated": False,
            "length": 26,
        }
    ]


async def test_a_refused_write_cuts_clean():
    target = RefusingTarget({"note": "old"})

    _, result, emitted = await _run({"note": "old"}, "string", "note", target=target)

    assert (result, emitted, target.methods) == (
        {"dry_run": False, "fields_probed": 0, "requests_sent": 2, "findings_emitted": 0},
        [],
        ["GET", "POST"],  # read-before and the refused write: no read-after, no restore.
    )
