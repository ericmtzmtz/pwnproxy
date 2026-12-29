"""The JSON plans of the CORS replayer, parsed back as they were written.

The contract pinned here: the three atomic shapes, the array form the private-data
control travels in (one ``drop-header`` per credential name), and the refusal of
anything else - an unknown plan must never become a request.
"""

from __future__ import annotations

import pytest

from pwnproxy.plugins.scanners.cors.plan import (
    DROP_HEADER,
    SET_HEADER,
    UNCHANGED,
    CorsPlanError,
    DropHeader,
    SetHeader,
    Unchanged,
    drop_header_payload,
    parse_payload,
    plan_payload,
    set_header_payload,
    unchanged_payload,
)

CANARY = "https://canario-3f2a9b1c.test"


def test_the_error_is_a_value_error_so_the_core_sends_nothing():
    # The core's send loop treats any exception from ``_build_request`` as
    # "nothing was sent"; the plan error must stay inside that contract.
    assert issubclass(CorsPlanError, ValueError)


def test_a_set_header_plan_round_trips():
    assert parse_payload(set_header_payload("Origin", CANARY)) == [
        SetHeader(name="Origin", value=CANARY)
    ]


def test_a_drop_header_plan_round_trips():
    assert parse_payload(drop_header_payload("Cookie")) == [DropHeader(name="Cookie")]


def test_an_unchanged_plan_round_trips():
    assert parse_payload(unchanged_payload()) == [Unchanged()]


def test_the_wire_shape_is_the_json_of_the_design():
    assert (
        set_header_payload("Origin", CANARY),
        drop_header_payload("Cookie"),
        unchanged_payload(),
    ) == (
        '{"kind": "set-header", "name": "Origin", "value": "https://canario-3f2a9b1c.test"}',
        '{"kind": "drop-header", "name": "Cookie"}',
        '{"kind": "unchanged"}',
    )


def test_the_kind_constants_are_the_design_spelling():
    assert (SET_HEADER, DROP_HEADER, UNCHANGED) == ("set-header", "drop-header", "unchanged")


def test_the_private_control_is_one_payload_with_one_drop_per_credential():
    # The control fixes the canary origin and drops one credential header per name,
    # in that order, in a single request.
    credentials = ("Cookie", "Authorization", "Proxy-Authorization",
                   "X-API-Key", "X-Auth-Token", "X-Access-Token")
    plans = [SetHeader(name="Origin", value=CANARY)]
    plans += [DropHeader(name=name) for name in credentials]
    assert parse_payload(plan_payload(plans)) == plans


def test_the_array_payload_is_the_list_of_the_atomic_shapes():
    payload = plan_payload([Unchanged(), DropHeader(name="Cookie")])
    assert payload == '[{"kind": "unchanged"}, {"kind": "drop-header", "name": "Cookie"}]'


def test_an_empty_plan_list_is_refused():
    with pytest.raises(CorsPlanError):
        plan_payload([])


@pytest.mark.parametrize(
    "payload",
    [
        "not json",
        "",
        "42",
        '"set-header"',
        "null",
        "[]",  # an empty list is a replay with no plan at all
        "{}",  # no kind
        '{"kind": "drop-cookie", "name": "cookie"}',  # unknown kind
        '{"kind": "duplicate-param", "name": "q"}',  # the pollution vocabulary is not ours
        '{"kind": 3}',
        # set-header malformed
        '{"kind": "set-header"}',
        '{"kind": "set-header", "name": "", "value": "x"}',
        '{"kind": "set-header", "name": "Origin"}',
        '{"kind": "set-header", "name": "Origin", "value": 3}',
        '{"kind": "set-header", "name": 7, "value": "x"}',
        # drop-header malformed
        '{"kind": "drop-header"}',
        '{"kind": "drop-header", "name": ""}',
        '{"kind": "drop-header", "name": 7}',
        # an array entry that is not an object, or is malformed
        '["set-header"]',
        '[{"kind": "set-header", "name": "Origin", "value": "x"}, 5]',
        '[{"kind": "bogus"}]',
    ],
)
def test_an_unknown_or_malformed_plan_is_refused(payload):
    with pytest.raises(CorsPlanError):
        parse_payload(payload)
