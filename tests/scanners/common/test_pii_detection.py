"""PII classification of an attacker's response (task 7.1, design D9).

Two rules are pinned here, because both are promises to the client:

* **counts are formats, not guesses** — a number that fails the card checksum is a
  number, a bare run of digits is not a phone, an identifier is never an address;
* **only masks come out** — every class reports how many matches it found and the
  masked rendering of each one, and the raw value is nowhere in the report.

The formats v1 covers (CURP/RFC/SSN for ``national_id``, international and grouped
North-American phones, English and Spanish street addresses) and what it leaves out
are documented in :mod:`pwnproxy.shared.scan.impact.pii_patterns`; the tests below are the
executable half of that document.
"""

from __future__ import annotations

import json

import pytest

from pwnproxy.shared.scan.impact import masked_values
from pwnproxy.shared.scan.impact.pii import MAX_VALUES_PER_CLASS, PII_CLASSES, detect


def _report(body: str) -> dict:
    return detect(body).as_dict()


def test_three_addresses_are_counted_and_shown_masked_never_in_clear():
    body = json.dumps(
        {
            "owner": "ana.gomez@client-corp.test",
            "cc": ["bia@client-corp.test", "caro.lopez@client-corp.test"],
        }
    )

    report = _report(body)

    assert (
        report,
        [raw for raw in body.split('"') if "@" in raw and raw in json.dumps(report)],
    ) == (
        {
            "total": 3,
            "source": "attacker-response",
            "classes": {
                "email": {
                    "count": 3,
                    "values": [
                        "a***@client-corp.test",
                        "b***@client-corp.test",
                        "c***@client-corp.test",
                    ],
                }
            },
        },
        [],
    )


def test_a_16_digit_number_that_fails_the_card_checksum_is_not_a_card():
    report = _report('{"card":"4111 1111 1111 1112"}')

    assert (report, PII_CLASSES, detect('{"card":"4111 1111 1111 1112"}').classes) == (
        {"total": 0, "source": "attacker-response", "classes": {}},
        PII_CLASSES,
        (),
    )


def test_a_luhn_valid_card_with_a_network_prefix_is_counted_and_masked():
    report = _report('{"card":"4111 1111 1111 1111","other":"5500 0000 0000 0004"}')

    assert report == {
        "total": 2,
        "source": "attacker-response",
        "classes": {
            "pan": {
                "count": 2,
                "values": ["4111 **** 1111", "5500 **** 0004"],
            }
        },
    }


def test_a_luhn_valid_number_without_a_card_prefix_is_not_a_card():
    # 79927398713 is the textbook Luhn example: it is a number, not a card.
    assert _report('{"code":"79927398713"}') == {
        "total": 0,
        "source": "attacker-response",
        "classes": {},
    }


def test_a_password_hash_and_an_api_key_are_reported_as_credential_material_masked():
    body = json.dumps(
        {
            "password_hash": "$2b$12$KIXQJ8Yq0hQF7yQ1uJ9Q9eK1",
            "api_key": "sk_test_k7Mp2Xz9Qr",
        }
    )

    report = _report(body)

    assert report == {
        "total": 2,
        "source": "attacker-response",
        "classes": {
            "credential_material": {
                "count": 2,
                "values": ["$2b$***", "sk_test_***"],
            }
        },
    }


def test_a_json_web_token_is_credential_material_and_its_body_is_masked():
    body = '{"access":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"}'

    assert _report(body) == {
        "total": 1,
        "source": "attacker-response",
        "classes": {"credential_material": {"count": 1, "values": ["eyJ***"]}},
    }


def test_a_response_with_only_identifiers_and_timestamps_reports_zero_and_invents_no_class():
    body = json.dumps({"order": "8812", "created": "2026-11-22T10:00:00Z", "total": 100, "ok": True})

    assert (_report(body), detect(body).classes, detect(body).total) == (
        {"total": 0, "source": "attacker-response", "classes": {}},
        (),
        0,
    )


def test_an_empty_or_missing_body_is_reported_as_no_pii():
    assert (_report(""), _report("{}"), detect(None).as_dict()) == (
        {"total": 0, "source": "attacker-response", "classes": {}},
        {"total": 0, "source": "attacker-response", "classes": {}},
        {"total": 0, "source": "attacker-response", "classes": {}},
    )


def test_the_three_national_identifiers_of_v1_are_counted_once_each():
    body = json.dumps(
        {
            "curp": "GOMA880101HDFRRN09",
            "rfc": "GOMA880101AB1",
            "ssn": "123-45-6789",
        }
    )

    assert _report(body) == {
        "total": 3,
        "source": "attacker-response",
        "classes": {
            "national_id": {
                "count": 3,
                "values": ["GO***09", "GO***B1", "***-***-6789"],
            }
        },
    }


@pytest.mark.parametrize(
    "value",
    ["000-45-6789", "666-45-6789", "900-45-6789", "123-00-6789", "123-45-0000", "123456789"],
)
def test_a_reserved_or_undashed_social_security_number_is_not_a_national_id(value):
    assert _report(json.dumps({"ssn": value})) == {"total": 0, "source": "attacker-response", "classes": {}}


def test_a_curp_is_not_counted_twice_as_an_rfc():
    report = detect('{"curp":"GOMA880101HDFRRN09"}')

    assert (report.counts, report.values) == (
        {"national_id": 1},
        {"national_id": ("GO***09",)},
    )


@pytest.mark.parametrize(
    ("phone", "expected"),
    [
        ("+52 55 1234 5678", True),
        ("+34 612 345 678", True),
        ("(555) 234-5678", True),
        ("555-234-5678", True),
        ("5512345678", False),
        ("8812", False),
        ("5551234567", False),
    ],
)
def test_only_the_two_documented_phone_shapes_are_counted(phone, expected):
    assert ("phone" in detect(json.dumps({"tel": phone})).counts) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("GB82 WEST 1234 5698 7654 32", "GB82 *** 5432"),
        ("ES91 2100 0418 4502 0005 1332", "ES91 *** 1332"),
    ],
)
def test_a_valid_iban_is_counted_with_its_country_code_and_last_digits(value, expected):
    report = detect(json.dumps({"iban": value}))

    assert (report.counts, report.values["iban"]) == ({"iban": 1}, (expected,))


def test_an_iban_with_a_broken_check_digit_is_not_counted():
    assert _report('{"iban":"GB82 WEST 1234 5698 7654 33"}') == {
        "total": 0,
        "source": "attacker-response",
        "classes": {},
    }


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("742 Evergreen Terrace", "Terrace ***"),
        ("Calle Reforma 123, Col. Centro", "Calle ***"),
        ("Avenida Insurgentes Sur 1234", "Avenida ***"),
        ("order 8812", None),
        ("Warehouse 12", None),
        ("Paseo de la Reforma", None),
    ],
)
def test_an_address_needs_a_house_number_and_a_street_type(value, expected):
    report = detect(json.dumps({"address": value}))

    assert (("address" in report.counts), report.values.get("address", ())[0] if expected else None) == (
        expected is not None,
        expected,
    )


def test_a_street_address_in_an_html_body_is_found_and_masked():
    page = "<p>Deliver to 742 Evergreen Terrace or write to ana@client.test</p>"

    assert _report(page) == {
        "total": 2,
        "source": "attacker-response",
        "classes": {
            "email": {"count": 1, "values": ["a***@client.test"]},
            "address": {"count": 1, "values": ["Terrace ***"]},
        },
    }


#: One raw value per class, with the mask each one must produce.
MASK_CASES = (
    ("email", "ana@client.test", "a***@client.test"),
    ("phone", "+52 55 1234 5678", "***-***-78"),
    ("national_id", "123-45-6789", "***-***-6789"),
    ("pan", "4111 1111 1111 1111", "4111 **** 1111"),
    ("iban", "GB82 WEST 1234 5698 7654 32", "GB82 *** 5432"),
    ("address", "742 Evergreen Terrace", "Terrace ***"),
    ("credential_material", "sk_test_k7Mp2Xz9Qr", "sk_test_***"),
)


@pytest.mark.parametrize(("category", "raw", "masked"), MASK_CASES)
def test_every_class_hides_its_raw_value_behind_a_mask(category, raw, masked):
    report = detect(json.dumps({"value": raw}))

    assert (category in report.counts, report.values[category], raw in json.dumps(report.as_dict())) == (
        True,
        (masked,),
        False,
    )


def test_every_masked_value_of_a_mixed_body_keeps_the_mask_marker():
    body = json.dumps({category: raw for category, raw, _ in MASK_CASES})

    masks = masked_values(body)

    assert (len(masks), [mask for mask in masks if "***" not in mask]) == (len(MASK_CASES), [])


def test_the_count_is_exact_while_the_list_of_values_stays_bounded():
    body = json.dumps({"emails": [f"user{index}@client{index}.test" for index in range(MAX_VALUES_PER_CLASS + 5)]})

    report = detect(body)

    assert (report.counts["email"], len(report.values["email"])) == (MAX_VALUES_PER_CLASS + 5, MAX_VALUES_PER_CLASS)


def test_identical_values_are_counted_once_each_and_listed_once():
    body = json.dumps({"emails": ["ana@client.test"] * 4})

    report = detect(body)

    assert (report.counts["email"], report.values["email"]) == (4, ("a***@client.test",))
