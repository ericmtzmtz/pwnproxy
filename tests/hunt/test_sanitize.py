"""Redaction contract tests for :mod:`pwnproxy.services.hunt.sanitize` (D8, task 2.2).

The mandatory table from ``tasks.md`` 2.2: cases verified that
``redact_secrets``/``redact_wire`` LET THROUGH, plus negatives (no
substring false positive, opaque token stored as-is).
"""

from __future__ import annotations

import pytest

from pwnproxy.services.hunt.sanitize import (
    FIELD_LIMITS,
    REDACTED,
    FieldTooLarge,
    check_field_size,
    clean_endpoint,
    sanitize_text,
    sanitize_value,
)

# ── Mandatory table (tasks.md 2.2) ──────────────────────────────────────────


class TestStructuralPassLetsThroughCasesNowCaught:
    """Cases ``redact_secrets``/``redact_wire`` leave passing, caught structurally."""

    def test_unknown_cookie_name_in_dict(self):
        assert sanitize_value({"cookie": "acme_sess=VALOR"}) == {"cookie": REDACTED}

    def test_api_key_in_dict(self):
        assert sanitize_value({"api_key": "VALOR"}) == {"api_key": REDACTED}

    def test_authorization_in_dict_redacts_the_whole_value_scheme_included(self):
        """Structural pass masks the ENTIRE value — unlike the text pass, the
        scheme is not kept here (D8: 'el valor se enmascara entero')."""
        assert sanitize_value({"Authorization": "Bearer VALOR"}) == {"Authorization": REDACTED}

    def test_two_element_header_pair_list(self):
        assert sanitize_value([["Cookie", "acme_sess=VALOR"]]) == [["Cookie", REDACTED]]

    def test_two_element_header_pair_list_unwrapped(self):
        assert sanitize_value(["Cookie", "acme_sess=VALOR"]) == ["Cookie", REDACTED]

    def test_nested_sensitive_key_inside_free_text_is_still_caught(self):
        """The text pass runs on every string leaf, not only top-level fields.

        Only the matched secret span is replaced — surrounding text survives.
        """
        nested = {"notes": "saw header Cookie: acme_sess=VALOR in the request"}
        assert sanitize_value(nested) == {"notes": f"saw header Cookie: {REDACTED}"}


class TestTextPassLetsThroughCasesNowCaught:
    def test_unknown_cookie_name_header_line(self):
        assert sanitize_text("Cookie: acme_sess=VALOR") == f"Cookie: {REDACTED}"

    def test_api_key_colon_form(self):
        assert sanitize_text("api_key: VALOR") == f"api_key: {REDACTED}"

    def test_loose_bearer_scheme_keeps_the_scheme(self):
        assert sanitize_text("Bearer VALOR") == f"Bearer {REDACTED}"

    def test_loose_basic_and_digest_schemes_also_caught(self):
        assert sanitize_text("Basic VALOR") == f"Basic {REDACTED}"
        assert sanitize_text("Digest VALOR") == f"Digest {REDACTED}"

    def test_json_style_pair_with_sensitive_key(self):
        assert sanitize_text('{"api_key": "VALOR"}') == f'{{"api_key": "{REDACTED}"}}'


class TestAlreadyCoveredByRedactSecrets:
    """Cases the existing ``redact_secrets`` already handles — must keep working
    unchanged through the combined ``sanitize_text`` pipeline."""

    def test_known_session_cookie_key_value_pair(self):
        assert sanitize_text("PHPSESSID=abc123") == f"PHPSESSID={REDACTED}"

    def test_authorization_header_line_keeps_scheme(self):
        assert sanitize_text("Authorization: Bearer abc") == f"Authorization: Bearer {REDACTED}"

    def test_password_key_value_pair_with_embedded_equals_in_value(self):
        assert sanitize_text("password=x=1") == f"password={REDACTED}"


class TestNegatives:
    def test_sid_is_not_a_substring_false_positive_inside_unrelated_word(self):
        """``redact_wire``'s bug: masking by raw substring made ``sid`` match
        inside ``inside``. The suffix-based key match here must not repeat it."""
        assert sanitize_text("inside=True") == "inside=True"
        assert sanitize_value({"inside": True}) == {"inside": True}

    def test_sql_error_text_is_left_intact(self):
        text = "SQL error: syntax error near 'FROM' at position 42"
        assert sanitize_text(text) == text

    def test_plain_path_is_left_intact(self):
        assert sanitize_text("/api/users") == "/api/users"

    def test_opaque_token_with_no_key_scheme_or_header_context_is_stored_as_is(self):
        """Best effort, not a promise of everything (D8): an unmarked random
        string passes through untouched."""
        token = "x8f2a93bcd8e1abcffeedd00"
        assert sanitize_text(token) == token
        assert sanitize_value({"notes": token}) == {"notes": token}


# ── Structural pass: generic recursion, non-string leaves ──────────────────


class TestStructuralPassRecursion:
    def test_non_sensitive_keys_recurse_normally(self):
        nested = {"role": "orchestrator", "meta": {"host": "a.test", "count": 3}}
        assert sanitize_value(nested) == nested

    def test_non_string_scalars_pass_through_unchanged(self):
        assert sanitize_value(None) is None
        assert sanitize_value(True) is True
        assert sanitize_value(42) == 42
        assert sanitize_value(3.14) == 3.14

    def test_list_of_dicts_recurses_into_each_item(self):
        value = [{"token": "abc"}, {"role": "discovery"}]
        assert sanitize_value(value) == [{"token": REDACTED}, {"role": "discovery"}]


# ── clean_endpoint (D7 notes) ───────────────────────────────────────────────


class TestCleanEndpoint:
    def test_normalizes_host_uppercases_method_and_strips_query_and_fragment(self):
        endpoint = {
            "method": "get",
            "host": "APP.Acme.example",
            "route_template": "/api/users/{id}?x=1#frag",
        }
        assert clean_endpoint(endpoint) == {
            "method": "GET",
            "host": "app.acme.example",
            "route_template": "/api/users/{id}",
        }

    def test_missing_fields_default_to_empty_strings(self):
        assert clean_endpoint({}) == {"method": "", "host": "", "route_template": ""}


# ── Field size caps (D8) ────────────────────────────────────────────────────


class TestFieldSizeCaps:
    @pytest.mark.parametrize(
        ("field", "limit"),
        [
            ("payload", 8 * 1024),
            ("model_policy", 4 * 1024),
            ("summary", 4 * 1024),
            ("hypothesis", 2 * 1024),
            ("action", 2 * 1024),
            ("decision_reason", 1024),
            ("shared_key", 256),
            ("write_endpoint", 512),
            ("read_endpoint", 512),
            ("model_used", 128),
            ("target_host", 253),
        ],
    )
    def test_field_limits_match_d8(self, field, limit):
        assert FIELD_LIMITS[field] == limit

    def test_value_within_cap_does_not_raise(self):
        check_field_size("shared_key", "a" * 256)  # exactly at the cap: must pass

    def test_value_exceeding_cap_raises_field_too_large(self):
        with pytest.raises(FieldTooLarge) as excinfo:
            check_field_size("shared_key", "a" * 257)
        assert excinfo.value.field == "shared_key"
        assert excinfo.value.limit == 256

    def test_none_never_exceeds_any_cap(self):
        check_field_size("payload", None)

    def test_object_measured_as_compact_json_bytes(self):
        # Compact JSON of {"a": "x"*600} is well over the 512-byte endpoint cap.
        check_field_size("write_endpoint", {"method": "GET"})  # tiny: must pass
        with pytest.raises(FieldTooLarge):
            check_field_size("write_endpoint", {"route_template": "x" * 600})

    def test_unknown_field_name_is_never_capped(self):
        check_field_size("not_a_real_field", "x" * 100_000)
