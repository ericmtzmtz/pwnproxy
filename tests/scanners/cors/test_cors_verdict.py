"""The verdict of one CORS probe: acceptance, ACAO comparison, credentials reading
and the severity matrix.

The contract pinned here comes from the design, not from the code: only ``2xx`` is
accepted; the ``ACAO`` is compared exactly after normalization (the wildcard never,
another port never, uppercase yes); and the severity matrix carries its two
ceilings - the anonymous capture and the private-data control result.
"""

from __future__ import annotations

import httpx

from pwnproxy.plugins.scanners.cors import TECHNIQUES
from pwnproxy.plugins.scanners.cors.messages_cors import (
    static_acao_discards_reflection,
    static_null_discards_null_origin,
)
from pwnproxy.plugins.scanners.cors.verdict import (
    PRIVATE_CONTROL_INCONCLUSIVE,
    PRIVATE_CONTROL_NOT_RUN,
    PRIVATE_CONTROL_OTHER_BODY,
    PRIVATE_CONTROL_REDIRECT,
    PRIVATE_CONTROL_REJECTED,
    PRIVATE_CONTROL_SAME_BODY,
    acao_is_static_null,
    acao_matches_sent_origin,
    allows_credentials,
    base_severity,
    is_accepted,
    normalize_origin,
    severity_for,
)

CANARY = "https://canario-3f2a9b1c.test"


# --- Acceptance -------------------------------------------------------------------


def test_the_2xx_range_is_accepted():
    assert [is_accepted(code) for code in (200, 201, 204, 299)] == [True, True, True, True]


def test_a_redirect_is_not_accepted():
    # The browser follows the redirect and the ACAO that decides is the one of the
    # final response, so a 302 to the login exposes nothing.
    assert [is_accepted(code) for code in (300, 301, 302, 304, 307, 308)] == [False] * 6


def test_an_error_is_not_accepted():
    assert [is_accepted(code) for code in (199, 400, 401, 403, 404, 500, 503)] == [False] * 7


def test_no_response_is_never_accepted():
    assert is_accepted(None) is False


# --- ACAO normalization ------------------------------------------------------------


def test_an_origin_normalizes_to_scheme_host_port():
    assert [
        normalize_origin("https://example.com"),
        normalize_origin("https://example.com/"),
        normalize_origin("HTTPS://Example.COM:8443/"),
        normalize_origin(" https://example.com "),
    ] == [
        "https://example.com",
        "https://example.com",
        "https://example.com:8443",
        "https://example.com",
    ]


def test_the_literal_null_is_kept_as_itself():
    assert [normalize_origin("null"), normalize_origin(" NULL ")] == ["null", "null"]


def test_the_wildcard_is_not_an_origin():
    assert normalize_origin("*") == "*"


# --- The exact comparison ----------------------------------------------------------


def test_the_sent_origin_matches_itself():
    assert acao_matches_sent_origin(CANARY, CANARY) is True


def test_a_trailing_slash_does_not_change_the_origin():
    assert acao_matches_sent_origin("https://canario-3f2a9b1c.test/", CANARY) is True


def test_an_uppercase_acao_still_counts():
    # An origin serializes lowercase, so the case of the value never changes the
    # verdict (normalized in lowercase, compared exactly).
    assert acao_matches_sent_origin("HTTPS://CANARIO-3F2A9B1C.TEST", CANARY) is True


def test_a_fixed_wildcard_never_matches_the_canary():
    # The wildcard alone steals nothing and the exact comparison never confuses it
    # with the canary.
    assert acao_matches_sent_origin("*", CANARY) is False


def test_another_port_is_another_origin():
    # Normalized by scheme + host + port: a different port is a different origin.
    assert acao_matches_sent_origin("https://canario-3f2a9b1c.test:8443", CANARY) is False


def test_a_fixed_header_never_matches_a_random_canary():
    # The reflection half of the static rule: a fixed ACAO can never equal a canary
    # nobody owns.
    assert [
        acao_matches_sent_origin("https://app.example.com", CANARY),
        acao_matches_sent_origin("null", CANARY),
    ] == [False, False]


def test_a_missing_header_does_not_match():
    assert acao_matches_sent_origin(None, CANARY) is False


def test_null_matches_null_and_only_null():
    assert [
        acao_matches_sent_origin("null", "null"),
        acao_matches_sent_origin("null", CANARY),
        acao_matches_sent_origin(CANARY, "null"),
    ] == [True, False, False]


# --- Reading Access-Control-Allow-Credentials -------------------------------------


def test_only_the_exact_value_true_allows_credentials():
    assert [
        allows_credentials({"Access-Control-Allow-Credentials": "true"}),
        allows_credentials({"access-control-allow-credentials": "TRUE"}),
        allows_credentials({"Access-Control-Allow-Credentials": " true "}),
    ] == [True, True, True]


def test_anything_else_does_not_allow_credentials():
    assert [
        allows_credentials({}),
        allows_credentials({"Access-Control-Allow-Credentials": "false"}),
        allows_credentials({"Access-Control-Allow-Credentials": "1"}),
        allows_credentials({"Access-Control-Allow-Credentials": "yes"}),
        allows_credentials({"Access-Control-Allow-Credentials": ""}),
    ] == [False, False, False, False, False]


def test_the_reading_works_on_real_httpx_headers():
    headers = httpx.Response(200, headers={"Access-Control-Allow-Credentials": "true"}).headers
    assert allows_credentials(headers) is True


# --- The static-header rule --------------------------------------------------------


def test_a_static_null_header_is_detected():
    assert [acao_is_static_null("null"), acao_is_static_null("NULL")] == [True, True]


def test_only_a_null_header_is_static_null():
    assert [
        acao_is_static_null(None),
        acao_is_static_null("*"),
        acao_is_static_null("https://example.com"),
        acao_is_static_null(""),
    ] == [False, False, False, False]


# --- The severity matrix ------------------------------------------------------------


def test_the_severity_matrix_of_d6():
    # Bug-bounty tuning: the suffix is a chain gadget (low with the credentials
    # flag, never published without it); the other three keep the matrix.
    observed = {
        technique: (
            severity_for(technique, acac=True, capture_has_credentials=True),
            severity_for(technique, acac=False, capture_has_credentials=True),
        )
        for technique in TECHNIQUES
    }
    assert observed == {
        "cors-origin-reflected": ("high", "medium"),
        "cors-null-origin": ("high", "medium"),
        "cors-trusted-suffix": ("low", None),
        "cors-untrusted-domain": ("high", "medium"),
    }


def test_the_base_cell_of_the_matrix_is_the_published_severity_before_adjustments():
    assert [
        base_severity("cors-origin-reflected", True),
        base_severity("cors-trusted-suffix", True),
        base_severity("cors-trusted-suffix", False),
    ] == ["high", "low", None]


def test_an_anonymous_capture_never_sustains_a_high():
    # The capture carried no session - the ceiling is medium for the high-based
    # techniques and the evidence says the capture carried no session; the control is
    # not even run. The suffix keeps its own cell (low).
    observed = {
        technique: severity_for(
            technique, acac=True, capture_has_credentials=False, private_control=PRIVATE_CONTROL_NOT_RUN
        )
        for technique in TECHNIQUES
    }
    assert observed == {
        "cors-origin-reflected": "medium",
        "cors-null-origin": "medium",
        "cors-trusted-suffix": "low",
        "cors-untrusted-domain": "medium",
    }


def test_the_private_control_result_maps_to_the_final_severity():
    # A public anonymous answer (the same body or a redirect) publishes nothing; a
    # failed control's send lowers the high one level without discarding; a rejection
    # and another body keep it, and not_run (fast depth) keeps it too.
    observed = {
        result: severity_for(
            "cors-origin-reflected", acac=True, capture_has_credentials=True, private_control=result
        )
        for result in (
            PRIVATE_CONTROL_NOT_RUN,
            PRIVATE_CONTROL_REJECTED,
            PRIVATE_CONTROL_SAME_BODY,
            PRIVATE_CONTROL_OTHER_BODY,
            PRIVATE_CONTROL_REDIRECT,
            PRIVATE_CONTROL_INCONCLUSIVE,
        )
    }
    assert observed == {
        "not_run": "high",
        "rejected": "high",
        "same_body": None,
        "other_body": "high",
        "redirect": None,
        "inconclusive": "medium",
    }


def test_a_severity_that_is_not_high_never_rises():
    # The control only runs for what would be high; even so, a lower base never
    # rises: the suffix with the credentials flag stays low whatever the control
    # says, and without it the cell publishes nothing at all.
    assert (
        severity_for(
            "cors-trusted-suffix",
            acac=True,
            capture_has_credentials=True,
            private_control=PRIVATE_CONTROL_SAME_BODY,
        ),
        severity_for(
            "cors-trusted-suffix",
            acac=False,
            capture_has_credentials=True,
            private_control=PRIVATE_CONTROL_SAME_BODY,
        ),
    ) == ("low", None)


# --- The static-rule log lines -------------------------------------------------------


def test_the_static_rule_log_lines_say_what_was_observed():
    assert (
        static_acao_discards_reflection(),
        static_null_discards_null_origin(),
    ) == (
        "the endpoint returned a fixed Access-Control-Allow-Origin without an Origin "
        "header; a random canary can never equal it, cors-origin-reflected was not published",
        "the control without Origin already returned Access-Control-Allow-Origin: null; "
        "the header is fixed, cors-null-origin was not published",
    )
