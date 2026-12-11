"""Fingerprint identity rules: what makes two detections the *same* finding.

Every rule has its negative: each field that changes the identity is flipped
once and must produce a different digest. Expected values come from the
contract (``openspec/changes/findings-dedup``), not from the implementation.
"""

from dataclasses import replace

import pytest

from pwnproxy.shared.findings.fingerprint import (
    CONFIDENCE_RANK,
    SEVERITY_RANK,
    UNKNOWN_RANK,
    finding_fingerprint,
    normalize_url,
    strength,
)
from pwnproxy.shared.scan.finding import Finding


def _finding(**overrides) -> Finding:
    """A baseline finding; every test flips exactly one field."""
    base = dict(
        scanner="sqli",
        url="http://target.local/item?id=1",
        method="GET",
        param_name="id",
        param_location="query",
        technique="error-based",
        severity="high",
        confidence="confirmed",
        payload="' OR 1=1-- -",
        evidence="SQL syntax error",
    )
    return Finding(**{**base, **overrides})


class TestSameIdentity:
    def test_payload_and_evidence_do_not_change_the_identity(self):
        a = _finding()
        b = _finding(payload="UNION SELECT 1", evidence="totally different text")
        assert finding_fingerprint(a) == finding_fingerprint(b)

    def test_query_values_do_not_change_the_identity_but_names_do(self):
        a = _finding(url="http://target.local/item?id=1")
        b = _finding(url="http://target.local/item?id=99999")
        c = _finding(url="http://target.local/item?q=1")
        assert finding_fingerprint(a) == finding_fingerprint(b)
        assert finding_fingerprint(a) != finding_fingerprint(c)

    def test_query_parameter_order_does_not_matter(self):
        a = _finding(url="http://target.local/item?a=1&b=2")
        b = _finding(url="http://target.local/item?b=2&a=1")
        assert finding_fingerprint(a) == finding_fingerprint(b)

    def test_host_and_scheme_case_and_default_ports_are_normalized(self):
        a = _finding(url="http://Target.LOCAL:80/item?id=1")
        b = _finding(url="HTTP://target.local/item?id=1")
        c = _finding(url="https://target.local/item?id=1")
        d = _finding(url="https://target.local:443/item?id=1")
        assert finding_fingerprint(a) == finding_fingerprint(b)
        assert finding_fingerprint(c) == finding_fingerprint(d)
        # http and https remain distinct identities even without a port.
        assert finding_fingerprint(a) != finding_fingerprint(c)

    def test_non_default_port_is_part_of_the_identity(self):
        a = _finding(url="http://target.local:8080/item?id=1")
        b = _finding(url="http://target.local/item?id=1")
        assert finding_fingerprint(a) != finding_fingerprint(b)

    def test_method_case_is_normalized(self):
        assert finding_fingerprint(_finding(method="get")) == finding_fingerprint(
            _finding(method="GET")
        )

    def test_fragment_and_extra_entries_do_not_change_the_identity(self):
        a = _finding(url="http://target.local/item?id=1#frag", extra={"dbms": "postgres"})
        b = _finding(url="http://target.local/item?id=1", extra={"note": "x", "scan_id": "t1"})
        assert finding_fingerprint(a) == finding_fingerprint(b)

    def test_dedup_key_is_optional_and_absent_means_empty(self):
        a = _finding(extra={})
        b = _finding(extra={"other": 1})
        assert finding_fingerprint(a) == finding_fingerprint(b)


class TestDistinctIdentities:
    @pytest.mark.parametrize(
        "override",
        [
            pytest.param({"scanner": "xss"}, id="scanner"),
            pytest.param({"method": "POST"}, id="method"),
            pytest.param({"param_name": "uid"}, id="param-name"),
            pytest.param({"param_location": "body"}, id="param-location"),
            pytest.param({"technique": "boolean-blind"}, id="technique"),
            pytest.param({"url": "http://other.local/item?id=1"}, id="host"),
            pytest.param({"url": "http://target.local/list?id=1"}, id="path"),
        ],
    )
    def test_one_flipped_field_changes_the_fingerprint(self, override):
        assert finding_fingerprint(_finding()) != finding_fingerprint(_finding(**override))

    def test_dedup_key_splits_otherwise_identical_findings(self):
        a = _finding(extra={"dedup_key": "cell-cliente"})
        b = _finding(extra={"dedup_key": "cell-anonymous"})
        c = _finding(extra={})
        assert finding_fingerprint(a) != finding_fingerprint(b)
        assert finding_fingerprint(a) != finding_fingerprint(c)

    def test_replacing_a_severity_or_confidence_keeps_the_identity(self):
        """Strength describes occurrences, not identity."""
        a = replace(_finding(), severity="low", confidence="tentative")
        b = _finding()
        assert finding_fingerprint(a) == finding_fingerprint(b)


class TestNormalizeUrl:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("http://A.COM/a?b=2&a=1#x", "http://a.com/a?a&b"),
            ("https://h:443/p", "https://h/p"),
            ("http://h:8080/p", "http://h:8080/p"),
            ("http://user:pass@h/p", "http://h/p"),
            ("http://h/p?", "http://h/p"),
            ("http://h/p?flag", "http://h/p?flag"),
        ],
    )
    def test_normalization_table(self, raw, expected):
        assert normalize_url(raw) == expected


class TestStrengthOrder:
    def test_confidence_dominates_severity(self):
        # A lower-severity *confirmed* outranks a critical *inferred*: the
        # contract ranks by confidence first, severity only breaks ties.
        assert strength("confirmed", "low") > strength("inferred", "critical")

    def test_severity_breaks_ties_within_confidence(self):
        assert strength("confirmed", "high") < strength("confirmed", "critical")

    def test_unknown_vocabulary_ranks_below_every_known_value(self):
        assert strength("guessed", "urgent") < strength("tentative", "low")
        assert strength(None, None) == (UNKNOWN_RANK, UNKNOWN_RANK)
        assert min(CONFIDENCE_RANK.values()) > UNKNOWN_RANK
        assert min(SEVERITY_RANK.values()) > UNKNOWN_RANK
