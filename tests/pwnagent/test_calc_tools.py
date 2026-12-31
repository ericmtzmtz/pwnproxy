"""Tests for the closed deterministic transforms (D14, task 7.1).

``transform_data`` and ``compare_flows``: pure, no network, 64 KB input cap,
no model-supplied regex, JWT flagged as NOT verified, and clear errors on
malformed input or deeply nested JSON.
"""

from __future__ import annotations

import base64
import json

import pytest

from pwnproxy.services.pwnagent.calc_tools import (
    CALC_MAX_INPUT_BYTES,
    MAX_JSON_DEPTH,
    CalcError,
    compare_flows,
    decode_jwt,
    extract_json_path,
    parse_json_document,
    structural_diff,
    transform_data,
)


def _jwt(header: dict, payload: dict, signature: str = "sig") -> str:
    def seg(doc: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(doc).encode()).decode().rstrip("=")

    return f"{seg(header)}.{seg(payload)}.{signature}"


class TestTransformData:
    def test_base64_round_trip(self):
        assert transform_data("base64_encode", "hello world")["result"] == base64.b64encode(
            b"hello world"
        ).decode()
        assert transform_data("base64_decode", "aGVsbG8gd29ybGQ=")["result"] == "hello world"

    def test_url_and_hex_transforms(self):
        assert transform_data("url_encode", "a b&c")["result"] == "a%20b%26c"
        assert transform_data("url_decode", "a%20b%26c")["result"] == "a b&c"
        assert transform_data("hex_encode", "hi")["result"] == "6869"
        assert transform_data("hex_decode", "6869")["result"] == "hi"

    def test_hash_known_digest(self):
        assert transform_data("hash", "hello", algorithm="sha256")["result"] == (
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        )

    def test_hash_rejects_unknown_algorithm(self):
        with pytest.raises(CalcError):
            transform_data("hash", "hello", algorithm="crc32")

    def test_jwt_decode_reports_signature_not_verified(self):
        token = _jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "42", "role": "user"})
        out = transform_data("jwt_decode", token)
        assert out["signature_verified"] is False
        assert out["header"] == {"alg": "HS256", "typ": "JWT"}
        assert out["payload"] == {"sub": "42", "role": "user"}
        assert out["has_signature"] is True

    def test_jwt_malformed_is_a_clear_error(self):
        with pytest.raises(CalcError) as excinfo:
            decode_jwt("not-a-jwt")
        assert "three dot-separated segments" in str(excinfo.value)

    def test_json_extract_by_path(self):
        doc = json.dumps({"a": {"b": [1, 2, {"c": "deep"}]}})
        assert transform_data("json_extract", doc, path="a.b[2].c")["result"] == "deep"

    def test_json_extract_missing_path_is_an_error(self):
        with pytest.raises(CalcError):
            extract_json_path({"a": 1}, "a.b")

    def test_unknown_operation_is_refused(self):
        with pytest.raises(CalcError) as excinfo:
            transform_data("eval", "1+1")  # type: ignore[arg-type]
        assert "unsupported operation" in str(excinfo.value)

    def test_malformed_base64_is_a_clear_error(self):
        with pytest.raises(CalcError):
            transform_data("base64_decode", "@@@not-base64@@@")

    def test_input_over_64kb_is_refused(self):
        big = "a" * (CALC_MAX_INPUT_BYTES + 1)
        with pytest.raises(CalcError) as excinfo:
            transform_data("base64_encode", big)
        assert "input too large" in str(excinfo.value)

    def test_deeply_nested_json_is_refused(self):
        deep = "[" * (MAX_JSON_DEPTH + 5) + "]" * (MAX_JSON_DEPTH + 5)
        with pytest.raises(CalcError) as excinfo:
            parse_json_document(deep)
        assert "nested deeper" in str(excinfo.value)


class TestStructuralDiff:
    def test_added_removed_changed(self):
        diffs = structural_diff({"a": 1, "b": [1, 2]}, {"a": 2, "b": [1], "c": 3})
        assert diffs == [
            {"path": "$.a", "change": "value", "left": 1, "right": 2},
            {"path": "$.b[1]", "change": "removed", "left": 2},
            {"path": "$.c", "change": "added", "right": 3},
        ]

    def test_equal_documents_have_no_diff(self):
        assert structural_diff({"x": [1, 2]}, {"x": [1, 2]}) == []

    def test_type_change_is_named(self):
        assert structural_diff({"a": 1}, {"a": "1"}) == [
            {"path": "$.a", "change": "type", "left": 1, "right": "1"}
        ]


class TestCompareFlows:
    def _flow(self, flow_id, status, headers, body, duration, truncated=False):
        return {
            "id": flow_id,
            "status_code": status,
            "response_headers": headers,
            "response_body": body,
            "response_body_truncated": truncated,
            "duration_ms": duration,
        }

    def test_reports_status_headers_size_time_and_structure(self):
        left = self._flow(1, 200, {"Content-Type": "application/json", "X-A": "1"}, '{"a":1}', 10.0)
        right = self._flow(2, 500, {"Content-Type": "text/plain", "X-B": "2"}, '{"a":2,"b":3}', 25.5)
        out = compare_flows(left, right)
        assert out["status"] == {"left": 200, "right": 500}
        assert out["duration_ms"] == {"left": 10.0, "right": 25.5, "delta": 15.5}
        assert out["body_bytes"]["delta"] == len('{"a":2,"b":3}') - len('{"a":1}')
        assert out["headers"]["added"] == ["X-B"]
        assert out["headers"]["removed"] == ["X-A"]
        assert out["headers"]["changed"] == [
            {"header": "Content-Type", "left": "application/json", "right": "text/plain"}
        ]
        assert out["json_structure"] == [
            {"path": "$.a", "change": "value", "left": 1, "right": 2},
            {"path": "$.b", "change": "added", "right": 3},
        ]

    def test_truncated_body_is_not_structurally_diffed(self):
        left = self._flow(1, 200, {}, '{"a":1}', 1.0)
        right = self._flow(2, 200, {}, '{"a":2', 1.0, truncated=True)
        assert compare_flows(left, right)["json_structure"] is None
