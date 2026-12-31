"""Unit tests of the interceptor editor's pure pieces (editing.py).

Real ``mitmproxy.test.tflow`` flows, no mocks: every expectation is the
contract of the editor (what is editable, which header pairs survive, how the
body setter treats Content-Length / Content-Encoding / Content-Type).
"""
from __future__ import annotations

import gzip

import pytest
from mitmproxy.test import tflow

from pwnproxy.services.proxy.interceptor.editing import (
    BODY_LIMIT,
    EditError,
    EditPayload,
    Phase,
    apply,
    describe_flow,
    field_of_other_phase,
    payload_from,
    phase_of,
    validate,
)


def _flow(body: bytes = b"hello", content_type: str = "text/plain") -> object:
    f = tflow.tflow()
    f.id = "det"
    f.request.method = "POST"
    f.request.url = "https://example.test/a?b=1"
    f.request.headers.clear()
    f.request.headers.add("Host", "example.test")
    f.request.headers.add("Content-Type", content_type)
    f.request.content = body
    return f


def test_phase_is_request_until_a_response_exists():
    f = tflow.tflow()
    f.response = None
    assert phase_of(f) == Phase.REQUEST
    f.response = tflow.tresp()
    assert phase_of(f) == Phase.RESPONSE


def test_describe_flow_returns_pairs_in_order_and_case():
    f = _flow()
    f.request.headers.add("X-Dup", "1")
    f.request.headers.add("x-dup", "2")
    f.request.headers.add("set-cookie", "a=1")
    f.request.headers.add("Set-Cookie", "b=2")
    out = describe_flow(f)
    assert out["request_headers"] == [
        ["Host", "example.test"], ["Content-Type", "text/plain"], ["content-length", "5"],
        ["X-Dup", "1"], ["x-dup", "2"], ["set-cookie", "a=1"], ["Set-Cookie", "b=2"],
    ]
    assert (out["phase"], out["body_editable"], out["body_size"], out["body_truncated"]) == (
        "request", True, 5, False,
    )
    assert out["request_body"] == "hello"


def test_describe_response_includes_request_read_only_and_dict_fields():
    f = tflow.tflow()
    f.request.method = "GET"
    f.request.url = "https://example.test/x"
    f.request.content = b"req-body"
    f.response = tflow.tresp()
    f.response.status_code = 201
    f.response.headers["Content-Type"] = "text/plain"
    f.response.content = b"resp-body"
    out = describe_flow(f)
    assert out["phase"] == "response"
    assert (out["method"], out["status_code"], out["request_body"], out["response_body"]) == (
        "GET", 201, "req-body", "resp-body",
    )
    assert out["body_size"] == 9 and out["body_editable"] is True


def test_binary_body_is_not_editable_and_has_no_text():
    f = _flow(b"", "application/octet-stream")
    f.request.content = b"\x89PNG\r\n\x1a\n\xff\xfe"
    out = describe_flow(f)
    assert (out["body_editable"], out["body_size"], out["request_body"]) == (False, 10, None)


def test_invalid_utf8_inside_a_text_type_is_not_editable():
    f = _flow(b"ok\xff\xfe", "text/plain")
    out = describe_flow(f)
    assert (out["body_editable"], out["request_body"]) == (False, None)


def test_latin1_charset_body_is_not_editable():
    # The decoded text ("café") is not the original latin-1 bytes: re-encoding
    # it as UTF-8 would change the body, so the editor keeps it read-only and
    # sends no text to a field that could not be submitted.
    f = _flow("caf\xe9".encode("latin-1"), "text/html; charset=latin-1")
    out = describe_flow(f)
    assert (out["body_editable"], out["request_body"]) == (False, None)


def test_gzip_body_is_decoded_for_display_and_editable():
    f = _flow(b"")
    f.request.headers["Content-Encoding"] = "gzip"
    f.request.raw_content = gzip.compress(b"compressed hello")
    f.request.headers["Content-Length"] = str(len(f.request.raw_content))
    out = describe_flow(f)
    assert (out["body_editable"], out["request_body"], out["body_size"]) == (
        True, "compressed hello", 16,
    )


def test_body_over_the_limit_is_truncated_and_not_editable():
    f = _flow(b"x" * (BODY_LIMIT + 1))
    out = describe_flow(f)
    assert (out["body_editable"], out["body_truncated"], out["body_size"]) == (
        False, True, BODY_LIMIT + 1,
    )


def test_empty_body_is_editable_with_empty_text():
    f = _flow(b"")
    out = describe_flow(f)
    assert (out["body_editable"], out["request_body"], out["body_size"]) == (True, "", 0)


def test_apply_keeps_duplicate_headers_and_order():
    f = _flow()
    payload = EditPayload(request_headers=[
        ["Host", "example.test"], ["Set-Cookie", "a=1"], ["Set-Cookie", "b=2"], ["set-cookie", "c=3"],
    ])
    validate(f, Phase.REQUEST, payload)
    apply(f, Phase.REQUEST, payload)
    assert list(f.request.headers.items(multi=True)) == [
        ("Host", "example.test"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2"), ("set-cookie", "c=3"),
    ]


def test_apply_body_recomputes_content_length_once():
    f = _flow(b"short")
    payload = EditPayload(request_body="a much longer body")
    apply(f, Phase.REQUEST, payload)
    assert f.request.headers.get("Content-Length") == "18"
    assert f.request.headers.get("content-length") == "18"
    assert f.request.raw_content == b"a much longer body"


def test_apply_keeps_content_type_even_when_mitmproxy_would_rewrite_it():
    f = _flow(b"x", "application/json; charset=x-unknown")
    payload = EditPayload(request_body="{}")
    apply(f, Phase.REQUEST, payload)
    # mitmproxy's text setter rewrites an unknown charset to utf-8; the
    # editor's apply keeps the header the user sent.
    assert f.request.headers.get("Content-Type") == "application/json; charset=x-unknown"


def test_apply_empty_body_is_empty_bytes_and_content_length_zero():
    f = _flow(b"something")
    apply(f, Phase.REQUEST, EditPayload(request_body=""))
    assert f.request.raw_content == b""
    assert f.request.headers.get("Content-Length") == "0"


def test_apply_reencodes_gzip_and_updates_content_length():
    f = _flow(b"")
    f.request.headers["Content-Encoding"] = "gzip"
    f.request.raw_content = gzip.compress(b"before")
    f.request.headers["Content-Length"] = str(len(f.request.raw_content))
    apply(f, Phase.REQUEST, EditPayload(request_body="after gzip edit"))
    assert f.request.raw_content[:2] == b"\x1f\x8b"
    assert f.request.get_text() == "after gzip edit"
    assert f.request.headers["Content-Length"] == str(len(f.request.raw_content))


def test_apply_edited_url_rewrites_host_header():
    f = _flow()
    apply(f, Phase.REQUEST, EditPayload(url="https://other.test:8443/x"))
    assert f.request.headers["Host"] == "other.test:8443"
    assert f.request.url == "https://other.test:8443/x"


def test_apply_method_status_and_headers_together():
    f = tflow.tflow()
    f.response = tflow.tresp()
    apply(f, Phase.RESPONSE, EditPayload(
        status_code=418, response_headers=[["Content-Type", "text/plain"]], response_body="teapot",
    ))
    assert (f.response.status_code, f.response.text) == (418, "teapot")
    assert f.response.headers["Content-Length"] == "6"


def test_apply_does_not_touch_the_other_phase():
    f = _flow(b"req", "text/plain")
    f.response = tflow.tresp()
    f.response.content = b"orig"
    apply(f, Phase.REQUEST, EditPayload(method="PUT"))
    assert (f.request.method, f.response.text) == ("PUT", "orig")


def test_validate_rejects_crlf_in_header_and_does_not_mutate():
    f = _flow()
    with pytest.raises(EditError) as err:
        validate(f, Phase.REQUEST, EditPayload(request_headers=[["X-A", "1\r\nX-B: 2"]]))
    assert "CR, LF or NUL" in str(err.value)
    assert f.request.headers["Host"] == "example.test"
    assert f.request.text == "hello"


def test_validate_rejects_body_field_when_body_not_editable():
    f = _flow(b"", "application/octet-stream")
    f.request.content = b"\xff\xfe"
    with pytest.raises(EditError):
        validate(f, Phase.REQUEST, EditPayload(request_body="text"))


def test_field_of_other_phase_reports_first_foreign_field():
    assert field_of_other_phase(Phase.REQUEST, EditPayload(status_code=200)) == "status_code"
    assert field_of_other_phase(Phase.REQUEST, EditPayload(method="GET")) is None
    assert field_of_other_phase(Phase.RESPONSE, EditPayload(method="GET")) == "method"
    assert field_of_other_phase(Phase.RESPONSE, EditPayload(status_code=200)) is None
    assert field_of_other_phase(Phase.RESPONSE, EditPayload(request_body="x")) == "request_body"


def test_payload_from_validates_types():
    assert payload_from({"phase": "request", "method": "GET", "request_body": "",
                         "request_headers": [["Host", "a"]]}) == EditPayload(
        method="GET", request_body="", request_headers=[["Host", "a"]],
    )
    assert payload_from({"phase": "response", "status_code": 200}) == EditPayload(status_code=200)
    for bad, detail in [
        ({"phase": "request", "method": 5}, "method must be a string"),
        ({"phase": "response", "status_code": True}, "status_code must be an integer"),
        ({"phase": "request", "request_headers": "x"},
         "request_headers must be a list of [name, value] pairs"),
        ({"phase": "request", "request_headers": [["a", 1]]},
         "request_headers must be a list of [name, value] pairs"),
    ]:
        with pytest.raises(EditError) as err:
            payload_from(bad)
        assert str(err.value) == detail


@pytest.mark.parametrize("method", ["get", "GET ", " GET", "GET\r\nX: 1", "GET / HTTP/1.1", ""])
def test_validate_rejects_invalid_methods(method):
    f = _flow()
    with pytest.raises(EditError, match="Invalid method"):
        validate(f, Phase.REQUEST, EditPayload(method=method))


@pytest.mark.parametrize("url", [
    "", "/relative", "ftp://example.test/", "http://example.test:99999/",
    "http://example.test/a b", "http://example.test/x\r\nX: 1", "http://",
])
def test_validate_rejects_invalid_urls(url):
    f = _flow()
    with pytest.raises(EditError):
        validate(f, Phase.REQUEST, EditPayload(url=url))


def test_validate_accepts_a_spaces_less_https_url():
    f = _flow()
    validate(f, Phase.REQUEST, EditPayload(url="https://example.test:8443/p?q=1#f"))


@pytest.mark.parametrize("bad", ["\ud800", "a\udc00b"])
def test_validate_rejects_a_lone_surrogate_in_url_method_headers_and_body(bad):
    f = _flow(b"hello")
    for payload in (
        EditPayload(url="https://example.test/x" + bad),
        EditPayload(method="GET" + bad),
        EditPayload(request_headers=[["X-A", "v" + bad]]),
        EditPayload(request_headers=[["X" + bad, "v"]]),
        EditPayload(request_body="body" + bad),
    ):
        with pytest.raises(EditError, match="UTF-8|surrogate"):
            validate(f, Phase.REQUEST, payload)
    assert (f.request.method, f.request.url, f.request.text) == (
        "POST", "https://example.test/a?b=1", "hello",
    )


def test_validate_rejects_a_lone_surrogate_in_the_response_phase():
    f = tflow.tflow()
    f.response = tflow.tresp()
    f.response.content = b"old"
    for payload in (
        EditPayload(response_body="new\ud800"),
        EditPayload(response_headers=[["X-A", "\ud800"]]),
    ):
        with pytest.raises(EditError, match="UTF-8|surrogate"):
            validate(f, Phase.RESPONSE, payload)
    assert f.response.text == "old"


def test_apply_failure_midway_restores_the_request_as_it_was(monkeypatch):
    from pwnproxy.services.proxy.interceptor import editing as editing_mod

    f = _flow(b"hello")
    before = (
        f.request.method, f.request.url, list(f.request.headers.items(multi=True)), f.request.raw_content,
    )

    def boom(message, text):
        raise RuntimeError("midway")

    monkeypatch.setattr(editing_mod, "_set_body", boom)
    with pytest.raises(RuntimeError, match="midway"):
        apply(f, Phase.REQUEST, EditPayload(
            method="PUT", url="https://other.test:8443/x",
            request_headers=[["Host", "other.test"], ["X-A", "1"]], request_body="new body",
        ))
    after = (f.request.method, f.request.url, list(f.request.headers.items(multi=True)), f.request.raw_content)
    assert after == before


def test_apply_failure_midway_restores_the_response_as_it_was(monkeypatch):
    from pwnproxy.services.proxy.interceptor import editing as editing_mod

    f = tflow.tflow()
    f.response = tflow.tresp()
    f.response.status_code = 200
    f.response.headers["Content-Type"] = "text/plain"
    f.response.content = b"old"
    before = (
        f.response.status_code, list(f.response.headers.items(multi=True)), f.response.raw_content,
    )

    def boom(message, text):
        raise RuntimeError("midway")

    monkeypatch.setattr(editing_mod, "_set_body", boom)
    with pytest.raises(RuntimeError, match="midway"):
        apply(f, Phase.RESPONSE, EditPayload(
            status_code=418, response_headers=[["Content-Type", "application/json"]], response_body="new body",
        ))
    after = (f.response.status_code, list(f.response.headers.items(multi=True)), f.response.raw_content)
    assert after == before

