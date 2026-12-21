"""Unit tests for the scan content-type helpers (``pwnproxy.shared.scan.content_types``)."""

import httpx

from pwnproxy.shared.scan.content_types import (
    MARKUP_MIME_TYPES,
    SCRIPT_MIME_TYPES,
    can_render_markup,
    header_value,
    is_decodable_text,
    is_known_binary,
    is_markup_mime_type,
    is_textual,
    is_textual_mime_type,
    mime_type,
    response_can_render_markup,
    response_is_textual,
)


class TestMimeType:
    def test_parameters_and_case_are_stripped(self):
        assert mime_type("Text/HTML; charset=UTF-8") == "text/html"

    def test_missing_header(self):
        assert mime_type(None) == ""
        assert mime_type("") == ""


class TestKnownBinary:
    def test_pdf_and_archives(self):
        assert is_known_binary("application/pdf") is True
        assert is_known_binary("application/octet-stream") is True
        assert is_known_binary("application/zip") is True

    def test_binary_families(self):
        assert is_known_binary("image/png") is True
        assert is_known_binary("audio/mpeg") is True
        assert is_known_binary("font/woff2") is True

    def test_textual_types_inside_binary_families(self):
        # SVG is XML text, not a bitmap.
        assert is_known_binary("image/svg+xml") is False

    def test_text_and_unknown_are_not_binary(self):
        assert is_known_binary("text/html; charset=utf-8") is False
        assert is_known_binary("application/json") is False
        assert is_known_binary("") is False
        assert is_known_binary("application/x-exotic") is False


class TestTextualMimeType:
    def test_text_family(self):
        assert is_textual_mime_type("text/plain") is True
        assert is_textual_mime_type("text/html; charset=utf-8") is True

    def test_structured_types(self):
        assert is_textual_mime_type("application/json") is True
        assert is_textual_mime_type("application/problem+json") is True
        assert is_textual_mime_type("image/svg+xml") is True
        assert is_textual_mime_type("application/javascript") is True

    def test_binary_is_not_textual(self):
        assert is_textual_mime_type("application/pdf") is False
        assert is_textual_mime_type("") is False


class TestDecodableText:
    def test_utf8_and_ascii(self):
        assert is_decodable_text(b"uid=0(root)\n") is True
        assert is_decodable_text("hola") is True

    def test_binary_rejected(self):
        assert is_decodable_text(b"\x89PNG\r\n") is False
        assert is_decodable_text(b"ab\x00cd") is False
        assert is_decodable_text(None) is False


class TestIsTextual:
    def test_declared_binary_wins_over_ascii_body(self):
        assert is_textual("application/pdf", b"%PDF-1.4\nendobj\n") is False

    def test_declared_text_wins(self):
        assert is_textual("text/html; charset=utf-8", b"<html></html>") is True

    def test_missing_type_sniffs_the_body(self):
        assert is_textual("", b"uid=0(root)\n") is True
        assert is_textual("", b"\x89PNG\r\n\x1a\n") is False
        assert is_textual("", None) is False

    def test_unknown_type_sniffs_the_body(self):
        assert is_textual("application/x-exotic", b"plain words") is True


class TestResponseHelpers:
    def test_header_value_is_case_insensitive(self):
        assert header_value({"Content-Type": "text/html"}, "content-type") == "text/html"
        assert header_value({}, "content-type") == ""
        assert header_value(None, "content-type") == ""

    def test_httpx_response_with_pdf_is_not_textual(self):
        response = httpx.Response(
            200, content=b"%PDF-1.4\nendobj\n", headers={"content-type": "application/pdf"}
        )
        assert response_is_textual(response) is False

    def test_httpx_response_with_text_is_textual(self):
        response = httpx.Response(
            200, text="uid=0(root) gid=0(root)", headers={"content-type": "text/plain"}
        )
        assert response_is_textual(response) is True

    def test_response_without_headers_sniffs_the_body(self):
        response = httpx.Response(200, content=b"plain text, no header")
        assert response_is_textual(response) is True


class TestMarkupMimeType:
    def test_markup_types(self):
        assert is_markup_mime_type("text/html") is True
        assert is_markup_mime_type("text/html; charset=utf-8") is True
        assert is_markup_mime_type("application/xhtml+xml") is True
        assert is_markup_mime_type("image/svg+xml") is True
        assert is_markup_mime_type("application/xml") is True
        assert is_markup_mime_type("text/xml") is True
        assert {"text/html", "application/xhtml+xml", "image/svg+xml"} <= MARKUP_MIME_TYPES

    def test_script_types_are_markup(self):
        assert is_markup_mime_type("application/javascript") is True
        assert is_markup_mime_type("text/javascript") is True
        assert SCRIPT_MIME_TYPES  # non-empty contract constant

    def test_non_markup_types(self):
        assert is_markup_mime_type("text/plain") is False
        assert is_markup_mime_type("application/json") is False
        assert is_markup_mime_type("text/css") is False
        assert is_markup_mime_type("application/pdf") is False
        assert is_markup_mime_type("application/rss+xml") is False
        assert is_markup_mime_type(None) is False
        assert is_markup_mime_type("") is False


class TestCanRenderMarkup:
    def test_declared_markup_types_pass(self):
        assert can_render_markup("text/html; charset=utf-8", b"<html></html>") is True
        assert can_render_markup("application/xhtml+xml", b"<html/>") is True
        assert can_render_markup("image/svg+xml", b"<svg/>") is True

    def test_declared_non_markup_types_win_over_html_body(self):
        assert can_render_markup("text/plain", b"<!DOCTYPE html><html></html>") is False
        assert can_render_markup("application/json", b"<html></html>") is False
        assert can_render_markup("text/css", b"<div></div>") is False
        assert can_render_markup("application/pdf", b"%PDF-1.4") is False

    def test_missing_header_sniffs_html_bodies(self):
        assert can_render_markup("", b"  <!DOCTYPE html><html></html>") is True
        assert can_render_markup(None, "<html></html>") is True
        assert can_render_markup("", b"<script>alert(1)</script>") is True
        assert can_render_markup("", b"<div>x</div>") is True
        assert can_render_markup("", b"<!-- comment -->") is True
        assert can_render_markup("", b"<svg onload=alert(1)>") is True
        assert can_render_markup("", b"<section>ok</section>") is True

    def test_missing_header_plain_text_and_none_fail(self):
        assert can_render_markup("", b"Schema validation error: 'x'") is False
        assert can_render_markup(None, "plain words") is False
        assert can_render_markup("", None) is False
        assert can_render_markup("", b"") is False

    def test_response_without_markup_header_is_not_markup(self):
        # httpx.Response(text=...) defaults to text/plain.
        response = httpx.Response(200, text="<html><body>x</body></html>")
        assert response_can_render_markup(response) is False

    def test_response_with_html_header_can_render_markup(self):
        response = httpx.Response(
            200,
            text="plain words",
            headers={"content-type": "text/html; charset=utf-8"},
        )
        assert response_can_render_markup(response) is True

    def test_response_without_header_sniffs_body(self):
        response = httpx.Response(200, content=b"<html><body>x</body></html>")
        assert response_can_render_markup(response) is True

    def test_response_none_is_false(self):
        assert response_can_render_markup(None) is False
