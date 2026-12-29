from pwnproxy.services.intruder.parser import fuzzes_content_length, parse_markers


class TestParseMarkers:
    def test_no_markers(self):
        template, markers = parse_markers("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        assert template == "GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        assert markers == []

    def test_single_marker(self):
        template, markers = parse_markers("user=§admin§")
        assert template == "user={0}"
        assert markers == [(0, "admin")]

    def test_multiple_markers(self):
        template, markers = parse_markers("user=§admin§&pass=§1234§")
        assert template == "user={0}&pass={1}"
        assert markers == [(0, "admin"), (1, "1234")]

    def test_markers_in_headers(self):
        raw = "GET /api HTTP/1.1\r\nHost: §example.com§\r\n\r\n"
        template, markers = parse_markers(raw)
        assert "Host:" in template
        assert markers == [(0, "example.com")]

    def test_empty_marker(self):
        template, markers = parse_markers("§§")
        assert template == "{0}"
        assert markers == [(0, "")]


class TestBracesInFixedText:
    """JSON/GraphQL braces are part of the request, not format fields."""

    def test_json_keys_are_escaped_and_render_literally(self):
        template, markers = parse_markers('{"user":"§bob§"}')
        assert template == '{{"user":"{0}"}}'
        assert markers == [(0, "bob")]
        assert template.format("alice") == '{"user":"alice"}'

    def test_literal_braces_without_markers_survive_format(self):
        template, markers = parse_markers('{"a":{0},"b":"%s"}')
        assert markers == []
        assert template.format() == '{"a":{0},"b":"%s"}'

    def test_request_without_braces_is_unchanged(self):
        raw = "POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc"
        template, markers = parse_markers(raw)
        assert template == raw
        assert markers == []


class TestFuzzesContentLength:
    """Header-only detection of a marker slot in Content-Length."""

    def test_marker_in_content_length_header(self):
        template, _ = parse_markers("POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: §n§\r\n\r\nbody")
        assert fuzzes_content_length(template) is True

    def test_same_line_in_body_does_not_count(self):
        template, _ = parse_markers("POST /x HTTP/1.1\r\nHost: h\r\n\r\nContent-Length: §n§")
        assert fuzzes_content_length(template) is False

    def test_literal_braces_in_header_do_not_count(self):
        template, _ = parse_markers("POST /x HTTP/1.1\r\nContent-Length: {0}\r\n\r\n")
        # The literal {0} was escaped to {{0}}: no format slot there.
        assert "{{0}}" in template
        assert fuzzes_content_length(template) is False

    def test_marker_in_other_header_does_not_count(self):
        template, _ = parse_markers("POST /x HTTP/1.1\r\nX-Trace: §t§\r\nContent-Length: 5\r\n\r\n")
        assert fuzzes_content_length(template) is False
