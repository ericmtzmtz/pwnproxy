from pwnproxy.services.repeater.integration import format_flow_as_raw_request
from pwnproxy.shared.models import Flow


class TestFlowFormatting:
    def test_simple_request(self):
        flow = Flow(
            id="f1", method="GET", url="http://example.com/api",
            request_headers={"Host": "example.com", "User-Agent": "test"},
            request_body=None, response_headers={}, response_body=None,
            status_code=200,
        )
        raw = format_flow_as_raw_request(flow)
        assert raw.startswith("GET http://example.com/api HTTP/1.1\r\n")
        assert "Host: example.com" in raw
        assert "User-Agent: test" in raw
        assert raw.endswith("\r\n\r\n")

    def test_post_with_body(self):
        flow = Flow(
            id="f1", method="POST", url="http://example.com/submit",
            request_headers={"Host": "example.com"},
            request_body=b'{"key":"val"}',
            response_headers={}, response_body=None,
            status_code=200,
        )
        raw = format_flow_as_raw_request(flow)
        assert "POST http://example.com/submit HTTP/1.1" in raw
        assert '{"key":"val"}' in raw

    def test_adds_host_if_missing(self):
        flow = Flow(
            id="f1", method="GET", url="https://example.com/path",
            request_headers={},
            request_body=None, response_headers={}, response_body=None,
            status_code=200,
        )
        raw = format_flow_as_raw_request(flow)
        assert "Host: example.com" in raw

    def test_handles_url_with_port(self):
        flow = Flow(
            id="f1", method="GET", url="http://localhost:8080/test",
            request_headers={},
            request_body=None, response_headers={}, response_body=None,
            status_code=200,
        )
        raw = format_flow_as_raw_request(flow)
        assert "Host: localhost:8080" in raw

    def test_handles_root_path(self):
        flow = Flow(
            id="f1", method="GET", url="http://example.com/",
            request_headers={"Host": "example.com"},
            request_body=None, response_headers={}, response_body=None,
            status_code=200,
        )
        raw = format_flow_as_raw_request(flow)
        assert raw.startswith("GET http://example.com/ HTTP/1.1\r\n")

    def test_keeps_https_scheme_in_request_line(self):
        flow = Flow(
            id="f1", method="GET", url="https://example.com/en/discovery?x=1",
            request_headers={"Host": "example.com"},
            request_body=None, response_headers={}, response_body=None,
            status_code=200,
        )
        raw = format_flow_as_raw_request(flow)
        assert raw.startswith("GET https://example.com/en/discovery?x=1 HTTP/1.1\r\n")
        assert "X-Forwarded-Proto" not in raw
