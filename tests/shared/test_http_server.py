"""Contract of the OOB callback URL: bind host vs advertised public address.

Regression (openspec ``oob-public-address``): ``HTTPCallbackServer`` used one
field for both the socket bind and the URL embedded in every OOB payload, so
the default ``0.0.0.0``/``127.0.0.1`` bind was advertised verbatim and a
target on another machine could never reach pwnproxy. The new ``public_*``
attributes separate the two, and ``looks_unreachable`` warns statically when
no public address was configured. No socket is opened by these tests: the
server is only constructed, never started.
"""

from __future__ import annotations

import pytest

from pwnproxy.shared.http_server import HTTPCallbackServer, check_public_address

#: Binds a remote target can never reach (literal set + private/loopback/unspecified IPs).
UNREACHABLE_HOSTS = ["0.0.0.0", "127.0.0.1", "localhost", "::", "::1", "10.0.0.5"]


class TestGetCallbackUrl:
    def test_without_public_host_the_url_is_byte_identical_to_the_old_format(self):
        server = HTTPCallbackServer(host="0.0.0.0", port=17173)

        assert server.get_callback_url("tok123") == "http://0.0.0.0:17173/tok123"

    def test_public_host_and_port_are_advertised_instead_of_the_bind(self):
        server = HTTPCallbackServer(
            host="0.0.0.0", port=17173,
            public_host="abc.ngrok-free.app", public_port=443,
        )

        assert server.get_callback_url("tok123") == "http://abc.ngrok-free.app:443/tok123"

    def test_public_host_without_port_omits_the_port(self):
        server = HTTPCallbackServer(
            host="127.0.0.1", port=17173,
            public_host="tunnel.example.com", public_port=None,
        )

        assert server.get_callback_url("tok123") == "http://tunnel.example.com/tok123"

    def test_public_scheme_is_honored(self):
        server = HTTPCallbackServer(
            host="127.0.0.1", port=17173,
            public_host="tunnel.example.com", public_port=8443, public_scheme="https",
        )

        assert server.get_callback_url("tok123") == "https://tunnel.example.com:8443/tok123"


class TestLooksUnreachable:
    @pytest.mark.parametrize("host", UNREACHABLE_HOSTS)
    def test_unreachable_bind_hosts_warn_without_public_host(self, host):
        server = HTTPCallbackServer(host=host, port=17173)

        message = server.looks_unreachable()

        assert message is not None
        assert "\n" not in message  # one line
        assert "--oob-public-host" in message  # the actionable flag, by name

    @pytest.mark.parametrize("host", UNREACHABLE_HOSTS)
    def test_public_host_silences_the_warning(self, host):
        server = HTTPCallbackServer(
            host=host, port=17173, public_host="scan.example.com",
        )

        assert server.looks_unreachable() is None

    def test_public_domain_bind_is_not_flagged(self):
        server = HTTPCallbackServer(host="scan.example.com", port=17173)

        # A hostname is not an IP literal: ip_address() raises ValueError and
        # the heuristic must assume the operator bound intentionally.
        assert server.looks_unreachable() is None

    def test_public_ip_bind_is_not_flagged(self):
        server = HTTPCallbackServer(host="93.184.216.34", port=17173)

        assert server.looks_unreachable() is None


#: Advertised addresses that are bare host names and must pass.
VALID_PUBLIC_HOSTS = [
    None, "abc.ngrok-free.app", "localhost", "93.184.216.34", "[2001:db8::1]",
    "españa.example",
]


class TestCheckPublicAddress:
    @pytest.mark.parametrize("host", VALID_PUBLIC_HOSTS)
    def test_valid_addresses_pass_for_both_schemes(self, host):
        assert check_public_address(host, "http") is None
        assert check_public_address(host, "https") is None

    @pytest.mark.parametrize(
        ("host", "expected"),
        [
            ("", "--oob-public-host takes only a host name, not ''"),
            ("   ", "--oob-public-host takes only a host name, not '   '"),
            ("abc example.com", "--oob-public-host takes only a host name, not 'abc example.com'"),
            ("abc.example/path", (
                "--oob-public-host takes only a host name, not 'abc.example/path'. "
                "Use: --oob-public-host abc.example"
            )),
            ("abc.example\\path", "--oob-public-host takes only a host name, not 'abc.example\\path'"),
            ("abc.example?x=1", (
                "--oob-public-host takes only a host name, not 'abc.example?x=1'. "
                "Use: --oob-public-host abc.example"
            )),
            ("abc.example#frag", (
                "--oob-public-host takes only a host name, not 'abc.example#frag'. "
                "Use: --oob-public-host abc.example"
            )),
            ("user@abc.example", (
                "--oob-public-host takes only a host name, not 'user@abc.example'. "
                "Use: --oob-public-host abc.example"
            )),
            ("2001:db8::1", (
                "--oob-public-host takes only a host name, not '2001:db8::1'. "
                "Use: --oob-public-host [2001:db8::1]"
            )),
            ("abc.example:8443", (
                "--oob-public-host takes only a host name, not 'abc.example:8443'. "
                "Use: --oob-public-host abc.example --oob-public-port 8443"
            )),
            ('"abc.example"', "--oob-public-host takes only a host name, not '\"abc.example\"'"),
            ("[]", "--oob-public-host takes only a host name, not '[]'"),
            ("[abc]", "--oob-public-host takes only a host name, not '[abc]'"),
            ("<host>", "--oob-public-host takes only a host name, not '<host>'"),
            ("abc.example,", "--oob-public-host takes only a host name, not 'abc.example,'"),
            ("$HOST", "--oob-public-host takes only a host name, not '$HOST'"),
            ("%61bc", "--oob-public-host takes only a host name, not '%61bc'"),
        ],
    )
    def test_malformed_hosts_are_rejected_with_the_exact_message(self, host, expected):
        with pytest.raises(ValueError) as exc_info:
            check_public_address(host, "http")

        assert str(exc_info.value) == expected

    def test_pasted_url_is_rejected_naming_the_flags_to_use(self):
        with pytest.raises(ValueError) as exc_info:
            check_public_address("https://abc.example:8443/x", "http")

        assert str(exc_info.value) == (
            "--oob-public-host takes only a host name, not 'https://abc.example:8443/x'. "
            "Use: --oob-public-host abc.example --oob-public-scheme https --oob-public-port 8443"
        )

    def test_pasted_bracketed_ipv6_url_suggests_the_bracketed_host(self):
        with pytest.raises(ValueError) as exc_info:
            check_public_address("https://[2001:db8::1]:8443/x", "http")

        assert str(exc_info.value) == (
            "--oob-public-host takes only a host name, not 'https://[2001:db8::1]:8443/x'. "
            "Use: --oob-public-host [2001:db8::1] --oob-public-scheme https --oob-public-port 8443"
        )

    def test_pasted_http_url_suggests_the_http_scheme(self):
        with pytest.raises(ValueError) as exc_info:
            check_public_address("http://abc.example/path", "http")

        assert str(exc_info.value) == (
            "--oob-public-host takes only a host name, not 'http://abc.example/path'. "
            "Use: --oob-public-host abc.example --oob-public-scheme http"
        )

    def test_unparsable_value_is_rejected_without_a_suggestion(self):
        # urlsplit().port raises ValueError on an invalid port number: the
        # message must go out without the "Use:" suggestion.
        with pytest.raises(ValueError) as exc_info:
            check_public_address("http://abc.example:99999/x", "http")

        assert str(exc_info.value) == (
            "--oob-public-host takes only a host name, not 'http://abc.example:99999/x'"
        )

    def test_unknown_scheme_is_rejected_naming_both_allowed_ones(self):
        with pytest.raises(ValueError) as exc_info:
            check_public_address("abc.example", "ftp")

        assert str(exc_info.value) == "--oob-public-scheme must be http or https, not 'ftp'"

    def test_scheme_is_checked_even_without_a_host(self):
        with pytest.raises(ValueError) as exc_info:
            check_public_address(None, "ftp")

        assert str(exc_info.value) == "--oob-public-scheme must be http or https, not 'ftp'"

    @pytest.mark.parametrize(
        "pasted",
        [
            "https://abc.example/x",
            "http://93.184.216.34:8080/x",
            "https://[2001:db8::1]:8443/x",
            "tcp://0.tcp.ngrok.io:12345",
            "abc.example:8443",
            "2001:db8::1",
        ],
    )
    def test_the_suggested_host_is_always_one_the_validator_accepts(self, pasted):
        # A suggestion the validation itself rejects would be worse than none.
        with pytest.raises(ValueError) as exc_info:
            check_public_address(pasted, "http")

        message = str(exc_info.value)
        marker = "Use: --oob-public-host "
        assert marker in message
        suggested = message.split(marker, 1)[1].split(" --oob-", 1)[0]

        assert check_public_address(suggested, "http") is None
