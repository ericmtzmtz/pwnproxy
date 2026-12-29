"""The DNS callback server module stays importable with its defaults.

``pwnproxy/shared/dns_server.py`` has zero callers today and openspec
``oob-public-address`` keeps it out of scope: no scanner may be wired to it.
This light test only pins that the module imports and its defaults exist, so a
future change cannot break the import surface silently. No socket is opened.
"""

from __future__ import annotations

import pwnproxy.shared.dns_server as dns_server


def test_module_defaults_exist():
    assert isinstance(dns_server.DEFAULT_DNS_PORT, int)
    assert isinstance(dns_server.DEFAULT_HOST, str)


def test_server_constructs_with_module_defaults():
    server = dns_server.DNSCallbackServer()

    assert (server.host, server.port, server.domain) == (
        dns_server.DEFAULT_HOST,
        dns_server.DEFAULT_DNS_PORT,
        "oob.pwnproxy.local",
    )
    assert server.is_running is False


def test_module_level_helpers_exist():
    for name in ("get_server", "start_server", "stop_server"):
        assert callable(getattr(dns_server, name))
