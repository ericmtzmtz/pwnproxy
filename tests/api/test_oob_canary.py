"""``POST /api/v1/oob/canary`` — mint a fresh OOB canary for a caller (task 0.3a).

The endpoint gives an ``agent`` (or ``full``) token a value that calls back to
our own OOB log — never to a third party. Using the callback server globals
like ``test_oob_endpoints.py``, the tests monkeypatch those globals.

Contract:

- ``channel="dns"`` (default) answers ``value`` as ``<token>.<dns domain>``
  and ``503`` when the DNS callback server is not running.
- ``channel="http"`` answers ``value`` as the callback URL (the token in the
  path) and ``503`` when the HTTP callback server is not running.
- ``scan_id`` is required and non-empty (``422`` otherwise).
- ``ttl_s`` is clamped by the registry to ``[10, 600]`` and ``expires_at``
  reflects the clamped value (never the raw request).
- No extra ``require_scope``: any valid token may mint one (like the status
  read), and both scopes get the same answer shape.
"""
import time

import pytest

from pwnproxy.shared import canary as canary_module
from pwnproxy.shared import dns_server as dns_server_module
from pwnproxy.shared import http_server as http_server_module
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.canary import CANARY_MAX_TTL_S, CANARY_MIN_TTL_S
from pwnproxy.shared.http_server import HTTPCallbackServer
from pwnproxy.transport.rest.app import app

CANARY_URL = "/api/v1/oob/canary"
WHOAMI_URL = "/api/v1/auth/whoami"
AGENT_TOKEN = "test-agent-token-oob-canary-9c3e7a1b5d20"


@pytest.fixture(autouse=True)
def _fresh_registry(monkeypatch):
    """Each test owns a clean global canary registry."""
    monkeypatch.setattr(canary_module, "_registry", canary_module.CanaryRegistry())


@pytest.fixture
def no_servers(monkeypatch):
    monkeypatch.setattr(http_server_module, "_server", None)
    monkeypatch.setattr(dns_server_module, "_server", None)


@pytest.fixture
def running_http(monkeypatch):
    """A real HTTPCallbackServer, bound to 127.0.0.1:0 and actually started."""
    server = HTTPCallbackServer(host="127.0.0.1", port=0)
    monkeypatch.setattr(http_server_module, "_server", server)
    return server


@pytest.fixture
def dns_running(monkeypatch):
    """An unstarted-looking DNS server flagged running, with a fixed domain."""
    dns = dns_server_module.DNSCallbackServer(host="0.0.0.0", port=5353)
    dns._running = True
    monkeypatch.setattr(dns_server_module, "_server", dns)
    return dns


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


def test_dns_channel_without_running_server_is_503(api_client, no_servers):
    with api_client(app) as client:
        resp = client.post(CANARY_URL, json={"scan_id": "s-1"})
    assert resp.status_code == 503
    assert resp.json() == {"detail": "Start pwnproxy and its OOB DNS callback server first"}


def test_http_channel_without_running_server_is_503(api_client, no_servers):
    with api_client(app) as client:
        resp = client.post(CANARY_URL, json={"scan_id": "s-1", "channel": "http"})
    assert resp.status_code == 503
    assert resp.json() == {"detail": "Start pwnproxy and its OOB HTTP callback server first"}


def test_an_empty_scan_id_is_422(api_client, dns_running):
    with api_client(app) as client:
        resp = client.post(CANARY_URL, json={"scan_id": ""})
    assert resp.status_code == 422


def test_the_dns_channel_value_is_token_dot_domain_and_ttl_clamps(
    api_client, dns_running
):
    before = time.time()
    with api_client(app) as client:
        resp = client.post(
            CANARY_URL, json={"scan_id": "s-1", "channel": "dns", "ttl_s": 10000}
        )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["scan_id"] == "s-1"
    assert data["channel"] == "dns"
    assert data["value"] == f"{data['token']}.{dns_running.domain}"
    assert data["expires_at"] <= before + CANARY_MAX_TTL_S + 5
    assert data["expires_at"] >= before + CANARY_MAX_TTL_S - 5


def test_the_dns_channel_defaults_to_a_300_second_ttl(api_client, dns_running):
    before = time.time()
    with api_client(app) as client:
        resp = client.post(CANARY_URL, json={"scan_id": "s-2"})
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["expires_at"] >= before + 295
    assert data["expires_at"] <= before + 305


def test_the_ttl_floor_also_clamps(api_client, dns_running):
    before = time.time()
    with api_client(app) as client:
        resp = client.post(CANARY_URL, json={"scan_id": "s-3", "ttl_s": 1})
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["expires_at"] >= before + CANARY_MIN_TTL_S - 1
    assert data["expires_at"] <= before + CANARY_MIN_TTL_S + 5


@pytest.mark.asyncio
async def test_the_http_channel_value_is_the_callback_url(api_client, running_http):
    await running_http.start()
    try:
        with api_client(app) as client:
            resp = client.post(CANARY_URL, json={"scan_id": "s-4", "channel": "http"})
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["value"] == running_http.get_callback_url(data["token"])
        assert data["channel"] == "http"
    finally:
        await running_http.stop()


def test_an_agent_token_may_mint_a_canary(api_client, dns_running, agent_headers):
    with api_client(app) as client:
        who = client.get(WHOAMI_URL, headers=agent_headers)
        assert (who.status_code, who.json()) == (200, {"scope": "agent"})
        resp = client.post(
            CANARY_URL, json={"scan_id": "s-5"}, headers=agent_headers
        )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["value"] == f"{data['token']}.{dns_running.domain}"
