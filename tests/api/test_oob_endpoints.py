"""``/api/v1/oob`` — status of both OOB callback servers and hot public address.

The endpoints read the process-global ``pwnproxy.shared.http_server._server``
and ``pwnproxy.shared.dns_server._server`` (the same objects ``pwnproxy start``
holds), so the tests monkeypatch those globals — the running-server cases use a
real :class:`HTTPCallbackServer` bound to ``127.0.0.1:0`` inside a single event
loop (aiohttp's runner cannot be started and stopped from different loops).

Contract:

- ``GET /api/v1/oob/status`` never fails: a missing or stopped server reports
  ``is_running: false`` and ``sample_callback_url: null``.
- ``PUT /api/v1/oob/public-address`` with ``host=None`` clears the advertised
  address (back to the bind address); with a host it applies the same
  validation ``pwnproxy start`` runs (``check_public_address``): a pasted URL
  or an invalid scheme is ``422`` with the exact ``ValueError`` message; with
  no running server it is ``503``.
- Only the ``full`` token may ``PUT /api/v1/oob/public-address``
  (``Depends(require_scope("full"))``): an ``agent`` token gets ``403`` and the
  advertised address is left untouched. ``GET /api/v1/oob/status`` stays open
  to both scopes.
"""
import pytest

from pwnproxy.shared import dns_server as dns_server_module
from pwnproxy.shared import http_server as http_server_module
from pwnproxy.shared.api_token import SCOPE_AGENT, write_token
from pwnproxy.shared.http_server import HTTPCallbackServer
from pwnproxy.transport.rest.app import app

STATUS_URL = "/api/v1/oob/status"
PUBLIC_ADDRESS_URL = "/api/v1/oob/public-address"
WHOAMI_URL = "/api/v1/auth/whoami"
AGENT_TOKEN = "test-agent-token-oob-4f7a2c9d1e0b"


@pytest.fixture
def no_servers(monkeypatch):
    """Both callback server globals absent (a fresh API process)."""
    monkeypatch.setattr(http_server_module, "_server", None)
    monkeypatch.setattr(dns_server_module, "_server", None)


def test_status_without_servers(api_client, no_servers):
    with api_client(app) as client:
        resp = client.get(STATUS_URL)
    assert resp.status_code == 200
    assert resp.json() == {
        "http": {
            "bind_host": None,
            "bind_port": None,
            "public_host": None,
            "public_port": None,
            "public_scheme": None,
            "is_running": False,
            "sample_callback_url": None,
        },
        "dns": {
            "bind_host": None,
            "bind_port": None,
            "domain": None,
            "is_running": False,
        },
    }


def test_put_without_running_server(api_client, no_servers):
    with api_client(app) as client:
        resp = client.put(PUBLIC_ADDRESS_URL, json={"host": "abc.example"})
    assert (resp.status_code, resp.json()) == (
        503,
        {"detail": "Start pwnproxy and its OOB callback server first"},
    )


@pytest.fixture
def running_server(monkeypatch):
    """A real HTTPCallbackServer on 127.0.0.1:0, plus an unstarted DNS server."""
    server = HTTPCallbackServer(host="127.0.0.1", port=0)
    dns = dns_server_module.DNSCallbackServer(host="0.0.0.0", port=5353)
    monkeypatch.setattr(http_server_module, "_server", server)
    monkeypatch.setattr(dns_server_module, "_server", dns)
    return server


@pytest.fixture
def agent_headers(tmp_path, monkeypatch):
    """Headers of an ``agent`` token written to a temporary config dir."""
    config_dir = tmp_path / "agent-config"
    config_dir.mkdir()
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(config_dir))
    write_token(SCOPE_AGENT, AGENT_TOKEN)
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


@pytest.mark.asyncio
async def test_status_with_running_http_server(running_server, api_client):
    await running_server.start()
    try:
        with api_client(app) as client:
            resp = client.get(STATUS_URL)
        assert resp.status_code == 200
        assert resp.json() == {
            "http": {
                "bind_host": "127.0.0.1",
                "bind_port": running_server.port,
                "public_host": None,
                "public_port": None,
                "public_scheme": "http",
                "is_running": True,
                "sample_callback_url": f"http://127.0.0.1:{running_server.port}/sample",
            },
            # The DNS server exists but was never started: reported as-is.
            "dns": {
                "bind_host": "0.0.0.0",
                "bind_port": 5353,
                "domain": "oob.pwnproxy.local",
                "is_running": False,
            },
        }
    finally:
        await running_server.stop()


@pytest.mark.asyncio
async def test_put_valid_host_sets_address_and_status_reflects_it(
    running_server, api_client
):
    await running_server.start()
    try:
        with api_client(app) as client:
            resp = client.put(
                PUBLIC_ADDRESS_URL,
                json={"host": "abc123.ngrok-free.app", "port": 443, "scheme": "https"},
            )
            assert resp.status_code == 200
            assert resp.json() == {
                "bind_host": "127.0.0.1",
                "bind_port": running_server.port,
                "public_host": "abc123.ngrok-free.app",
                "public_port": 443,
                "public_scheme": "https",
                "is_running": True,
                "sample_callback_url": "https://abc123.ngrok-free.app:443/sample",
            }
            status = client.get(STATUS_URL)
        assert status.status_code == 200
        assert status.json()["http"] == resp.json()
        assert (
            running_server.public_host,
            running_server.public_port,
            running_server.public_scheme,
        ) == ("abc123.ngrok-free.app", 443, "https")
        assert running_server.get_callback_url("t") == (
            "https://abc123.ngrok-free.app:443/t"
        )
    finally:
        await running_server.stop()


@pytest.mark.asyncio
async def test_put_pasted_url_is_rejected_with_check_message(
    running_server, api_client
):
    await running_server.start()
    try:
        # The message is the contract: same sentence ``pwnproxy start`` prints.
        expected = (
            "--oob-public-host takes only a host name, not "
            "'https://abc123.ngrok-free.app'. Use: --oob-public-host "
            "abc123.ngrok-free.app --oob-public-scheme https"
        )
        with api_client(app) as client:
            resp = client.put(
                PUBLIC_ADDRESS_URL, json={"host": "https://abc123.ngrok-free.app"}
            )
        assert (resp.status_code, resp.json()["detail"]) == (422, expected)
        # Nothing was applied.
        assert (
            running_server.public_host,
            running_server.public_port,
        ) == (None, None)
    finally:
        await running_server.stop()


@pytest.mark.asyncio
async def test_put_invalid_scheme_is_rejected(running_server, api_client):
    await running_server.start()
    try:
        with api_client(app) as client:
            resp = client.put(
                PUBLIC_ADDRESS_URL,
                json={"host": "abc.example", "scheme": "ftp"},
            )
        assert (resp.status_code, resp.json()["detail"]) == (
            422,
            "--oob-public-scheme must be http or https, not 'ftp'",
        )
    finally:
        await running_server.stop()


@pytest.mark.asyncio
async def test_put_host_none_clears_the_public_address(running_server, api_client):
    await running_server.start()
    try:
        running_server.public_host = "abc123.ngrok-free.app"
        running_server.public_port = 443
        running_server.public_scheme = "https"
        with api_client(app) as client:
            resp = client.put(PUBLIC_ADDRESS_URL, json={"host": None})
            assert resp.status_code == 200
            assert resp.json()["public_host"] is None
            assert resp.json()["public_port"] is None
            status = client.get(STATUS_URL)
        assert status.json()["http"]["sample_callback_url"] == (
            f"http://127.0.0.1:{running_server.port}/sample"
        )
        assert (
            running_server.public_host,
            running_server.public_port,
        ) == (None, None)
    finally:
        await running_server.stop()


def test_agent_headers_authenticate_as_agent(api_client, agent_headers):
    """Sanity check for the negative tests: the fixture is an ``agent`` token."""
    with api_client(app) as client:
        resp = client.get(WHOAMI_URL, headers=agent_headers)
    assert (resp.status_code, resp.json()) == (200, {"scope": "agent"})


@pytest.mark.asyncio
async def test_put_with_agent_token_is_403_and_leaves_address_untouched(
    running_server, api_client, agent_headers
):
    """An ``agent`` token cannot redirect where blind callbacks are delivered."""
    await running_server.start()
    try:
        running_server.public_host = "keep.example"
        running_server.public_port = 8443
        running_server.public_scheme = "https"
        with api_client(app) as client:
            resp = client.put(
                PUBLIC_ADDRESS_URL,
                json={"host": "elsewhere.example", "port": 443, "scheme": "https"},
                headers=agent_headers,
            )
        assert (resp.status_code, resp.json()) == (
            403,
            {"detail": "This token does not grant access to this resource"},
        )
        assert (
            running_server.public_host,
            running_server.public_port,
            running_server.public_scheme,
        ) == ("keep.example", 8443, "https")
        assert running_server.get_callback_url("t") == "https://keep.example:8443/t"
    finally:
        await running_server.stop()


@pytest.mark.asyncio
async def test_status_with_agent_token_is_200(
    running_server, api_client, agent_headers
):
    """Reads stay open: an ``agent`` token still sees the OOB status."""
    await running_server.start()
    try:
        with api_client(app) as client:
            resp = client.get(STATUS_URL, headers=agent_headers)
        assert (resp.status_code, resp.json()["http"]) == (
            200,
            {
                "bind_host": "127.0.0.1",
                "bind_port": running_server.port,
                "public_host": None,
                "public_port": None,
                "public_scheme": "http",
                "is_running": True,
                "sample_callback_url": f"http://127.0.0.1:{running_server.port}/sample",
            },
        )
    finally:
        await running_server.stop()
