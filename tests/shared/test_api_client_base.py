"""API base resolution: environment order, validation and client wiring.

Client commands (``pwnproxy cartographer …``, ``pwnproxy plugin config …``) talk
to the API the user actually started: ``PUBLIC_API_BASE`` wins, then
``PWNPROXY_API_PORT`` (same host as ``ports.py``), then ``ports.DEFAULT_API_BASE``.
An empty variable counts as unset; an invalid value raises a clear error naming
the variable and its value instead of silently calling another address. The
value is read when the client is built, never when the module is imported.
"""

from __future__ import annotations

import httpx
import pytest

from pwnproxy.shared import ports
from pwnproxy.shared.api_client import (
    InvalidApiBaseError,
    create_api_client,
    create_sync_api_client,
    resolve_api_base,
)
from pwnproxy.shared.api_token import write_token

#: The ``full`` token the clients must send to the chosen base.
TOKEN = "shared-full-token-7a3e9c"


@pytest.fixture(autouse=True)
def clean_base_env(monkeypatch):
    """No API base variables leak into these tests from the developer shell."""
    monkeypatch.delenv("PUBLIC_API_BASE", raising=False)
    monkeypatch.delenv("PWNPROXY_API_PORT", raising=False)
    return monkeypatch


def test_resolve_api_base_defaults_to_ports_default(clean_base_env):
    """With no variable set, the base is the one derived from ``ports.py``."""
    assert resolve_api_base() == ports.DEFAULT_API_BASE
    assert resolve_api_base() == f"http://{ports.DEFAULT_HOST}:{ports.DEFAULT_API_PORT}/api/v1"


def test_public_api_base_wins_over_the_port(clean_base_env):
    """Order step 1: ``PUBLIC_API_BASE`` beats ``PWNPROXY_API_PORT``."""
    clean_base_env.setenv("PUBLIC_API_BASE", "http://api.example.test:8123/api/v1")
    clean_base_env.setenv("PWNPROXY_API_PORT", "9000")

    assert resolve_api_base() == "http://api.example.test:8123/api/v1"


def test_api_port_builds_the_base_from_the_ports_host(clean_base_env):
    """Order step 2: ``PWNPROXY_API_PORT`` uses ``DEFAULT_HOST`` + that port."""
    clean_base_env.setenv("PWNPROXY_API_PORT", "9000")

    assert resolve_api_base() == f"http://{ports.DEFAULT_HOST}:9000/api/v1"


@pytest.mark.parametrize("empty_value", ["", "   "])
def test_empty_variables_count_as_unset(clean_base_env, empty_value):
    """An empty ``PUBLIC_API_BASE`` falls through to the port, not to an error."""
    clean_base_env.setenv("PUBLIC_API_BASE", empty_value)
    clean_base_env.setenv("PWNPROXY_API_PORT", "9000")

    assert resolve_api_base() == f"http://{ports.DEFAULT_HOST}:9000/api/v1"


def test_empty_port_falls_through_to_the_default(clean_base_env):
    """Empty variables all the way down end at ``DEFAULT_API_BASE``."""
    clean_base_env.setenv("PUBLIC_API_BASE", "")
    clean_base_env.setenv("PWNPROXY_API_PORT", "")

    assert resolve_api_base() == ports.DEFAULT_API_BASE


def test_public_api_base_trailing_slash_is_removed(clean_base_env):
    """A trailing ``/`` is dropped so request paths join cleanly."""
    clean_base_env.setenv("PUBLIC_API_BASE", "http://api.example.test:8123/api/v1/")

    assert resolve_api_base() == "http://api.example.test:8123/api/v1"


@pytest.mark.parametrize("port", ["1", "9000", "65535"])
def test_valid_api_port_boundaries_are_accepted(clean_base_env, port):
    """The whole 1..65535 range resolves to host + port."""
    clean_base_env.setenv("PWNPROXY_API_PORT", port)

    assert resolve_api_base() == f"http://{ports.DEFAULT_HOST}:{port}/api/v1"


@pytest.mark.parametrize(
    "port", ["0", "65536", "-1", "abc", "9000.5", "+9000", " 9000x", "²"]
)
def test_invalid_api_port_names_the_variable_and_value(clean_base_env, port):
    """A bad ``PWNPROXY_API_PORT`` is an error, never a silent fallback."""
    clean_base_env.setenv("PWNPROXY_API_PORT", port)

    with pytest.raises(InvalidApiBaseError) as error:
        resolve_api_base()

    assert str(error.value) == (
        f"PWNPROXY_API_PORT={port!r} is not a valid port: "
        "expected a whole number from 1 to 65535"
    )


@pytest.mark.parametrize(
    "base",
    [
        "ftp://api.example.test/api/v1",
        "api.example.test:9000/api/v1",
        "/api/v1",
        "http:/api.example.test/api/v1",
        "http://",
    ],
)
def test_invalid_public_api_base_names_the_variable_and_value(clean_base_env, base):
    """A base that is not http(s) is an error, not a request to somewhere else."""
    clean_base_env.setenv("PUBLIC_API_BASE", base)

    with pytest.raises(InvalidApiBaseError) as error:
        resolve_api_base()

    assert str(error.value) == (
        f"PUBLIC_API_BASE={base!r} is not a valid API base: "
        "it must start with http:// or https://"
    )


def test_invalid_public_api_base_is_not_hidden_by_a_valid_port(clean_base_env):
    """``PUBLIC_API_BASE`` is first: a broken value must fail, not defer."""
    clean_base_env.setenv("PUBLIC_API_BASE", "not-a-url")
    clean_base_env.setenv("PWNPROXY_API_PORT", "9000")

    with pytest.raises(InvalidApiBaseError):
        resolve_api_base()


def test_explicit_base_url_wins_over_both_variables(clean_base_env):
    """A caller that passes ``base_url`` decides, even with both variables set."""
    clean_base_env.setenv("PUBLIC_API_BASE", "http://api.example.test:8123/api/v1")
    clean_base_env.setenv("PWNPROXY_API_PORT", "9000")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={}, request=request)

    sync_client = create_sync_api_client(
        base_url="http://127.0.0.1:12345/api/v1",
        transport=httpx.MockTransport(handler),
    )
    async_client = create_api_client(
        base_url="http://127.0.0.1:12345/api/v1",
        transport=httpx.MockTransport(handler),
    )
    try:
        sync_request = sync_client.build_request("GET", "/cartographer/map")
        async_request = async_client.build_request("GET", "/cartographer/map")
    finally:
        sync_client.close()

    assert str(sync_request.url) == "http://127.0.0.1:12345/api/v1/cartographer/map"
    assert str(async_request.url) == "http://127.0.0.1:12345/api/v1/cartographer/map"


def test_sync_client_reads_the_environment_when_built(clean_base_env, tmp_path):
    """The base is decided at creation time, with the token attached."""
    clean_base_env.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    clean_base_env.delenv("PWNPROXY_API_TOKEN", raising=False)
    write_token("full", TOKEN)
    clean_base_env.setenv("PWNPROXY_API_PORT", "9000")
    seen: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.headers.get("Authorization")))
        return httpx.Response(200, json={}, request=request)

    first = create_sync_api_client(transport=httpx.MockTransport(handler))
    clean_base_env.setenv("PUBLIC_API_BASE", "http://api.example.test:8123/api/v1/")
    second = create_sync_api_client(transport=httpx.MockTransport(handler))
    try:
        first.get("/cartographer/map")
        second.get("/cartographer/map")
    finally:
        first.close()
        second.close()

    assert seen == [
        (
            f"http://{ports.DEFAULT_HOST}:9000/api/v1/cartographer/map",
            f"Bearer {TOKEN}",
        ),
        (
            "http://api.example.test:8123/api/v1/cartographer/map",
            f"Bearer {TOKEN}",
        ),
    ]


@pytest.mark.asyncio
async def test_async_client_uses_the_same_resolution_and_token(clean_base_env, tmp_path):
    """``create_api_client`` uses the same base and sends the token to it."""
    clean_base_env.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    clean_base_env.delenv("PWNPROXY_API_TOKEN", raising=False)
    write_token("full", TOKEN)
    clean_base_env.setenv("PUBLIC_API_BASE", "http://api.example.test:8123/api/v1/")
    clean_base_env.setenv("PWNPROXY_API_PORT", "9000")
    seen: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.headers.get("Authorization")))
        return httpx.Response(200, json={}, request=request)

    client = create_api_client(transport=httpx.MockTransport(handler))
    try:
        await client.get("/cartographer/map")
    finally:
        await client.aclose()

    assert seen == [
        (
            "http://api.example.test:8123/api/v1/cartographer/map",
            f"Bearer {TOKEN}",
        )
    ]
