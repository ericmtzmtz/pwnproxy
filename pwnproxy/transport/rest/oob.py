"""OOB callback server status and hot public-address reconfiguration.

The HTTP callback server (:mod:`pwnproxy.shared.http_server`) and the DNS
callback server (:mod:`pwnproxy.shared.dns_server`) live as process globals of
the running API process. ``public_host``/``public_port``/``public_scheme`` on
the HTTP server are read on every ``get_callback_url()``, so changing them at
runtime takes effect on the next payload without restarting anything — these
endpoints are the remote-control seam for that (the user learns the tunnel URL
only after ``pwnproxy start`` is already running).

``GET /oob/status`` carries no ``require_scope`` (like ``/proxy/*``): both token
scopes (full and agent) may read the status. ``PUT /oob/public-address`` is
restricted to the ``full`` token through ``Depends(require_scope("full"))``: it
decides where blind-vulnerability callbacks are delivered, so an ``agent``
token must not be able to point it at a host we do not control (the callback
would go to a third party instead of our canary log).
"""
import logging

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict

from pwnproxy.shared import dns_server as dns_server_module
from pwnproxy.shared import http_server as http_server_module
from pwnproxy.shared.http_server import check_public_address
from pwnproxy.transport.rest.auth import require_scope

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["oob"])


class HttpStatus(BaseModel):
    model_config = ConfigDict(extra="allow")

    bind_host: str | None = None
    bind_port: int | None = None
    public_host: str | None = None
    public_port: int | None = None
    public_scheme: str | None = None
    is_running: bool = False
    sample_callback_url: str | None = None


class DnsStatus(BaseModel):
    model_config = ConfigDict(extra="allow")

    bind_host: str | None = None
    bind_port: int | None = None
    domain: str | None = None
    is_running: bool = False


class OobStatusResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    http: HttpStatus
    dns: DnsStatus


class PublicAddressRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    host: str | None = None
    port: int | None = None
    scheme: str = "http"


def _http_status(server: http_server_module.HTTPCallbackServer | None) -> dict:
    """Shape of the ``http`` block of the status, from the live server or ``None``."""
    if server is None:
        return {
            "bind_host": None,
            "bind_port": None,
            "public_host": None,
            "public_port": None,
            "public_scheme": None,
            "is_running": False,
            "sample_callback_url": None,
        }
    return {
        "bind_host": server.host,
        "bind_port": server.port,
        "public_host": server.public_host,
        "public_port": server.public_port,
        "public_scheme": server.public_scheme,
        "is_running": server.is_running,
        "sample_callback_url": (
            server.get_callback_url("sample") if server.is_running else None
        ),
    }


def _dns_status(server: dns_server_module.DNSCallbackServer | None) -> dict:
    """Shape of the ``dns`` block; the DNS server may not exist yet."""
    if server is None:
        return {
            "bind_host": None,
            "bind_port": None,
            "domain": None,
            "is_running": False,
        }
    return {
        "bind_host": server.host,
        "bind_port": server.port,
        "domain": server.domain,
        "is_running": server.is_running,
    }


@router.get("/oob/status", response_model=OobStatusResponse)
async def oob_status():
    """Bind/public addresses and running state of both OOB callback servers."""
    return {
        "http": _http_status(http_server_module._server),
        "dns": _dns_status(dns_server_module._server),
    }


@router.put(
    "/oob/public-address",
    response_model=HttpStatus,
    dependencies=[Depends(require_scope("full"))],
)
async def put_public_address(body: PublicAddressRequest):
    """Set (or clear, with ``host=None``) the address the callback server advertises.

    ``full`` token only (``403`` for an ``agent`` token, before anything is
    applied). The same validation ``pwnproxy start`` runs applies — a pasted
    URL, a port embedded in the host or an invalid scheme is rejected with
    ``422`` and the exact message ``check_public_address`` produces (no
    ``SystemExit`` here).
    """
    server = http_server_module._server
    if server is None or not server.is_running:
        raise HTTPException(
            status_code=503,
            detail="Start pwnproxy and its OOB callback server first",
        )
    try:
        check_public_address(body.host, body.scheme)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if body.host is None:
        # Back to advertising the bind address: the port belonged to the old
        # public address, so it goes with it.
        server.public_host = None
        server.public_port = None
    else:
        server.public_host = body.host
        server.public_port = body.port
    server.public_scheme = body.scheme
    advertised = (
        f"{body.host}:{body.port}"
        if body.host is not None and body.port is not None
        else (body.host or "the bind address (cleared)")
    )
    logger.info("OOB public address set to %s (scheme=%s)", advertised, body.scheme)
    return _http_status(server)
