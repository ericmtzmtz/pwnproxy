"""HTTP callback server for OOB vulnerability confirmation."""
import ipaddress
import logging
import os
import re
from urllib.parse import urlsplit

from aiohttp import web

from pwnproxy.shared.canary import get_registry
from pwnproxy.shared.ports import DEFAULT_CALLBACK_PORT

logger = logging.getLogger(__name__)

# Same port the SSRF plugin puts in its OOB payloads, so a payload always
# reaches the server that is actually listening. `PWNPROXY_OOB_PORT` still wins.
DEFAULT_PORT = int(os.environ.get("PWNPROXY_OOB_PORT", str(DEFAULT_CALLBACK_PORT)))
DEFAULT_HOST = os.environ.get("PWNPROXY_OOB_HOST", "0.0.0.0")

#: Bind addresses a remote target can never reach: advertised verbatim in an
#: OOB payload they make the target interpret the address as itself (or drop
#: it), so the callback never arrives. See :meth:`HTTPCallbackServer.looks_unreachable`.
_UNREACHABLE_BIND_HOSTS = frozenset({"0.0.0.0", "127.0.0.1", "localhost", "::", "::1"})


def _unreachable_warning(host: str) -> str:
    """One-line English warning for a bind address no remote target can reach."""
    return (
        f"OOB callback server binds to '{host}', which a remote target cannot reach — "
        "OOB payloads will never arrive from a real remote target; "
        "set --oob-public-host to the address your target can reach "
        "(e.g. a public IP or a tunnel like ngrok)"
    )


def _is_bare_host(value: str) -> bool:
    """True only for what ``get_callback_url`` can concatenate into a URL.

    Allowed: word characters, dots and dashes (host names, including
    internationalized ones, and IPv4), or a bracketed literal ``ipaddress``
    accepts as IPv6 (``[2001:db8::1]``). Everything else — quotes, commas,
    ``$``, ``%``, angle brackets, empty or half-open brackets, bare ports —
    is not a host.
    """
    if re.fullmatch(r"[\w.-]+", value):
        return True
    if value.startswith("[") and value.endswith("]"):
        try:
            ipaddress.IPv6Address(value[1:-1])
        except ValueError:
            return False
        return True
    return False


def _host_suggestion(value: str) -> str | None:
    """Best-effort ``--oob-public-*`` flags recovered from a pasted value.

    ``get_callback_url`` builds ``<scheme>://<host>[:<port>]/<token>`` by
    concatenation, so a tunnel URL pasted into ``--oob-public-host`` becomes
    ``http://https://...`` and no callback can ever arrive. Recovers the host
    (and scheme/port when they are ``http``/``https`` or present) and names
    the flags that carry them correctly.

    The suggestion is only ever offered when :func:`_is_bare_host` accepts
    it, so the recommended value can never be rejected by the validation
    itself. Returns ``None`` when nothing recoverable is found (garbage, or
    ``urlsplit`` raising ``ValueError``).
    """
    if _is_bare_host(f"[{value}]"):
        # A bare IPv6 literal: it is only valid inside brackets.
        return f"--oob-public-host [{value}]"
    try:
        parts = urlsplit(value if "://" in value else f"//{value}")
        host = parts.hostname
        scheme = parts.scheme
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    if ":" in host:
        # urlsplit strips the brackets off an IPv6 hostname: put them back.
        host = f"[{host}]"
    if not _is_bare_host(host):
        return None
    flags = [f"--oob-public-host {host}"]
    if scheme in ("http", "https"):
        flags.append(f"--oob-public-scheme {scheme}")
    if port is not None:
        flags.append(f"--oob-public-port {port}")
    return " ".join(flags)


def check_public_address(host: str | None, scheme: str) -> None:
    """Reject an advertised OOB address that cannot form a callback URL.

    Called by ``pwnproxy start`` before any engine, port or folder is touched
    (openspec ``oob-public-address``, D10). ``host`` must be a bare host name
    or IP (see :func:`_is_bare_host`) — no scheme, path, query, fragment or
    userinfo, and ``:`` only inside a bracketed IPv6 literal (a bare port
    such as ``abc.example:8443`` is rejected; the port goes to
    ``--oob-public-port``). ``scheme`` must be ``http`` or ``https``.
    ``host=None`` is always valid.

    Raises:
        ValueError: With a message naming the flag at fault; when the value
            still contains a host, the ``--oob-public-*`` flags to use
            instead.
    """
    if scheme not in ("http", "https"):
        raise ValueError(f"--oob-public-scheme must be http or https, not '{scheme}'")
    if host is None:
        return
    if not _is_bare_host(host):
        message = f"--oob-public-host takes only a host name, not '{host}'"
        suggestion = _host_suggestion(host)
        if suggestion:
            message = f"{message}. Use: {suggestion}"
        raise ValueError(message)


class HTTPCallbackServer:
    """HTTP server that logs incoming callback requests.
    
    When a blind vulnerability is confirmed, the target makes an HTTP
    request to this server with the canary token in the URL or headers.

    ``host``/``port`` are the **bind** address of the local socket; they keep
    their meaning untouched. The ``public_*`` attributes are the **advertised**
    address embedded in every payload URL (:meth:`get_callback_url`): when set,
    payloads carry the public address instead of the bind one, so a target on
    another machine can actually reach pwnproxy (openspec
    ``oob-public-address``). With ``public_host is None`` the URL format is
    byte-identical to the historical one.
    """
    
    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        public_host: str | None = None,
        public_port: int | None = None,
        public_scheme: str = "http",
    ):
        self.host = host
        self.port = port
        self.public_host = public_host
        self.public_port = public_port
        self.public_scheme = public_scheme
        self._app: web.Application | None = None
        self._runner: web.AppRunner | None = None
        self._site: web.TCPSite | None = None
        self._running = False
    
    async def start(self) -> None:
        """Start the HTTP callback server."""
        if self._running:
            return
        
        self._app = web.Application()
        self._app.router.add_route("*", "/{token:.*}", self._handle_callback)
        self._app.router.add_route("*", "/", self._handle_root)
        
        self._runner = web.AppRunner(self._app)
        await self._runner.setup()
        self._site = web.TCPSite(self._runner, self.host, self.port)
        await self._site.start()
        # When bound to port 0 (ephemeral), propagate the real port so
        # get_callback_url() returns a reachable URL.
        if self.port == 0:
            for sock in self._site._server.sockets:
                self.port = sock.getsockname()[1]
                break
        
        self._running = True
        logger.info("OOB HTTP callback server started on %s:%d", self.host, self.port)
    
    async def stop(self) -> None:
        """Stop the HTTP callback server."""
        if not self._running:
            return
        
        if self._runner:
            await self._runner.cleanup()
        
        self._running = False
        logger.info("OOB HTTP callback server stopped")
    
    async def _handle_root(self, request: web.Request) -> web.Response:
        """Handle requests to root path."""
        return web.Response(
            text="pwnproxy OOB callback server",
            content_type="text/plain",
        )
    
    async def _handle_callback(self, request: web.Request) -> web.Response:
        """Handle incoming callback requests.
        
        The canary token is expected in the URL path:
        GET /<token>
        """
        token = request.match_info.get("token", "")
        
        # Extract client IP
        peername = request.transport.get_extra_info("peername")
        client_ip = peername[0] if peername else "unknown"
        
        # Collect headers
        headers = dict(request.headers)
        
        # Mark canary as confirmed
        registry = get_registry()
        confirmed = registry.mark_callback(token, client_ip, headers)
        
        if confirmed:
            logger.info(
                "OOB callback confirmed: token=%s ip=%s path=%s",
                token,
                client_ip,
                request.path,
            )
            return web.Response(
                text="OK",
                status=200,
            )
        else:
            logger.warning(
                "OOB callback for unknown/expired token: %s from %s",
                token,
                client_ip,
            )
            return web.Response(
                text="Not Found",
                status=404,
            )
    
    @property
    def is_running(self) -> bool:
        """Check if server is running."""
        return self._running
    
    def get_callback_url(self, token: str) -> str:
        """Get the callback URL for a canary token.

        With ``public_host`` unset the result is byte-identical to the
        historical format ``http://<bind host>:<bind port>/<token>`` (no
        regression for existing callers). With ``public_host`` set the URL
        advertises the public address instead: ``public_port`` included when
        given, omitted when ``None`` (tunnels with an implicit port, e.g.
        ngrok on 443).

        Args:
            token: The canary token

        Returns:
            Full callback URL
        """
        if self.public_host is None:
            return f"http://{self.host}:{self.port}/{token}"
        host_part = (
            f"{self.public_host}:{self.public_port}"
            if self.public_port is not None
            else self.public_host
        )
        return f"{self.public_scheme}://{host_part}/{token}"

    def looks_unreachable(self) -> str | None:
        """Static heuristic: warn when no public address is configured.

        Pure string/IP analysis — no socket, no connection attempt, fully
        deterministic. Returns ``None`` when ``public_host`` is set (the user
        explicitly decided the advertised address; the bind is irrelevant) or
        when the bind looks intentionally reachable (public IP or hostname).
        Otherwise returns a one-line English warning explaining that OOB
        payloads will never arrive from a real remote target and suggesting
        ``--oob-public-host``.

        Returns:
            The warning line, or ``None`` when there is nothing to warn about.
        """
        if self.public_host is not None:
            return None
        host = self.host
        if host in _UNREACHABLE_BIND_HOSTS:
            return _unreachable_warning(host)
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            # Hostname, not an IP literal: assume the operator knows what
            # they bound to (it could be a public DNS name they own).
            return None
        if addr.is_private or addr.is_loopback or addr.is_unspecified:
            return _unreachable_warning(host)
        return None


# Global server instance
_server: HTTPCallbackServer | None = None


async def get_server() -> HTTPCallbackServer:
    """Get the global HTTP callback server instance."""
    global _server
    if _server is None:
        _server = HTTPCallbackServer()
    return _server


async def start_server() -> HTTPCallbackServer:
    """Start the global HTTP callback server."""
    server = await get_server()
    await server.start()
    return server


async def stop_server() -> None:
    """Stop the global HTTP callback server."""
    global _server
    if _server and _server.is_running:
        await _server.stop()
