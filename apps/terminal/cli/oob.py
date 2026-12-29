"""``pwnproxy oob`` — the public address the OOB callback server advertises.

The tunnel URL (ngrok and friends) is only known AFTER ``pwnproxy start`` is
already running, so these commands talk to the running API process instead of
restarting anything: ``oob status`` shows what the callback servers advertise
and ``oob tunnel`` sets (or clears) the public address hot.
"""
from urllib.parse import urlparse

import httpx
import typer
from rich.console import Console

from pwnproxy.shared.api_client import (
    InvalidApiBaseError,
    auth_error_message,
    create_sync_api_client,
)

console = Console()
err_console = Console(stderr=True)

app = typer.Typer(
    help="Configure the public address the OOB callback server advertises",
    no_args_is_help=True,
)


def _detail(response: httpx.Response) -> str:
    """The ``detail`` field of an error response, or a status fallback."""
    try:
        body = response.json()
    except ValueError:
        body = None
    if isinstance(body, dict) and body.get("detail"):
        return str(body["detail"])
    return f"HTTP {response.status_code}"


def _api_error(response: httpx.Response) -> str | None:
    """Message for a response that is not a success, ``None`` otherwise.

    ``401`` keeps the shared token-rotation guidance (:func:`auth_error_message`);
    every other error surfaces the API's own ``detail`` — e.g. this feature's
    ``503 "Start pwnproxy and its OOB callback server first"`` must not be
    replaced by the auth middleware's no-token sentence.
    """
    if response.status_code == 401:
        return auth_error_message(response)
    if response.status_code >= 400:
        return f"The API refused the request: {_detail(response)}"
    return None


def _get_status(client: httpx.Client) -> dict:
    """``GET /oob/status``; exits 1 with a clear message when it cannot."""
    try:
        response = client.get("/oob/status")
    except httpx.HTTPError as exc:
        err_console.print(
            f"[red]Cannot reach the pwnproxy API ({exc}). "
            "Is 'pwnproxy start' running?[/]"
        )
        raise typer.Exit(1) from exc
    message = _api_error(response)
    if message is not None:
        err_console.print(f"[red]{message}[/]")
        raise typer.Exit(1)
    return response.json()


def _set_public_address(
    client: httpx.Client, host: str | None, port: int | None, scheme: str
) -> dict:
    """``PUT /oob/public-address``; exits 1 with the API's message on refusal."""
    try:
        response = client.put(
            "/oob/public-address",
            json={"host": host, "port": port, "scheme": scheme},
        )
    except httpx.HTTPError as exc:
        err_console.print(
            f"[red]Cannot reach the pwnproxy API ({exc}). "
            "Is 'pwnproxy start' running?[/]"
        )
        raise typer.Exit(1) from exc
    message = _api_error(response)
    if message is not None:
        err_console.print(f"[red]{message}[/]")
        raise typer.Exit(1)
    return response.json()


def _parse_public_url(value: str) -> tuple[str, int | None, str]:
    """Split a pasted tunnel URL into ``(host, port, scheme)``.

    Raises ``ValueError`` with a user-facing sentence when the value is not an
    ``http(s)`` URL with a host.
    """
    try:
        parts = urlparse(value)
        host = parts.hostname
        port = parts.port
        scheme = parts.scheme.lower()
    except ValueError as exc:
        raise ValueError(f"'{value}' is not a valid URL: {exc}") from exc
    if not host:
        raise ValueError(f"'{value}' has no host")
    if scheme not in ("http", "https"):
        raise ValueError(f"'{value}' must be an http or https URL, not '{scheme or 'nothing'}'")
    return host, port, scheme


def _print_status(status: dict) -> None:
    """Print the bind/public addresses of both callback servers."""
    http = status.get("http") or {}
    dns = status.get("dns") or {}

    console.print("[bold]HTTP callback[/]")
    if http.get("is_running"):
        console.print(f"  bind:   {http.get('bind_host')}:{http.get('bind_port')} (running)")
    else:
        console.print("  [dim]not running[/]")
    if http.get("public_host"):
        port = http.get("public_port")
        host_part = f"{http['public_host']}:{port}" if port is not None else http["public_host"]
        console.print(f"  public: {http.get('public_scheme')}://{host_part}")
    else:
        console.print("  public: none — advertising the bind address")
    if http.get("sample_callback_url"):
        console.print(f"  sample: {http['sample_callback_url']}")

    console.print("[bold]DNS callback[/]")
    if dns.get("is_running"):
        console.print(f"  bind:   {dns.get('bind_host')}:{dns.get('bind_port')} (running)")
        console.print(f"  domain: {dns.get('domain')}")
    else:
        console.print("  [dim]not running[/]")


def _confirm_and_show(body: dict, cleared: bool = False) -> None:
    """Confirmation line after a successful PUT, with the sample URL."""
    if cleared:
        console.print(
            "[green]Public address cleared[/] — advertising the bind address again."
        )
    else:
        console.print("[green]Public address set.[/]")
    sample = body.get("sample_callback_url")
    if sample:
        console.print(f"Sample callback URL: [cyan]{sample}[/]")


@app.command()
def status():
    """Show the bind and public addresses of the OOB callback servers."""
    try:
        client = create_sync_api_client()
    except InvalidApiBaseError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc
    with client:
        _print_status(_get_status(client))


@app.command()
def tunnel(
    url: str | None = typer.Option(
        None,
        "--url",
        help=(
            "Public tunnel URL to advertise, e.g. https://abc123.ngrok-free.app "
            "or https://abc.example:8443 (non-interactive)"
        ),
    ),
    clear: bool = typer.Option(
        False,
        "--clear",
        help="Clear the public address and advertise the bind address again",
    ),
):
    """Set the address the OOB callback server advertises in its payloads."""
    if url is not None and clear:
        err_console.print("[red]Use either --url or --clear, not both.[/]")
        raise typer.Exit(2)

    try:
        client = create_sync_api_client()
    except InvalidApiBaseError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc

    with client:
        if clear:
            _confirm_and_show(
                _set_public_address(client, None, None, "http"), cleared=True
            )
            return

        if url is not None:
            try:
                host, port, scheme = _parse_public_url(url)
            except ValueError as exc:
                err_console.print(f"[red]{exc}[/]")
                raise typer.Exit(1) from exc
            _confirm_and_show(_set_public_address(client, host, port, scheme))
            return

        # Interactive: guide the user, then take the URL they paste.
        current = _get_status(client)
        http = current.get("http") or {}
        if not http.get("is_running"):
            err_console.print(
                "[red]The OOB callback server is not running — start pwnproxy "
                "first ('pwnproxy start').[/]"
            )
            raise typer.Exit(1)
        bind_port = http.get("bind_port")
        console.print(f"Local OOB callback listening on {http.get('bind_host')}:{bind_port}.")
        console.print("To receive callbacks from a remote target, tunnel it, e.g.:")
        console.print(f"  ngrok http {bind_port}")
        pasted = typer.prompt(
            "Paste the https URL your tunnel gives you (blank to cancel)", default=""
        )
        if not pasted.strip():
            console.print("[yellow]Cancelled — the public address was not changed.[/]")
            return
        try:
            host, port, scheme = _parse_public_url(pasted.strip())
        except ValueError as exc:
            err_console.print(f"[red]{exc}[/]")
            raise typer.Exit(1) from exc
        _confirm_and_show(_set_public_address(client, host, port, scheme))
