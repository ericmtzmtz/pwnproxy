"""Raw wire tools: the ``raw_send`` probe of the Repeater's raw HTTP/1.1 mode.

Kept out of ``server.py`` (already big) on purpose, same pattern as
``flow_tools.py``: the FastMCP registration, the JSON-RPC body builder and
the call live here, and ``server.py`` only wires them. Both MCP paths — the
FastMCP tool and ``handle_call`` — go through the same functions, so they
can never drift apart.

The tool is a thin pass-through to ``POST /repeater/send`` with
``wire_mode="raw_http1"`` (change ``raw-wire-transport``, lote D). Every
gate is the API's, answered verbatim by the shared client helper:

* ``403`` — an ``agent`` token asking for a real send (no ``dry_run=true``):
  the API's message explains that real sending requires ``full`` scope and
  that ``dry_run=true`` returns the validated plan.
* ``409``/``422`` — the target gate: a non-``full`` token (the MCP's
  ``agent`` always) needs the scope on with an include rule covering the
  target; a refusal (verbatim ``TargetBlockedDetail``) opens no socket,
  ``dry_run`` included.
* ``200`` + ``dry_run=true`` — the validated byte/pause plan, sent for real
  zero times; a real send returns the server's response and timings.
"""

from __future__ import annotations

from typing import Any


def build_raw_send_body(
    *,
    raw_request: str,
    url: str | None = None,
    pause_offset: int | None = None,
    pause_ms: int = 0,
    detect_early_response: bool = False,
    abort_on_early_response: bool = True,
    follow_up_raw_request: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Build the ``POST /repeater/send`` body shared by both MCP paths.

    ``wire_mode`` is always ``"raw_http1"`` and ``dry_run`` always travels
    explicitly (it is the safety knob the ``agent`` scope hinges on). The
    optionals ride only when the caller actually set them — the API's own
    defaults match, so an omitted key is the same value, and the minimal
    payload stays byte-identical to a plain raw send.
    """
    payload: dict[str, Any] = {
        "raw_request": raw_request,
        "wire_mode": "raw_http1",
        "dry_run": dry_run,
    }
    for key, value in (
        ("url", url),
        ("pause_offset", pause_offset),
        ("follow_up_raw_request", follow_up_raw_request),
    ):
        if value is not None:
            payload[key] = value
    if pause_ms:
        payload["pause_ms"] = pause_ms
    if detect_early_response:
        payload["detect_early_response"] = True
    if not abort_on_early_response:
        payload["abort_on_early_response"] = False
    return payload


async def call_raw_send(client, arguments: dict) -> Any:
    """``raw_send`` for both MCP paths: body builder -> raw send endpoint.

    The API's ``403``/``409``/``400`` answers travel back verbatim through
    the shared client helper (``MCPApiClient._request``), exactly like every
    other active tool.
    """
    return await client.post(
        "/repeater/send",
        json=build_raw_send_body(
            raw_request=arguments["raw_request"],
            url=arguments.get("url"),
            pause_offset=arguments.get("pause_offset"),
            pause_ms=arguments.get("pause_ms", 0),
            detect_early_response=arguments.get("detect_early_response", False),
            abort_on_early_response=arguments.get("abort_on_early_response", True),
            follow_up_raw_request=arguments.get("follow_up_raw_request"),
            dry_run=arguments.get("dry_run", False),
        ),
    )


def register_raw_tools(mcp, *, get_client, ok) -> None:
    """Register the raw wire tools on a FastMCP instance.

    ``get_client``/``ok`` are injected so this module never imports ``server``
    (no circular import) and the tool resolves the client when it runs, like
    every other tool in ``_register_tools``.
    """

    @mcp.tool()
    async def raw_send(
        raw_request: str,
        url: str | None = None,
        pause_offset: int | None = None,
        pause_ms: int = 0,
        detect_early_response: bool = False,
        abort_on_early_response: bool = True,
        follow_up_raw_request: str | None = None,
        dry_run: bool = False,
    ) -> str:
        """Send a raw HTTP/1.1 request byte for byte — the desync workhorse.

        The exact bytes of ``raw_request`` reach the server untouched: no
        header rewriting, no Content-Length recomputation. The target comes
        from ``url`` when given, else the absolute-form request line, else
        the ``Host`` header.

        Scope gating (the API answers it, verbatim):
        - real sending (``dry_run=false``) requires a ``full``-scope token;
          the ``agent`` token the MCP holds is refused with a ``403`` that
          names ``full`` and points at ``dry_run=true``.
        - ``dry_run=true`` validates the byte/pause plan against the session
          scope and returns it WITHOUT sending anything — the safe output
          for the ``agent`` scope.
        - the target gate applies to every non-``full`` token (``dry_run``
          included): ``409`` when the scope is off or has no include rules,
          ``422`` when the target URL is out of scope; either way no socket
          opens.

        ``pause_offset``/``pause_ms`` withhold the body for a window (the
        early-response CL.0 canary); ``detect_early_response`` marks a server
        that answers before the promised body, and
        ``abort_on_early_response=True`` (default) closes the socket with
        zero extra bytes. ``follow_up_raw_request`` sends a second request
        over the SAME dedicated socket (keep-alive pair). A malformed
        request answers ``400``.

        Examples:
        - validated plan only: raw_send(raw_request=raw, dry_run=True)
        - exact-bytes probe: raw_send(raw_request=raw, url="http://host/p")
        - keep-alive pair: raw_send(raw_request=a, follow_up_raw_request=b)
        """
        return ok(
            await call_raw_send(
                get_client(),
                {
                    "raw_request": raw_request,
                    "url": url,
                    "pause_offset": pause_offset,
                    "pause_ms": pause_ms,
                    "detect_early_response": detect_early_response,
                    "abort_on_early_response": abort_on_early_response,
                    "follow_up_raw_request": follow_up_raw_request,
                    "dry_run": dry_run,
                },
            )
        )