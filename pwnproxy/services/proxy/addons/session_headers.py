"""Mitmproxy addon that adds the session identification headers to live requests.

The browser's requests go through the proxy; the session stores fixed headers
a bug bounty program requires on every request to the target
(``ScopeConfig.request_headers``, e.g. ``X-Bugcrowd-Username``). This addon
sets them on the outgoing request when the destination is in scope, replacing
an existing header of the same name, and does nothing otherwise.

The rule lives in :mod:`pwnproxy.shared.session_headers`
(:func:`headers_for_url`): it reads the live provider on every request, so a
scope edit arrives at once, and returns ``{}`` unless the scope is on, has an
include rule and the URL passes the target gate. The worker registers the
provider as ``lambda: self._scope_config`` (see ``proxy_worker``), so a live
``scope.updated`` applies without re-adding the addon. This addon adds no rule
of its own.

Host spoofing: ``f.request.pretty_url`` is built from the ``Host`` header, so a
panel request to an in-scope host could point its ``Host`` at a different,
out-of-scope host (or the reverse) and trick the decision. The decision asks
about **both** URLs — the real destination ``f.request.url`` (connection host)
and the ``Host``-based ``pretty_url`` — and adds the headers only when both are
in scope.

Websocket handshakes: mitmproxy raises ``request`` for the upgrade too (the
handshake is a normal HTTP request before it switches protocols), so the
``request`` hook covers them. ``websocket_start`` re-applies the headers as a
safety net for any path that reaches the websocket hook without ``request``.

Registration order matters: the worker adds this addon BEFORE ``BridgeRelay``
and ``StorageAddon`` so the captured and stored flow shows the headers that
were actually sent. It does not depend on capture: it works with
``--no-capture-enabled`` too (capture only gates relay/storage, never the send).
"""

from __future__ import annotations

import mitmproxy.http

from pwnproxy.shared.session_headers import headers_for_url


class SessionHeadersAddon:
    """Add the configured identification headers to in-scope requests."""

    def _apply(self, f: mitmproxy.http.HTTPFlow) -> None:
        configured = headers_for_url(f.request.url)
        if not configured:
            return
        # The Host-built URL must be in scope too (Host-spoofing guard).
        if not headers_for_url(f.request.pretty_url):
            return
        for name, value in configured.items():
            # mitmproxy Headers is case-insensitive: replaces in place.
            f.request.headers[name] = value

    def request(self, f: mitmproxy.http.HTTPFlow) -> None:
        self._apply(f)

    def websocket_start(self, f: mitmproxy.http.HTTPFlow) -> None:
        self._apply(f)


__all__ = ["SessionHeadersAddon"]
