"""Identification headers every in-scope request carries (bug bounty programs).

Several programs require a fixed header on every request sent to the target
(e.g. ``X-Bugcrowd-Username: me@bugcrowdninja.com``). The session stores them
(``ScopeConfig.request_headers``) and this module adds them to the requests
sent in-process **to an in-scope host only**, never to any other host.

The rule is: the live provider is asked on every request (so a session switch
or a scope edit applies at once), and the headers are added only when the scope
is enabled, has at least one include rule and the URL passes
``target_blocked_reason``. Out of scope — a redirect hop, a third-party host —
any configured header whose current value equals the configured one is
**removed**, because ``httpx`` copies the request headers when it follows a
redirect and would otherwise leak the identification value to a third party.

The repeater's ``raw_http1`` mode (``RepeaterEngine.send_raw``) sends the
user's exact bytes over a dedicated socket and is deliberately **not** wired
here: the user typed that request verbatim.

Layering: this module is the floor (``pwnproxy.shared``). It does not import
the services; the app registers a provider at boot
(:func:`set_session_headers_provider`).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol, runtime_checkable

import httpx


@runtime_checkable
class SessionHeadersProvider(Protocol):
    """Live object the provider callable returns (the session manager's scope)."""

    enabled: bool
    in_scope: list[str]
    request_headers: dict[str, str]

    def target_blocked_reason(self, url: str) -> str | None: ...


Provider = Callable[[], SessionHeadersProvider | None]


#: Registered by the app at boot; ``None`` when nothing is wired (tests, CLI).
_provider: Provider | None = None


def set_session_headers_provider(provider: Provider | None) -> None:
    """Install (or clear) the provider read on every request."""
    global _provider
    _provider = provider


def _live_scope() -> SessionHeadersProvider | None:
    provider = _provider
    if provider is None:
        return None
    try:
        return provider()
    except Exception:  # pragma: no cover - a broken provider must not break sends
        return None


def _in_scope(scope: SessionHeadersProvider, url: str) -> bool:
    """Scope on, at least one include rule, and the URL passes the target gate."""
    if not scope.enabled:
        return False
    if not scope.in_scope:
        return False
    return scope.target_blocked_reason(url) is None


def headers_for_url(url: str) -> dict[str, str]:
    """The configured headers if *url* is in scope, otherwise ``{}``."""
    scope = _live_scope()
    if scope is None:
        return {}
    if not _in_scope(scope, url):
        return {}
    return dict(scope.request_headers)


async def add_session_headers(request: httpx.Request) -> None:
    """``httpx`` request event hook: add/refresh or strip the session headers.

    In scope: set each configured header, replacing any existing one of the
    same name (httpx header lookup is case-insensitive). Out of scope: remove a
    configured header when its current value equals the configured value (a
    redirect copy), never touching a header the caller wrote differently.
    Without a provider: do nothing.
    """
    scope = _live_scope()
    if scope is None:
        return
    configured = scope.request_headers
    if not configured:
        return
    url = str(request.url)
    if _in_scope(scope, url):
        for name, value in configured.items():
            request.headers[name] = value
        return
    for name, value in configured.items():
        current = request.headers.get(name)
        if current is not None and current == value:
            request.headers.pop(name, None)


__all__ = [
    "Provider",
    "SessionHeadersProvider",
    "add_session_headers",
    "headers_for_url",
    "set_session_headers_provider",
]
