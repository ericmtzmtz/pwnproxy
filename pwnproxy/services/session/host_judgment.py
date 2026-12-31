"""Host-header judgment for the scope gate (Capa 2, the REST gate).

The scope gate judges the URL a request is *aimed* at; a request can also
carry a ``Host`` header that differs from that URL's host, and a server that
routes on ``Host`` would then answer for a host outside the scope while the
connection stays in it. Eric's rule (30-dic-2026): the ``Host`` is judged as
``<url scheme>://<Host><url path>`` through the same
:meth:`~pwnproxy.services.session.manager.ScopeConfig.target_blocked_reason`
verdict as everything else.

One exception, approved by Eric (Q1/Q2): a ``Host`` that is exactly
``<token>.<dns_domain>`` for a **live** canary token minted through
``POST /api/v1/oob/canary`` (channel ``dns``) is allowed. That is how an
authorized Host-header test calls back to our own DNS log instead of a third
party. A token that was never minted, or one whose TTL ran out, is refused
like any other foreign host. The HTTP channel does not participate: its token
lives in the path, not in the host, so every request of a given moment would
share one tunnel host.

**Where this runs today:** only the REST layer (Capa 2 of design D0) calls
:func:`judge_host_header` — ``/scan`` and ``/tasks`` (scan), Repeater,
Intruder. Capa 1 (the ``pwnagent`` loop pre-filter) does not have access to
the live ``ScopeConfig`` yet; task 0.7 hands it over, and that task must
reuse :func:`judge_host_header` instead of re-implementing the rule.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.shared.canary import get_registry

#: Fallback DNS domain when no DNS callback server is running. The judgment
#: must not raise for a missing server; without one, no DNS canary can exist
#: anyway (``POST /oob/canary`` answers ``503``), so this value only feeds the
#: comparison for a Host that looks like a canary.
DEFAULT_DNS_DOMAIN = "oob.pwnproxy.local"


def host_part(value: str) -> str:
    """The host of a ``Host``-header value, without its port, lowercased.

    ``example.com:8443`` -> ``example.com``; a bracketed IPv6 literal keeps
    its brackets' content (``[::1]:9999`` -> ``::1``). Pure parsing, no scope
    verdict: the caller compares it with the URL's host or hands the original
    value to :func:`judge_host_header`.
    """
    value = value.strip()
    if not value:
        return ""
    try:
        parsed = urlsplit(f"//{value}")
        if parsed.hostname:
            return parsed.hostname.lower()
    except ValueError:
        pass
    return value.lower()


def _url_host(url: str) -> str:
    """Host of *url* as ``urlsplit`` sees it, lowercased (empty when absent)."""
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _is_live_dns_canary(host: str, dns_domain: str) -> bool:
    """Whether *host* is ``<token>.<dns_domain>`` for a live DNS canary.

    The token is the single label right before the domain; the match is exact
    (case-insensitive): 16 random hex chars minted by the registry and still
    inside their TTL. Anything else — a made-up token, an expired one, a
    deeper subdomain — is not a canary and fails here.
    """
    suffix = f".{dns_domain.lower()}"
    if not dns_domain or not host.endswith(suffix):
        return False
    token = host[: -len(suffix)]
    if not token or "." in token:
        return False
    return get_registry().find_live_dns_token(token) is not None


def judge_host_header(
    scope: ScopeConfig,
    url: str,
    host_header: str | None,
    dns_domain: str,
) -> str | None:
    """Why *host_header* makes the request out of scope, or ``None`` if allowed.

    Order of the verdicts:

    1. *url* itself is judged first, always: a connection target out of scope
       is refused no matter what the ``Host`` says (a canary never rescues it).
    2. Without divergence — no ``Host``, or its host equals the URL's host
       (case-insensitive, port dropped) — there is nothing else to judge.
    3. A ``Host`` that is exactly ``<token>.<dns_domain>`` for a live DNS
       canary minted via ``POST /api/v1/oob/canary`` is allowed.
    4. Any other ``Host`` is judged as its own URL:
       ``<url scheme>://<Host><url path>`` through the same scope verdict.

    Args:
        scope: The live session scope.
        url: The URL the request actually connects to.
        host_header: The literal ``Host`` value the request will carry, or
            ``None``/empty when there is none.
        dns_domain: Domain of the active DNS callback server (or
            :data:`DEFAULT_DNS_DOMAIN` when none is running).

    Returns:
        The target-policy reason code
        (``scope_off`` / ``scope_no_rules`` / ``out_of_scope``) of the first
        refusal, or ``None`` when the request may proceed.
    """
    reason = scope.target_blocked_reason(url)
    if reason is not None:
        return reason
    if not host_header or not host_header.strip():
        return None
    host = host_part(host_header)
    if not host or host == _url_host(url):
        return None
    if _is_live_dns_canary(host, dns_domain):
        return None
    host_url = f"{urlsplit(url).scheme}://{host_header.strip()}{urlsplit(url).path}"
    return scope.target_blocked_reason(host_url)


__all__ = [
    "DEFAULT_DNS_DOMAIN",
    "host_part",
    "judge_host_header",
]
