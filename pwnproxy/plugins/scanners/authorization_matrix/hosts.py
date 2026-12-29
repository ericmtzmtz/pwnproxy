"""Which host a request goes to, and whether a declared host allows it.

A cookie or a token is a secret of the audited client. Sending it to a host the
operator never declared is not a scanning decision, it is a data leak to a third
party: a request to a webmail, an analytics endpoint or a partner API would go out
carrying ana's session, and the flow would look harmless because it arrived as
anonymous traffic. So every authenticated identity **declares its hosts** and
nothing else ever carries its credentials.

The rules, deliberately narrow:

* an entry is ``host`` or ``host:port`` — no scheme, no path, no wildcard. A
  wildcard would silently re-open the hole this module closes;
* ports ``80`` and ``443`` are the same entry as no port at all: naming the site
  (``app.test``), a copy from the browser bar (``app.test:443``) and the host of a
  captured request are one key;
* any other port is part of the key: two ports of the same host are two different
  keys, which is what lets a second local server stand in for a third party in the
  tests;
* comparison is exact and case-insensitive. Nothing is guessed and nothing falls
  back to "the host of the flow": if no identity declares the host, the flow is not
  touched at all.

This module is pure: strings in, strings out. The identity-aware helpers live in
:mod:`pwnproxy.plugins.scanners.authorization_matrix.identities.scoping` so the model
can use the canonicaliser without a circular import.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.shared.scan import urls

#: Ports that are implied by naming the host alone.
DEFAULT_PORTS = frozenset({"80", "443"})

#: A single label or a dotted name; IP literals included. No wildcards by design.
_HOST_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$")

#: Bracketed IPv6 literal (``[::1]``, ``[2001:db8::1]``).
_IPV6 = re.compile(r"^\[[0-9a-f:.]+\]$")


def canonical(value: str) -> str:
    """Normalise one declared host (or a URL's netloc) into its comparison key.

    Args:
        value: ``host`` or ``host:port`` as the operator wrote it.

    Returns:
        ``host`` (lower-cased, default port dropped) or ``host:port``.

    Raises:
        IdentityConfigurationError: empty, a scheme, a path, a wildcard, a port out
            of range or a host with characters that cannot be one.
    """
    raw = str(value).strip().lower()
    if not raw or "://" in raw or "/" in raw or "@" in raw or " " in raw or "*" in raw:
        raise IdentityConfigurationError(messages_identity.identity_invalid_host(str(value)))
    host, port = _split_port(raw)
    if not (_HOST_NAME.match(host) or _IPV6.match(host)):
        raise IdentityConfigurationError(messages_identity.identity_invalid_host(str(value)))
    if port is None:
        return host
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise IdentityConfigurationError(messages_identity.identity_invalid_host(str(value)))
    return host if port in DEFAULT_PORTS else f"{host}:{int(port)}"


def hosts_for(values: Iterable[str] | None) -> tuple[str, ...]:
    """Canonicalise a declaration, keeping the operator's order and dropping repeats."""
    seen: list[str] = []
    for value in values or ():
        key = canonical(value)
        if key not in seen:
            seen.append(key)
    return tuple(seen)


def host_key(url: str) -> str:
    """Comparison key of the host a URL points at (``""`` when it cannot be parsed).

    Args:
        url: Absolute URL of a request (captured flow or refresh endpoint).

    Returns:
        ``host`` or ``host:port``, canonicalised like a declaration.
    """
    netloc = urls.netloc_of(url)
    if not netloc:
        return ""
    try:
        return canonical(netloc)
    except IdentityConfigurationError:  # pragma: no cover - netloc of a parsed URL is well formed
        return ""


def permits(hosts: Sequence[str], key: str) -> bool:
    """Whether ``hosts`` (already canonical) allows ``key``.

    An identity with no declared host allows nothing: a row that predates this rule
    must be completed before it can be used.
    """
    return bool(key) and key in tuple(hosts)


def describe(hosts: Sequence[str]) -> str:
    """Readable list for the messages (``none`` when empty)."""
    return ", ".join(hosts) if hosts else "none"


def _split_port(value: str) -> tuple[str, str | None]:
    """Split ``host[:port]`` without tripping over IPv6 literals."""
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return value, None
        host = value[: end + 1]
        rest = value[end + 1 :]
        if rest.startswith(":"):
            return host, rest[1:]
        return host, None
    if value.count(":") == 1:
        host, _, port = value.partition(":")
        return host, port
    return value, None
