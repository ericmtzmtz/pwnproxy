"""The origins the CORS scanner sends: canaries that belong to nobody.

Every probe replaces the captured ``Origin`` with one of the shapes built here:

* :data:`NULL_ORIGIN` - the literal ``null``, exploitable from a sandboxed iframe;
* :func:`canary_origin` - ``canario-<hex>.test``: a random origin on a TLD that does
  not exist, so no server legitimately allows it;
* :func:`canary_subdomain` - ``canario-<hex>.<host>``: a subdomain of the target that
  does not exist, for servers that compare by suffix;
* :func:`untrusted_prefix_origin` and :func:`untrusted_suffix_origins` - the attacker's
  own domain shaped like the target's: the host as a **prefix** (``<host>.canario-<hex>.test``,
  passes a ``startswith``) and the **registrable domain** as an **unanchored suffix**
  (``canario<hex><domain>``, no dot, passes a loose ``endswith``) - the two evasions,
  in that order. The suffix form is built only against the registrable domain, never
  against a subdomain of the target: a canary glued to a third label
  (``canario<hex>gateway.example.com``) still lives inside the target's own DNS zone,
  so a legitimate ``*.example.com`` wildcard reflects it and no attacker can ever
  register it - a false positive, not a hole.

Each call generates a **fresh** random hex, which is what the determinism repeat
needs (the accepted probe is repeated with a new canary). Hosts that are literal IP
addresses have no domain to shape, so the domain builders **refuse** them with
:class:`CorsOriginError`; the detector checks :func:`is_literal_ip` first and skips
those techniques without sending.

**Honest limit:** without a Public Suffix List (no new dependencies) compound TLDs
like ``co.uk`` are not treated, so a server comparing against ``example.co.uk`` may
not fire.
"""

from __future__ import annotations

import ipaddress
import secrets

#: The literal origin a sandboxed iframe sends.
NULL_ORIGIN = "null"

#: Scheme every canary origin uses: browsers send origins with their scheme.
_SCHEME = "https"

#: The random label every canary carries, plus the hex digits that make it unique.
_CANARY_LABEL = "canario"

#: A TLD that does not exist, so no server legitimately allows the canary origin.
_CANARY_TLD = "test"

#: Hex digits per canary (four bytes, the same width as the pollution markers).
_HEX_DIGITS = 8


class CorsOriginError(ValueError):
    """A canary origin cannot be built for the given host (a bug, never target data)."""


def canary_origin() -> str:
    """A fresh random origin on the canary TLD."""
    return f"{_SCHEME}://{_CANARY_LABEL}-{_hex()}.{_CANARY_TLD}"


def canary_subdomain(host: str) -> str:
    """A fresh random subdomain **of the target** that does not exist.

    Raises:
        CorsOriginError: the host is empty or a literal IP address.
    """
    hostname = _require_hostname(host)
    return f"{_SCHEME}://{_CANARY_LABEL}-{_hex()}.{hostname}"


def untrusted_prefix_origin(host: str) -> str:
    """The attacker's domain with the target's host as a **prefix** (form 1).

    Passes a server-side check that only asks ``startswith(<host>)``.

    Raises:
        CorsOriginError: the host is empty or a literal IP address.
    """
    hostname = _require_hostname(host)
    return f"{_SCHEME}://{hostname}.{_CANARY_LABEL}-{_hex()}.{_CANARY_TLD}"


def untrusted_suffix_origins(host: str) -> list[str]:
    """The attacker's domain shaped as an **unanchored suffix** of the target (form 2).

    One origin per domain candidate - the **registrable domain** only (the last two
    labels; the host itself when it has two or fewer) - each ``canario<hex><domain>``
    without the separating dot, which passes a server-side check that only asks
    ``endswith(<domain>)``. The canary is never glued to a subdomain of the target
    (``canario<hex>app.example.com``): that name still sits in the target's own DNS
    zone, a legitimate wildcard reflects it and no attacker can register it - a false
    positive this form must not repeat. No Public Suffix List: compound TLDs like
    ``co.uk`` are not treated (a declared limit).

    Raises:
        CorsOriginError: the host is empty or a literal IP address.
    """
    hostname = _require_hostname(host)
    return [f"{_SCHEME}://{_CANARY_LABEL}{_hex()}{domain}" for domain in _domain_candidates(hostname)]


def untrusted_domain_origins(host: str) -> list[str]:
    """All technique-D origins in probe order: the prefix form first, then the suffixes.

    The detector stops at the first accepted origin and repeats only that one; the
    order here is the design's order.
    """
    return [untrusted_prefix_origin(host), *untrusted_suffix_origins(host)]


def is_literal_ip(host: str) -> bool:
    """Whether ``host`` is an IP literal (with or without port, IPv4 or IPv6).

    A literal IP has no labels to prefix or suffix, so the domain techniques are
    skipped for it.
    """
    try:
        ipaddress.ip_address(_bare_host(host))
    except ValueError:
        return False
    return True


def _hex() -> str:
    """Fresh random hex digits for one canary (unique per call, the repeat needs it)."""
    return secrets.token_hex(_HEX_DIGITS // 2)


def _bare_host(host: str) -> str:
    """``host`` without its port and without IPv6 brackets (``[::1]:443`` -> ``::1``).

    A bracketed host is an IPv6 in URL form; an unbracketed host with more than one
    colon is a bare IPv6 literal (every colon belongs to the address); otherwise the
    single colon separates the port.
    """
    candidate = host.strip()
    if candidate.startswith("["):
        return candidate.split("]", 1)[0].lstrip("[")
    if candidate.count(":") > 1:
        return candidate
    return candidate.partition(":")[0]


def _require_hostname(host: str) -> str:
    """The port-less hostname a canary is built on, or a refusal.

    Raises:
        CorsOriginError: the host is empty or a literal IP address - there is no
            domain to shape, and the detector must skip the technique instead.
    """
    hostname = _bare_host(host)
    if not hostname:
        raise CorsOriginError("a canary origin needs a host; the flow has none")
    if is_literal_ip(hostname):
        raise CorsOriginError(f"'{hostname}' is a literal IP: it has no domain to shape")
    return hostname


def _domain_candidates(hostname: str) -> list[str]:
    """The domains the unanchored-suffix form tries: the registrable domain only.

    The last two labels - the host itself when it has two or fewer
    (``app.example.com`` tries ``example.com``, and **only** that). A candidate glued
    to a third label (``canario<hex>app.example.com``) would still end inside the
    target's own DNS zone: a legitimate ``*.example.com`` wildcard reflects it and an
    attacker can never register it, so it proves nothing and only fires false
    positives. The registrable-domain form is the one no DNS zone covers: only a
    server comparing by unanchored ``endswith`` reflects it. Without a Public Suffix
    List the split is by label count only.
    """
    labels = hostname.split(".")
    if len(labels) > 2:
        return [".".join(labels[-2:])]
    return [hostname]
