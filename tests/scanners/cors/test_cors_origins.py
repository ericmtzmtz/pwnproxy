"""The canary origins: random, fresh on every call, and never on a literal IP.

The contract: the canary lives on a TLD that does not exist, the subdomain canary
belongs to the target, the two third-party-domain shapes are the host as a prefix and
the **registrable domain** as an unanchored suffix (the last two labels - never a
subdomain of the target, whose own DNS zone a wildcard would reflect: the gluing
false positive), and literal IP hosts are refused because they have no domain to shape.
"""

from __future__ import annotations

import re

import pytest

from pwnproxy.plugins.scanners.cors.origins import (
    NULL_ORIGIN,
    CorsOriginError,
    canary_origin,
    canary_subdomain,
    is_literal_ip,
    untrusted_domain_origins,
    untrusted_prefix_origin,
    untrusted_suffix_origins,
)

CANARY_HEX = r"canario-[0-9a-f]{8}"
SUFFIX_HEX = r"canario[0-9a-f]{8}"


def test_the_null_origin_is_the_literal_string():
    assert NULL_ORIGIN == "null"


def test_the_canary_origin_is_random_and_on_the_canary_tld():
    origin = canary_origin()
    assert re.fullmatch(rf"https://{CANARY_HEX}\.test", origin)


def test_every_canary_origin_call_uses_a_fresh_hex():
    # Repeating an accepted probe with a NEW canary is the determinism check; a cached
    # value would make the repeat prove nothing.
    assert canary_origin() != canary_origin()


def test_the_canary_subdomain_belongs_to_the_target():
    origin = canary_subdomain("app.example.com")
    assert re.fullmatch(rf"https://{CANARY_HEX}\.app\.example\.com", origin)
    assert canary_subdomain("app.example.com") != origin


def test_the_port_is_not_part_of_the_canary_hostname():
    origin = canary_subdomain("lab.test:8443")
    assert re.fullmatch(rf"https://{CANARY_HEX}\.lab\.test", origin)


def test_the_prefix_form_puts_the_target_host_first():
    # Form 1: passes a server-side check that only asks startswith(<host>).
    origin = untrusted_prefix_origin("app.example.com")
    assert re.fullmatch(rf"https://app\.example\.com\.{CANARY_HEX}\.test", origin)


def test_the_unanchored_suffix_form_is_built_against_the_registrable_domain_only():
    # Form 2: passes a server-side check that only asks endswith(<domain>).
    # The canary is glued to the registrable domain (the last two labels) and never
    # to a subdomain of the target: that name would still sit inside the target's own
    # DNS zone, where a legitimate wildcard reflects it and no attacker can register it.
    origins = untrusted_suffix_origins("app.example.com")
    assert len(origins) == 1
    assert re.fullmatch(rf"https://{SUFFIX_HEX}example\.com", origins[0])


def test_the_suffix_form_never_glues_the_canary_to_a_subdomain_of_the_target():
    # The regression at the builder level: gateway.example-saas.test must not yield
    # canario<hex>gateway.example-saas.test (the *.example-saas.test wildcard would
    # reflect it - a false cors-untrusted-domain); only the registrable domain
    # example-saas.test is a candidate.
    origins = untrusted_suffix_origins("gateway.example-saas.test")
    assert len(origins) == 1
    assert re.fullmatch(rf"https://{SUFFIX_HEX}example-saas\.test", origins[0])
    assert all("gateway" not in origin for origin in origins)


def test_a_two_label_host_tries_only_itself():
    origins = untrusted_suffix_origins("example.com")
    assert len(origins) == 1
    assert re.fullmatch(rf"https://{SUFFIX_HEX}example\.com", origins[0])


def test_a_single_label_host_tries_itself():
    origins = untrusted_suffix_origins("localhost")
    assert len(origins) == 1
    assert re.fullmatch(rf"https://{SUFFIX_HEX}localhost", origins[0])


def test_the_domain_probe_order_is_prefix_first_then_the_registrable_suffix():
    # The two forms in this order; the detector stops at the first accepted one.
    origins = untrusted_domain_origins("app.example.com")
    assert len(origins) == 2
    assert re.fullmatch(rf"https://app\.example\.com\.{CANARY_HEX}\.test", origins[0])
    assert re.fullmatch(rf"https://{SUFFIX_HEX}example\.com", origins[1])


@pytest.mark.parametrize(
    "host",
    ["127.0.0.1", "192.168.1.10:8443", "[::1]", "[2001:db8::1]:443", "::1"],
)
def test_a_literal_ip_is_recognized(host):
    assert is_literal_ip(host)


@pytest.mark.parametrize("host", ["lab.test", "app.example.com", "localhost", ""])
def test_a_hostname_is_not_a_literal_ip(host):
    assert not is_literal_ip(host)


@pytest.mark.parametrize(
    "build",
    [
        lambda: canary_subdomain("192.168.1.10"),
        lambda: untrusted_prefix_origin("192.168.1.10"),
        lambda: untrusted_suffix_origins("192.168.1.10"),
        lambda: untrusted_domain_origins("[::1]:443"),
    ],
)
def test_the_domain_builders_refuse_a_literal_ip(build):
    # No subdomain or third-party-domain probe exists for an IP host, and the builders
    # must not invent one.
    with pytest.raises(CorsOriginError):
        build()


def test_an_empty_host_is_refused():
    with pytest.raises(CorsOriginError):
        canary_subdomain("")
