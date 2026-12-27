"""Pure classification of cartographer endpoints (view metadata only).

One exclusive category per endpoint, computed by a single pure function
``classify_endpoint`` over a per-run :class:`ClassificationContext`:

1. malformed host that is not dynamic -> ``noise``; a dynamic host (only
   defect: ``{param}`` tokens) passes ``static`` and code/regex/useless path
   (``noise``) and falls to ``unknown``, never to a scope category.
   ``is_targetable_host`` (published as ``can_target``) is a separate pure
   view flag: never an authorization, the scope gate still decides traffic
2. ``out_of_scope`` when the scope gate excludes the endpoint URL
   (``ScopeConfig.is_out_of_scope``; beats ``in_scope``/``related``)
3. ``static`` by path extension
4. route that is code/regex -> ``noise``
5. ``in_scope`` when the scope gate accepts the endpoint URL
   (``ScopeConfig.is_in_scope``)
6. ``related`` by generic brand/template rules (no domains hardcoded)
7. ``third_party`` (scope defined, valid host, nothing else applied)
8. ``unknown`` (e.g. empty host; always visible)

The ``in_scope``/``out_of_scope`` verdicts are exactly the ones of the scope
gate: the SAME ``ScopeConfig`` methods evaluated over
``https://{host}{path_template}`` (persisted host, with its non-default port).
No scope rule is reimplemented here; pattern trimming survives only to derive
the ``related`` brands.

Without a defined scope (``scope.enabled`` with a non-empty ``in_scope``) no
endpoint is ever ``third_party``, ``related`` or ``out_of_scope``. The
category is view metadata: it never widens the scope, never enables active
traffic and never deletes history.

The vocabulary itself lives in :mod:`.schemas`; this module only consumes it.
Hosts are normalised with :func:`normalize_host` (lowercase, no credentials,
no scheme/path, only the default port dropped); categories and templates
compare by hostname (port stripped).
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from pwnproxy.services.cartographer.schemas import STATIC_EXTENSIONS, EndpointCategory
from pwnproxy.services.cartographer.traffic_diff import normalize_path_template

#: Shared-hosting platforms where the first label is the tenant, not an
#: organisation label. For hosts under these there is no domain-level verdict.
MULTI_TENANT_PLATFORMS: tuple[str, ...] = (
    "github.io",
    "herokuapp.com",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "vercel.app",
    "netlify.app",
    "web.app",
    "firebaseapp.com",
    "appspot.com",
    "workers.dev",
    "pages.dev",
    "windows.net",
)

#: Short list of two-label public suffixes recognised when deriving the
#: registrable domain (``acme.co.uk`` -> registrable domain ``acme.co.uk``).
TWO_LABEL_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "me.uk",
        "com.au",
        "net.au",
        "org.au",
        "gov.au",
        "com.br",
        "gov.br",
        "com.mx",
        "org.mx",
        "com.ar",
        "com.co",
        "co.jp",
        "ne.jp",
        "or.jp",
        "co.kr",
        "co.nz",
        "co.in",
        "co.za",
        "co.il",
        "com.sg",
        "com.hk",
        "com.tw",
        "com.cn",
        "com.tr",
        "com.my",
        "com.ph",
        "com.vn",
    }
)

#: ``{param}`` whole label, valid only left of the registrable domain.
_DYNAMIC_HOST_LABEL_RE = re.compile(r"^\{[A-Za-z0-9_-]+\}$")
#: Allowed host characters with at most ONE ``{param}`` token (whole label or
#: embedded, e.g. ``api{param}``). Two tokens (``{param}{param}``) never match.
_DYNAMIC_HOST_TOKEN_LABEL_RE = re.compile(r"^[a-z0-9_-]*\{[a-z0-9_-]+\}[a-z0-9_-]*$")
_ALLOWED_HOST_LABEL_RE = re.compile(r"^[a-z0-9_-]+$")
_IPV4_LOOPBACK_RE = re.compile(r"^127(?:\.\d{1,3}){3}$")
_LOOPBACK_HOSTS = frozenset({"localhost", "0.0.0.0", "::1"})

#: Default ports dropped by :func:`normalize_host` (only with a known web scheme).
_DEFAULT_PORTS: dict[str, str] = {"https": "443", "wss": "443", "http": "80", "ws": "80"}

#: Standard protocol routes that never count towards the ``related`` template
#: threshold (they are shared by every OAuth/OIDC server on the internet).
_PROTOCOL_ROUTE_RES = (
    re.compile(r"^/\.well-known/", re.IGNORECASE),
    re.compile(
        r"^/oauth[^/]*/(?:authorize|token|userinfo|revoke|introspect)(?:/.*)?$",
        re.IGNORECASE,
    ),
)

_NOISE_CHARS = frozenset("\"';,\\^|<>")
_CLOSED_TEMPLATE_RE = re.compile(r"\$\{[^}]*\}")


@dataclass(frozen=True)
class ClassificationContext:
    """Per-run inputs of the classification (built once per cartographer run).

    ``scope`` is the ``ScopeConfig`` whose own ``is_in_scope(url)`` and
    ``is_out_of_scope(url)`` give the ``in_scope``/``out_of_scope`` verdicts
    (same rule as the gate, never reimplemented here). ``in_scope_patterns``
    keeps the normalised include patterns only to derive ``brands``.
    ``host_templates`` maps a hostname to its normalised path templates
    (2+ literal segments, protocol routes excluded) gathered from the traffic
    catalog and the endpoints. ``in_scope_templates`` is the union of those
    templates whose URL the scope gate accepts.
    """

    scope_enabled: bool = False
    scope_defined: bool = False
    scope: Any = None
    in_scope_patterns: tuple[str, ...] = ()
    brands: frozenset[str] = frozenset()
    in_scope_templates: frozenset[str] = frozenset()
    host_templates: Mapping[str, frozenset[str]] = field(default_factory=dict)
    #: ``registrable_domain -> templates`` derived once from ``host_templates``
    #: so the ``related`` domain verdict is an O(1) lookup instead of walking
    #: every host for each classification.
    domain_templates: Mapping[str, frozenset[str]] = field(default_factory=dict)
    #: Per-context memo of ``(host, path_template) -> category`` (never part of
    #: equality/hash/repr): the same endpoint key repeats across runs and rows.
    _memo: dict[tuple[str, str], EndpointCategory] = field(
        default_factory=dict, compare=False, repr=False, hash=False
    )


# ── Host normalisation and validation ────────────────────────────────────────


def _split_host_port(value: str) -> tuple[str, str]:
    """Split ``host[:port]`` without choking on IPv6-like strings."""
    if value.startswith("["):
        close = value.find("]")
        if close == -1:
            return value, ""
        host = value[1:close]
        rest = value[close + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            return host, rest[1:]
        return host, ""
    colons = value.count(":")
    if colons == 0:
        return value, ""
    if colons == 1:
        host, port = value.split(":", 1)
        if port.isdigit():
            return host, port
        return value, ""
    # Multiple colons without brackets: leave the whole string as the hostname
    # so the character check can reject it.
    return value, ""


@lru_cache(maxsize=16384)
def normalize_host(raw: str) -> str:
    """Return the persisted form of a host: lowercase ``host[:port]``.

    Removes credentials (``user[:pass]@``), scheme, path/query/fragment and
    ONLY the default port of the scheme (``:443`` https/wss, ``:80`` http/ws);
    any other ``:port`` is preserved because active probes build the URL from
    this host. An empty or blank input yields ``""``.
    """
    if not raw:
        return ""
    text = raw.strip()
    if not text:
        return ""
    scheme = ""
    if "://" in text:
        scheme_part, _, remainder = text.partition("://")
        scheme = scheme_part.lower().strip()
        text = remainder
    if text.startswith("//"):
        text = text[2:]
    for separator in ("/", "?", "#"):
        index = text.find(separator)
        if index != -1:
            text = text[:index]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    text = text.lower()
    host, port = _split_host_port(text)
    if port and _DEFAULT_PORTS.get(scheme) == port:
        port = ""
    return f"{host}:{port}" if port else host


@lru_cache(maxsize=8192)
def _hostname(host: str) -> str:
    """Hostname (port stripped) of a raw or normalised host."""
    name, _port = _split_host_port(normalize_host(host))
    return name


@lru_cache(maxsize=8192)
def _registrable_domain(hostname: str) -> str:
    labels = [label for label in hostname.lower().split(".") if label]
    if len(labels) < 2:
        return hostname.lower()
    last_two = ".".join(labels[-2:])
    if len(labels) >= 3 and last_two in TWO_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return last_two


@lru_cache(maxsize=8192)
def _platform_for_host(hostname: str) -> str | None:
    for platform in MULTI_TENANT_PLATFORMS:
        if hostname == platform or hostname.endswith("." + platform):
            return platform
    return None


@lru_cache(maxsize=16384)
def is_malformed_host(host: str) -> bool:
    """True when ``host`` is not a plausible DNS host to publish.

    ``""`` is never malformed. Rejects loopback, a single label, empty labels
    (``a..b``, ``foo.``), ``*``/``<``/``>`` and any character outside letters,
    digits, ``-``, ``_``, ``.``, a whole ``{param}`` label left of the
    registrable domain, and ``:port``. ``{param}`` inside the registrable
    domain (e.g. ``www.{param}`` or ``api{param}.acme.example``) is malformed.
    """
    if not host:
        return False
    normalized = normalize_host(host)
    if not normalized:
        return False
    hostname, _port = _split_host_port(normalized)
    if not hostname:
        return True
    hostname = hostname.lower()
    if hostname in _LOOPBACK_HOSTS or ":" in hostname or hostname.startswith("["):
        return True
    if _IPV4_LOOPBACK_RE.match(hostname):
        return True
    labels = hostname.split(".")
    if len(labels) < 2 or any(label == "" for label in labels):
        return True
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LABEL_SUFFIXES:
        registrable_start = len(labels) - 3
    else:
        registrable_start = len(labels) - 2
    for index, label in enumerate(labels):
        if _DYNAMIC_HOST_LABEL_RE.match(label):
            if index >= registrable_start:
                return True
            continue
        if not _ALLOWED_HOST_LABEL_RE.match(label):
            return True
    return False


@lru_cache(maxsize=16384)
def is_dynamic_host(host: str) -> bool:
    """True when the ONLY defect of ``host`` is ``{param}`` token(s) (D5).

    A dynamic host is malformed, but every label is either a plain DNS label
    (``[a-z0-9_-]+``) or carries exactly one ``{param}`` token (whole label
    ``{param}`` or embedded, e.g. ``api{param}.acme.example``), and at least
    one token is a malformation: inside the registrable domain (whole label at
    or right of the registrable start) or embedded in any label. Loopback,
    IPv4 loopback, brackets/colons, empty labels and any other invalid
    character disqualify the host. ``{param}.app.acme.example`` (whole token
    left of the registrable domain) is a valid host, not dynamic.
    """
    if not host:
        return False
    normalized = normalize_host(host)
    if not normalized:
        return False
    hostname, _port = _split_host_port(normalized)
    if not hostname:
        return False
    hostname = hostname.lower()
    if hostname in _LOOPBACK_HOSTS or ":" in hostname or hostname.startswith("["):
        return False
    if _IPV4_LOOPBACK_RE.match(hostname):
        return False
    labels = hostname.split(".")
    if any(label == "" for label in labels):
        return False
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LABEL_SUFFIXES:
        registrable_start = len(labels) - 3
    else:
        registrable_start = len(labels) - 2
    has_defect_token = False
    for index, label in enumerate(labels):
        if _ALLOWED_HOST_LABEL_RE.match(label):
            continue
        if not _DYNAMIC_HOST_TOKEN_LABEL_RE.match(label):
            return False
        embedded = not _DYNAMIC_HOST_LABEL_RE.match(label)
        if embedded or index >= registrable_start:
            has_defect_token = True
    return has_defect_token


@lru_cache(maxsize=16384)
def is_targetable_host(host: str) -> bool:
    """True when ``host`` is a concrete destination a client may build a URL from.

    Only a non-empty, well-formed host without any ``{param}`` token qualifies
    in any position: ``www.{param}``, ``api{param}.acme.example`` and the valid
    placeholder host ``{param}.acme.example`` (which keeps its category) are
    never targets. Pure view metadata, NOT an authorization: the scope gate
    (``ScopeConfig.target_gate_code()``) still decides whether a request goes
    out.
    """
    normalized = normalize_host(host or "")
    if not normalized:
        return False
    if is_malformed_host(normalized):
        return False
    return "{" not in normalized and "}" not in normalized


# ── Path helpers ─────────────────────────────────────────────────────────────


def _strip_query(path: str) -> str:
    for separator in ("?", "#"):
        index = path.find(separator)
        if index != -1:
            path = path[:index]
    return path


def _endpoint_url(host: str, path_template: str) -> str:
    """URL handed to the scope gate: ``https://{host}{path_template}``.

    ``host`` is the persisted form (normalised, non-default port kept). A
    path_template without a leading slash gets one so the host candidate stays
    intact for the gate's pattern matching.
    """
    path = path_template or ""
    if path and not path.startswith("/"):
        path = "/" + path
    return f"https://{host}{path}"


def _is_static_path(path_template: str) -> bool:
    path = _strip_query(path_template or "")
    if not path:
        return False
    last_segment = path.rsplit("/", 1)[-1]
    if "." not in last_segment:
        return False
    extension = last_segment.rsplit(".", 1)[-1].lower()
    return extension in STATIC_EXTENSIONS


def is_route_noise(path_template: str) -> bool:
    """True when the path template is clearly a code/regex fragment.

    Root ``/`` and framework route patterns (``[x]``, ``[[...x]]``, ``:x``,
    ``:x+``, ``:x*``, final ``/*``, ``$metadata``, ``$batch``) are NOT noise.
    """
    if not path_template or path_template == "/":
        return False
    path = _strip_query(path_template)
    if not path or path == "/":
        return False
    if any(ch.isspace() for ch in path):
        return True
    if any(ch in _NOISE_CHARS for ch in path):
        return True
    if path.count("(") != path.count(")"):
        return True
    if path.count("[") != path.count("]"):
        return True
    if "(?" in path or "[^" in path:
        return True
    return "${" in _CLOSED_TEMPLATE_RE.sub("", path)


def _is_dynamic_segment(segment: str) -> bool:
    if segment.startswith(":"):
        return True
    if segment.startswith("{") and segment.endswith("}"):
        return True
    return any(ch in segment for ch in "[]*")


def is_useless_path(path_template: str) -> bool:
    """True when the path carries no literal segment (D5).

    ``""``, ``/`` and paths whose every segment is dynamic (``/{param}``,
    ``/:id``, ``/*``, ``/{param}/{id}``) carry no routing information.
    """
    path = _strip_query(path_template or "")
    if not path or path == "/":
        return True
    segments = [segment for segment in path.split("/") if segment]
    if not segments:
        return True
    return all(_is_dynamic_segment(segment) for segment in segments)


def _is_protocol_route(template: str) -> bool:
    return any(pattern.match(template) for pattern in _PROTOCOL_ROUTE_RES)


@lru_cache(maxsize=16384)
def _canonical_template(path_template: str) -> str | None:
    """Normalise a path into a comparable template, or ``None`` when it does
    not qualify (fewer than 2 literal segments or a standard protocol route).
    """
    if not path_template:
        return None
    path = _strip_query(path_template)
    if not path or path == "/":
        return None
    normalized = normalize_path_template(path)
    segments = [segment for segment in normalized.split("/") if segment]
    if not segments:
        return None
    canonical: list[str] = []
    literal_count = 0
    for segment in segments:
        if _is_dynamic_segment(segment):
            canonical.append("{}")
        else:
            canonical.append(segment)
            literal_count += 1
    if literal_count < 2:
        return None
    template = "/" + "/".join(canonical)
    if _is_protocol_route(template):
        return None
    return template


# ── Scope patterns and brands ────────────────────────────────────────────────


def _normalize_scope_pattern(pattern: str) -> str:
    """Host part of a scope pattern, used ONLY to derive ``related`` brands."""
    text = (pattern or "").strip()
    if not text:
        return ""
    if "://" in text:
        _scheme, _, remainder = text.partition("://")
        text = remainder
    if text.startswith("//"):
        text = text[2:]
    for separator in ("/", "?", "#"):
        index = text.find(separator)
        if index != -1:
            text = text[:index]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    text = text.lower()
    host_part, port = _split_host_port(text)
    if port:
        text = host_part
    return text.strip()


def _derive_brands(in_scope_patterns: Sequence[str]) -> frozenset[str]:
    brands: set[str] = set()
    for pattern in in_scope_patterns:
        host = pattern[2:] if pattern.startswith("*.") else pattern
        host = host.strip()
        if not host:
            continue
        platform = _platform_for_host(host)
        if platform is not None:
            if host == platform:
                continue  # platform-only pattern contributes no brand
            label = host.split(".", 1)[0]
            if label and "*" not in label:
                brands.add(label)
            continue
        labels = [label for label in host.split(".") if label and "*" not in label]
        if len(labels) < 2:
            continue
        domain = _registrable_domain(".".join(labels))
        brand = domain.split(".", 1)[0]
        if brand:
            brands.add(brand)
    return frozenset(brands)


def _collect_host_templates(
    traffic_catalog: Any | None,
    endpoints: Sequence[Any] | None,
) -> dict[str, frozenset[str]]:
    collected: dict[str, set[str]] = {}
    flows = getattr(traffic_catalog, "flows", None) or ()
    for flow in flows:
        host = _hostname(getattr(flow, "host", "") or "")
        if not host or is_malformed_host(host):
            continue
        template = _canonical_template(getattr(flow, "path", "") or "")
        if template is None:
            continue
        collected.setdefault(host, set()).add(template)
    for endpoint in endpoints or ():
        host = _hostname(getattr(endpoint, "host", "") or "")
        if not host or is_malformed_host(host):
            continue
        template = _canonical_template(getattr(endpoint, "path_template", "") or "")
        if template is None:
            continue
        collected.setdefault(host, set()).add(template)
    return {host: frozenset(templates) for host, templates in collected.items()}


def _collect_domain_templates(
    host_templates: Mapping[str, frozenset[str]],
) -> dict[str, frozenset[str]]:
    """Group the host templates by registrable domain (for ``related``)."""
    by_domain: dict[str, set[str]] = {}
    for host, templates in host_templates.items():
        by_domain.setdefault(_registrable_domain(host), set()).update(templates)
    return {domain: frozenset(templates) for domain, templates in by_domain.items()}


def _collect_in_scope_templates(
    scope: Any | None,
    host_templates: Mapping[str, frozenset[str]],
) -> frozenset[str]:
    if scope is None:
        return frozenset()
    templates: set[str] = set()
    for host, host_set in host_templates.items():
        for template in host_set:
            if scope.is_in_scope(_endpoint_url(host, template)):
                templates.add(template)
    return frozenset(templates)


def build_classification_context(
    scope_config: Any | None,
    traffic_catalog: Any | None,
    endpoints: Sequence[Any] | None,
) -> ClassificationContext:
    """Build the per-run classification context once (scope + templates)."""
    enabled = bool(getattr(scope_config, "enabled", False))
    raw_in = [str(pattern) for pattern in (getattr(scope_config, "in_scope", None) or [])]
    in_scope_patterns = tuple(p for p in (_normalize_scope_pattern(p) for p in raw_in) if p)
    defined = bool(scope_config is not None and enabled and raw_in)

    host_templates = _collect_host_templates(traffic_catalog, endpoints)
    brands = _derive_brands(in_scope_patterns) if defined else frozenset()
    in_scope_templates = (
        _collect_in_scope_templates(scope_config, host_templates) if defined else frozenset()
    )
    return ClassificationContext(
        scope_enabled=enabled,
        scope_defined=defined,
        scope=scope_config,
        in_scope_patterns=in_scope_patterns,
        brands=brands,
        in_scope_templates=in_scope_templates,
        host_templates=host_templates,
        domain_templates=_collect_domain_templates(host_templates),
    )


# ── Classification ───────────────────────────────────────────────────────────


def _is_related(hostname: str, context: ClassificationContext) -> bool:
    if not context.brands:
        return False
    labels = hostname.split(".")
    host_tokens: set[str] = set()
    for label in labels[:-1]:  # any label except the TLD
        host_tokens.add(label)
        host_tokens.update(part for part in re.split(r"[-_]", label) if part)
    if not context.brands.isdisjoint(host_tokens):
        return True
    if _platform_for_host(hostname) is not None:
        # Under a multi-tenant platform only the brand-token rule applies.
        return False
    domain = _registrable_domain(hostname)
    registrable_label = domain.split(".", 1)[0]
    if any(brand in registrable_label for brand in context.brands):
        return True
    domain_templates = context.domain_templates
    if not domain_templates and context.host_templates:
        # Manually constructed context (no builder): derive the domain map.
        domain_templates = _collect_domain_templates(context.host_templates)
    shared = domain_templates.get(domain)
    if not shared:
        return False
    return len(shared & context.in_scope_templates) >= 3


def classify_endpoint(
    host: str,
    path_template: str,
    operation_key: str,
    context: ClassificationContext,
) -> EndpointCategory:
    """Return the exclusive view category of one endpoint (D1 order)."""
    del operation_key  # classification is host/path driven; kept for signature stability
    memo_key = (host or "", path_template or "")
    cached = context._memo.get(memo_key)
    if cached is not None:
        return cached
    category: EndpointCategory
    if is_malformed_host(host):
        if not is_dynamic_host(host):
            category = "noise"
        elif _is_static_path(path_template):
            category = "static"
        elif is_route_noise(path_template) or is_useless_path(path_template):
            category = "noise"
        else:
            category = "unknown"
    else:
        normalized = normalize_host(host)
        hostname, _port = _split_host_port(normalized)
        defined = context.scope_defined
        scope = context.scope
        url = _endpoint_url(normalized, path_template) if defined and hostname else ""
        if url and scope is not None and scope.is_out_of_scope(url):
            category = "out_of_scope"
        elif _is_static_path(path_template):
            category = "static"
        elif is_route_noise(path_template):
            category = "noise"
        elif url and scope is not None and scope.is_in_scope(url):
            category = "in_scope"
        elif defined and hostname and _is_related(hostname, context):
            category = "related"
        elif defined and hostname:
            category = "third_party"
        else:
            category = "unknown"
    context._memo[memo_key] = category
    return category


__all__ = [
    "MULTI_TENANT_PLATFORMS",
    "ClassificationContext",
    "build_classification_context",
    "classify_endpoint",
    "is_dynamic_host",
    "is_malformed_host",
    "is_route_noise",
    "is_targetable_host",
    "is_useless_path",
    "normalize_host",
]
