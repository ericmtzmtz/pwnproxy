"""Structural slice extraction from minified JavaScript bundles (pure Python).

Consumes the single-pass lexer of :mod:`pwnproxy.services.cartographer.js_lexer`
and turns a bundle into compact, deduplicated, score-ranked windows plus the
structured facts they carry:

- ``EndpointEntry`` candidates (``kind="shadow"``, ``evidence="none"``,
  ``in_js=False`` — the run's route rows decide the real kind): literal and template-literal routes normalized to
  ``{param}`` placeholders, nearby HTTP method, resolved host (URL literal,
  config map or ``default_host``) with its cache-safe ``host_source``
  (``literal``/``config``/``""``), the anchor's ``bundle_offset``,
  GraphQL/RPC ``operation_key``, body/query key names, required gates and
  deterministic sink tags.
- ``WebSocketRouteEntry``: ``ws://``/``wss://`` routes with their in-band JSON
  action names and auth mode.
- ``SliceRecord``: whitespace-canonical SHA-1 deduplicated windows ready to
  feed the semantic pass.

Noise is filtered deterministically: SVG path data, CSS-in-JS objects, i18n
prose, MIME/date false positives, telemetry strings and ``MessageChannel``
polyfills never produce slices. Only static, publicly served JavaScript is
read; request/response payload values are never touched.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from pwnproxy.services.cartographer.classification import normalize_host
from pwnproxy.services.cartographer.js_call_context import CallFacts, RouteContext
from pwnproxy.services.cartographer.js_lexer import (
    BundleBindingIndex,
    balanced_window,
    index_bundle,
)
from pwnproxy.services.cartographer.schemas import (
    NON_RPC_SUFFIXES,
    EndpointEntry,
    WebSocketRouteEntry,
)

# ── Window geometry ──────────────────────────────────────────────────────────

WINDOW_PRE_CHARS = 220
WINDOW_MAX_CHARS = 750

DEFAULT_MAX_SLICES = 160
DEFAULT_MERGE_GAP = 80

#: Hard cap on the span (chars) one merged group may grow to. Without it a
#: bundle with thousands of densely packed routes (gaps < ``merge_gap``)
#: collapses into a single giant group and every per-anchor extraction ends
#: up scanning the whole bundle once per anchor — a quadratic CPU blow-up.
#: Merging stops as soon as the merged span would exceed this cap, so each
#: group window stays small and bounded.
MAX_GROUP_SPAN = 1800

# ── Anchor scores (int, summed per merged group) ─────────────────────────────

SCORE_ROUTE = 3
SCORE_GRAPHQL = 3
SCORE_WS = 3
SCORE_FETCH = 2
SCORE_VERB = 1
SCORE_GUARD = 1

# ── Pattern vocabulary ───────────────────────────────────────────────────────

#: Quoted strings whose content starts with ``/`` (route literals).
_QUOTED_PATH_RE = re.compile(r"""(["'])/([^"'\n]{1,180})\1""")
#: Quoted absolute URLs (``https://host/path``) — also route literals.
_QUOTED_URL_RE = re.compile(r"""(["'])(https?://[^"'\n]{1,200})\1""")
#: Backtick strings (template literals); filtered afterwards by shape.
_TEMPLATE_RE = re.compile(r"`([^`\n]{1,220})`")
#: ``${...}`` interpolation anywhere inside a candidate.
_INTERPOLATION_RE = re.compile(r"\$\{[^{}]*\}")
#: Segment forms that denote a dynamic value.
_PARAM_SEGMENT_RE = re.compile(r"(?::[A-Za-z_][\w]*|\[[^\]]+\]|\d{2,})")

_MIME_PREFIX_RE = re.compile(r"^/(?:application|text|image|font|audio|video|multipart|model)/")

#: ``IDENT[:=] "https://host..."`` — host/environment config map entries.
_HOST_ASSIGN_RE = re.compile(
    r"""\b([A-Za-z_$][\w$]*)\s*[:=]\s*["'](https?)://([^/"'\s]+)["']"""
)

_VERB_CALL_RE = re.compile(
    r"""\.(get|post|put|patch|delete)\s*\(\s*(?:["'`/]|[A-Za-z_$][\w$]*\s*\+)"""
)

#: In GraphQL the operation name is followed ONLY by ``(``, ``{`` or a
#: directive ``@`` (optional whitespace in between); a bare space is prose
#: (``query string has ...``), never an operation name.
_GRAPHQL_OP_RE = re.compile(r"\b(?:query|mutation|subscription)\s+([A-Za-z_][\w]{0,120})\s*[({@]")

_RPC_SEGMENT_RE = re.compile(r"[A-Za-z_$][\w$]*\.[A-Za-z_$][\w$]*")

_SCOPE_RE = re.compile(r"""["'`]([a-z][\w-]*:[a-z][\w-]*:[a-z][\w-]*)["'`]""")
_FEATURE_FLAG_RE = re.compile(r"""featureFlag\s*\(\s*["']([\w.\-]{1,64})["']""")
_GATE_IDENTS = ("isAdmin", "hasPermission")
#: Single-pass form of the per-identifier gate scans (identical anchors).
_GATE_IDENT_RE = re.compile(r"\b(?:" + "|".join(_GATE_IDENTS) + r")\b")

_SSRF_URL_KEYS = ("baseUrl", "webhookUrl", "callbackUrl")
_SSRF_EXTRA_RE = re.compile(r"\b(?:headers|url)\b")
_TOKEN_MINT_RE = re.compile(
    r"\b(?:createClient|createCredential|generateToken|apiTokens|rotate)\b"
)

_NEW_WEBSOCKET_RE = re.compile(r"new\s+WebSocket\s*\(")
_WS_LITERAL_RE = re.compile(r"""["'`](wss?://[^"'\`\s\\]{4,300})["'`]""")
_WS_URL_IN_ARGS_RE = re.compile(r"""["'`](wss?://[^"'\`\s\\]{4,300})["'`]""")
_SEND_CALL_RE = re.compile(r"\.send\s*\(")
_IN_BAND_KEY_RE = re.compile(
    r"""\b(action|type|op|event)\s*[:=]\s*["'`]([\w.\-:/]{1,80})["'`]"""
)
_SWITCH_ACTION_RE = re.compile(r"switch\s*\(\s*[\w$.]*\baction\b[\w$.]*\s*\)")
_CASE_VALUE_RE = re.compile(r"""case\s+["'`]([\w.\-:/]{1,80})["'`]""")

# Noise patterns (window-level).
_SVG_RE = re.compile(r"[MLCZQTHA]\s*-?\d[\d.,\s]*|[mlczqthav]\s*-?\d[\d.,\s]{2,}")
_CSS_RE = re.compile(
    r"(?:color|background|margin|padding|border|display|position|font|flex|"
    r"grid|opacity|transform|transition)\s*:"
)
_TELEMETRY_RE = re.compile(
    r"telemetry|analytics|sentry|beacon|trackEvent|logEvent|gtag|dataLayer|logv2|femetrics",
    re.IGNORECASE,
)
_PROSE_CHARS_RE = re.compile(r"[A-Za-z ,.;:'\-\u2019]")
#: Three consecutive space-separated words: natural language, not code tokens.
_WORD_RUN_RE = re.compile(r"[A-Za-z]{2,}\s+[A-Za-z]{2,}\s+[A-Za-z]{2,}")
_MESSAGE_CHANNEL_RE = re.compile(r"MessageChannel")
_PORT_REF_RE = re.compile(r"\bport[12]\b")

#: PII-safe key filter (same rules the traffic_diff sanitizer applies before
#: persisting). Duplicated here on purpose: this module must stay independent.
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_HEXKEY_RE = re.compile(r"[0-9a-fA-F]{16,}")

# ── Extraction rejections (only what is clearly not a route) ────────────────
#
# The extraction pass drops ONLY values that can never be an API route: XML
# namespace attribute values and ``//# sourceMappingURL=`` / ``//# sourceURL=``
# comment fragments. Everything doubtful (escapes, regex/code fragments,
# unbalanced brackets, spaces, an unclosed ``${``) stays here and is classified
# as ``noise`` on read (reversible, still counted).

#: ``xmlns="..."`` / ``xmlns:prefix="..."`` attribute just before a quoted value.
_XMLNS_ATTR_RE = re.compile(r"""xmlns(?::[A-Za-z_][\w.\-]*)?\s*=\s*$""")
#: XML schema/namespace URI host (``schemas.*``) inside markup.
_SCHEMA_URI_HOST_RE = re.compile(r"^schemas(?:\.|$)", re.IGNORECASE)
#: Bundler source-map comments: ``//# sourceMappingURL=`` / ``/*# sourceURL=``.
_SOURCE_COMMENT_RE = re.compile(r"(?://|/\*)\s*[#@]\s*source(?:Mapping)?URL\s*=")
#: Start of a markup element right after the opening ``<``.
_MARKUP_START_RE = re.compile(r"</?[A-Za-z]")


# ── Public result contracts ──────────────────────────────────────────────────


@dataclass
class SliceRecord:
    """One deduplicated, score-ranked window of a bundle."""

    slice_sha1: str
    score: int
    text: str
    source_asset: str
    start_offset: int = 0
    end_offset: int = 0


@dataclass
class BundleSliceResult:
    """Everything one bundle yields: slices plus structured extractions."""

    endpoints: list[EndpointEntry]
    websockets: list[WebSocketRouteEntry]
    slices: list[SliceRecord]
    bundle_index: BundleBindingIndex


# ── Internal anchor model ────────────────────────────────────────────────────


@dataclass
class _Anchor:
    start: int
    end: int
    score: int
    kind: str  # "route" | "graphql" | "ws" | "fetch" | "verb" | "guard"
    raw: str = ""
    is_template: bool = False
    url: str = ""


@dataclass
class _Group:
    start: int
    end: int
    score: int
    anchors: list[_Anchor] = field(default_factory=list)


# ── Path normalization ───────────────────────────────────────────────────────


def _field_key_ok(key: str) -> bool:
    """PII-safe key filter: drops empty/long/``@``/whitespace/control/UUID/hex/digit keys."""
    if not key or len(key) > 64:
        return False
    if "@" in key or re.search(r"\s", key):
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in key):
        return False
    if _UUID_RE.fullmatch(key) or _HEXKEY_RE.fullmatch(key):
        return False
    return not key.isdigit()


def _normalize_path(raw: str, is_template: bool) -> str:
    """Normalize a route literal/template to its ``{param}`` shape.

    ``${base}/org/${orgId}/members`` -> ``/org/{param}/members``: the leading
    base interpolation (host/origin construction) is dropped, remaining
    interpolations, ``:id``/``[id]`` segments and bare numeric segments become
    ``{param}``. Returns ``""`` when the shape is not a path.
    """
    text = raw
    if is_template and text.startswith("${"):
        # Drop the leading base interpolation only when a "/" follows it.
        depth = 0
        i = 1
        closed = -1
        while i < len(text):
            ch = text[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    closed = i
                    break
            i += 1
        if closed < 0 or text[closed + 1 : closed + 2] != "/":
            return ""  # pure variable, not a path shape
        text = text[closed + 1 :]
    text = _INTERPOLATION_RE.sub("{param}", text)
    segments = text.split("/")
    out: list[str] = []
    for seg in segments:
        if seg and _PARAM_SEGMENT_RE.fullmatch(seg):
            out.append("{param}")
        else:
            out.append(seg)
    return "/".join(out)


def _looks_like_route(norm: str) -> bool:
    """True when the normalized shape is a plausible API route (not noise)."""
    if len(norm) < 5:
        return False
    if _MIME_PREFIX_RE.match(norm):
        return False
    segments = [s for s in norm.split("/") if s]
    if not segments:
        return False
    return any(re.search(r"[A-Za-z]{2,}", s) for s in segments if s != "{param}")


def _split_query(path: str) -> tuple[str, str]:
    idx = path.find("?")
    if idx < 0:
        return path, ""
    return path[:idx], path[idx + 1 :]


def _query_keys(query: str) -> list[str]:
    keys: list[str] = []
    for pair in query.split("&"):
        if not pair:
            continue
        key_text = pair.split("=", 1)[0]
        if "${" in key_text:
            names = re.findall(r"[A-Za-z_$][\w$]*", key_text)
            key_text = names[0] if names else ""
        if key_text and _field_key_ok(key_text):
            keys.append(key_text)
    return keys


# ── Host / operation / method resolution ─────────────────────────────────────


def _build_host_map(source: str) -> dict[str, str]:
    """Variable/config-key -> normalized host from ``IDENT[:=] "https://host..."``.

    The scheme is kept while normalizing so only the default port of that
    scheme is dropped (``https://host:443`` -> ``host``, ``:8443`` stays).
    """
    hosts: dict[str, str] = {}
    for match in _HOST_ASSIGN_RE.finditer(source):
        hosts.setdefault(
            match.group(1), normalize_host(f"{match.group(2)}://{match.group(3)}")
        )
    return hosts


def _template_host_var(raw: str) -> str:
    """First identifier of a leading ``${var}`` interpolation, else ``""``."""
    if not raw.startswith("${"):
        return ""
    end = raw.find("}")
    body = raw[2 : end if end >= 0 else 40]
    names = re.findall(r"[A-Za-z_$][\w$]*", body)
    return names[0] if names else ""


def _resolve_host(
    raw: str, is_template: bool, host_map: dict[str, str], default_host: str
) -> tuple[str, str]:
    """Resolve host + ``host_source``: URL literal, config map, then default.

    ``host_source`` is ``"literal"`` for an absolute URL in the JS, ``"config"``
    when the host came from the bundle config map and ``""`` otherwise (the
    ``default_host`` fallback is not a bundle fact and stays cache-neutral).
    """
    full = re.match(r"https?://([^/\s\"']+)", raw)
    if full:
        return normalize_host(raw), "literal"
    if is_template:
        var = _template_host_var(raw)
        if var:
            host = host_map.get(var)
            if host:
                return host, "config"
    return normalize_host(default_host), ""


def _rpc_operation_key(path_template: str) -> str:
    """RPC/tRPC suffix like ``/v3/sessions.signInWithAuthCode``.

    The last path segment qualifies only when it is a ``name.method`` pair and
    its suffix is not a file suffix (:data:`schemas.NON_RPC_SUFFIXES`, the
    same single definition the traffic extractor uses).
    """
    segments = [s for s in path_template.split("/") if s]
    if not segments:
        return ""
    last = segments[-1]
    if "." not in last or not _RPC_SEGMENT_RE.fullmatch(last):
        return ""
    _head, _dot, tail = last.rpartition(".")
    if tail.lower() in NON_RPC_SUFFIXES:
        return ""
    return last


def _operation_key(facts: CallFacts, path_template: str) -> str:
    """GraphQL ``operationName``/inline op of the call first, then the RPC suffix."""
    if facts.operation_key:
        return facts.operation_key
    return _rpc_operation_key(path_template)


# ── Window noise filter ──────────────────────────────────────────────────────


def _is_noise(text: str) -> bool:
    """True when the window is dominated by noise and carries no hard signal.

    Rules: ``MessageChannel`` polyfill (``port1``/``port2``), SVG path-data
    dominance, CSS-in-JS property floods, telemetry without URL characters and
    long i18n prose.
    """
    if _MESSAGE_CHANNEL_RE.search(text) and _PORT_REF_RE.search(text):
        return True
    svg_matches = _SVG_RE.findall(text)
    if len(svg_matches) >= 2:
        svg_len = sum(len(m) for m in svg_matches)
        if svg_len / max(len(text), 1) > 0.3:
            return True
    if len(_CSS_RE.findall(text)) >= 4:
        return True
    if _TELEMETRY_RE.search(text) and not re.search(r"[/{(]", text):
        return True
    if len(text) > 80:
        prose = len(_PROSE_CHARS_RE.findall(text)) / len(text)
        # Ratio alone is too weak on code-heavy windows (punctuation-light
        # minified lines score high); require natural-language word runs too.
        if prose > 0.82 and len(_WORD_RUN_RE.findall(text)) >= 3:
            return True
    return False


# ── Anchor collection ────────────────────────────────────────────────────────


def _in_markup_tag(source: str, pos: int) -> bool:
    """True when *pos* sits inside a ``<tag ...>`` (an attribute value).

    Heuristic on purpose: the text from the nearest ``<`` up to *pos* must
    start a tag name, hold no closing ``>`` and contain no JS punctuation
    (``(){};``) that would betray a comparison expression.
    """
    open_idx = source.rfind("<", max(0, pos - 1024), pos)
    if open_idx < 0:
        return False
    if source.rfind(">", open_idx, pos) != -1:
        return False
    segment = source[open_idx:pos]
    if len(segment) > 512:
        return False
    if any(ch in segment for ch in "(){};"):
        return False
    return _MARKUP_START_RE.match(segment) is not None


def _is_schema_uri(value: str) -> bool:
    """True when an absolute URI is an XML schema/namespace URI, not an API."""
    if "://" not in value:
        return False
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    if _SCHEMA_URI_HOST_RE.match(host):
        return True
    if "xmlschema" in value.lower():
        return True
    return any(
        segment.lower().startswith("schemas.")
        for segment in (parts.path or "").split("/")
        if segment
    )


def _is_rejected_route_literal(source: str, literal_start: int, literal: str, value: str) -> bool:
    """True when a quoted literal is clearly NOT a route (extraction guard).

    Rejects source-map/sourceURL comment fragments, control characters inside
    the value and XML namespace values (``xmlns``/``xmlns:*`` attributes and
    schema URIs in markup context). Anything doubtful stays: it is classified
    ``noise`` when reading.
    """
    if _SOURCE_COMMENT_RE.search(literal):
        return True
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return True
    prefix = source[max(0, literal_start - 64) : literal_start]
    if _XMLNS_ATTR_RE.search(prefix):
        return True
    return "://" in value and _in_markup_tag(source, literal_start) and _is_schema_uri(value)


def _collect_anchors(source: str, index: BundleBindingIndex) -> list[_Anchor]:
    """All lexical anchors: routes, GraphQL ops, fetch/verb calls, WebSockets, guards.

    A route literal is kept only when its own span is real code (a ``string``
    span for quoted values, a ``template`` span for backticks): a path written
    inside a comment or inside another literal is not a route the app calls.
    """
    anchors: list[_Anchor] = []

    for match in _QUOTED_PATH_RE.finditer(source):
        raw = "/" + match.group(2)
        if index.non_code_kind(match.start()) != "string":
            continue
        if _is_rejected_route_literal(source, match.start(), match.group(0), raw):
            continue
        anchors.append(
            _Anchor(start=match.start(), end=match.end(), score=SCORE_ROUTE, kind="route", raw=raw)
        )
    for match in _QUOTED_URL_RE.finditer(source):
        url = match.group(2)
        if index.non_code_kind(match.start()) != "string":
            continue
        if _is_rejected_route_literal(source, match.start(), match.group(0), url):
            continue
        anchors.append(
            _Anchor(start=match.start(), end=match.end(), score=SCORE_ROUTE, kind="route", raw=url)
        )
    for match in _TEMPLATE_RE.finditer(source):
        raw = match.group(1)
        if (
            raw.startswith("/")
            or raw.startswith("${")
            or raw.startswith("https://")
            or raw.startswith("http://")
        ):
            if index.non_code_kind(match.start()) != "template":
                continue
            if _is_rejected_route_literal(source, match.start(), match.group(0), raw):
                continue
            anchors.append(
                _Anchor(start=match.start(), end=match.end(), score=SCORE_ROUTE, kind="route",
                        raw=raw, is_template=True)
            )

    for match in _GRAPHQL_OP_RE.finditer(source):
        anchors.append(
            _Anchor(start=match.start(), end=match.end(), score=SCORE_GRAPHQL, kind="graphql")
        )

    for match in re.finditer(r"\bfetch\s*\(", source):
        anchors.append(
            _Anchor(start=match.start(), end=match.end(), score=SCORE_FETCH, kind="fetch")
        )
    for match in _VERB_CALL_RE.finditer(source):
        anchors.append(
            _Anchor(start=match.start(), end=match.end(), score=SCORE_VERB, kind="verb")
        )

    for match in _NEW_WEBSOCKET_RE.finditer(source):
        anchors.append(
            _Anchor(start=match.start(), end=match.end(), score=SCORE_WS, kind="ws")
        )
    for match in _WS_LITERAL_RE.finditer(source):
        anchors.append(
            _Anchor(start=match.start(), end=match.end(), score=SCORE_WS, kind="ws",
                    url=match.group(1))
        )

    # Both gate identifiers produce identical anchors (only the offsets are
    # read), so one alternation pass replaces one whole-source pass per ident.
    for match in _GATE_IDENT_RE.finditer(source):
        anchors.append(
            _Anchor(start=match.start(), end=match.end(), score=SCORE_GUARD, kind="guard")
        )
    for match in _SCOPE_RE.finditer(source):
        anchors.append(
            _Anchor(start=match.start(), end=match.end(), score=SCORE_GUARD, kind="guard")
        )

    anchors.sort(key=lambda a: a.start)
    return anchors


def _merge_groups(anchors: list[_Anchor], merge_gap: int) -> list[_Group]:
    """Merge anchors whose gap is <= ``merge_gap`` into single groups.

    A merge is refused when the merged span would grow past
    :data:`MAX_GROUP_SPAN`: dense bundles (thousands of routes packed close
    together) must not collapse into one giant group, or the per-anchor
    extraction would scan the whole bundle once per anchor.
    """
    groups: list[_Group] = []
    for anchor in anchors:
        if (
            groups
            and anchor.start <= groups[-1].end + merge_gap
            and max(groups[-1].end, anchor.end) - groups[-1].start <= MAX_GROUP_SPAN
        ):
            group = groups[-1]
            group.end = max(group.end, anchor.end)
            group.score += anchor.score
            group.anchors.append(anchor)
        else:
            groups.append(
                _Group(start=anchor.start, end=anchor.end, score=anchor.score, anchors=[anchor])
            )
    return groups


# ── Endpoint extraction ──────────────────────────────────────────────────────


#: Namespace prefixes of ``a:b:c`` tokens that are XML URNs, not scope gates.
_NAMESPACE_PREFIXES = ("urn:", "xmlns:", "xsi:", "xsd:")


def _scope_gate_ok(scope: str) -> bool:
    """True for a scope triple ``organization:audit:write``, not an XML URN."""
    if scope.startswith(_NAMESPACE_PREFIXES):
        return False
    return all(part for part in scope.split(":"))


def _required_gates(call_text: str) -> list[str]:
    gates: list[str] = []
    for scope in _SCOPE_RE.findall(call_text):
        if _scope_gate_ok(scope) and scope not in gates:
            gates.append(scope)
    for flag in _FEATURE_FLAG_RE.findall(call_text):
        if flag not in gates:
            gates.append(flag)
    present = set(_GATE_IDENT_RE.findall(call_text))
    for ident in _GATE_IDENTS:
        if ident in present and ident not in gates:
            gates.append(ident)
    return gates


def _sink_tags(call_text: str, path_template: str, gates: list[str]) -> list[str]:
    tags: list[str] = []
    if any(key in call_text for key in _SSRF_URL_KEYS) and _SSRF_EXTRA_RE.search(call_text):
        tags.append("ssrf_webhook_candidate")
    if _TOKEN_MINT_RE.search(call_text) or _TOKEN_MINT_RE.search(path_template):
        tags.append("token_mint")
    if "/admin/" in path_template or any(
        gate.endswith(":write") or gate.endswith(":revoke") for gate in gates
    ):
        tags.append("admin_mutation")
    if "/export" in path_template or re.search(r"ediscovery", call_text + path_template, re.IGNORECASE):
        tags.append("file_export")
    return tags


def _apply_prefix(path_template: str, prefix: str) -> str:
    """Prepend a literal call prefix (``prefix:"/api"``) to a relative path."""
    if not prefix or not path_template.startswith("/"):
        return path_template
    if path_template == prefix or path_template.startswith(prefix + "/"):
        return path_template
    return prefix + path_template


def _build_endpoint(
    anchor: _Anchor,
    window: str,
    host_map: dict[str, str],
    default_host: str,
    source_asset: str,
    source: str,
    context: RouteContext,
) -> EndpointEntry | None:
    path_norm = _normalize_path(anchor.raw, anchor.is_template)
    if not path_norm:
        return None
    path_template, query = _split_query(path_norm)
    if not _looks_like_route(path_template):
        return None
    facts = context.facts_for(anchor.start)
    is_absolute = re.match(r"https?://", path_template) is not None
    if is_absolute:
        scheme, _, rest = path_template.partition("://")
        host_literal, slash, path_rest = rest.partition("/")
        path_template = "/" + path_rest if slash else ""
        host = normalize_host(f"{scheme}://{host_literal}")
        host_source = "literal"
    else:
        if facts.prefix:
            path_template = _apply_prefix(path_template, _normalize_path(facts.prefix, False))
        host, host_source = _resolve_host(anchor.raw, anchor.is_template, host_map, default_host)
    call_span = context.call_span_for(anchor.start)
    call_text = source[call_span[0] : call_span[1]] if call_span is not None else ""
    gates = _required_gates(call_text)
    query_keys = _query_keys(query)
    for key in facts.query_keys:
        if key not in query_keys:
            query_keys.append(key)
    return EndpointEntry(
        kind="shadow",
        method=facts.method,
        host=host,
        path_template=path_template,
        operation_key=_operation_key(facts, path_template),
        source_asset=source_asset,
        risk="medium",
        body_keys=list(facts.body_keys),
        query_keys=query_keys,
        required_gates=gates,
        sink_tags=_sink_tags(call_text, path_template, gates),
        slice_snippet=window,
        host_source=host_source,
        bundle_offset=anchor.start,
    )


# ── WebSocket extraction ─────────────────────────────────────────────────────


def _scan_to_close(text: str, open_pos: int, max_chars: int = 900) -> int:
    """Index past the bracket opened at *open_pos* (string-aware, bounded)."""
    depth = 0
    quote = ""
    n = len(text)
    limit = min(n, open_pos + max_chars)
    i = open_pos
    while i < limit:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return limit


def _normalize_ws_url(url: str) -> str:
    text = _INTERPOLATION_RE.sub("{param}", url)
    head, sep, tail = text.partition("://")
    if not sep:
        return text
    host, slash, rest = tail.partition("/")
    segments = rest.split("/") if slash else []
    out_segments = [
        "{param}" if seg and _PARAM_SEGMENT_RE.fullmatch(seg) else seg for seg in segments
    ]
    return f"{head}://{host}/" + "/".join(out_segments) if slash else f"{head}://{host}"


def _inband_actions(neighborhood: str) -> list[str]:
    actions: list[str] = []
    for send in _SEND_CALL_RE.finditer(neighborhood):
        region_end = _scan_to_close(neighborhood, send.end() - 1, 800)
        for key_match in _IN_BAND_KEY_RE.finditer(neighborhood[send.start() : region_end]):
            value = key_match.group(2)
            if value not in actions:
                actions.append(value)
    for switch in _SWITCH_ACTION_RE.finditer(neighborhood):
        region = neighborhood[switch.end() : switch.end() + 800]
        for case_match in _CASE_VALUE_RE.finditer(region):
            value = case_match.group(1)
            if value not in actions:
                actions.append(value)
    return actions[:40]


def _auth_mode(url: str, neighborhood: str) -> str:
    if "token=" in url or re.search(r"access[_-]?token", neighborhood, re.IGNORECASE):
        return "token"
    if re.search(r"""["']token["']\s*[:=]""", neighborhood) or re.search(r"\bAuthorization\b", neighborhood):
        return "token"
    if re.search(r"""credentials\s*:\s*["']include""", neighborhood) or re.search(
        r"\bwithCredentials\b|\bcookie\b", neighborhood, re.IGNORECASE
    ):
        return "cookie"
    return ""


def _build_websocket(
    anchor: _Anchor,
    source: str,
    source_asset: str,
) -> WebSocketRouteEntry | None:
    url = anchor.url
    if not url:
        # ``new WebSocket(expr)``: look for a URL literal inside the arguments.
        args_end = _scan_to_close(source, anchor.end - 1, 400)
        match = _WS_URL_IN_ARGS_RE.search(source[anchor.end : args_end])
        if not match:
            return None
        url = match.group(1)
    scheme = "wss" if url.startswith("wss:") else "ws"
    neighborhood = source[max(0, anchor.start - 2000) : min(len(source), anchor.end + 4000)]
    return WebSocketRouteEntry(
        scheme=scheme,  # type: ignore[arg-type]
        url_template=_normalize_ws_url(url),
        source_asset=source_asset,
        inband_actions=_inband_actions(neighborhood),
        auth_mode=_auth_mode(url, neighborhood),
        slice_snippet=balanced_window(source, anchor.start, WINDOW_PRE_CHARS, WINDOW_MAX_CHARS)[2],
    )


# ── Public API ───────────────────────────────────────────────────────────────


def slice_js_bundle(
    source: str,
    source_asset: str = "",
    default_host: str = "",
    *,
    max_slices: int = DEFAULT_MAX_SLICES,
    merge_gap: int = DEFAULT_MERGE_GAP,
    bundle_index: BundleBindingIndex | None = None,
) -> BundleSliceResult:
    """Slice one JS bundle into ranked windows + structured endpoint/WS extractions.

    Anchors (route literals/templates, GraphQL ops, fetch/verb calls, WebSocket
    sites, privilege guards) are merged when their gap is <= *merge_gap* and
    the merged span stays within :data:`MAX_GROUP_SPAN`, each group becomes a
    balanced window, noise windows are dropped, identical windows
    deduplicate by SHA-1 of the whitespace-canonical text, and the slice list
    is capped to the *max_slices* highest-scored records (the LLM budget).
    Endpoints and WebSocket routes, however, are extracted from EVERY ranked
    group: deterministic facts are never dropped by the slice cap.
    """
    index = bundle_index if bundle_index is not None else index_bundle(source)
    if not source:
        return BundleSliceResult([], [], [], index)

    host_map = _build_host_map(source)
    context = RouteContext(source, index)
    groups = _merge_groups(_collect_anchors(source, index), merge_gap)

    # Group windows: balanced around the group start, wide enough to cover the
    # whole merged span, then noise-filtered.
    candidate_groups: list[tuple[_Group, int, int, str]] = []
    for group in groups:
        max_chars = max(WINDOW_MAX_CHARS, group.end - group.start + 2 * WINDOW_PRE_CHARS)
        start, end, text = balanced_window(
            source, group.start, WINDOW_PRE_CHARS, max_chars
        )
        if _is_noise(text):
            continue
        candidate_groups.append((group, start, end, text))

    # SHA-1 dedup on the whitespace-canonical text; highest score wins.
    by_sha1: dict[str, tuple[_Group, int, int, str, str]] = {}
    for group, start, end, text in candidate_groups:
        canonical = re.sub(r"\s+", " ", text).strip()
        sha1 = hashlib.sha1(canonical.encode("utf-8")).hexdigest()
        existing = by_sha1.get(sha1)
        if existing is None or group.score > existing[0].score:
            by_sha1[sha1] = (group, start, end, text, sha1)

    all_ranked = sorted(by_sha1.values(), key=lambda item: (-item[0].score, item[1]))
    top_slices = all_ranked[:max_slices]

    slices = [
        SliceRecord(
            slice_sha1=sha1,
            score=group.score,
            text=text,
            source_asset=source_asset,
            start_offset=start,
            end_offset=end,
        )
        for group, start, end, text, sha1 in top_slices
    ]

    # Structured facts are extracted from EVERY noise-free group, not from the
    # slice budget nor from the SHA-1 deduplicated windows: two groups can snap
    # to the same window text (short bundle), and the lost group would drop
    # the routes it carries. Endpoint/WebSocket keys deduplicate the facts.
    endpoints: list[EndpointEntry] = []
    seen_endpoints: set[tuple[str, str, str, str]] = set()
    for group, _start, _end, _text in candidate_groups:
        for anchor in group.anchors:
            if anchor.kind != "route":
                continue
            endpoint = _build_endpoint(
                anchor, _text, host_map, default_host, source_asset, source, context
            )
            if endpoint is None:
                continue
            key = (endpoint.method, endpoint.host, endpoint.path_template, endpoint.operation_key)
            if key in seen_endpoints:
                continue
            seen_endpoints.add(key)
            endpoints.append(endpoint)

    websockets: list[WebSocketRouteEntry] = []
    seen_ws: set[tuple[str, str]] = set()
    for group, _start, _end, _text in candidate_groups:
        for anchor in group.anchors:
            if anchor.kind != "ws":
                continue
            ws_entry = _build_websocket(anchor, source, source_asset)
            if ws_entry is None:
                continue
            key = (ws_entry.scheme, ws_entry.url_template)
            if key in seen_ws:
                continue
            seen_ws.add(key)
            websockets.append(ws_entry)

    return BundleSliceResult(
        endpoints=endpoints,
        websockets=websockets,
        slices=slices,
        bundle_index=index,
    )