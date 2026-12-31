"""Per-call lexical context for the route literals of a minified JS bundle.

The deterministic extraction attributes a route's HTTP method, body/query
keys, GraphQL operation name, URL prefix and the text it reads for gates and
sink tags to the CALL that carries the literal — never to the text window
around it, where a neighbouring route's ``.post()`` or body object leaks into
every other route of the window.

This module turns a bundle into the indexes that attribution needs, all built
in linear passes over the code regions (strings, comments, templates and
regexes are skipped through
:class:`~pwnproxy.services.cartographer.js_lexer.BundleBindingIndex`):

- the matched ``(``/``)`` and ``{``/``}`` pairs, with parent links, so the call
  enclosing a literal and the object literal enclosing a value are found in
  O(nesting depth);
- the registered function/arrow spans of the lexer as a containment tree, so a
  minified identifier resolves to the definition VISIBLE from the call and not
  to a same-named definition of another scope;
- the names bound to a collection (``new Map``, ``new Set``, ``new Headers``,
  ``new URLSearchParams`` …): ``.get``/``.delete`` on one of those is not HTTP.

Rules (each one carries its negative case in ``tests/cartographer``):

- the method comes from the call's own callee (``fetch``, a verb member such as
  ``.post``/``.(0,v.PostForm)``, ``axios(...)``, ``$.ajax(...)``, XHR
  ``.open("POST", url)``) or from the definition of the wrapper identifier;
- a wrapper is resolved through the lexer bindings, at most
  :data:`MAX_WRAPPER_HOPS` hops, never through a cycle, never through a
  definition another scope owns, never through a name a parameter or a later
  assignment shadows;
- a wrapper that returns a function (curried request factory) passes the
  second call's arguments to the request body only when its own body shows the
  parameter landing in the body position;
- ``fetch(url)`` without options is GET by specification; with options that
  cannot be read as an object literal the method is UNKNOWN;
- ``axios(url, config)`` / ``$.ajax(url, options)`` read the method from the
  second argument when it is a literal object, and UNKNOWN when it is not;
- a spread member of an options object may carry any method: the method is
  UNKNOWN unless a literal ``method``/``type`` comes AFTER every spread;
- an UNREADABLE options object (too long, unclosed, computed key, unparsable
  member) proves nothing — UNKNOWN, never the option-less default;
- a literal inside a function/arrow that is an argument of a call (a callback)
  is not that call's URL: the lookup never climbs past a function boundary;
- a bare lowercase verb (``get(…)``, ``post(…)``) is not proof; a receiver
  member (``api.get``), a payload-suffixed helper (``PostForm``) or a
  capitalized name (``Post``) is;
- body keys come only from the body argument (``post``/``put``/``patch``
  second argument, ``body``/``data`` property, ``JSON.stringify({…})``,
  an options object carrying ``data``/``body`` next to another options key,
  or an identifier bound to ONE visible object literal) and transport option
  keys (``prefix``, ``params``, ``headers`` …) are never body keys;
  ``params`` becomes query keys;
- a literal passed to a call whose URL argument is another one is NOT that
  call's route (its method stays UNKNOWN);
- lowercase ``.get``/``.delete`` on a well-known collection receiver
  (``headers``, ``searchParams``, ``Map``, ``Set`` …) is not HTTP;
- without proof in the code the answer is UNKNOWN: a wrong method is worse.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, replace

from pwnproxy.services.cartographer.js_lexer import BundleBindingIndex, Span

#: HTTP methods that may appear in a literal ``method``/``type`` option.
HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})

#: Longest call (characters) whose argument list is split. Bigger calls are
#: render/wrapper helpers (``regenerator.wrap(function () { … })``) that never
#: carry a route literal as an argument, and splitting them would cost
#: O(bundle) per literal.
MAX_CALL_CHARS = 4096

#: Enclosing parenthesis levels inspected per literal before giving up.
MAX_CONTEXT_DEPTH = 10

#: Wrapper definition hops allowed before giving up (never guesses past it).
MAX_WRAPPER_HOPS = 3

#: Longest object literal parsed for body/query keys and options.
MAX_OBJECT_CHARS = 2048

#: Occurrences of a wrapper parameter inspected while searching its body.
MAX_PARAM_OCCURRENCES = 64

_IDENT = r"[A-Za-z_$][\w$]*"
_IDENT_RE = re.compile(_IDENT)
_IDENT_FULL_RE = re.compile(rf"^{_IDENT}$")
_WS_CHARS = " \t\r\n\f\v"

_DELIM_RE = re.compile(r"[()\[\]{},;]")
_PAREN_BRACE_RE = re.compile(r"[(){}]")
_RETURN_RE = re.compile(r"\breturn\b")
_ARROW_HEAD_RE = re.compile(r"^(?:async\s+)?(?:\([^()]{0,160}\)|[A-Za-z_$][\w$]*)\s*=>")

#: ``{…}`` / ``[…]`` / ``(…)`` pair kinds kept by :class:`_PairIndex`.
_PAREN_KINDS = {"(": ")", "{": "}", "[": "]"}

#: Tokens that make a bare ``NAME(`` a keyword, not a call to a wrapper.
_JS_KEYWORDS = frozenset(
    {
        "if", "for", "while", "switch", "catch", "with", "return", "typeof",
        "function", "new", "delete", "void", "in", "of", "do", "else", "try",
        "finally", "await", "yield", "super", "instanceof", "case", "throw",
        "var", "let", "const", "class", "async", "import", "export", "this",
    }
)

#: Verb member names, lowercased stem -> HTTP method.
_VERB_STEMS = {
    "get": "GET",
    "post": "POST",
    "put": "PUT",
    "patch": "PATCH",
    "delete": "DELETE",
    "head": "HEAD",
    "options": "OPTIONS",
}

#: Payload words a helper appends to the verb (``PostForm``, ``PutJson`` …).
_VERB_SUFFIXES = ("form", "json", "xml", "blob", "text", "body", "file", "multipart", "stream")

#: Receiver names that are collections/properties by well-known API, never an
#: HTTP client: ``headers.get``, ``searchParams.get`` …
_NON_HTTP_RECEIVER_NAMES = frozenset(
    {
        "headers", "searchparams", "urlsearchparams", "params", "query", "map",
        "set", "weakmap", "weakset", "cache", "store", "storage", "localstorage",
        "sessionstorage", "cookies", "cookie", "formdata", "classlist", "style",
        "dataset", "attributes", "values", "entries", "keys", "items", "list",
        "registry", "pool", "table", "index", "document", "location", "records",
        "objects", "dict", "data",
    }
)

#: ``x = new Map(…)`` and friends: a name bound to a collection.
_COLLECTION_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*=\s*new\s+(?:Map|Set|WeakMap|WeakSet|Headers|URLSearchParams|FormData)\b"
)

#: Any simple assignment in code (used to detect a shadowing/reassigned wrapper).
_ASSIGN_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?![=>])")

#: Transport/option keys: never JSON body keys, never GraphQL operation names.
_TRANSPORT_ONLY_KEYS = frozenset(
    {
        "method", "credentials", "mode", "cache", "signal", "keepalive",
        "redirect", "referrer", "referrerPolicy", "integrity", "priority",
        "prefix", "baseURL", "url", "uri", "headers", "params", "responseType",
        "getResponse", "requestType", "contentType", "timeout", "withCredentials",
        "timeoutMessage", "errorConfig", "errorHandler", "transformRequest",
        "transformResponse", "validateStatus", "maxRedirects", "dataType",
        "processData", "success", "error", "complete", "beforeSend", "xhr",
        "crossDomain", "context", "onUploadProgress", "onDownloadProgress",
        "onSuccess", "onError", "onFinish", "onFail", "skipErrorHandler",
        "retryCount", "cacheTime", "requestInterceptors", "responseInterceptors",
    }
)

#: Keys that make an object carrying ``data``/``body`` an OPTIONS object (its
#: ``data``/``body`` value is the payload) instead of a body with a field
#: named ``data``/``body``: without an options key, ``{data: {...}}`` is a
#: body whose key is ``data`` (the decision has its test).
_OPTIONS_MARKER_KEYS = _TRANSPORT_ONLY_KEYS | {"type"}

#: Spans of every function/arrow (named, assigned or anonymous). The lexer's
#: bindings only register named/assigned definitions, so anonymous callbacks
#: have no span there; the call context needs them to stop the climb at a
#: function boundary.
_FUNC_TOKEN_RE = re.compile(r"\bfunction\b|=>")

#: Cap (characters) on an arrow expression body scanned for its end.
_MAX_ARROW_SPAN_CHARS = 8192

#: GraphQL operation name shapes (shared contract with the slicer).
_GRAPHQL_OP_RE = re.compile(r"\b(?:query|mutation|subscription)\s+([A-Za-z_][\w]{0,120})\s*[({@]")
_OPERATION_NAME_RE = re.compile(r"""operationName\s*[:=]\s*["'`]([A-Za-z_][\w]{0,120})["'`]""")

#: Longest literal read as a method/prefix/body string.
MAX_LITERAL_CHARS = 300


def _ident_char_at(source: str, pos: int) -> bool:
    """True when *pos* is inside a word (for keyword boundary checks)."""
    return 0 <= pos < len(source) and (source[pos].isalnum() or source[pos] in "_$")


@dataclass(frozen=True)
class CallFacts:
    """What one route literal's own call proves (all defaults: nothing)."""

    #: ``GET``/``POST``/… or ``UNKNOWN``.
    method: str = "UNKNOWN"
    body_keys: tuple[str, ...] = ()
    query_keys: tuple[str, ...] = ()
    operation_key: str = ""
    #: Literal path prefix carried by the call options (``prefix``/``baseURL``).
    prefix: str = ""
    #: True when the call IS an HTTP call for this literal (even if the method
    #: option itself could not be read).
    established: bool = False
    #: Span of the call (callee start .. closing parenthesis + 1); -1 when none.
    call_start: int = -1
    call_end: int = -1


# ── Delimiter pairing ────────────────────────────────────────────────────────


class _PairIndex:
    """Matched delimiter pairs of one kind, ordered by opening position."""

    __slots__ = ("starts", "ends", "parents")

    def __init__(self, pairs: list[tuple[int, int]]) -> None:
        pairs.sort(key=lambda pair: pair[0])
        self.starts = [pair[0] for pair in pairs]
        self.ends = [pair[1] for pair in pairs]
        parents: list[int] = []
        stack: list[int] = []
        for index, (start, _end) in enumerate(pairs):
            while stack and self.ends[stack[-1]] <= start:
                stack.pop()
            parents.append(stack[-1] if stack else -1)
            stack.append(index)
        self.parents = parents

    def innermost(self, offset: int) -> int:
        """Index of the innermost pair strictly containing *offset*, else -1."""
        index = bisect.bisect_right(self.starts, offset) - 1
        while index >= 0:
            if self.ends[index] > offset:
                return index
            index = self.parents[index]
        return -1

    def closing(self, open_pos: int) -> int:
        """Closing position of the pair opened at *open_pos*, -1 when unknown."""
        index = bisect.bisect_left(self.starts, open_pos)
        if index < len(self.starts) and self.starts[index] == open_pos:
            return self.ends[index]
        return -1


def _code_ranges(
    source: str, non_code_spans: list[Span], span_starts: list[int], low: int, high: int
):
    """Yield ``(start, end)`` code sub-ranges of ``[low, high)``.

    Strings, comments, templates and regexes are skipped whole, so a delimiter
    inside a literal is never counted.
    """
    count = len(non_code_spans)
    index = bisect.bisect_right(span_starts, low) - 1
    if index < 0:
        index = 0
    while index < count and non_code_spans[index].end <= low:
        index += 1
    pos = low
    while pos < high:
        if index >= count:
            yield pos, high
            return
        span = non_code_spans[index]
        if span.start >= high:
            yield pos, high
            return
        if span.start > pos:
            yield pos, span.start
        if span.end > pos:
            pos = span.end
        index += 1


def _match_delims(
    source: str, non_code_spans: list[Span], span_starts: list[int]
) -> tuple[list[tuple[int, int]], list[tuple[int, int]], list[tuple[int, int]]]:
    """Match ``(``/``)``, ``{``/``}`` and ``[``/``]`` pairs across the CODE regions only."""
    parens: list[tuple[int, int]] = []
    braces: list[tuple[int, int]] = []
    brackets: list[tuple[int, int]] = []
    stack: list[tuple[int, str]] = []
    for low, high in _code_ranges(source, non_code_spans, span_starts, 0, len(source)):
        for match in _DELIM_RE.finditer(source, low, high):
            char = match.group(0)
            if char in "({[":
                stack.append((match.start(), char))
            elif char == "," or char == ";":
                continue
            elif stack and _PAREN_KINDS[stack[-1][1]] == char:
                open_pos, kind = stack.pop()
                target = parens if kind == "(" else braces if kind == "{" else brackets
                target.append((open_pos, match.start()))
    return parens, braces, brackets


# ── Scope tree of the registered definitions ─────────────────────────────────


class _ScopeIndex:
    """Containment tree over the lexer's function/arrow spans."""

    def __init__(self, bindings: dict[str, list[Span]]) -> None:
        unique = sorted({(span.start, span.end) for spans in bindings.values() for span in spans})
        unique.sort(key=lambda pair: (pair[0], -pair[1]))
        self.starts = [pair[0] for pair in unique]
        self.ends = [pair[1] for pair in unique]
        self._index_of = {pair: index for index, pair in enumerate(unique)}
        parents: list[int] = []
        depths: list[int] = []
        stack: list[int] = []
        for index, (start, _end) in enumerate(unique):
            while stack and self.ends[stack[-1]] <= start:
                stack.pop()
            parent = stack[-1] if stack else -1
            parents.append(parent)
            depths.append(depths[parent] + 1 if parent >= 0 else 0)
            stack.append(index)
        self.parents = parents
        self.depths = depths

    def index_of(self, span: Span) -> int:
        return self._index_of.get((span.start, span.end), -1)

    def innermost(self, offset: int) -> int:
        index = bisect.bisect_right(self.starts, offset) - 1
        while index >= 0:
            if self.ends[index] > offset:
                return index
            index = self.parents[index]
        return -1

    def contains(self, index: int, offset: int) -> bool:
        return index >= 0 and self.starts[index] <= offset < self.ends[index]


class _FunctionIndex:
    """Containment tree over EVERY function/arrow span of the bundle.

    ``_ScopeIndex`` only knows the named/assigned definitions the lexer
    registers; an anonymous callback (``q.get(function(){…})``) or an arrow
    passed as an argument has no binding. This index finds them all so the
    call lookup never climbs from a literal out of its own function/arrow into
    the call that receives it as a callback.
    """

    __slots__ = ("starts", "ends", "parents")

    def __init__(
        self,
        source: str,
        non_code_spans: list[Span],
        span_starts: list[int],
        parens: _PairIndex,
        braces: _PairIndex,
        brackets: _PairIndex,
    ) -> None:
        spans: list[tuple[int, int]] = []
        size = len(source)
        for low, high in _code_ranges(source, non_code_spans, span_starts, 0, size):
            for match in _FUNC_TOKEN_RE.finditer(source, low, high):
                if match.group(0) == "=>":
                    end = _arrow_span_end(
                        source,
                        match.end(),
                        size,
                        parens,
                        braces,
                        brackets,
                        non_code_spans,
                        span_starts,
                    )
                else:
                    end = _function_span_end(source, match.end(), size, parens, braces)
                if end > match.end():
                    spans.append((match.start(), end))
        spans = sorted(set(spans), key=lambda pair: (pair[0], -pair[1]))
        self.starts = [pair[0] for pair in spans]
        self.ends = [pair[1] for pair in spans]
        parents: list[int] = []
        stack: list[int] = []
        for index, (start, _end) in enumerate(spans):
            while stack and self.ends[stack[-1]] <= start:
                stack.pop()
            parents.append(stack[-1] if stack else -1)
            stack.append(index)
        self.parents = parents

    def innermost(self, offset: int) -> int:
        index = bisect.bisect_right(self.starts, offset) - 1
        while index >= 0:
            if self.ends[index] > offset:
                return index
            index = self.parents[index]
        return -1


def _function_span_end(
    source: str, pos: int, limit: int, parens: _PairIndex, braces: _PairIndex
) -> int:
    """End (exclusive) of a ``function[…] (…) {…}`` body starting after the keyword."""
    length = min(len(source), limit)
    while pos < length and source[pos] in _WS_CHARS:
        pos += 1
    if pos < length and source[pos] == "*":
        pos += 1
        while pos < length and source[pos] in _WS_CHARS:
            pos += 1
    match = _IDENT_RE.match(source, pos)
    if match is not None and match.end() <= length:
        pos = match.end()
        while pos < length and source[pos] in _WS_CHARS:
            pos += 1
    if pos >= length or source[pos] != "(":
        return -1
    close = parens.closing(pos)
    if close < 0 or close >= length:
        return -1
    pos = close + 1
    while pos < length and source[pos] in _WS_CHARS:
        pos += 1
    if pos >= length or source[pos] != "{":
        return -1
    body_close = braces.closing(pos)
    if body_close < 0:
        return -1
    return body_close + 1


def _arrow_span_end(
    source: str,
    pos: int,
    limit: int,
    parens: _PairIndex,
    braces: _PairIndex,
    brackets: _PairIndex,
    non_code_spans: list[Span],
    span_starts: list[int],
) -> int:
    """End (exclusive) of the body of the arrow whose ``=>`` ends before *pos*."""
    length = min(len(source), limit)
    while pos < length and source[pos] in _WS_CHARS:
        pos += 1
    if pos >= length:
        return -1
    if source[pos] == "{":
        body_close = braces.closing(pos)
        return body_close + 1 if body_close >= 0 else -1
    cap = min(length, pos + _MAX_ARROW_SPAN_CHARS)
    count = len(non_code_spans)
    index = bisect.bisect_right(span_starts, pos) - 1
    if index < 0:
        index = 0
    while index < count and non_code_spans[index].end <= pos:
        index += 1
    cursor = pos
    while cursor < cap:
        if index < count and non_code_spans[index].start <= cursor:
            if non_code_spans[index].end > cursor:
                cursor = non_code_spans[index].end
            index += 1
            continue
        char = source[cursor]
        if char in "([{":
            closer = parens if char == "(" else brackets if char == "[" else braces
            close = closer.closing(cursor)
            if close < 0 or close >= cap:
                return cap
            cursor = close + 1
            continue
        if char in ",;)]}":
            return cursor
        cursor += 1
    return cap


# ── Callee parsing ───────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Callee:
    """Callee of one call: raw text, trailing identifier and receiver text."""

    raw: str
    tail: str
    receiver: str
    #: True for the ``(0, mod.fn)(…)`` indirect-call form TypeScript emits.
    indirect: bool


def _parse_callee(raw: str) -> Callee | None:
    text = raw.strip().replace("?.", ".")
    if not text:
        return None
    indirect = False
    match = re.fullmatch(r"\(\s*0\s*,\s*(.+)\)", text)
    if match:
        text = match.group(1).strip().replace("?.", ".")
        indirect = True
    parts = text.split(".")
    tail = parts[-1]
    receiver = ".".join(parts[:-1])
    if not _IDENT_FULL_RE.match(tail):
        return None
    if receiver and any(not _IDENT_FULL_RE.match(part) for part in receiver.split(".")):
        return None
    if not receiver and tail in _JS_KEYWORDS:
        return None
    return Callee(raw=raw, tail=tail, receiver=receiver, indirect=indirect)


def _method_option(text: str | None) -> str | None:
    """Upper-case HTTP method of a literal ``method``/``type`` option, else ``None``."""
    literal = _literal_string(text)
    if literal is None or literal.upper() not in HTTP_METHODS:
        return None
    return literal.upper()


def _verb_method(tail: str, *, has_receiver: bool = True) -> str | None:
    """HTTP method named by a callee's trailing identifier, else ``None``.

    A bare (receiver-less) lowercase verb is not proof on its own — ``get(k)``
    or ``post(name)`` helpers exist everywhere — so only a receiver member
    (``api.get``), a payload-suffixed helper (``PostForm``) or a capitalized
    name (``Post``) proves a method.
    """
    lowered = tail.lower()
    stem: str | None = lowered if lowered in _VERB_STEMS else None
    if stem is None:
        for candidate in _VERB_STEMS:
            if lowered.startswith(candidate) and lowered[len(candidate) :] in _VERB_SUFFIXES:
                stem = candidate
                break
    if stem is None:
        return None
    if not has_receiver and lowered == stem and not tail[:1].isupper():
        return None
    return _VERB_STEMS[stem]


def _method_from_object(parsed: ParsedObject, *, keys: tuple[str, ...], default: str) -> str:
    """Method an options object proves; ``UNKNOWN`` when it proves none.

    The last literal ``method``/``type`` option wins; a spread member AFTER it
    may overwrite it (a literal only wins when it comes after every spread),
    and a matching option whose value is not a literal HTTP method (or a
    shorthand ``{method}``) proves nothing.
    """
    known = default
    for member in parsed.members:
        if member.key is None:
            known = "UNKNOWN"
        elif member.key in keys:
            literal = _method_option(member.value)
            known = literal if literal is not None else "UNKNOWN"
    return known


def _object_body_keys(parsed: ParsedObject) -> tuple[str, ...]:
    """JSON body keys of a parsed object (transport options are not body keys)."""
    keys: list[str] = []
    for member in parsed.members:
        key = member.key
        if key is None or key in _TRANSPORT_ONLY_KEYS or not _field_key_ok(key):
            continue
        if key not in keys:
            keys.append(key)
    return tuple(keys)


def _prefix_of(parsed: ParsedObject) -> str:
    """Literal path prefix carried by an options object (``prefix``/``baseURL``).

    A spread member may overwrite the prefix, so an object carrying one proves
    no prefix.
    """
    if parsed.has_spread():
        return ""
    for name in ("prefix", "baseURL"):
        _present, value = parsed.last_value((name,))
        literal = _literal_string(value)
        if literal and literal.startswith("/") and not any(ch in literal for ch in " \t\r\n"):
            return literal.rstrip("/")
    return ""


# ── Literal / object helpers ─────────────────────────────────────────────────


def _literal_string(text: str | None) -> str | None:
    """Content of a quoted string/template literal without interpolation.

    ``None`` unless *text* is exactly ONE literal of the same quote at both
    ends with no unescaped quote of that kind inside.
    """
    if not text:
        return None
    stripped = text.strip()
    if len(stripped) < 2 or len(stripped) - 2 > MAX_LITERAL_CHARS:
        return None
    quote = stripped[0]
    if quote not in "\"'`" or stripped[-1] != quote:
        return None
    body = stripped[1:-1]
    pos = 0
    while pos < len(body):
        char = body[pos]
        if char == "\\":
            pos += 2
            continue
        if char == quote:
            return None
        pos += 1
    if "${" in body:
        return None
    return body


@dataclass(frozen=True)
class ObjectMember:
    """One top-level member of an object literal (``key is None`` = spread)."""

    key: str | None
    value: str | None


@dataclass(frozen=True)
class ParsedObject:
    """Top-level members of a READABLE object literal, in source order."""

    members: tuple[ObjectMember, ...]

    def keys(self) -> tuple[str, ...]:
        """Property names in order (spreads excluded)."""
        return tuple(member.key for member in self.members if member.key is not None)

    def has_spread(self) -> bool:
        return any(member.key is None for member in self.members)

    def last_value(self, names: tuple[str, ...]) -> tuple[bool, str | None]:
        """``(present, raw value)`` of the LAST member named in *names*."""
        present = False
        value: str | None = None
        for member in self.members:
            if member.key is not None and member.key in names:
                present = True
                value = member.value
        return present, value


def parse_object_literal(text: str) -> ParsedObject | None:
    """Top-level members of an object literal; ``None`` when it is UNREADABLE.

    ``None`` (unreadable, never "empty") when the text is not exactly one
    balanced object literal: longer than :data:`MAX_OBJECT_CHARS`, unclosed or
    unbalanced braces, trailing text after the closing brace, a computed key
    (``{[k]: v}``) or a member that cannot be parsed. An empty object ``{}`` is
    readable and has no members. Spread members keep their position (``key is
    None``) so a reader knows a later spread may overwrite anything before it.
    """
    stripped = text.strip()
    if not stripped.startswith("{") or len(stripped) > MAX_OBJECT_CHARS:
        return None
    end = _matching_brace(stripped, 0)
    if end < 0 or stripped[end + 1 :].strip() or not _delims_balanced(stripped):
        return None
    members: list[ObjectMember] = []
    pos = 1
    limit = end
    while pos < limit:
        while pos < limit and stripped[pos] in _WS_CHARS + ",":
            pos += 1
        if pos >= limit:
            break
        if stripped.startswith("...", pos):
            pos = _skip_value(stripped, pos + 3, limit)
            members.append(ObjectMember(None, None))
        else:
            if stripped[pos] == "[":
                return None  # computed key: the member names are unknown
            key, next_pos = _read_key(stripped, pos, limit)
            if not key or next_pos <= pos:
                return None
            pos = next_pos
            while pos < limit and stripped[pos] in _WS_CHARS:
                pos += 1
            if pos < limit and stripped[pos] == ":":
                pos += 1
                value_start = pos
                pos = _skip_value(stripped, pos, limit)
                members.append(ObjectMember(key, stripped[value_start:pos].strip()))
            elif pos >= limit or stripped[pos] == ",":
                members.append(ObjectMember(key, None))
            else:
                return None
        while pos < limit and stripped[pos] in _WS_CHARS:
            pos += 1
        if pos < limit:
            if stripped[pos] != ",":
                return None
            pos += 1
    return ParsedObject(tuple(members))


#: Opening delimiter of each closing one (for :func:`_delims_balanced`).
_MATCHING_OPEN = {")": "(", "]": "[", "}": "{"}


def _delims_balanced(text: str) -> bool:
    """True when ``()``/``[]``/``{}`` of *text* nest and close (strings skipped)."""
    stack: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        char = text[pos]
        if char in "\"'`":
            pos = _skip_string(text, pos)
            continue
        if char in "([{":
            stack.append(char)
        elif char in ")]}":
            if not stack or stack[-1] != _MATCHING_OPEN[char]:
                return False
            stack.pop()
        pos += 1
    return not stack


def _matching_brace(text: str, open_pos: int) -> int:
    depth = 0
    pos = open_pos
    length = len(text)
    while pos < length:
        char = text[pos]
        if char in "\"'`":
            pos = _skip_string(text, pos)
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return pos
        pos += 1
    return -1


def _skip_string(text: str, pos: int) -> int:
    quote = text[pos]
    pos += 1
    length = len(text)
    while pos < length:
        char = text[pos]
        if char == "\\":
            pos += 2
            continue
        pos += 1
        if char == quote:
            return pos
    return length


def _skip_value(text: str, pos: int, limit: int) -> int:
    depth = 0
    while pos < limit:
        char = text[pos]
        if char in "\"'`":
            pos = _skip_string(text, pos)
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return pos
            depth -= 1
        elif char == "," and depth == 0:
            return pos
        pos += 1
    return limit


def _read_key(text: str, pos: int, limit: int) -> tuple[str, int]:
    if pos >= limit:
        return "", pos
    char = text[pos]
    if char in "\"'":
        end = _skip_string(text, pos)
        return text[pos + 1 : end - 1], end
    match = _IDENT_RE.match(text, pos)
    if match and match.end() <= limit:
        return match.group(0), match.end()
    return "", pos


def _trim(text: str, start: int, end: int) -> tuple[int, int]:
    while start < end and text[start] in _WS_CHARS:
        start += 1
    while end > start and text[end - 1] in _WS_CHARS:
        end -= 1
    return start, end


def span_end_statement(text: str, pos: int, limit: int) -> int:
    """End of the expression starting at *pos*: the first depth-0 ``;`` or *limit*."""
    depth = 0
    length = min(len(text), limit)
    while pos < length:
        char = text[pos]
        if char in "\"'`":
            pos = _skip_string(text, pos)
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return pos
            depth -= 1
        elif char == ";" and depth == 0:
            return pos
        pos += 1
    return length


def _field_key_ok(key: str) -> bool:
    """PII-safe key filter (same contract as the slicer's)."""
    if not key or len(key) > 64:
        return False
    if "@" in key or any(ch.isspace() for ch in key):
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in key):
        return False
    return not key.isdigit()


# ── Wrapper shape ────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _WrapperShape:
    """Parsed shape of a wrapper definition."""

    params: tuple[str, ...]
    #: Span of the expression the wrapper returns (``(start, end)``).
    ret: tuple[int, int]
    #: ``True`` when that returned expression is itself a function.
    returns_function: bool = False


# ── The analyzer ─────────────────────────────────────────────────────────────


class RouteContext:
    """Per-bundle analyzer: the call context of every route literal of a bundle."""

    def __init__(self, source: str, index: BundleBindingIndex) -> None:
        self.source = source
        self.index = index
        self._spans = index.non_code_spans
        self._span_starts = [span.start for span in self._spans]
        parens, braces, brackets = _match_delims(source, self._spans, self._span_starts)
        self._parens = _PairIndex(parens)
        self._braces = _PairIndex(braces)
        self._brackets = _PairIndex(brackets)
        self._scopes = _ScopeIndex(index.bindings)
        self._functions = _FunctionIndex(
            source, self._spans, self._span_starts, self._parens, self._braces, self._brackets
        )
        self._collection_assigns: dict[str, list[int]] = {}
        for match in _COLLECTION_ASSIGN_RE.finditer(source):
            if index.contains_non_code(match.start()):
                continue
            self._collection_assigns.setdefault(match.group(1), []).append(match.start())
        self._assign_positions: dict[str, list[int]] | None = None
        self._facts_cache: dict[int, tuple[CallFacts, tuple[int, int] | None]] = {}
        self._args_cache: dict[int, tuple[tuple[int, int], ...]] = {}
        self._shape_cache: dict[tuple[int, int], _WrapperShape | None] = {}
        self._params_cache: dict[int, tuple[str, ...]] = {}
        self._ident_re_cache: dict[str, re.Pattern[str]] = {}
        self._bind_re_cache: dict[str, re.Pattern[str]] = {}

    # -- public -----------------------------------------------------------------

    def facts_for(self, anchor_offset: int) -> CallFacts:
        """Call facts of the route literal at *anchor_offset* (cached)."""
        return self._lookup(anchor_offset)[0]

    def call_span_for(self, anchor_offset: int) -> tuple[int, int] | None:
        """Span of the call that carries the literal (facts call, else innermost)."""
        return self._lookup(anchor_offset)[1]

    def enclosing_object(self, offset: int) -> tuple[int, int] | None:
        """Span of the innermost ``{…}`` containing *offset*, else ``None``."""
        node = self._braces.innermost(offset)
        if node < 0:
            return None
        return (self._braces.starts[node], self._braces.ends[node])

    # -- lookup -----------------------------------------------------------------

    def _lookup(self, anchor_offset: int) -> tuple[CallFacts, tuple[int, int] | None]:
        cached = self._facts_cache.get(anchor_offset)
        if cached is not None:
            return cached
        result = self._facts_uncached(anchor_offset)
        if len(self._facts_cache) >= 50000:
            self._facts_cache.clear()
        self._facts_cache[anchor_offset] = result
        return result

    def _facts_uncached(self, anchor_offset: int) -> tuple[CallFacts, tuple[int, int] | None]:
        node = self._parens.innermost(anchor_offset)
        innermost_span: tuple[int, int] | None = None
        anchor_function = self._functions.innermost(anchor_offset)
        for _ in range(MAX_CONTEXT_DEPTH):
            if node < 0:
                break
            open_pos = self._parens.starts[node]
            close_pos = self._parens.ends[node]
            if anchor_function >= 0 and self._functions.starts[anchor_function] > open_pos:
                # The literal sits inside a function/arrow that is an argument
                # of this call (a callback): that function's own calls were
                # already tried; the outer call does not own the literal.
                break
            if innermost_span is None and close_pos - open_pos <= MAX_CALL_CHARS:
                # A paren pair wider than MAX_CALL_CHARS (a module IIFE, a
                # whole-file wrapper) is not this literal's call: reading its
                # text for gates or sink tags would scan the bundle again per
                # anchor. The span stays empty rather than huge.
                callee_start, _text = self._callee_span(open_pos)
                if callee_start >= 0:
                    innermost_span = (callee_start, close_pos + 1)
            facts = self._call_facts(open_pos, close_pos, anchor_offset)
            if facts is not None:
                return (facts, (facts.call_start, facts.call_end))
            node = self._parens.parents[node]
        if innermost_span is not None:
            return (CallFacts(), innermost_span)
        return (CallFacts(), None)

    # -- call walking -----------------------------------------------------------

    def _call_facts(self, open_pos: int, close_pos: int, anchor_offset: int) -> CallFacts | None:
        callee_start, callee_raw = self._callee_span(open_pos)
        callee = _parse_callee(callee_raw)
        if callee is None:
            return None
        args = self._arguments(open_pos, close_pos)
        if not args:
            return None
        url_index = self._arg_containing(args, anchor_offset)
        if url_index is None:
            return None
        facts = self._classify(callee, args, url_index, None, open_pos, close_pos, anchor_offset)
        if facts is None and not callee.receiver:
            facts = self._wrapper_facts(
                callee.tail, args, url_index, close_pos, hop=1, seen=frozenset()
            )
        if facts is None:
            return None
        facts = self._with_operation_name(facts, open_pos, close_pos, args, None)
        return replace(facts, call_start=callee_start, call_end=close_pos + 1)

    # -- arguments --------------------------------------------------------------

    def _arguments(self, open_pos: int, close_pos: int) -> tuple[tuple[int, int], ...]:
        cached = self._args_cache.get(open_pos)
        if cached is not None:
            return cached
        if close_pos - open_pos > MAX_CALL_CHARS:
            args: tuple[tuple[int, int], ...] = ()
        else:
            args = self._split_args(open_pos + 1, close_pos)
        if len(self._args_cache) >= 50000:
            self._args_cache.clear()
        self._args_cache[open_pos] = args
        return args

    def _split_args(self, low: int, high: int) -> tuple[tuple[int, int], ...]:
        source = self.source
        boundaries: list[int] = []
        depth = 0
        for start, end in _code_ranges(source, self._spans, self._span_starts, low, high):
            for match in _DELIM_RE.finditer(source, start, end):
                char = match.group(0)
                if char in "([{":
                    depth += 1
                elif char in ")]}":
                    depth -= 1
                elif char == "," and depth == 0:
                    boundaries.append(match.start())
        spans: list[tuple[int, int]] = []
        cursor = low
        for cut in boundaries:
            spans.append(_trim(source, cursor, cut))
            cursor = cut + 1
        spans.append(_trim(source, cursor, high))
        if len(spans) == 1 and spans[0][0] >= spans[0][1]:
            return ()
        return tuple(spans)

    @staticmethod
    def _arg_containing(args: tuple[tuple[int, int], ...], offset: int) -> int | None:
        for index, (start, end) in enumerate(args):
            if start <= offset <= end:
                return index
            if offset < start:
                return None
        return None

    def _callee_span(self, open_pos: int) -> tuple[int, str]:
        """``(start, text)`` of the callee before the ``(`` at *open_pos*."""
        source = self.source
        limit = max(0, open_pos - 200)
        pos = open_pos - 1
        while pos >= limit and source[pos] in _WS_CHARS:
            pos -= 1
        if pos < limit or pos < 0:
            return -1, ""
        char = source[pos]
        if char in ")]":
            opener = "(" if char == ")" else "["
            depth = 0
            scan = pos
            while scan >= limit:
                if source[scan] == char:
                    depth += 1
                elif source[scan] == opener:
                    depth -= 1
                    if depth == 0:
                        return scan, source[scan:open_pos]
                scan -= 1
            return -1, ""
        scan = pos
        while scan >= limit:
            ch = source[scan]
            if ch.isalnum() or ch in "_$.":
                scan -= 1
                continue
            if ch == "?" and scan + 1 <= pos and source[scan + 1] == ".":
                scan -= 1
                continue
            break
        return scan + 1, source[scan + 1 : open_pos]

    # -- facts of one call -------------------------------------------------------

    def _arg_text(self, span: tuple[int, int], arg_map: dict[str, tuple[int, int]] | None) -> str:
        return self._arg_resolved(span, arg_map)[0]

    def _arg_resolved(
        self, span: tuple[int, int], arg_map: dict[str, tuple[int, int]] | None
    ) -> tuple[str, int]:
        """Argument text and its SOURCE offset (after wrapper parameter mapping)."""
        text = self.source[span[0] : span[1]]
        if arg_map:
            resolved = arg_map.get(text.strip())
            if resolved is not None and resolved != span:
                return self.source[resolved[0] : resolved[1]], resolved[0]
        return text, span[0]

    def _classify(
        self,
        callee: Callee,
        args: tuple[tuple[int, int], ...],
        url_index: int,
        arg_map: dict[str, tuple[int, int]] | None,
        open_pos: int,
        close_pos: int,
        route_offset: int | None,
    ) -> CallFacts | None:
        """Facts when *callee* is an HTTP call carrying the URL at *url_index*."""
        tail = callee.tail
        lowered = tail.lower()
        receiver_tail = callee.receiver.rsplit(".", 1)[-1].lower() if callee.receiver else ""
        if lowered == "fetch":
            if url_index != 0:
                return None
            return self._fetch_facts(args, arg_map)
        if lowered == "open" and url_index == 1:
            if len(args) < 2:
                return None
            method = _literal_string(self._arg_text(args[0], arg_map))
            if method is not None and method.upper() in HTTP_METHODS:
                return CallFacts(method=method.upper(), established=True)
            return None
        if lowered == "ajax" and receiver_tail in {"$", "jquery"} and url_index == 0:
            return self._url_options_facts(
                args,
                arg_map,
                route_offset,
                default_method="GET",
                method_keys=("type", "method"),
                query_data_on_get=True,
            )
        if lowered == "axios" and url_index == 0:
            return self._url_options_facts(
                args, arg_map, route_offset, default_method="GET", method_keys=("method",)
            )
        if (
            receiver_tail in {"$", "jquery"}
            and lowered == "get"
            and url_index == 0
            and self._receiver_allowed(callee, open_pos)
        ):
            # ``$.get(url, data)``: jQuery serialises ``data`` into the query
            # string, so those keys are query keys, never body keys.
            return self._jquery_get_facts(args, arg_map)
        method = _verb_method(tail, has_receiver=bool(callee.receiver))
        if method is not None:
            if url_index != 0:
                return None
            if not self._receiver_allowed(callee, open_pos):
                return None
            return self._verb_facts(method, args, arg_map)
        return None

    def _receiver_allowed(self, callee: Callee, offset: int) -> bool:
        """Whether a verb member call on this receiver is HTTP (not Map/Set/…)."""
        if callee.indirect:
            return True
        receiver = callee.receiver
        if not receiver:
            return True
        tail = receiver.rsplit(".", 1)[-1]
        if tail.lower() in _NON_HTTP_RECEIVER_NAMES:
            return False
        return not self._receiver_is_collection(tail, offset)

    def _receiver_is_collection(self, name: str, offset: int) -> bool:
        positions = self._collection_assigns.get(name)
        if not positions:
            return False
        for pos in positions:
            if pos >= offset:
                break
            if self._scope_applies(self._scopes.innermost(pos), offset):
                return True
        return False

    def _fetch_facts(
        self, args: tuple[tuple[int, int], ...], arg_map: dict[str, tuple[int, int]] | None
    ) -> CallFacts:
        """``fetch(url[, options])``: one argument is GET by specification."""
        if len(args) == 1:
            return CallFacts(method="GET", established=True)
        text, site = self._arg_resolved(args[1], arg_map)
        parsed = parse_object_literal(text)
        if parsed is None:
            return CallFacts(method="UNKNOWN", established=True)
        method = _method_from_object(parsed, keys=("method",), default="GET")
        body_keys: tuple[str, ...] = ()
        _present, body_value = parsed.last_value(("body",))
        if body_value:
            body_keys = self._body_keys_of(body_value, site)
        return CallFacts(method=method, body_keys=body_keys, established=True)

    def _url_options_facts(
        self,
        args: tuple[tuple[int, int], ...],
        arg_map: dict[str, tuple[int, int]] | None,
        route_offset: int | None,
        *,
        default_method: str,
        method_keys: tuple[str, ...],
        query_data_on_get: bool = False,
    ) -> CallFacts | None:
        """``axios(url[, config])`` / ``$.ajax(url[, options])`` / config object.

        ``None`` when the first argument is an object but the literal is not
        its ``url`` value: that literal belongs to some other call.
        """
        first_text, first_site = self._arg_resolved(args[0], arg_map)
        if first_text.strip().startswith("{"):
            parsed = parse_object_literal(first_text)
            if parsed is None:
                return CallFacts(method="UNKNOWN", established=True)
            if route_offset is not None:
                present, url_value = parsed.last_value(("url",))
                if not present or url_value is None:
                    return None
                owner = first_text.find(url_value)
                if owner < 0 or not (
                    first_site + owner <= route_offset < first_site + owner + len(url_value)
                ):
                    return None
            return self._options_facts(
                parsed,
                method_keys=method_keys,
                default_method=default_method,
                site=first_site,
                query_data_on_get=query_data_on_get,
            )
        if len(args) < 2:
            return CallFacts(method=default_method, established=True)
        second_text, second_site = self._arg_resolved(args[1], arg_map)
        parsed_config = parse_object_literal(second_text)
        if parsed_config is None:
            # The second argument is not a literal options object (an
            # identifier, a call, a spread-only value): the method is unproven.
            return CallFacts(method="UNKNOWN", established=True)
        return self._options_facts(
            parsed_config,
            method_keys=method_keys,
            default_method=default_method,
            site=second_site,
            query_data_on_get=query_data_on_get,
        )

    def _jquery_get_facts(
        self,
        args: tuple[tuple[int, int], ...],
        arg_map: dict[str, tuple[int, int]] | None,
    ) -> CallFacts:
        """``$.get(url[, data])``: jQuery sends ``data`` as the query string."""
        query_keys: tuple[str, ...] = ()
        if len(args) >= 2:
            text, site = self._arg_resolved(args[1], arg_map)
            query_keys = self._body_keys_of(text, site)
        return CallFacts(method="GET", query_keys=query_keys, established=True)

    def _options_facts(
        self,
        parsed: ParsedObject,
        *,
        method_keys: tuple[str, ...],
        default_method: str,
        site: int,
        query_data_on_get: bool = False,
    ) -> CallFacts:
        """Facts of one call options object (method, payload, query, prefix)."""
        method = _method_from_object(parsed, keys=method_keys, default=default_method)
        body_keys: tuple[str, ...] = ()
        query_keys: tuple[str, ...] = ()
        data_keys: tuple[str, ...] = ()
        _present, data_value = parsed.last_value(("data", "body"))
        if data_value:
            data_keys = self._body_keys_of(data_value, site)
        if query_data_on_get and method == "GET":
            # jQuery's ``data`` on a GET travels in the query string.
            query_keys = data_keys
        else:
            body_keys = data_keys
        _params_present, params_value = parsed.last_value(("params",))
        if params_value:
            parsed_params = parse_object_literal(params_value)
            if parsed_params is not None:
                for key in _object_body_keys(parsed_params):
                    if key not in query_keys:
                        query_keys += (key,)
        return CallFacts(
            method=method,
            body_keys=body_keys,
            query_keys=query_keys,
            prefix=_prefix_of(parsed),
            established=True,
        )

    def _verb_facts(
        self,
        method: str,
        args: tuple[tuple[int, int], ...],
        arg_map: dict[str, tuple[int, int]] | None,
    ) -> CallFacts:
        body_keys: tuple[str, ...] = ()
        query_keys: tuple[str, ...] = ()
        prefix = ""
        if method in {"POST", "PUT", "PATCH"} and len(args) >= 2:
            text, site = self._arg_resolved(args[1], arg_map)
            body_keys = self._body_keys_of(text, site)
        # Options (prefix/params/headers) may sit in any later object argument:
        # the 2nd argument of a custom ``post(url, options)`` helper or the
        # 3rd of an axios-style ``post(url, data, config)``.
        for index in range(1, min(len(args), 4)):
            text = self._arg_text(args[index], arg_map).strip()
            parsed = parse_object_literal(text)
            if parsed is None:
                continue
            _present, params_value = parsed.last_value(("params",))
            if params_value:
                parsed_params = parse_object_literal(params_value)
                if parsed_params is not None:
                    for key in _object_body_keys(parsed_params):
                        if key not in query_keys:
                            query_keys += (key,)
            found = _prefix_of(parsed)
            if found and not prefix:
                prefix = found
        return CallFacts(
            method=method,
            body_keys=body_keys,
            query_keys=query_keys,
            prefix=prefix,
            established=True,
        )

    def _body_keys_of(self, text: str, site: int) -> tuple[str, ...]:
        """Body keys of a payload value.

        Accepts an object literal (or ``JSON.stringify`` of one), an options
        object whose ``data``/``body`` member carries the payload next to
        another options key, or an identifier bound to ONE visible object
        literal in the scope of the call. Anything else yields no keys.
        """
        stripped = text.strip()
        if stripped.startswith("JSON.stringify(") and stripped.endswith(")"):
            stripped = stripped[len("JSON.stringify(") : -1].strip()
        if stripped.startswith("{"):
            parsed = parse_object_literal(stripped)
            if parsed is None:
                return ()
            has_payload = any(
                member.key in ("data", "body")
                for member in parsed.members
                if member.key is not None
            )
            has_option = any(
                member.key is not None and member.key in _OPTIONS_MARKER_KEYS
                for member in parsed.members
            )
            if has_payload and has_option:
                _present, value = parsed.last_value(("data", "body"))
                if not value:
                    return ()
                return self._body_keys_of(value, site)
            return _object_body_keys(parsed)
        if _IDENT_FULL_RE.match(stripped):
            bound = self._single_object_binding(stripped, site)
            if bound is None:
                return ()
            return _object_body_keys(bound)
        return ()

    def _single_object_binding(self, name: str, offset: int) -> ParsedObject | None:
        """The object literal bound to *name* visible at *offset*, when unambiguous.

        Exactly ONE assignment of *name* must be visible in the scope of the
        call or an enclosing one, the name must not be a parameter shadowing
        it, and the initializer must be an object literal. Anything else (zero
        or several assignments, a call, a parameter) yields ``None``.
        """
        positions = self._assign_positions_for(name)
        if not positions:
            return None
        index = self._scopes.innermost(offset)
        while True:
            if index >= 0 and name in self._scope_params(index):
                return None  # a parameter shadows every outer definition
            low = self._scopes.starts[index] if index >= 0 else 0
            high = self._scopes.ends[index] if index >= 0 else len(self.source)
            found = [
                pos
                for pos in positions
                if low <= pos < high
                and pos < offset
                and self._scopes.innermost(pos) == index
            ]
            if found:
                if len(found) != 1:
                    return None  # reassigned: ambiguous
                return self._object_initializer_at(found[0])
            if index < 0:
                return None
            index = self._scopes.parents[index]

    def _object_initializer_at(self, assign_pos: int) -> ParsedObject | None:
        """Parsed object literal directly assigned by the ``name =`` at *assign_pos*."""
        source = self.source
        length = len(source)
        pos = assign_pos
        while pos < length and source[pos] != "=":
            char = source[pos]
            if char in _WS_CHARS or char.isalnum() or char in "_$":
                pos += 1
                continue
            return None
        if pos >= length:
            return None
        pos += 1
        while pos < length and source[pos] in _WS_CHARS:
            pos += 1
        if pos >= length or source[pos] != "{":
            return None
        close = self._braces.closing(pos)
        if close < 0:
            return None
        return parse_object_literal(source[pos : close + 1])

    # -- wrapper resolution ------------------------------------------------------

    def _wrapper_facts(
        self,
        name: str,
        args: tuple[tuple[int, int], ...],
        url_index: int,
        call_close: int,
        *,
        hop: int,
        seen: frozenset[tuple[int, int]],
    ) -> CallFacts | None:
        if hop > MAX_WRAPPER_HOPS:
            return None
        # Visibility is decided at the call site (its closing parenthesis sits
        # inside every scope the call can see).
        span = self._visible_binding(name, call_close)
        if span is None:
            return None
        key = (span.start, span.end)
        if key in seen:
            return None
        shape = self._wrapper_shape(span)
        if shape is None:
            return None
        if url_index >= len(shape.params):
            return None
        url_param = shape.params[url_index]
        arg_map = {param: args[index] for index, param in enumerate(shape.params) if index < len(args)}
        facts = self._expr_facts(shape.ret, url_param, arg_map, hop, seen | {key})
        if facts is None:
            return None
        if shape.returns_function and not facts.body_keys:
            facts = self._curried_body(facts, shape, url_param, call_close)
        return facts

    def _expr_facts(
        self,
        expr: tuple[int, int],
        url_param: str,
        arg_map: dict[str, tuple[int, int]],
        hop: int,
        seen: frozenset[tuple[int, int]],
    ) -> CallFacts | None:
        """Facts of the HTTP call inside a wrapper's returned expression."""
        node = self._call_using(expr, url_param)
        if node is None:
            return None
        open_pos = self._parens.starts[node]
        close_pos = self._parens.ends[node]
        _start, callee_raw = self._callee_span(open_pos)
        callee = _parse_callee(callee_raw)
        if callee is None:
            return None
        args = self._arguments(open_pos, close_pos)
        if not args:
            return None
        url_index = None
        for index, span in enumerate(args):
            if self.source[span[0] : span[1]].strip() == url_param:
                url_index = index
                break
        if url_index is None:
            return None
        facts = self._classify(callee, args, url_index, arg_map, open_pos, close_pos, None)
        if facts is None and not callee.receiver:
            facts = self._wrapper_facts(
                callee.tail, args, url_index, close_pos, hop=hop + 1, seen=seen
            )
        if facts is None:
            return None
        return self._with_operation_name(facts, open_pos, close_pos, args, arg_map)

    def _call_using(self, expr: tuple[int, int], ident: str) -> int | None:
        """Innermost call pair inside *expr* with an argument exactly *ident*.

        An occurrence of *ident* inside a function/arrow nested in *expr* (a
        callback) is not this expression's argument, so it never resolves the
        call the wrapper sends the URL to.
        """
        source = self.source
        low, high = expr
        if low >= high:
            return None
        pattern = self._ident_re_cache.get(ident)
        if pattern is None:
            pattern = re.compile(rf"(?<![\w$]){re.escape(ident)}(?![\w$])")
            self._ident_re_cache[ident] = pattern
        expr_function = self._functions.innermost(low)
        best: int | None = None
        best_size = 0
        for examined, match in enumerate(pattern.finditer(source, low, high)):
            if examined >= MAX_PARAM_OCCURRENCES:
                break
            if self._functions.innermost(match.start()) != expr_function:
                continue
            node = self._parens.innermost(match.start())
            for _ in range(MAX_CONTEXT_DEPTH):
                if node < 0:
                    break
                open_pos = self._parens.starts[node]
                close_pos = self._parens.ends[node]
                if open_pos < low or close_pos > high:
                    break
                args = self._arguments(open_pos, close_pos)
                if args and any(source[s:e].strip() == ident for s, e in args):
                    size = close_pos - open_pos
                    if best is None or size < best_size:
                        best = node
                        best_size = size
                    break
                node = self._parens.parents[node]
        return best

    def _curried_body(
        self,
        facts: CallFacts,
        shape: _WrapperShape,
        url_param: str,
        call_close: int,
    ) -> CallFacts:
        """Body keys of a curried call when the wrapper shows the body param."""
        second = self._second_call(call_close)
        if second is None:
            return facts
        second_args = self._arguments(second[0], second[1])
        if not second_args:
            return facts
        body_index = self._curried_body_index(shape.ret, url_param)
        if body_index is None or body_index >= len(second_args):
            return facts
        body_span = second_args[body_index]
        keys = self._body_keys_of(
            self.source[body_span[0] : body_span[1]], body_span[0]
        )
        if not keys:
            return facts
        return replace(facts, body_keys=keys, established=True)

    def _curried_body_index(self, ret: tuple[int, int], url_param: str) -> int | None:
        """Index of the inner function parameter the wrapper sends as body."""
        inner = self._function_head(ret[0], ret[1])
        if inner is None:
            return None
        inner_params, inner_expr = inner
        node = self._call_using(inner_expr, url_param)
        if node is None:
            return None
        open_pos = self._parens.starts[node]
        close_pos = self._parens.ends[node]
        _start, callee_raw = self._callee_span(open_pos)
        callee = _parse_callee(callee_raw)
        if callee is None:
            return None
        args = self._arguments(open_pos, close_pos)
        if len(args) < 2:
            return None
        method = _verb_method(callee.tail, has_receiver=bool(callee.receiver))
        if method is None or method not in {"POST", "PUT", "PATCH"}:
            return None
        body_text = self.source[args[1][0] : args[1][1]].strip()
        if body_text in inner_params:
            return inner_params.index(body_text)
        return None

    def _second_call(self, close_pos: int) -> tuple[int, int] | None:
        source = self.source
        pos = close_pos + 1
        while pos < len(source) and source[pos] in _WS_CHARS:
            pos += 1
        if pos >= len(source) or source[pos] != "(":
            return None
        end = self._parens.closing(pos)
        if end < 0:
            return None
        return (pos, end)

    def _wrapper_shape(self, span: Span) -> _WrapperShape | None:
        key = (span.start, span.end)
        if key in self._shape_cache:
            return self._shape_cache[key]
        shape = self._parse_wrapper_shape(span)
        if len(self._shape_cache) >= 20000:
            self._shape_cache.clear()
        self._shape_cache[key] = shape
        return shape

    def _parse_wrapper_shape(self, span: Span) -> _WrapperShape | None:
        source = self.source
        start = span.start
        end = span.end
        if source.startswith("async", start) and not _ident_char_at(source, start + 5):
            k = start + 5
            while k < end and source[k] in _WS_CHARS:
                k += 1
            if source.startswith("function", k) and not _ident_char_at(source, k + 8):
                start = k
            else:
                return None
        if source.startswith("function", start) and not _ident_char_at(source, start + 8):
            pos = start + len("function")
        else:
            match = _IDENT_RE.match(source, start)
            if match is None or match.end() > end:
                return None
            pos = match.end()
            while pos < end and source[pos] in _WS_CHARS:
                pos += 1
            if pos >= end or source[pos] != "=":
                return None
            pos += 1
        head = self._function_head(pos, end)
        if head is None:
            return None
        params, body_expr = head
        trimmed = source[body_expr[0] : body_expr[1]].lstrip()
        returns_function = (
            trimmed.startswith("function")
            or trimmed.startswith("async function")
            or bool(_ARROW_HEAD_RE.match(trimmed))
        )
        return _WrapperShape(params=params, ret=body_expr, returns_function=returns_function)

    def _function_head(
        self, pos: int, limit: int
    ) -> tuple[tuple[str, ...], tuple[int, int]] | None:
        """Parse ``[async] function [name](params){body}`` or an arrow function.

        Returns the plain-identifier parameters and the span of the expression
        the function returns (the single ``return`` expression, or the arrow's
        expression body).
        """
        source = self.source
        while pos < limit and source[pos] in _WS_CHARS:
            pos += 1
        if source.startswith("async", pos) and not _ident_char_at(source, pos + 5):
            k = pos + 5
            while k < limit and source[k] in _WS_CHARS:
                k += 1
            pos = k
        if source.startswith("function", pos) and not _ident_char_at(source, pos + 8):
            pos += 8
            while pos < limit and source[pos] in _WS_CHARS:
                pos += 1
            match = _IDENT_RE.match(source, pos)
            if match is not None and match.end() <= limit:
                pos = match.end()
                while pos < limit and source[pos] in _WS_CHARS:
                    pos += 1
            if pos >= limit or source[pos] != "(":
                return None
            params_end = self._parens.closing(pos)
            if params_end < 0 or params_end > limit:
                return None
            params = self._plain_params(source[pos + 1 : params_end])
            if params is None:
                return None
            pos = params_end + 1
            while pos < limit and source[pos] in _WS_CHARS:
                pos += 1
            if pos >= limit or source[pos] != "{":
                return None
            body_close = self._braces.closing(pos)
            if body_close < 0 or body_close > limit:
                return None
            returns_span = self._single_return(pos, body_close)
            if returns_span is None:
                return None
            return params, returns_span
        # Arrow form.
        if pos < limit and source[pos] == "(":
            params_end = self._parens.closing(pos)
            if params_end < 0 or params_end > limit:
                return None
            params = self._plain_params(source[pos + 1 : params_end])
            if params is None:
                return None
            pos = params_end + 1
        else:
            match = _IDENT_RE.match(source, pos)
            if match is None or match.end() > limit:
                return None
            params = (match.group(0),)
            pos = match.end()
        while pos < limit and source[pos] in _WS_CHARS:
            pos += 1
        if source[pos : pos + 2] != "=>":
            return None
        pos += 2
        while pos < limit and source[pos] in _WS_CHARS:
            pos += 1
        if pos < limit and source[pos] == "{":
            body_close = self._braces.closing(pos)
            if body_close < 0 or body_close > limit:
                return None
            returns_span = self._single_return(pos, body_close)
            if returns_span is None:
                return None
            return params, returns_span
        end = min(limit, span_end_statement(source, pos, limit))
        return params, (pos, end)

    @staticmethod
    def _plain_params(text: str) -> tuple[str, ...] | None:
        params: list[str] = []
        for piece in text.split(","):
            name = piece.strip()
            if not name:
                continue
            if "=" in name:
                name = name.split("=", 1)[0].strip()
            if not _IDENT_FULL_RE.match(name):
                return None
            params.append(name)
        return tuple(params)

    def _single_return(self, body_open: int, body_close: int) -> tuple[int, int] | None:
        """Span of the expression of the ONE top-level ``return`` of a body."""
        source = self.source
        positions: list[int] = []
        for start, end in _code_ranges(
            source, self._spans, self._span_starts, body_open + 1, body_close
        ):
            for match in _RETURN_RE.finditer(source, start, end):
                if match.start() > 0 and source[match.start() - 1] == ".":
                    continue
                node = self._braces.innermost(match.start())
                if node >= 0 and self._braces.starts[node] == body_open:
                    positions.append(match.end())
                    if len(positions) > 1:
                        return None
        if len(positions) != 1:
            return None
        pos = positions[0]
        while pos < body_close and source[pos] in _WS_CHARS:
            pos += 1
        end = span_end_statement(source, pos, body_close)
        return (pos, end)

    # -- bindings ----------------------------------------------------------------

    def _visible_binding(self, name: str, offset: int) -> Span | None:
        """The definition of *name* visible from *offset* (nearest scope)."""
        spans = self.index.bindings.get(name)
        if not spans:
            return None
        call_scope = self._scopes.innermost(offset)
        best: tuple[tuple[int, int], Span] | None = None
        for span in spans:
            if span.start >= offset:
                continue
            index = self._scopes.index_of(span)
            if index < 0:
                continue
            parent = self._scopes.parents[index]
            if parent >= 0 and not self._scopes.contains(parent, offset):
                continue
            if self._param_shadows(name, call_scope, parent):
                continue
            if self._assigned_between(name, span.end, offset):
                continue
            rank = (self._scopes.depths[index], span.start)
            if best is None or rank > best[0]:
                best = (rank, span)
        return best[1] if best is not None else None

    def _scope_applies(self, holder: int, offset: int) -> bool:
        """True when scope *holder* is visible at *offset* (top level always is)."""
        if holder < 0:
            return True
        return self._scopes.contains(holder, offset)

    def _param_shadows(self, name: str, call_scope: int, parent: int) -> bool:
        """True when a parameter of an enclosing scope (below *parent*) is *name*."""
        index = call_scope
        while index >= 0 and index != parent:
            if name in self._scope_params(index):
                return True
            index = self._scopes.parents[index]
        return False

    def _scope_params(self, index: int) -> tuple[str, ...]:
        cached = self._params_cache.get(index)
        if cached is not None:
            return cached
        params = self._params_from_span(self._scopes.starts[index], self._scopes.ends[index])
        self._params_cache[index] = params
        return params

    def _params_from_span(self, start: int, end: int) -> tuple[str, ...]:
        source = self.source
        pos = start
        if source.startswith("async", pos) and not _ident_char_at(source, pos + 5):
            k = pos + 5
            while k < end and source[k] in _WS_CHARS:
                k += 1
            if source.startswith("function", k) and not _ident_char_at(source, k + 8):
                pos = k
            else:
                return ()
        if source.startswith("function", pos) and not _ident_char_at(source, pos + 8):
            pos += 8
            while pos < end and source[pos] in _WS_CHARS:
                pos += 1
            match = _IDENT_RE.match(source, pos)
            if match is not None and match.end() <= end:
                pos = match.end()
                while pos < end and source[pos] in _WS_CHARS:
                    pos += 1
        else:
            match = _IDENT_RE.match(source, pos)
            if match is None or match.end() > end:
                return ()
            pos = match.end()
            while pos < end and source[pos] in _WS_CHARS:
                pos += 1
            if pos >= end or source[pos] != "=":
                return ()
            pos += 1
            while pos < end and source[pos] in _WS_CHARS:
                pos += 1
            if source.startswith("async", pos) and not _ident_char_at(source, pos + 5):
                k = pos + 5
                while k < end and source[k] in _WS_CHARS:
                    k += 1
                if source.startswith("function", k) and not _ident_char_at(source, k + 8):
                    pos = k
            if source.startswith("function", pos) and not _ident_char_at(source, pos + 8):
                pos += 8
                while pos < end and source[pos] in _WS_CHARS:
                    pos += 1
                match = _IDENT_RE.match(source, pos)
                if match is not None and match.end() <= end:
                    pos = match.end()
                    while pos < end and source[pos] in _WS_CHARS:
                        pos += 1
        if pos < end and source[pos] == "(":
            close = self._parens.closing(pos)
            if close < 0 or close > end:
                return ()
            return self._plain_params(source[pos + 1 : close]) or ()
        match = _IDENT_RE.match(source, pos)
        if match is not None and match.end() <= end:
            return (match.group(0),)
        return ()

    def _assigned_between(self, name: str, start: int, offset: int) -> bool:
        """True when *name* is assigned in a visible scope in ``(start, offset)``."""
        if offset <= start:
            return False
        positions = self._assign_positions_for(name)
        if not positions:
            return False
        low = bisect.bisect_right(positions, start)
        high = bisect.bisect_left(positions, offset)
        return any(
            self._scope_applies(self._scopes.innermost(pos), offset)
            for pos in positions[low:high]
        )

    def _assign_positions_for(self, name: str) -> list[int]:
        if self._assign_positions is None:
            positions: dict[str, list[int]] = {}
            for low, high in _code_ranges(
                self.source, self._spans, self._span_starts, 0, len(self.source)
            ):
                for match in _ASSIGN_RE.finditer(self.source, low, high):
                    positions.setdefault(match.group(1), []).append(match.start(1))
            self._assign_positions = positions
        return self._assign_positions.get(name, [])

    # -- operation name ----------------------------------------------------------

    def _with_operation_name(
        self,
        facts: CallFacts,
        open_pos: int,
        close_pos: int,
        args: tuple[tuple[int, int], ...],
        arg_map: dict[str, tuple[int, int]] | None,
    ) -> CallFacts:
        if facts.operation_key:
            return facts
        text = self.source[open_pos:close_pos]
        match = _OPERATION_NAME_RE.search(text) or _GRAPHQL_OP_RE.search(text)
        name = match.group(1) if match else ""
        if not name:
            for span in args:
                arg_text = self._arg_text(span, arg_map).strip()
                for ident in self._operation_name_sources(arg_text):
                    bound = self._bound_string(ident, open_pos)
                    if not bound:
                        continue
                    inner = _OPERATION_NAME_RE.search(bound) or _GRAPHQL_OP_RE.search(bound)
                    if inner:
                        name = inner.group(1)
                        break
                if name:
                    break
        if not name:
            return facts
        return replace(facts, operation_key=name)

    @staticmethod
    def _operation_name_sources(arg_text: str) -> list[str]:
        """Identifiers of an argument whose bound string may carry the GraphQL op."""
        if _IDENT_FULL_RE.match(arg_text):
            return [arg_text]
        if not arg_text.startswith("{"):
            return []
        parsed = parse_object_literal(arg_text)
        if parsed is None:
            return []
        sources: list[str] = []
        for key in ("body", "query", "data", "variables"):
            present, value = parsed.last_value((key,))
            if not present or not value:
                continue
            text = value.strip()
            if text.startswith("JSON.stringify(") and text.endswith(")"):
                text = text[len("JSON.stringify(") : -1].strip()
            if _IDENT_FULL_RE.match(text):
                sources.append(text)
        return sources

    def _bound_string(self, name: str, before: int) -> str:
        """Literal text bound to *name* earlier in the same scope (bounded)."""
        low = max(0, before - 4000)
        pattern = self._bind_re_cache.get(name)
        if pattern is None:
            pattern = re.compile(
                rf"(?<![\w$.]){re.escape(name)}\s*=(?!=)\s*([\"'`])((?:\\.|(?!\1).){{1,400}})\1"
            )
            self._bind_re_cache[name] = pattern
        holder_at_call = self._scopes.innermost(before)
        found = ""
        for match in pattern.finditer(self.source, low, before):
            if self.index.contains_non_code(match.start()):
                continue
            holder = self._scopes.innermost(match.start())
            if holder != holder_at_call and not self._scope_applies(holder, before):
                continue
            found = match.group(2)
        return found
