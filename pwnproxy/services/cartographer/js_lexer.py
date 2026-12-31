"""Single-pass structural lexer for minified JS/TS bundles (pure Python).

No tree-sitter, no C dependencies: one forward scan recognises strings,
comments, template literals (with nested ``${ ... }`` interpolations) and
regex literals versus division, and indexes function declarations and
callable assignments with their balanced ``(start, end)`` spans and the
identifiers they call. Designed to stay in sync on heavily minified code
(comma-separated declarator chains, escaped quotes, unbalanced braces inside
comments) and to degrade gracefully on bundles truncated at 1 MiB.

Complexity: every character is consumed O(1) times by the scan (declaration
bodies are walked once and skipped by the main loop afterwards), so indexing
is linear in the bundle size; lookups into ``non_code_spans`` are binary
search (:func:`bisect`). Parameter lists are skipped by a strictly
read-only scanner that never mutates lexer state and aborts in O(1) on
oversized lists, so nested ``x = (y = (...))`` expressions (Closure/IIFE
bundles) cannot trigger exponential re-scans.
"""

from __future__ import annotations

import bisect
import re
import string
from dataclasses import dataclass

_IDENT_START = frozenset(string.ascii_letters + "_$")
_IDENT_CHARS = frozenset(string.ascii_letters + string.digits + "_$")
_WS = " \t\r\n\f\v"

#: Single-character punctuation units: everything that is NOT whitespace,
#: identifier/number start, quote, backtick or ``/``. Callers walk these with
#: an inline previous-token mark instead of a :meth:`_Lexer._step` call (the
#: hottest branch of a minified bundle is punctuation).
_PUNCT_INLINE = frozenset("()[]{};,.=+-*%<>!&|^~?:@#\\")

#: ASCII digits — a frozenset lookup replaces the per-character ``isdigit()``
#: method call in the unit scanner's dispatch chain.
_DIGITS = frozenset(string.digits)

#: Identifier / number / whitespace runs, matched at C speed instead of
#: character-by-character Python loops.
_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_NUM_RE = re.compile(r"\d[\w.]*")

#: Region starts for :func:`_regions_from`: quoted strings, template literals
#: and comments (a lone ``/`` — division — never matches).
_REGION_START_RE = re.compile(r"""["'`]|//|/\*""")

#: Keywords after which a ``/`` starts a regex literal (not a division).
_REGEX_KEYWORDS = frozenset(
    {
        "return", "case", "throw", "typeof", "instanceof", "in", "of", "new",
        "delete", "void", "do", "else", "yield", "await",
    }
)

#: Punctuation after which a ``/`` starts a regex literal. Everything else
#: meaningful (identifiers, numbers, ``)``, ``]``, ``.``) means division.
_REGEX_PUNCT = frozenset(",(=:[!&|?{};-+*%^~<>")

#: Words that are never call sites (control flow, literals, …).
_CALL_EXCLUDE = frozenset(
    {
        "if", "for", "while", "switch", "catch", "with", "do", "return",
        "typeof", "instanceof", "in", "of", "new", "delete", "void", "yield",
        "await", "function", "else", "try", "finally", "case", "super",
        "this", "null", "true", "false", "undefined", "async",
    }
)

#: Hard cap (characters) on an arrow parameter list ``(...) =>`` / ``[...] =>``.
#: Real parameter lists are short; anything longer is a nested expression
#: (``x = (function () { … })()`` chains) that must abort in O(1) instead of
#: being re-scanned (exponential-blowup guard on Closure/IIFE bundles).
_MAX_ARROW_PARAMS_CHARS = 512

#: Hard cap (characters) on a ``function (…)`` parameter list.
_MAX_FUNC_PARAMS_CHARS = 4096


@dataclass(frozen=True)
class Span:
    """A balanced region of the bundle.

    ``kind`` is one of ``"function"``, ``"arrow"``, ``"string"``,
    ``"comment"``, ``"template"``, ``"regex"``. For declarations,
    ``name`` is the bound identifier and ``callees`` the ordered,
    de-duplicated identifiers called inside the body.
    """

    start: int
    end: int
    kind: str
    name: str = ""
    callees: tuple[str, ...] = ()


class BundleBindingIndex:
    """Result of :func:`index_bundle`: bindings by name + non-code spans.

    ``non_code_spans`` is sorted by start and disjoint (regions nested
    inside a template literal are covered by the outer template span), so
    :meth:`contains_non_code` answers with one binary search.
    """

    def __init__(self, bindings: dict[str, list[Span]], non_code_spans: list[Span]) -> None:
        self.bindings = bindings
        self.non_code_spans = sorted(non_code_spans, key=lambda span: span.start)
        self._starts = [span.start for span in self.non_code_spans]

    def contains_non_code(self, offset: int) -> bool:
        """True when *offset* falls inside a string/comment/template/regex."""
        idx = bisect.bisect_right(self._starts, offset) - 1
        if idx < 0:
            return False
        span = self.non_code_spans[idx]
        return span.start <= offset < span.end

    def non_code_kind(self, offset: int) -> str:
        """Kind of the non-code span covering *offset*, ``""`` for code.

        ``"string"``, ``"comment"``, ``"template"`` and ``"regex"`` are told
        apart so a route literal is recognised as a real string (it always
        sits inside a string span) while a literal inside a COMMENT is not
        code at all.
        """
        idx = bisect.bisect_right(self._starts, offset) - 1
        if idx < 0:
            return ""
        span = self.non_code_spans[idx]
        return span.kind if span.start <= offset < span.end else ""


class _Lexer:
    """Forward scanner shared by the top level and every body walk."""

    def __init__(self, source: str) -> None:
        self.source = source
        self.n = len(source)
        self.bindings: dict[str, list[Span]] = {}
        self.non_code: list[Span] = []
        # Stack of open binding collectors (callee-name lists), innermost last.
        self.collectors: list[list[str]] = []
        # Previous-significant-token state for the regex-vs-division decision.
        self.prev_value = False
        self.prev_punct = ""
        self.prev_word = ""
        # Regions nested inside a template literal are not recorded (the
        # outer template span already covers them).
        self._region_suppress = 0

    # -- state helpers ---------------------------------------------------------

    def _mark_value(self) -> None:
        self.prev_value = True
        self.prev_punct = ""

    def _mark_word(self, word: str) -> None:
        self.prev_value = True
        self.prev_word = word
        self.prev_punct = ""

    def _mark_punct(self, char: str) -> None:
        self.prev_value = False
        self.prev_word = ""
        self.prev_punct = char

    def _regex_allowed(self) -> bool:
        if self.prev_value or self.prev_word:
            return self.prev_word in _REGEX_KEYWORDS
        if self.prev_punct:
            return self.prev_punct in _REGEX_PUNCT
        return True  # start of bundle

    def _record_non_code(self, span: Span) -> None:
        if not self._region_suppress:
            self.non_code.append(span)

    def _record_call(self, word: str) -> None:
        for collector in self.collectors:
            collector.append(word)

    def _register(self, start: int, end: int, kind: str, name: str, callees: list[str]) -> None:
        unique: list[str] = []
        for callee in callees:
            if callee not in unique:
                unique.append(callee)
        self.bindings.setdefault(name, []).append(
            Span(start, end, kind, name, tuple(unique))
        )

    # -- unit scanner ------------------------------------------------------------

    def _step(self, i: int) -> int:
        """Consume the lexical unit starting at *i*; return the next index.

        Branch order is tuned for minified bundles: identifiers first (the
        most common multi-character unit), digits via a frozenset (no
        ``isdigit()`` method call), then regions, then the single-character
        punctuation fall-through (inlined previous-token mark — no method
        call, since punctuation dominates the token stream).
        """
        src = self.source
        n = self.n
        c = src[i]
        if c in _WS:
            return i + 1
        if c in _IDENT_START:
            m = _IDENT_RE.match(src, i)
            j = m.end()
            word = src[i:j]
            k = j
            while k < n and src[k] in _WS:
                k += 1
            nxt = src[k] if k < n else ""
            if word == "function":
                res = self._consume_function_form(i, j)
                if res is not None:
                    return res
            elif word == "async" and self._peek_word(k) == "function":
                res = self._consume_function_form(i, k + len("function"))
                if res is not None:
                    return res
            elif nxt == "(":
                # Call site (unless control-flow keyword or member access).
                if word not in _CALL_EXCLUDE and (i == 0 or src[i - 1] != "."):
                    self._record_call(word)
                self.prev_value = True
                self.prev_word = word
                self.prev_punct = ""
                return j
            elif nxt == "=" and not (k + 1 < n and src[k + 1] == "="):
                res = self._consume_assignment(i, word, k + 1)
                if res is not None:
                    return res
            self.prev_value = True
            self.prev_word = word
            self.prev_punct = ""
            return j
        if c in _DIGITS:
            j = _NUM_RE.match(src, i).end()
            self._mark_value()
            return j
        if c in "\"'":
            j = self._scan_string(i)
            self._record_non_code(Span(i, j, "string"))
            self._mark_value()
            return j
        if c == "`":
            j = self._scan_template(i)
            self._record_non_code(Span(i, j, "template"))
            self._mark_value()
            return j
        if c == "/":
            nxt = src[i + 1] if i + 1 < n else ""
            if nxt == "/":
                j = src.find("\n", i)
                j = n if j < 0 else j
                self._record_non_code(Span(i, j, "comment"))
                return j
            if nxt == "*":
                j = src.find("*/", i + 2)
                j = n if j < 0 else j + 2
                self._record_non_code(Span(i, j, "comment"))
                return j
            if self._regex_allowed():
                j = self._scan_regex(i)
                if j is not None:
                    self._record_non_code(Span(i, j, "regex"))
                    self._mark_value()
                    return j
            self.prev_value = False
            self.prev_word = ""
            self.prev_punct = "/"
            return i + 1
        # Single-character punctuation (hottest branch): inline the mark.
        self.prev_value = False
        self.prev_word = ""
        self.prev_punct = c
        return i + 1

    def _peek_word(self, pos: int) -> str:
        src = self.source
        if pos >= len(src) or src[pos] not in _IDENT_START:
            return ""
        return _IDENT_RE.match(src, pos).group(0)

    # -- region scanners -----------------------------------------------------------

    def _scan_string(self, i: int) -> int:
        src = self.source
        n = self.n
        quote = src[i]
        j = src.find(quote, i + 1)
        if j >= 0 and src.find("\\", i + 1, j) < 0 and src.find("\n", i + 1, j) < 0:
            # Fast path: no escape and no newline before the closing quote —
            # skip the whole literal at C speed (minified bundles are string
            # heavy; the character loop below only pays for escapes).
            return j + 1
        j = i + 1
        while j < n:
            c = src[j]
            if c == "\\":
                j += 2
                continue
            if c == quote:
                return j + 1
            if c == "\n":  # unterminated: tolerate, stop at the newline
                return j
            j += 1
        return n

    def _scan_regex(self, i: int) -> int | None:
        """Scan a regex literal from the opening ``/``; None when it is not one."""
        src = self.source
        n = self.n
        in_class = False
        j = i + 1
        while j < n:
            c = src[j]
            if c == "\\":
                j += 2
                continue
            if c == "\n":
                return None
            if in_class:
                if c == "]":
                    in_class = False
            elif c == "[":
                in_class = True
            elif c == "/":
                j += 1
                while j < n and src[j] in "dgimsuvy":
                    j += 1
                return j
            j += 1
        return None

    def _scan_template(self, i: int) -> int:
        """Scan a template literal; ``${ ... }`` interpolations recurse."""
        src = self.source
        n = self.n
        j = src.find("`", i + 1)
        if j >= 0 and src.find("\\", i + 1, j) < 0 and src.find("${", i + 1, j) < 0:
            # Simple template (no escapes, no interpolation): C-speed skip,
            # no nested regions to suppress.
            return j + 1
        self._region_suppress += 1
        try:
            j = i + 1
            while j < n:
                c = src[j]
                if c == "\\":
                    j += 2
                    continue
                if c == "`":
                    return j + 1
                if c == "$" and src[j + 1 : j + 2] == "{":
                    j = self._scan_interpolation(j + 2)
                    continue
                j += 1
            return n
        finally:
            self._region_suppress -= 1

    def _scan_interpolation(self, pos: int) -> int:
        """Scan code inside ``${ ... }`` up to (and past) the matching ``}``."""
        src = self.source
        n = self.n
        depth = 0
        i = pos
        while i < n:
            c = src[i]
            if c == "}":
                if depth == 0:
                    return i + 1
                depth -= 1
                i = self._step(i)
                continue
            if c == "{":
                depth += 1
                i = self._step(i)
                continue
            i = self._step(i)
        return n

    # -- declaration parsers -------------------------------------------------------

    def _consume_function_form(self, start: int, after_kw: int) -> int | None:
        """Parse ``[async] function [NAME](...) {...}``.

        *after_kw* is the index just past the ``function`` keyword. Returns
        the resume index (past the balanced body) or ``None`` when the
        construct does not complete (caller falls back to plain word).
        """
        src = self.source
        n = self.n
        p = after_kw
        while p < n and src[p] in _WS:
            p += 1
        name = ""
        if p >= n or src[p] != "(":
            if p < n and src[p] in _IDENT_START:
                j = p + 1
                while j < n and src[j] in _IDENT_CHARS:
                    j += 1
                name = src[p:j]
                p = j
                while p < n and src[p] in _WS:
                    p += 1
            if p >= n or src[p] != "(":
                return None
        p = self._scan_param_list_readonly(p, "(", ")", _MAX_FUNC_PARAMS_CHARS)
        if p is None:
            return None
        while p < n and src[p] in _WS:
            p += 1
        if p >= n or src[p] != "{":
            return None
        self.collectors.append([])
        body_end = self._walk_body(p)
        callees = self.collectors.pop()
        if name:
            self._register(start, body_end, "function", name, callees)
        return body_end

    def _consume_assignment(self, lhs_start: int, word: str, rhs_pos: int) -> int | None:
        """Parse ``WORD = <callable>``; register the binding and return the resume
        index, or ``None`` when the RHS is not a callable construct."""
        src = self.source
        n = self.n
        p = rhs_pos
        while p < n and src[p] in _WS:
            p += 1
        if src[p : p + 5] == "async":
            p += 5
            while p < n and src[p] in _WS:
                p += 1
        kind = "function"
        if src[p : p + 8] == "function":
            p += 8
            while p < n and src[p] in _WS:
                p += 1
            if p < n and src[p] in _IDENT_START:  # optional inner name (ignored)
                j = p + 1
                while j < n and src[j] in _IDENT_CHARS:
                    j += 1
                p = j
                while p < n and src[p] in _WS:
                    p += 1
            if p >= n or src[p] != "(":
                return None
            p = self._scan_param_list_readonly(p, "(", ")", _MAX_FUNC_PARAMS_CHARS)
            if p is None:
                return None
            while p < n and src[p] in _WS:
                p += 1
            if p >= n or src[p] != "{":
                return None
            self.collectors.append([])
            body_end = self._walk_body(p)
            callees = self.collectors.pop()
            self._register(lhs_start, body_end, kind, word, callees)
            return body_end
        # Arrow function: parameters, then `=>`, then block or expression body.
        # The parameter list is skipped strictly read-only (see
        # ``_scan_param_list_readonly``): an RHS that turns out not to be a
        # callable must never rescan — or mutate state over — an arbitrary
        # nested expression.
        head = src[p] if p < n else ""
        if head == "(":
            params_end = self._scan_param_list_readonly(
                p, "(", ")", _MAX_ARROW_PARAMS_CHARS
            )
        elif head == "[":  # destructuring pattern
            params_end = self._scan_param_list_readonly(
                p, "[", "]", _MAX_ARROW_PARAMS_CHARS
            )
        elif head in _IDENT_START:  # bare identifier parameter
            params_end = p + 1
            while params_end < n and src[params_end] in _IDENT_CHARS:
                params_end += 1
        else:
            params_end = None
        if params_end is None:
            return None
        p = params_end
        while p < n and src[p] in _WS:
            p += 1
        if src[p : p + 2] != "=>":
            return None
        p += 2
        while p < n and src[p] in _WS:
            p += 1
        kind = "arrow"
        if p < n and src[p] == "{":
            self.collectors.append([])
            body_end = self._walk_body(p)
            callees = self.collectors.pop()
            self._register(lhs_start, body_end, kind, word, callees)
            return body_end
        self.collectors.append([])
        stop, _resume = self._walk_expression(p)
        callees = self.collectors.pop()
        self._register(lhs_start, stop, kind, word, callees)
        return stop if stop > rhs_pos else rhs_pos + 1

    def _scan_param_list_readonly(
        self, p: int, open_ch: str, close_ch: str, max_chars: int
    ) -> int | None:
        """Read-only skip of a balanced parameter list starting at *open_ch*.

        Returns the index past the matching closer, or ``None``. This scanner
        NEVER calls :meth:`_step` and never mutates lexer state (bindings,
        non-code spans, collectors, previous-token markers): an ``x = (…)``
        assignment whose right-hand side turns out not to be a callable must
        not pay for — or desync from — re-scanning an arbitrary expression.
        String literals, comments and simple template literals are skipped so
        their content cannot unbalance the depth counter. Two O(1) aborts
        keep pathological bundles (deeply nested IIFE chains) linear: past
        *max_chars* characters, and at a ``;`` at depth 1 (a statement
        separator means the region is a body, not a parameter list).
        """
        src = self.source
        n = self.n
        if p >= n or src[p] != open_ch:
            return None
        depth = 0
        i = p
        while i < n:
            if i - p > max_chars:
                return None
            c = src[i]
            if c in "\"'":
                quote = c
                i += 1
                while i < n:
                    ch = src[i]
                    if ch == "\\":
                        i += 2
                        continue
                    i += 1
                    if ch == quote or ch == "\n":
                        break
                continue
            if c == "`":
                i += 1
                while i < n and src[i] != "`":
                    i += 2 if src[i] == "\\" else 1
                i = min(i + 1, n)
                continue
            if c == "/" and i + 1 < n:
                nxt = src[i + 1]
                if nxt == "/":
                    j = src.find("\n", i)
                    i = n if j < 0 else j
                    continue
                if nxt == "*":
                    j = src.find("*/", i + 2)
                    i = n if j < 0 else j + 2
                    continue
            if c in "([{":
                depth += 1
                i += 1
                continue
            if c in ")]}":
                depth -= 1
                if depth == 0:
                    return i + 1
                if depth < 0:
                    return None
                i += 1
                continue
            if c == ";" and depth == 1:
                return None
            i += 1
        return None

    # -- body walkers ----------------------------------------------------------------

    def _walk_body(self, open_pos: int) -> int:
        """Walk a ``{ ... }`` block from *open_pos*; return the index past the
        matching ``}`` (EOF-tolerant for truncated bundles)."""
        src = self.source
        n = self.n
        depth = 0
        i = open_pos
        step = self._step
        while i < n:
            c = src[i]
            if c == "{":
                depth += 1
                self.prev_value = False
                self.prev_word = ""
                self.prev_punct = c
                i += 1
                continue
            if c == "}":
                depth -= 1
                if depth == 0:
                    return i + 1
                self.prev_value = False
                self.prev_word = ""
                self.prev_punct = c
                i += 1
                continue
            if c in _PUNCT_INLINE:
                # Inline the single-character punctuation mark (hottest
                # branch): identical state effect to ``step(i)``.
                self.prev_value = False
                self.prev_word = ""
                self.prev_punct = c
                i += 1
                continue
            i = step(i)
        return n

    def _walk_expression(self, pos: int) -> tuple[int, int]:
        """Walk an expression-arrow body; return ``(stop, resume)``.

        Stops at a top-level `` , ; ) ] } `` or newline (the terminator is
        left for the caller to process), or at EOF for truncated bundles.
        """
        src = self.source
        n = self.n
        depth = 0
        i = pos
        while i < n:
            c = src[i]
            if c in "([{":
                depth += 1
                i = self._step(i)
                continue
            if c in ")]}":
                if depth == 0:
                    return i, i
                depth -= 1
                i = self._step(i)
                continue
            if c in ",;\n" and depth == 0:
                return i, i
            i = self._step(i)
        return n, n


# -- Public API ---------------------------------------------------------------------


def index_bundle(source: str) -> BundleBindingIndex:
    """Index every function declaration / callable assignment in *source*."""
    lexer = _Lexer(source)
    i = 0
    n = lexer.n
    step = lexer._step
    while i < n:
        c = source[i]
        if c in _WS:
            i += 1
            continue
        if c in _PUNCT_INLINE:
            # Inline the single-character punctuation mark (hottest branch).
            lexer.prev_value = False
            lexer.prev_word = ""
            lexer.prev_punct = c
            i += 1
            continue
        new_i = step(i)
        i = new_i if new_i > i else i + 1  # defensive: always make progress
    return BundleBindingIndex(lexer.bindings, lexer.non_code)


def _span_distance(span: Span, pos: int) -> int:
    if span.start <= pos < span.end:
        return 0
    return min(abs(span.start - pos), abs(span.end - pos))


def resolve_callback_hops(
    source: str,
    index: BundleBindingIndex,
    callback_ident: str,
    *,
    anchor_offset: int = 0,
    max_hops: int = 2,
    max_total_chars: int = 2400,
) -> tuple[str, int]:
    """Resolve a callback identifier to its definition and its callees' definitions.

    Hop 1 is the callback's own code. Each further hop resolves the
    identifiers called inside the previous hop's body that exist in the
    index (never exceeding *max_hops* levels nor *max_total_chars* joined
    characters). When a minified name collides, the binding closest to
    *anchor_offset* wins; unique names are searched across the whole file.

    Returns:
        ``(joined_resolved_code, hops_resolved)`` — ``("", 0)`` when the
        identifier has no binding in the index. *hops_resolved* counts the
        definitions resolved (the root counts as hop 1).
    """
    candidates = index.bindings.get(callback_ident)
    if not candidates:
        return "", 0

    def pick(spans: list[Span], near: int) -> Span:
        if len(spans) == 1:
            return spans[0]
        return min(spans, key=lambda span: _span_distance(span, near))

    root = pick(candidates, anchor_offset)
    snippets = [source[root.start : root.end]]
    total = len(snippets[0])
    hops = 1
    resolved = {callback_ident}
    frontier = [root]
    for _level in range(max(0, max_hops) - 1):
        next_frontier: list[Span] = []
        budget_hit = False
        for span in frontier:
            for callee in span.callees:
                if callee in resolved:
                    continue
                targets = index.bindings.get(callee)
                if not targets:
                    continue
                chosen = pick(targets, span.end)
                snippet = source[chosen.start : chosen.end]
                if total + len(snippet) + 1 > max_total_chars:
                    budget_hit = True
                    continue
                resolved.add(callee)
                snippets.append(snippet)
                total += len(snippet) + 1
                hops += 1
                next_frontier.append(chosen)
        if budget_hit or not next_frontier:
            break
        frontier = next_frontier
    return "\n".join(snippets), hops


def _regions_from(source: str, lo: int, hi: int) -> list[tuple[int, int]]:
    """Non-code regions starting in ``[lo, hi)`` (best effort, forward scan).

    Driven by :data:`_REGION_START_RE`: plain code between regions is skipped
    at C speed instead of a per-character Python loop (the window snap calls
    this over several KiB per slice).
    """
    regions: list[tuple[int, int]] = []
    n = len(source)
    i = max(0, lo)
    limit = min(n, hi)
    while i < limit:
        m = _REGION_START_RE.search(source, i, limit)
        if m is None:
            break
        i = m.start()
        c = source[i]
        if c in "\"'":
            quote = c
            j = i + 1
            while j < n:
                if source[j] == "\\":
                    j += 2
                    continue
                if source[j] == quote or source[j] == "\n":
                    j += 1
                    break
                j += 1
            regions.append((i, j))
            i = j
            continue
        if c == "`":
            j = i + 1
            while j < n and source[j] != "`":
                j += 2 if source[j] == "\\" else 1
            regions.append((i, min(j + 1, n)))
            i = min(j + 1, n)
            continue
        if source[i + 1 : i + 2] == "/":
            j = source.find("\n", i)
            j = n if j < 0 else j
            regions.append((i, j))
            i = j
            continue
        if source[i + 1 : i + 2] == "*":
            j = source.find("*/", i + 2)
            j = n if j < 0 else j + 2
            regions.append((i, j))
            i = j
            continue
        # Unreachable for regex matches (only quotes/backticks/comment starts
        # match), kept as a progress guarantee.
        i = m.end() if m.end() > i else i + 1
    return regions


def balanced_window(
    source: str,
    anchor_offset: int,
    pre_chars: int = 220,
    max_chars: int = 750,
) -> tuple[int, int, str]:
    """Readable window around *anchor_offset* that avoids splitting regions.

    Boundaries are snapped outward to the start/end of any string, comment,
    template or regex the raw window would cut in half ("when avoidable":
    regions beginning more than 8 KiB before the anchor are not detected).
    Snapping may overshoot *max_chars* by up to 8 KiB rather than cut a
    region; the returned text is always ``source[start:end]``.
    """
    n = len(source)
    anchor = max(0, min(anchor_offset, n))
    start = max(0, anchor - pre_chars)
    end = min(n, start + max_chars)
    for _ in range(3):  # snap until stable (rarely more than one pass)
        changed = False
        for region_start, region_end in _regions_from(source, max(0, start - 8192), end):
            if region_start <= start < region_end and region_start < start:
                start = region_start
                changed = True
            if region_start < end <= region_end and end < region_end:
                end = region_end
                changed = True
        if not changed:
            break
    if end - start > max_chars + 8192:  # pathological overshoot guard
        end = min(n, start + max_chars + 8192)
    return start, end, source[start:end]