"""Compiled matching of URLs against the scope gate's glob patterns.

``ScopeConfig`` decides, through :func:`matches_in_scope` and
:func:`matches_out_of_scope`, whether a URL may be touched and whether an
``out_of_scope`` rule excludes it. It runs for every captured flow and for
every route of the map, so walking the pattern list with ``fnmatch`` on every
check is too slow with hundreds of patterns. This module compiles each pattern
list **once per content** (the tuple of patterns) and evaluates the same rule:

* Whole-string ``fnmatch`` (``out_of_scope`` and the legacy guard of
  ``in_scope``) with ``os.path.normcase`` on both sides, like ``fnmatch`` does:
  case-insensitive and ``/`` turned into ``\\`` on Windows, case-sensitive on
  POSIX. A ``*.x`` pattern also matches the apex ``x``: the leading ``*.`` is
  removed exactly once, producing one extra variant, so ``*.*.x`` still
  requires a dot before ``x``.
* Component-wise ``in_scope`` matching (case-sensitive ``fnmatchcase``):
  scheme (when the pattern carries one), hostname or ``host:port`` (when the
  pattern names a port) and path plus query (when the pattern carries a path).
  A non-empty ``in_scope`` pattern must pass both the legacy guard and the
  component checks.

A pattern is classified once: constants go to a set, ``*.tail`` patterns to a
suffix table checked at every dot of the candidate, and the rest into
:class:`_AnchorIndex`, which compiles each pattern with ``fnmatch.translate``
(atomic groups since Python 3.12, so a user-supplied or Burp-imported pattern
cannot trigger exponential backtracking) and buckets it by its literal tail or
prefix so a check only tests the few patterns whose anchor the candidate has.

The cache is keyed by content and bounded. It never mutates a compiled object,
so lookups from the event loop and from worker threads see a finished matcher
or none at all.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Sequence
from fnmatch import fnmatch, fnmatchcase
from fnmatch import translate as _fnmatch_translate
from functools import lru_cache
from typing import cast
from urllib.parse import urlparse, urlsplit

#: Callable normalizing one side of a whole-string match (``fnmatch`` applies
#: it to both sides on every platform).
NormCase = Callable[[str], str]

#: Normalization used by every whole-string match. ``os.path.normcase`` is
#: ``ntpath.normcase`` on Windows (lowercases and turns ``/`` into ``\\``) and
#: ``posixpath.normcase`` on POSIX (identity). Tests swap it to exercise both
#: platforms; compiled matchers keep the function they were built with.
normcase: NormCase = os.path.normcase

#: Upper bound of compiled pattern lists kept in memory. One entry per distinct
#: ``(patterns tuple, normcase)``; the scope is replaced as a whole when the
#: user edits it, so a handful of entries is the norm.
_CACHE_SIZE = 128

#: ``(netloc, hostname, full URL)`` candidates of the legacy matcher.
_Candidates = tuple[str, str, str]

#: ``(scheme, hostname, port, path, query)`` of a URL the gate may inspect.
_UrlComponents = tuple[str, str, str | None, str, str]

_MatchFn = Callable[[str], re.Match[str] | None]

#: Exceptions a rejected pattern can raise while compiling. Falling back to
#: the interpreter's ``fnmatch`` keeps the outcome identical to the slow rule.
_COMPILE_ERRORS = (re.error, ValueError, TypeError, OverflowError, RecursionError)


def _has_glob_chars(text: str) -> bool:
    """Whether *text* contains an ``fnmatch`` wildcard (``*``, ``?`` or ``[``)."""
    return "*" in text or "?" in text or "[" in text


def _apex_variants(pattern: str) -> tuple[str, ...]:
    """Return *pattern* plus the apex form of ``*.x`` (``x``), as ``_match`` does."""
    if pattern.startswith("*."):
        return pattern, pattern[2:]
    return (pattern,)


def _literal_bounds(pattern: str) -> tuple[int, int]:
    """Return the literal prefix length and the literal tail start of a glob.

    The scan follows ``fnmatch``'s bracket rule: a ``[`` with no closing ``]``
    is a literal character, not a wildcard. For a pattern with no wildcard at
    all the prefix is the whole pattern and the tail starts at zero.
    """
    n = len(pattern)
    first_wild: int | None = None
    last_wild_end = 0
    i = 0
    while i < n:
        char = pattern[i]
        if char in "*?":
            if first_wild is None:
                first_wild = i
            i += 1
            last_wild_end = i
        elif char == "[":
            j = i + 1
            if j < n and pattern[j] == "!":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                # Unclosed class: fnmatch treats the '[' as a literal.
                i += 1
            else:
                if first_wild is None:
                    first_wild = i
                i = j + 1
                last_wild_end = i
        else:
            i += 1
    prefix_len = n if first_wild is None else first_wild
    return prefix_len, last_wild_end


class _AnchorIndex[Entry]:
    """General glob patterns indexed by a literal anchor they must satisfy.

    A full-string glob match implies that the candidate starts with the
    pattern's literal prefix (before its first wildcard) and ends with its
    literal tail (after its last wildcard). Patterns are bucketed by one of
    those anchors, so a candidate only tests the few patterns whose anchor it
    actually satisfies. Patterns with neither anchor are always tested.
    """

    __slots__ = ("_always", "_prefix_maps", "_tail_maps")
    _always: list[tuple[_CompiledRegex, Entry]]
    _prefix_maps: dict[int, dict[str, list[tuple[_CompiledRegex, Entry]]]]
    _tail_maps: dict[int, dict[str, list[tuple[_CompiledRegex, Entry]]]]

    def __init__(self) -> None:
        self._always = []
        self._prefix_maps = {}
        self._tail_maps = {}

    def add(self, pattern: str, entry: Entry) -> None:
        """Index *entry* under *pattern*'s literal tail, prefix or neither."""
        item = (_CompiledRegex(_fnmatch_translate(pattern)), entry)
        prefix_len, tail_start = _literal_bounds(pattern)
        tail = pattern[tail_start:]
        if tail:
            table = self._tail_maps.setdefault(len(tail), {})
            table.setdefault(tail, []).append(item)
        elif prefix_len:
            prefix = pattern[:prefix_len]
            table = self._prefix_maps.setdefault(prefix_len, {})
            table.setdefault(prefix, []).append(item)
        else:
            self._always.append(item)

    def find(self, candidate: str) -> list[Entry]:
        """Entries whose pattern matches *candidate*."""
        found: list[Entry] = []
        size = len(candidate)
        for length, table in self._tail_maps.items():
            if length <= size:
                for compiled, entry in table.get(candidate[size - length :], ()):
                    if compiled.matches(candidate):
                        found.append(entry)
        for length, table in self._prefix_maps.items():
            if length <= size:
                for compiled, entry in table.get(candidate[:length], ()):
                    if compiled.matches(candidate):
                        found.append(entry)
        for compiled, entry in self._always:
            if compiled.matches(candidate):
                found.append(entry)
        return found

    def matches(self, candidate: str) -> bool:
        """Whether any indexed pattern matches *candidate*."""
        size = len(candidate)
        for length, table in self._tail_maps.items():
            if length <= size:
                for compiled, _ in table.get(candidate[size - length :], ()):
                    if compiled.matches(candidate):
                        return True
        for length, table in self._prefix_maps.items():
            if length <= size:
                for compiled, _ in table.get(candidate[:length], ()):
                    if compiled.matches(candidate):
                        return True
        return any(compiled.matches(candidate) for compiled, _ in self._always)


def _candidates(url: str) -> _Candidates:
    """Return ``(netloc, hostname, full URL)`` candidates of the legacy matcher.

    ``netloc`` is as parsed (userinfo and port kept), ``hostname`` drops the
    port and userinfo, and the full URL keeps Burp-style shapes. Raises
    ``ValueError`` for a URL ``urlparse`` cannot read.
    """
    parsed = urlparse(url)
    netloc = parsed.netloc or ""
    host = parsed.hostname or ""
    return netloc, host, url


class _CompiledRegex:
    """One compiled ``fnmatch`` pattern, matched from the start of the text."""

    __slots__ = ("_match",)
    _match: _MatchFn

    def __init__(self, translated: str) -> None:
        self._match = re.compile(translated).match

    def matches(self, text: str) -> bool:
        """Whether *text* matches the whole pattern."""
        return self._match(text) is not None


class _GlobSet:
    """A set of whole-string glob patterns matched against one normalized text.

    Constant patterns are a set lookup, ``*.tail`` patterns mean "ends with
    ``.tail``" and are checked at each dot of the candidate, and the rest are
    indexed by :class:`_AnchorIndex`. Patterns passed here are already
    normalized and already include their apex variants: the root ``tail`` of
    ``*.tail`` arrives as its own literal, so a suffix never matches the apex
    on its own (``*.*.x`` yields the variant ``*.x``, which must not match
    ``x``).
    """

    __slots__ = ("_general", "_literals", "_suffixes")
    _general: _AnchorIndex[None]
    _literals: set[str]
    _suffixes: set[str]

    def __init__(self, patterns: Sequence[str]) -> None:
        literals: set[str] = set()
        suffixes: set[str] = set()
        general: _AnchorIndex[None] = _AnchorIndex()
        seen_general: set[str] = set()
        for pattern in patterns:
            if not _has_glob_chars(pattern):
                literals.add(pattern)
            elif pattern.startswith("*.") and not _has_glob_chars(pattern[2:]):
                suffixes.add(pattern[2:])
            elif pattern not in seen_general:
                seen_general.add(pattern)
                general.add(pattern, None)
        self._literals = literals
        self._suffixes = suffixes
        self._general = general

    def matches(self, candidate: str) -> bool:
        """Whether *candidate* matches any pattern in the set."""
        if candidate in self._literals:
            return True
        suffixes = self._suffixes
        if suffixes:
            index = candidate.find(".")
            while index != -1:
                if candidate[index + 1 :] in suffixes:
                    return True
                index = candidate.find(".", index + 1)
        return self._general.matches(candidate)


class _OutOfScopeMatcher:
    """Compiled ``out_of_scope`` patterns (whole-string, ``normcase``)."""

    __slots__ = ("_globs", "_norm")
    _globs: _GlobSet
    _norm: NormCase

    def __init__(self, patterns: Sequence[str], norm: NormCase) -> None:
        expanded: list[str] = []
        for pattern in patterns:
            expanded.extend(_apex_variants(norm(pattern)))
        self._globs = _GlobSet(expanded)
        self._norm = norm

    def matches(self, url: str) -> bool:
        """Whether any pattern matches the URL's netloc, host or full URL."""
        try:
            netloc, host, full = _candidates(url)
        except ValueError:
            return False
        globs = self._globs
        norm = self._norm
        return globs.matches(norm(netloc)) or globs.matches(norm(host)) or globs.matches(norm(full))


class _InScopePattern:
    """One compiled ``in_scope`` pattern: its parts and the legacy guard."""

    __slots__ = ("host", "legacy", "path", "port_required", "scheme")
    host: str
    legacy: _GlobSet
    path: _CompiledRegex | None
    port_required: bool
    scheme: _CompiledRegex | None

    def __init__(self, text: str, norm: NormCase) -> None:
        self.legacy = _GlobSet(_apex_variants(norm(text.lower())))
        rest = text
        scheme: _CompiledRegex | None = None
        if "://" in text:
            scheme_pattern, _, rest = text.partition("://")
            scheme = _CompiledRegex(_fnmatch_translate(scheme_pattern.lower()))
        host_pattern: str
        path: _CompiledRegex | None = None
        if "/" in rest:
            host_part, _, path_rest = rest.partition("/")
            path = _CompiledRegex(_fnmatch_translate("/" + path_rest))
            host_pattern = host_part
        else:
            host_pattern = rest
        host = host_pattern.strip().lower()
        self.scheme = scheme
        self.path = path
        self.host = host
        self.port_required = ":" in host and not host.startswith("[")


class _HostIndex:
    """``in_scope`` patterns indexed by their host part.

    A pattern's host part is compared with ``fnmatchcase`` to the URL hostname,
    or to ``hostname:port`` when the pattern names a port. Constant hosts are
    a dict lookup, ``*.tail`` hosts (taken from the pattern itself, apex
    included) a suffix lookup checked at every dot of the target, and the rest
    go to :class:`_AnchorIndex` under each of their apex variants.
    """

    __slots__ = ("_general", "_literals", "_suffixes")
    _general: _AnchorIndex[_InScopePattern]
    _literals: dict[str, list[_InScopePattern]]
    _suffixes: dict[str, list[_InScopePattern]]

    def __init__(self) -> None:
        self._literals = {}
        self._suffixes = {}
        self._general = _AnchorIndex()

    def add(self, record: _InScopePattern) -> None:
        """Index one record by its host pattern."""
        host = record.host
        if not _has_glob_chars(host):
            self._literals.setdefault(host, []).append(record)
        elif host.startswith("*.") and not _has_glob_chars(host[2:]):
            self._suffixes.setdefault(host[2:], []).append(record)
        else:
            for variant in _apex_variants(host):
                self._general.add(variant, record)

    def find(self, target: str) -> list[_InScopePattern]:
        """Records whose host pattern matches *target*."""
        found: list[_InScopePattern] = []
        bucket = self._literals.get(target)
        if bucket:
            found.extend(bucket)
        suffixes = self._suffixes
        if suffixes:
            bucket = suffixes.get(target)
            if bucket:
                found.extend(bucket)
            index = target.find(".")
            while index != -1:
                bucket = suffixes.get(target[index + 1 :])
                if bucket:
                    found.extend(bucket)
                index = target.find(".", index + 1)
        found.extend(self._general.find(target))
        return found


def _url_components(url: str) -> _UrlComponents | None:
    """Return ``(scheme, hostname, port, path, query)`` for *url*.

    ``None`` when the authority cannot be trusted (a backslash, an empty or
    non-numeric port, a malformed host), so the scope fails closed.
    """
    if not url:
        return None
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return None
    netloc = parsed.netloc or ""
    if "\\" in netloc:
        return None
    authority = netloc.rsplit("@", 1)[-1]
    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            return None
        remainder = authority[end + 1 :]
        if remainder.startswith(":"):
            port_text: str | None = remainder[1:]
        elif remainder:
            return None
        else:
            port_text = None
    elif ":" in authority:
        host_part, port_text = authority.rsplit(":", 1)
        if ":" in host_part:
            return None
    else:
        port_text = None
    if port_text is not None and (not port_text or not port_text.isdigit()):
        return None
    try:
        hostname = parsed.hostname or ""
        parsed_port = parsed.port
    except ValueError:
        return None
    hostname = hostname.lower()
    port = str(parsed_port) if parsed_port is not None else None
    return (
        parsed.scheme.lower(),
        hostname,
        port,
        parsed.path or "",
        parsed.query or "",
    )


class _InScopeMatcher:
    """Compiled ``in_scope`` patterns."""

    __slots__ = ("_has_patterns", "_host_index", "_hostport_index", "_norm")
    _has_patterns: bool
    _host_index: _HostIndex
    _hostport_index: _HostIndex
    _norm: NormCase

    def __init__(self, patterns: Sequence[str], norm: NormCase) -> None:
        host_index = _HostIndex()
        hostport_index = _HostIndex()
        has_patterns = False
        for pattern in patterns:
            text = pattern.strip()
            if not text:
                continue
            # Any non-empty pattern reaches the legacy guard, which parses the
            # URL with urlparse and may raise ValueError: keep that call even
            # when the record cannot match (empty host part).
            has_patterns = True
            record = _InScopePattern(text, norm)
            if not record.host:
                continue
            if record.port_required:
                hostport_index.add(record)
            else:
                host_index.add(record)
        self._has_patterns = has_patterns
        self._host_index = host_index
        self._hostport_index = hostport_index
        self._norm = norm

    def matches(self, url: str) -> bool:
        """Whether any pattern matches *url* by components and legacy guard."""
        components = _url_components(url)
        if components is None:
            return False
        if not self._has_patterns:
            return False
        scheme, hostname, port, path, query = components
        norm = self._norm
        netloc, parsed_host, full = _candidates(url)
        legacy_candidates = (
            norm(netloc.lower()),
            norm(parsed_host.lower()),
            norm(full.lower()),
        )
        if not hostname:
            return False
        records = self._host_index.find(hostname)
        if port is not None:
            records.extend(self._hostport_index.find(f"{hostname}:{port}"))
        path_target: str | None = None
        for record in records:
            if record.scheme is not None and not record.scheme.matches(scheme):
                continue
            if record.path is not None:
                if path_target is None:
                    path_target = path + (f"?{query}" if query else "")
                if not record.path.matches(path_target):
                    continue
            legacy = record.legacy
            if not (
                legacy.matches(legacy_candidates[0])
                or legacy.matches(legacy_candidates[1])
                or legacy.matches(legacy_candidates[2])
            ):
                continue
            return True
        return False


@lru_cache(maxsize=_CACHE_SIZE)
def _out_of_scope_matcher(patterns: tuple[object, ...], norm: NormCase) -> _OutOfScopeMatcher | None:
    """Compiled :class:`_OutOfScopeMatcher` for *patterns*, or ``None`` to fall back."""
    if not all(isinstance(pattern, str) for pattern in patterns):
        return None
    strings = cast("tuple[str, ...]", patterns)
    try:
        return _OutOfScopeMatcher(strings, norm)
    except _COMPILE_ERRORS:
        return None


@lru_cache(maxsize=_CACHE_SIZE)
def _in_scope_matcher(patterns: tuple[object, ...], norm: NormCase) -> _InScopeMatcher | None:
    """Compiled :class:`_InScopeMatcher` for *patterns*, or ``None`` to fall back."""
    if not all(isinstance(pattern, str) for pattern in patterns):
        return None
    strings = cast("tuple[str, ...]", patterns)
    try:
        return _InScopeMatcher(strings, norm)
    except _COMPILE_ERRORS:
        return None


# --- Slow rule: exact copy of the original per-pattern evaluation, used when a
# --- pattern list cannot be compiled (a non-text pattern from an old
# --- scope.json, or a pattern the regex engine rejects). It keeps the outcome,
# --- including the exception raised, identical to the uncompiled rule.


def _slow_match(pattern: str, target: str) -> bool:
    """Whole-string ``fnmatch`` with the ``*.x`` apex fallback."""
    if fnmatch(target, pattern):
        return True
    return bool(pattern.startswith("*.") and fnmatch(target, pattern[2:]))


def _slow_matches_any_pattern(patterns: Sequence[str], url: str) -> bool:
    """Whether any pattern matches any legacy candidate of *url*."""
    candidates = _candidates(url)
    return any(_slow_match(pattern, candidate) for pattern in patterns for candidate in candidates)


def _slow_matches_out_of_scope(patterns: Sequence[str], url: str) -> bool:
    """Uncompiled ``out_of_scope`` rule (``ValueError`` means no match)."""
    if not patterns:
        return False
    try:
        return _slow_matches_any_pattern(patterns, url)
    except ValueError:
        return False


def _slow_legacy_in_scope_guard(pattern: str, url: str) -> bool:
    """Case-folded legacy match that gates every ``in_scope`` pattern."""
    text = pattern.lower()
    candidates = tuple(candidate.lower() for candidate in _candidates(url))
    return any(_slow_match(text, candidate) for candidate in candidates)


def _slow_host_matches(host_pattern: str, hostname: str, port: str | None) -> bool:
    """``fnmatchcase`` the pattern's host part against the URL hostname or host:port."""
    pattern = host_pattern.strip().lower()
    if not pattern or not hostname:
        return False
    if ":" in pattern and not pattern.startswith("["):
        if port is None:
            return False
        target = f"{hostname}:{port}"
    else:
        target = hostname
    if fnmatchcase(target, pattern):
        return True
    return bool(pattern.startswith("*.") and fnmatchcase(target, pattern[2:]))


def _slow_in_scope_pattern_matches(
    pattern: str,
    components: _UrlComponents,
    url: str,
) -> bool:
    """Match one ``in_scope`` pattern by URL components and the legacy guard."""
    text = (pattern or "").strip()
    if not text:
        return False
    if not _slow_legacy_in_scope_guard(text, url):
        return False
    scheme, hostname, port, path, query = components
    rest = text
    if "://" in text:
        scheme_pattern, _, rest = text.partition("://")
        if not fnmatchcase(scheme, scheme_pattern.lower()):
            return False
    path_pattern: str | None = None
    if "/" in rest:
        host_pattern, _, path_rest = rest.partition("/")
        path_pattern = "/" + path_rest
    else:
        host_pattern = rest
    if not _slow_host_matches(host_pattern, hostname, port):
        return False
    if path_pattern is not None:
        target = path + (f"?{query}" if query else "")
        if not fnmatchcase(target, path_pattern):
            return False
    return True


def _slow_matches_in_scope(patterns: Sequence[str], url: str) -> bool:
    """Uncompiled ``in_scope`` rule."""
    components = _url_components(url)
    if components is None:
        return False
    return any(_slow_in_scope_pattern_matches(pattern, components, url) for pattern in patterns)


# --- Public entry points


def matches_out_of_scope(patterns: Sequence[object], url: str) -> bool:
    """Whether an ``out_of_scope`` pattern list excludes *url*.

    Args:
        patterns: The configured ``out_of_scope`` list. Compiled per content;
            a mutated list is re-read on the next call. Non-text patterns from
            an old ``scope.json`` make the call raise, as the uncompiled rule
            does.
        url: URL to classify.

    Returns:
        ``True`` when any pattern matches the URL netloc, hostname or full URL.
    """
    if not patterns:
        return False
    try:
        matcher = _out_of_scope_matcher(tuple(patterns), normcase)
    except TypeError:
        matcher = None
    if matcher is None:
        return _slow_matches_out_of_scope(cast("Sequence[str]", patterns), url)
    return matcher.matches(url)


def matches_in_scope(patterns: Sequence[object], url: str) -> bool:
    """Whether an ``in_scope`` pattern list includes *url*.

    Args:
        patterns: The configured ``in_scope`` list. Compiled per content; a
            mutated list is re-read on the next call. Non-text patterns from
            an old ``scope.json`` keep the uncompiled rule's outcome (``None``
            matches nothing, anything else raises).
        url: URL to classify.

    Returns:
        ``True`` when any pattern passes both the legacy guard and the
        component checks. URLs with an untrusted authority never match.
    """
    if not patterns:
        return False
    try:
        matcher = _in_scope_matcher(tuple(patterns), normcase)
    except TypeError:
        matcher = None
    if matcher is None:
        return _slow_matches_in_scope(cast("Sequence[str]", patterns), url)
    return matcher.matches(url)
