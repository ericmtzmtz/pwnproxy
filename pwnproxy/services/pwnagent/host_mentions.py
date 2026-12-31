"""Host and secret mentions inside free text (D12/D13).

Two opposite rules share this scan, so it is spelled out here once:

- **``web_search`` (D13)**: a query that carries a detected secret or that names
  ANY host the scope knows about — in scope, the bare apex of a ``*.x`` include,
  or an ``out_of_scope`` host — is refused ALWAYS, whatever the permission mode
  says and even with an explicit approval. Sending the target's name to a third
  party is a leak, and so is sending the name of anything the operator
  explicitly excluded: both reveal what is being hunted.
- **MCP arguments (D12)**: the rule is the operator's scope gate applied to
  every host the arguments name: a host *inside* the scope is allowed (that is
  the job), a host *outside* it — including an excluded host, or anything at
  all while the scope is off or has no include rules — is refused, and a
  secret is refused always. The verdict is the same one the rest of the agent
  work uses: :meth:`~pwnproxy.services.session.manager.ScopeConfig.target_blocked_reason`.

What "names a host" means here:

- every absolute URL (``scheme://...``), before and after percent-decoding;
- a bare token that is shaped like a host: an IP, ``host:port``, ``user@host``,
  ``host/path`` or a dotted name (``api.example.test``). A **file name is not a
  host**: the last segment of a path (``/tmp/report.txt``), a name whose
  extension is one of the short, documented file-extension list below, or a
  plain single word (``notes``) never counts as one;
- everything after percent-decoding once and twice (``api%2Eexample%2Etest``),
  with ``+`` treated as space so a query parameter cannot hide a host.

Secrets: :func:`~pwnproxy.services.hunt.sanitize.sanitize_text` changes text
that carries a credential (session cookie, ``Authorization`` value, a
``password=`` pair). That is the detector: if sanitizing changes the text, a
secret is present.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from pwnproxy.services.hunt.sanitize import normalize_host, sanitize_text
from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.target_policy import TARGET_OUT_OF_SCOPE

#: Schemes that carry a ``//host`` authority form.
_AUTHORITY_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.\-]{1,15}://[^\s\"'<>]+")
#: A bare token that could be ``host[:port][/...]`` or ``user@host``: what
#: :func:`_iter_host_tokens` yields. Kept as a *specification* string (not
#: compiled) so the tests can check the scanner against it; the scanner exists
#: because this pattern has an optional prefix whose backtracking is quadratic
#: on a long run of prefix characters (``'-' * n``). Do not compile it on user
#: text again:
#:
#:     (?:[a-z0-9:_@\-]*[\\/])?[a-z0-9][a-z0-9.\-]{0,252}(?::\d{1,5})?(?:/[^\s"'<>]*)?
#:
#: The leading alternation grabs a whole path (``/tmp/report.txt``) so the token
#: is judged as the last segment of that path, not its first.
_HOST_TOKEN_GRAMMAR = (
    r"(?i)(?:[a-z0-9:_@\-]*[\\/])?[a-z0-9][a-z0-9.\-]{0,252}(?::\d{1,5})?(?:/[^\s\"'<>]*)?"
)
#: The same grammar split in two: the *body* (what :func:`_token_end` asks for)
#: and the *prefix run* (the ``[a-z0-9:_@\-]*`` part, before the separator).
#: ``re`` decides the classes so ``(?i)``, ``\d`` and ``\s`` keep their Unicode
#: meaning; a hand-rolled ASCII table is what made an earlier version lose
#: tokens around ``ı``/``ſ``/``K``/``١``/``\u00a0``.
_TOKEN_BODY_RE = re.compile(
    r"(?i)[a-z0-9][a-z0-9.\-]{0,252}(?::\d{1,5})?(?:/[^\s\"'<>]*)?"
)
_PREFIX_RUN_RE = re.compile(r"(?i)[a-z0-9:_@\-]+")
#: A bracketed IPv6 literal, optionally followed by ``:port``
#: (``[2001:db8::1]``, ``[2001:db8::1]:80``). The token scanner above cannot
#: see these: its leading character class has no ``[`` or ``]``.
_IPV6_TOKEN_RE = re.compile(r"(?i)\[[0-9a-f:.]{2,45}\](?::\d{1,5})?")
#: Protocol-relative or UNC authority: ``//host/x`` and ``\\host\share``.
#: Both are an authority form where a naive "last segment of a path" rule
#: would drop the host as if it were a file name.
_UNC_OR_SLASH_AUTHORITY_RE = re.compile(
    r"(?i)(?:(?<=\s)|^)(?:/{2}(?=[a-z0-9\[@])|\\{2}(?=[a-z0-9\[@]))([a-z0-9\[][a-z0-9.\-:\[\]]{0,252})"
)
#: A prefix run or a single separator: the only places a match can begin. The
#: body's first character is ``[a-z0-9]``, a subset of the prefix class, so a
#: token never begins outside one of these.
_TOKEN_START_RE = re.compile(r"(?i)[a-z0-9:_@\-]+|[\\/]")
#: A single label of a host name.
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$")

#: How many percent-decoding rounds are applied before scanning again.
_DECODE_ROUNDS = 2

#: File extensions that make a dotted token a file name, not a host.
#: Deliberately short and documented: anything not listed here is treated as
#: a host-shaped name (the failure mode of a false negative is a leak or an
#: out-of-scope call that goes through). Only the final label is checked, so
#: ``api.example.test`` (``test``) stays a host while ``report.txt`` does not.
FILE_EXTENSIONS: frozenset[str] = frozenset(
    {
        "apk", "bak", "bin", "bmp", "cfg", "conf", "csv", "db", "dll", "doc",
        "docx", "env", "exe", "gif", "gz", "htm", "html", "ico", "ini", "jar",
        "jpeg", "jpg", "js", "json", "log", "md", "mp3", "mp4", "pdf", "pem",
        "png", "py", "rar", "sh", "so", "sql", "sqlite", "svg", "tar", "toml",
        "tsv", "ttf", "txt", "wav", "woff", "xml", "yaml", "yml", "zip",
    }
)


@dataclass(frozen=True)
class MentionVerdict:
    """Why a text named something forbidden, or ``ok`` when it named nothing."""

    ok: bool
    reason: str = ""
    host: str = ""


@dataclass(frozen=True)
class Exhausted:
    """The bounded walk of an argument tree hit its limit before finishing."""

    nodes: int
    max_nodes: int


def _decoded_variants(text: str) -> list[str]:
    """The text plus one and two percent-decoded forms (``+`` as space)."""
    variants = [text]
    current = text
    for _ in range(_DECODE_ROUNDS):
        nxt = urllib.parse.unquote_plus(current)
        if nxt == current:
            break
        variants.append(nxt)
        current = nxt
    return variants


def _token_end(text: str, start: int) -> int | None:
    """End of the token whose body begins at *start*, or ``None``.

    ``re`` decides the character classes (``(?i)``, ``\\d`` and ``\\s`` keep
    their Unicode meaning); ``match`` is anchored at *start*, so a miss costs
    one character. The body is bounded to 253 plus the path tail, and the scan
    only calls this at a position where a token can begin (a prefix run start
    or the position right after a separator), which is what keeps it linear.
    """
    match = _TOKEN_BODY_RE.match(text, start)
    return None if match is None else match.end()


def _prefix_ends(text: str) -> dict[int, int]:
    """For each position that can start a prefix, the index just past it.

    The grammar's optional ``(?:[a-z0-9:_@\\-]*[\\\\/])?`` prefix is a run of
    class characters followed by one separator; the class excludes the
    separators themselves, so a prefix starting anywhere inside a run ends at
    the separator right after that run. The prefix can also be *empty* before
    its separator: a separator position is itself a prefix ending right after
    it. One ``finditer`` of :data:`_PREFIX_RUN_RE` gives every run, and one of
    :data:`_TOKEN_START_RE` every separator, so the map is built in a single
    pass and no run is re-walked from each of its positions.
    """
    ends: dict[int, int] = {}
    size = len(text)
    for run in _PREFIX_RUN_RE.finditer(text):
        stop = run.end()
        if stop < size and text[stop] in "\\/":
            for start in range(run.start(), stop):
                ends[start] = stop + 1
    for block in _TOKEN_START_RE.finditer(text):
        if text[block.start()] in "\\/":
            ends[block.start()] = block.end()
    return ends


def _host_token_at(text: str, start: int, prefix_end: int | None) -> int | None:
    """End of the token the grammar matches starting exactly at *start*.

    *prefix_end* is the index just past the separator that ends the prefix run
    that *start* sits in (``None`` when there is no such separator). When the
    body after that separator matches the grammar keeps the prefix; when it
    does not, the ``?`` in the grammar makes it fall back to the body at
    *start*.
    """
    if prefix_end is not None:
        with_prefix = _token_end(text, prefix_end)
        if with_prefix is not None:
            return with_prefix
    return _token_end(text, start)


def _iter_host_tokens(text: str) -> Iterator[tuple[int, int]]:
    """Yield ``(start, end)`` spans the token grammar matches, left to right.

    Same spans, same order as ``re.finditer(_HOST_TOKEN_GRAMMAR, text)`` would
    return, but linear in ``len(text)``. A token can only begin at a position
    of a prefix run or at a separator (:data:`_TOKEN_START_RE` enumerates
    those), and once a token is matched the scan resumes at its end; the
    optional prefix is answered from the precomputed :func:`_prefix_ends` map,
    so a long run is never retried from each of its positions the way the
    retired pattern did (``'-' * 20000`` took seconds there — the CodeQL
    "polynomial regular expression" finding this replaces).
    """
    size = len(text)
    prefix_ends = _prefix_ends(text)
    position = 0
    for block in _TOKEN_START_RE.finditer(text):
        start = max(block.start(), position)
        while start < block.end():
            end = _host_token_at(text, start, prefix_ends.get(start))
            if end is None:
                start += 1
                continue
            yield (start, end)
            position = end
            start = end
        if position >= size:
            return
        # The next block may begin before a match's end (a separator inside a
        # matched path tail): the `max` above skips those lazily.


def _is_ip_like(token: str) -> bool:
    """Whether *token* is an IPv4/IPv6 literal (with an optional port).

    A bracketed literal (``[2001:db8::1]``, ``[2001:db8::1]:80``) is one;
    splitting its port off by the last colon would break the address itself,
    so the bracket closes the host first.
    """
    text = token.strip()
    if not text:
        return False
    if text.startswith("["):
        inner, bracket, _rest = text.partition("]")
        if bracket:
            candidate = inner[1:]
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                return False
            return True
    # Bare form: the whole token, or the part before a numeric :port.
    for candidate_part in (text, text.rpartition(":")[0]):
        if not candidate_part:
            continue
        try:
            ipaddress.ip_address(candidate_part.strip("[]"))
        except ValueError:
            continue
        return True
    return False


def _looks_like_filename(token: str, *, in_path: bool) -> bool:
    """Whether a dotted token is a file name rather than a host.

    A dotted token is a file name (not a host mention) in three cases:

    - it is the last segment of a path (``/tmp/report.pdf``,
      ``C:\\notes\\a.txt``, ``logs/app.log``): ``in_path`` says so;
    - its final label is one of :data:`FILE_EXTENSIONS` (``report.pdf``);
    - it carries two extension-like tails (``a.tar.gz``: ``tar`` and ``gz``
      are both file extensions — a host name has one label before its TLD and
      never a file-extension label right there).
    """
    if in_path:
        return True
    labels = token.lower().strip(".").split(".")
    if len(labels) < 2:
        return False
    if labels[-1] in FILE_EXTENSIONS:
        return True
    return len(labels) >= 3 and labels[-2] in FILE_EXTENSIONS


def _token_host(token: str) -> tuple[str, str] | None:
    """``(host, port)`` of a bare token, or ``None`` when it names no host.

    The token reaches here already stripped of the leading run of a path (see
    ``_HOST_TOKEN_GRAMMAR``): a token that starts with ``/`` or ``\\`` is the
    last segment of a path — a file name, never a host. A leading ``//`` or
    ``\\\\`` is an authority (``//host/x``, ``\\\\host\\share``) and DOES name
    a host; those forms are handled by :func:`_authority_hosts`, not here.
    """
    if not token or len(token) > 253:
        return None
    in_path = token[0] in "/\\" and not token.startswith(("//", "\\\\"))
    head = token.lstrip("/\\").lstrip("@")
    if not head:
        return None
    if "/" in head or "\\" in head:
        # ``host/path``: the authority is what precedes the separator. A
        # bare token with a separator after it is a path whose first segment
        # used to look like a host (``/etc/passwd`` already handled by
        # ``in_path``; ``api.example.test/x`` is a host with a path).
        head = head.split("/", 1)[0].split("\\", 1)[0]
    if "@" in head:
        head = head.rsplit("@", 1)[1]
    host, _, port = head.rpartition(":")
    if not (port.isdigit() and host):
        host, port = head, ""
    candidate = host.strip("[]")
    if not candidate:
        return None
    if _is_ip_like(host if port else candidate) or _is_ip_like(candidate):
        return (normalize_host(candidate) or candidate, port)
    if in_path:
        # The last segment of a path is a file, never a host.
        return None
    labels = candidate.lower().strip(".").split(".")
    if len(labels) < 2:
        if port:
            # ``localhost:<port>``: host:port with no dot is a host.
            return (normalize_host(candidate), port) if _LABEL_RE.match(candidate.lower()) else None
        return None
    if not all(_LABEL_RE.match(label) for label in labels):
        return None
    if _looks_like_filename(candidate, in_path=False):
        return None
    normalized = normalize_host(candidate)
    if not normalized:
        return None
    return (normalized, port)


def _authority_hosts(variant: str) -> list[str]:
    """Hosts of authority forms that a path token would wrongly drop.

    Three shapes carry a host but were invisible to the token scanner:

    - protocol-relative ``//host/x`` (no scheme, so ``_AUTHORITY_RE`` misses it
      and the leading ``/`` looked like a path);
    - UNC ``\\\\host\\share`` (same leading ``\\`` trap);
    - a bracketed IPv6 literal, optionally with a port
      (``[2001:db8::1]``, ``[2001:db8::1]:80``): its ``[``/``]`` are outside
      every token's character class.
    """
    out: list[str] = []
    for match in _UNC_OR_SLASH_AUTHORITY_RE.finditer(variant):
        raw = match.group(1)
        host, _, port = raw.rpartition(":")
        if not (port.isdigit() and host):
            host, port = raw, ""
        candidate = host.strip("[]")
        if not candidate:
            continue
        if _is_ip_like(host if port else candidate) or _is_ip_like(candidate):
            out.append((normalize_host(candidate) or candidate) + (":" + port if port else ""))
            continue
        if not port and _LABEL_RE.match(candidate.lower()):
            continue
        labels = candidate.lower().strip(".").split(".")
        if len(labels) >= 2 and all(_LABEL_RE.match(label) for label in labels):
            normalized = normalize_host(candidate)
            if normalized and not _looks_like_filename(candidate, in_path=False):
                out.append(normalized + (":" + port if port else ""))
    for match in _IPV6_TOKEN_RE.finditer(variant):
        token = match.group(0)
        inner, bracket, port = token.partition("]")
        candidate = inner.lstrip("[")
        if port.startswith(":") and port[1:].isdigit():
            if _is_ip_like(candidate):
                out.append((normalize_host(candidate) or candidate.lower()) + port)
        elif _is_ip_like(candidate):
            out.append(normalize_host(candidate) or candidate.lower())
    return out


def _candidate_hosts(text: str) -> list[str]:
    """Every host-looking string in *text*, in appearance order, deduped."""
    seen: list[str] = []
    for variant in _decoded_variants(text):
        for match in _AUTHORITY_RE.finditer(variant):
            parsed = urllib.parse.urlsplit(match.group(0))
            host = parsed.hostname or ""
            if host:
                seen.append(host.lower())
        seen.extend(_authority_hosts(variant))
        for start, end in _iter_host_tokens(variant):
            token = variant[start:end]
            if "://" in variant[max(0, start - 3) : start]:
                continue
            if token.startswith(("//", "\\\\")):
                # An authority form: handled by ``_authority_hosts``.
                continue
            found = _token_host(token)
            if found is None:
                continue
            host, port = found
            seen.append(host + (":" + port if port else ""))
    ordered: list[str] = []
    for host in seen:
        candidate = host.strip().strip(".")
        if candidate and candidate not in ordered:
            ordered.append(candidate)
    return ordered


def _scope_hosts(scope: ScopeConfig) -> list[str]:
    """Every host the scope names: includes, their ``*.x`` apexes, excludes."""
    out: list[str] = []
    for pattern in (*scope.in_scope, *scope.out_of_scope):
        host = _pattern_host(str(pattern))
        if host and host not in out:
            out.append(host)
        if host.startswith("*."):
            apex = host[2:]
            if apex and apex not in out:
                out.append(apex)
    return out


def _pattern_host(pattern: str) -> str:
    """Host part of a scope pattern (``https://*.example.test/x`` -> host)."""
    text = str(pattern).strip()
    if not text:
        return ""
    if "://" in text:
        text = text.partition("://")[2]
    text = text.lstrip("/")
    for separator in ("/", "?", "#"):
        index = text.find(separator)
        if index != -1:
            text = text[:index]
    return text.strip().lower()


def _host_matches_pattern(host: str, pattern: str) -> bool:
    """Whether a candidate ``host[:port]`` names *pattern* (globs allowed).

    A pattern without a port matches the hostname (so ``api.example.test:8443``
    still names ``*.example.test``); a pattern with a port compares the full
    ``host:port``; ``*.x`` also matches the bare apex ``x``.
    """
    normalized = normalize_host(host)
    if not normalized:
        return False
    needle = pattern.lower().strip().strip(".")
    if not needle:
        return False
    hostname, _, port = normalized.partition(":")
    if ":" in needle:
        import fnmatch

        return fnmatch.fnmatchcase(normalized, needle)
    import fnmatch

    apex = needle[2:] if needle.startswith("*.") else needle
    return fnmatch.fnmatchcase(hostname, needle) or fnmatch.fnmatchcase(hostname, apex)


def is_target_name(scope: ScopeConfig, host: str) -> bool:
    """Whether *host* names anything the scope knows (include, apex, exclude).

    This is the ``web_search`` test: any name the operator wrote in either
    list — in scope, the apex of a ``*.x`` include, or an ``out_of_scope``
    entry — is a name a search provider must never receive. A scope that is
    off or has no rules has no such names, so nothing is refused (there is no
    target to leak).
    """
    if not getattr(scope, "enabled", False) or not getattr(scope, "in_scope", None):
        return False
    return any(_host_matches_pattern(host, pattern) for pattern in _scope_hosts(scope))


#: Characters that can be part of a host label. A scope name found inside the
#: text must be bounded by something outside this set on both sides: that is
#: the "label boundary" of the ``web_search`` rule.
_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_")


def _pattern_literal_names(scope: ScopeConfig) -> list[str]:
    """The literal names of a scope, written or not by a disabled scope.

    The ``web_search`` rule looks for written names even when the scope is
    OFF: an operator who typed ``*.example.test`` in the scope but turned the
    gate off still had a target in mind, and a search provider must not learn
    it. A pattern carrying a glob is reduced to its literal tail (``*.x`` ->
    ``x``) so it can be searched for in free text.
    """
    names: list[str] = []
    for pattern in (*getattr(scope, "in_scope", ()), *getattr(scope, "out_of_scope", ())):
        host = _pattern_host(str(pattern))
        if not host:
            continue
        host = host.split(":", 1)[0] if host.startswith("[") is False and ":" in host else host
        candidate = host.strip().strip(".").lower()
        if candidate.startswith("*."):
            candidate = candidate[2:]
        if candidate.startswith("*"):
            candidate = candidate.lstrip("*").lstrip(".")
        if candidate and candidate not in names:
            names.append(candidate)
    return names


def _contains_name(text_lower: str, name: str) -> bool:
    """Whether *text_lower* carries *name* on label boundaries.

    Both sides of the match must be outside the label character set, so a name
    glued into a longer label (``notapi.example.test`` for
    ``api.example.test``) does not count while ``notes/api.example.test``,
    ``?u=api.example.test`` and ``//api.example.test/x`` do. A subdomain
    (``api.example.test`` for ``example.test``) counts too: the ``.`` before the
    name is a label separator, not a label character. False positives here cost
    little; a leak does not.
    """
    if not name:
        return False
    start = 0
    while True:
        index = text_lower.find(name, start)
        if index == -1:
            return False
        before = text_lower[index - 1] if index > 0 else ""
        after_index = index + len(name)
        after = text_lower[after_index] if after_index < len(text_lower) else ""
        if (not before or before not in _LABEL_CHARS) and (not after or after not in _LABEL_CHARS):
            return True
        start = index + 1


def target_mention(scope: ScopeConfig, text: str) -> str:
    """First host in *text* that names the target (for a refusal message).

    Two passes, either one is enough:

    1. tokenized hosts (:func:`_candidate_hosts`) that name the scope
       (includes, apexes, excludes) — catches hosts that are not written
       verbatim in a scope pattern (a subdomain of ``*.example.test``);
    2. the scope's own written names searched in the whole decoded text, on
       case and label boundaries — catches shapes a tokenizer splits or skips
       (``notes/api.example.test``, ``https://x.test/?u=api.example.test``,
       ``//api.example.test/x``), and works with the scope gate off.
    """
    for host in _candidate_hosts(text):
        if is_target_name(scope, host):
            return host
    names = _pattern_literal_names(scope)
    if not names:
        return ""
    for variant in _decoded_variants(text):
        lowered = variant.lower()
        for name in names:
            if _contains_name(lowered, name):
                return name
    return ""


def host_outside_scope(scope: ScopeConfig, host: str) -> bool:
    """Whether *host* is OUTSIDE the active scope, by the project's gate.

    Uses the same verdict as every other agent-side check
    (:meth:`ScopeConfig.target_blocked_reason`): scope off or no include rules
    blocks everything, an ``out_of_scope`` entry blocks, and a host no include
    rule matches blocks. A host inside the scope returns ``False``.

    The candidate is judged as the URL the host would be reached at (both
    ``https://`` and ``http://`` tried: a scheme-less include rule matches
    either).
    """
    from pwnproxy.services.session.manager import ScopeConfig as _Scope  # noqa: F401

    for scheme in ("https", "http"):
        probe = f"{scheme}://{host}/"
        reason = scope.target_blocked_reason(probe)
        if reason is None:
            return False
        if reason != TARGET_OUT_OF_SCOPE:
            # A closed gate (scope off / no rules) blocks everything.
            return True
    return True


def detect_secret(text: str) -> bool:
    """True when :func:`sanitize_text` rewrites *text* (a credential is in it)."""
    try:
        return sanitize_text(text) != text
    except Exception:
        # Detection must fail closed: a sanitizer crash counts as "a secret".
        return True


def mention_verdict(scope: ScopeConfig, text: str) -> MentionVerdict:
    """Judge free text for the ``web_search`` rule (target names + secrets).

    Refuses a secret anywhere in the text (checked first, so a host match
    cannot mask it) and any host naming the target or an excluded host.
    """
    if not text:
        return MentionVerdict(ok=True)
    if detect_secret(text):
        return MentionVerdict(ok=False, reason="secret_detected")
    host = target_mention(scope, text)
    if host:
        return MentionVerdict(ok=False, reason="host_in_scope", host=host)
    return MentionVerdict(ok=True)


def arguments_verdict(scope: ScopeConfig, text: str) -> MentionVerdict:
    """Judge one MCP argument string (D12): secrets out, out-of-scope hosts out.

    The rule is the operator's scope gate, not a name match against the target
    list: a host that is *inside* the scope passes (the agent is hunting it),
    a host outside it — an excluded one, or anything with the scope off or
    without include rules — is refused, and a secret is refused always.
    """
    if not text:
        return MentionVerdict(ok=True)
    if detect_secret(text):
        return MentionVerdict(ok=False, reason="secret_detected")
    for host in _candidate_hosts(text):
        if host_outside_scope(scope, host):
            return MentionVerdict(ok=False, reason="host_out_of_scope", host=host)
    return MentionVerdict(ok=True)


def iter_strings(node: Any, *, max_depth: int = 8, max_nodes: int = 2000) -> list[str] | Exhausted:
    """Every string leaf of a JSON-able argument tree, or :class:`Exhausted`.

    Object keys are scanned too: ``{"api.example.test": 1}`` still names the
    host. A value that is not a string, number or boolean object/list (a bare
    number, a boolean) adds nothing. When the tree is deeper than *max_depth*
    or has more than *max_nodes* values, the walk returns an
    :class:`Exhausted` instead of a partial list: the caller must refuse the
    call, never send an unexamined tree.
    """
    out: list[str] = []
    budget = [max_nodes]

    class _TooDeep(Exception):
        pass

    class _TooMany(Exception):
        pass

    def _walk(value: Any, level: int) -> None:
        if level > max_depth:
            raise _TooDeep

        budget[0] -= 1
        if budget[0] < 0:
            raise _TooMany
        if isinstance(value, str):
            out.append(value)
        elif isinstance(value, dict):
            for key, child in value.items():
                if isinstance(key, str):
                    out.append(key)
                _walk(child, level + 1)
        elif isinstance(value, list | tuple):
            for child in value:
                _walk(child, level + 1)
        # Anything else (int, float, bool, None) names nothing.

    try:
        _walk(node, 0)
    except _TooDeep:
        return Exhausted(nodes=max_nodes - budget[0], max_nodes=max_nodes)
    except _TooMany:
        return Exhausted(nodes=max_nodes, max_nodes=max_nodes)
    return out


__all__ = [
    "FILE_EXTENSIONS",
    "Exhausted",
    "MentionVerdict",
    "arguments_verdict",
    "detect_secret",
    "host_outside_scope",
    "is_target_name",
    "iter_strings",
    "mention_verdict",
    "target_mention",
]
