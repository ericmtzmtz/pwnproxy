"""Burp Suite project-config scope import.

Parses the ``target.scope`` section of a Burp project JSON export into the
``{"include": [...], "exclude": [...]}`` shape pwnproxy stores as session
scope. Used by both the CLI (``pwnproxy import burp``) and the REST
``POST /import/burp`` endpoint.

Burp stores ``host``, ``port`` and ``file`` as regular expressions, while
pwnproxy matches rules as ``fnmatch`` globs (see
:mod:`pwnproxy.services.session.scope_match`). A raw regex such as
``^.*\\.hilton\\.com$`` matches nothing once handed to ``fnmatch``, so each
rule is rewritten into the glob form the gate understands:

* ``.*``, ``[^/]*``, ``[^.]*`` and ``[^./]+`` become ``*``;
* two or more labels before a literal tail (``([^./]+\\.)+`` or a leading
  ``.*\\.``) become ``*.``;
* ``\\\\.``, ``\\\\/`` and ``\\\\-`` are unescaped and the anchors ``^``/``$``
  stripped.

A rule with no path restriction (``^/.*``, or absent) and a default port for
its scheme collapses to a bare host pattern only when both the ``http`` and
the ``https`` twin of that host are in the same list, or when the rule's
protocol is ``any`` (or missing): a bare host lets both schemes through, so a
single-scheme rule keeps its scheme as ``scheme://host/*``. The collapse runs
over the whole list and keeps order. A non-default (or crossed: ``http`` on
443, ``https`` on 80) port or a real path restriction is kept as
``scheme://host:port/path*``; a ``protocol: any`` rule with such a restriction
becomes both the http and the https form, or only the scheme owning the port
when it is 80 or 443.

Burp's regexes are prefix matches without ``$``, so a file regex without the
end anchor becomes a prefix glob (``^/logout`` -> ``/logout*``) and one with
it stays exact (``^/admin$`` -> ``/admin``, ``^/$`` -> ``/``). A host regex
without ``^`` or ``$`` matched as a substring in Burp; for an include that is
unconvertible unless the text is a literal host, for an exclude a ``*`` is
added on the open side. ``\\\\*`` and ``\\\\?`` are escaped literals, never
wildcards.

A rule that cannot be converted exactly (a regex metacharacter left, an
unconvertible host/file/port, an escaped wildcard, an unanchored host regex)
is an include skipped and reported in ``skipped``; an exclude raises
:class:`BurpScopeError` because importing without it would allow forbidden
hosts. Broadening an exclude is allowed, broadening an include is not.

Note: in :mod:`scope_match` a ``*.tail`` pattern also matches the apex
``tail`` (``*.link.com`` matches ``link.com``), and a bare host pattern only
matches URLs with a path (``https://host`` with no ``/`` is rejected).
"""

from __future__ import annotations

import re

__all__ = ["BurpScopeError", "parse_burp_scope"]

#: Regex metacharacters that make a fragment unconvertible after the rewrite.
_UNCONVERTIBLE = re.compile(r"[()[\]{}|+?\\]")

#: ``([^./]+\.)+``: one or more labels, each of at least one character.
_MULTI_LABEL = re.compile(r"\(\[\^\./\]\+\\\.\)\+")

#: The port that makes a port default for each scheme; anything else is kept.
_DEFAULT_PORT = {"http": "80", "https": "443"}

#: For a ``protocol: any`` rule, the scheme owning a standard port.
_ANY_PROTOCOL_PORTS = {"80": "http", "443": "https"}

#: Schemes a Burp rule can name directly.
_SCHEMES = frozenset({"http", "https"})

#: File regexes that mean "every path".
_ALL_PATHS = frozenset({"", ".*", "^.*", "^.*$"})


class BurpScopeError(ValueError):
    """An exclude rule could not be converted; the whole import is refused."""


class _Rule:
    """A converted Burp rule: the pattern(s) plus their collapse identity.

    ``host_key`` is ``host`` or ``host:port`` for a rule that only names a host
    with no path restriction, and ``None`` otherwise. ``scheme`` is the single
    scheme such a rule carries (``""`` for ``protocol: any``, which already
    renders as the bare host). ``_render`` collapses a ``host_key`` present
    under both schemes into the bare host pattern.
    """

    __slots__ = ("host_key", "patterns", "scheme")
    host_key: str | None
    patterns: list[str]
    scheme: str

    def __init__(
        self,
        patterns: list[str],
        *,
        host_key: str | None = None,
        scheme: str = "",
    ) -> None:
        self.patterns = patterns
        self.host_key = host_key
        self.scheme = scheme


def parse_burp_scope(data: dict) -> dict | None:
    """Extract include/exclude scope rules from a Burp project config dict.

    Args:
        data: Parsed Burp project JSON. The scope may live under
            ``target.scope`` or at the top level under ``scope``; rules are
            read from ``include``/``in_scope`` and ``exclude``/``out_of_scope``.

    Returns:
        ``{"include": [...], "exclude": [...]}`` with empty and disabled rules
        dropped and the http/https twins collapsed to one bare host, or
        ``None`` when the config carries no usable scope rules. ``"skipped"``
        lists the include rules that could not be converted and is present
        only when there is at least one.

    Raises:
        BurpScopeError: An enabled exclude rule could not be converted.
    """
    target = data.get("target", {})
    scope = target.get("scope", {})
    if not scope:
        scope = data.get("scope", {})

    include_raw = scope.get("include", scope.get("in_scope", []))
    exclude_raw = scope.get("exclude", scope.get("out_of_scope", []))

    include_plans: list[_Rule] = []
    skipped: list[str] = []
    for rule in include_raw:
        if not isinstance(rule, dict) or rule.get("enabled") is False:
            continue
        converted, reason = _convert_rule(rule, is_exclude=False)
        if reason is not None:
            skipped.append(f"{_describe(rule)} -> {reason}")
        elif converted is not None:
            include_plans.append(converted)
    include = _render(include_plans)

    exclude_plans: list[_Rule] = []
    for rule in exclude_raw:
        if not isinstance(rule, dict) or rule.get("enabled") is False:
            continue
        converted, reason = _convert_rule(rule, is_exclude=True)
        if reason is not None:
            raise BurpScopeError(
                f"Burp exclude rule {_describe(rule)} cannot be converted exactly: "
                f"{reason}. Import refused because dropping it would allow "
                "forbidden hosts"
            )
        elif converted is not None:
            exclude_plans.append(converted)
    exclude = _render(exclude_plans)

    if not include and not exclude and not skipped:
        return None

    result: dict = {"include": include, "exclude": exclude}
    if skipped:
        result["skipped"] = skipped
    return result


def _render(plans: list[_Rule]) -> list[str]:
    """Render the plans, collapsing an http/https twin pair to a bare host.

    A whole-host rule carries a ``host_key`` (the bare host and its port
    suffix, ``host:8443``). When the same key appears under both schemes it is
    rendered once as the bare host pattern; a key under one scheme only keeps
    its scheme. A ``protocol: any`` whole-host rule already renders as the bare
    host. Order is preserved and duplicates drop.
    """
    schemes_seen: dict[str, set[str]] = {}
    for plan in plans:
        if plan.host_key is not None and plan.scheme:
            schemes_seen.setdefault(plan.host_key, set()).add(plan.scheme)
    out: list[str] = []
    seen: set[str] = set()
    for plan in plans:
        key = plan.host_key
        twin = key is not None and len(schemes_seen.get(key, ())) >= 2
        patterns = [key] if twin and key is not None else plan.patterns
        for pattern in patterns:
            if pattern not in seen:
                seen.add(pattern)
                out.append(pattern)
    return out


def _describe(rule: dict) -> str:
    """One-line text of the offending rule for the error message and report."""
    parts = [f"host={rule.get('host', '')!r}"]
    for key in ("port", "file", "protocol"):
        if rule.get(key):
            parts.append(f"{key}={rule[key]!r}")
    return "{ " + ", ".join(parts) + " }"


def _unescape_regex(s: str) -> str:
    return s.replace("\\.", ".").replace("\\/", "/").replace("\\-", "-")


def _regex_to_glob(s: str) -> str:
    """Rewrite the regex wildcards to fnmatch ``*`` and unescape litterals."""
    out = _MULTI_LABEL.sub("*.", s)
    out = out.replace("[^/]*", "*").replace("[^.]*", "*").replace("[^./]+", "*")
    out = out.replace(".*", "*")
    return _unescape_regex(out)


def _is_literal_host(text: str) -> bool:
    """Whether *text* is a plain host: letters, digits, dots and hyphens only.

    No wildcard: a host regex with ``*`` and no anchors matched as a substring
    in Burp (``.*\\.hilton\\.com`` matched ``api.hilton.com.evil.test``).
    """
    return bool(text) and all(c.isalnum() or c in ".-" for c in text)


def _host_to_glob(host: str, *, is_exclude: bool) -> tuple[str, str | None]:
    """Convert a Burp host regex to an fnmatch host pattern.

    Returns ``(glob, None)`` or ``("", reason)`` when it cannot be converted.
    """
    start = host.startswith("^")
    end = host.endswith("$")
    text = host.removeprefix("^").removesuffix("$")
    if "\\*" in text or "\\?" in text:
        if not is_exclude:
            return "", "escaped wildcard in host regex"
        if not start:
            text = "*" + text
        if not end:
            text = text + "*"
        return text.replace("\\*", "*").replace("\\?", "*"), None
    text = _regex_to_glob(text).strip()
    if not text:
        return "", "empty host regex"
    if _UNCONVERTIBLE.search(text):
        # A metacharacter left after the wildcard rewrite (an alternation, a
        # group) is not a shape the converter understands, include or exclude:
        # silently turning it into "*" would exclude nothing at all.
        return "", f"regex metacharacter left in host {text!r}"
    if not start or not end:
        literal = _is_literal_host(text)
        if not is_exclude:
            if not literal:
                # Burp matched an unanchored host regex as a substring: the
                # bare glob would narrow (or widen) it unpredictably.
                return "", f"host regex {host!r} is not anchored on both ends"
            # A plain host with no anchors (old exports) means that host alone.
            return text, None
        if not start:
            text = "*" + text
        if not end:
            text = text + "*"
    return text, None


def _port_text(port: str) -> tuple[str, str | None]:
    """Return the port suffix ``:port`` for a non-default port, else ``""``."""
    if not port:
        return "", None
    text = port.removeprefix("^").removesuffix("$").strip()
    if not text:
        return "", None
    if not text.isdigit():
        return "", f"port {text!r} is not a plain number"
    return text, None


def _file_to_glob(file_pattern: str, *, is_exclude: bool) -> tuple[str, bool, str | None]:
    """Convert a Burp path regex to an fnmatch path glob.

    Returns ``(glob, is_everything, reason)``. Only the regexes in
    ``_ALL_PATHS`` mean every path; ``^/$`` is the root path alone and
    ``^/logout`` (no ``$``) is the prefix ``/logout*``.
    """
    if file_pattern.strip() in _ALL_PATHS:
        return "/*", True, None
    end = file_pattern.endswith("$")
    text = file_pattern.removeprefix("^").removesuffix("$")
    if "\\*" in text or "\\?" in text:
        if not is_exclude:
            return "", False, "escaped wildcard in path regex"
        text = text.replace("\\*", "*").replace("\\?", "*")
    text = _regex_to_glob(text)
    if not text.startswith("/"):
        if not is_exclude:
            return "", False, f"path regex {file_pattern!r} does not start with /"
        return "/*", True, None
    if _UNCONVERTIBLE.search(text):
        # Same as the host: an unconvertible path regex is refused for both
        # lists, never turned into a broader glob.
        return "", False, f"regex metacharacter left in path {text!r}"
    if not end and not text.endswith("*"):
        text += "*"
    return text, text == "/*", None


def _parse_url_rule(rule: dict) -> str | None:
    """Convert one Burp scope rule to its single include pattern, or ``None``.

    The one-rule view of :func:`_convert_rule` for a lone rule (no twin list,
    so a single scheme keeps its scheme); ``None`` when the rule has no host or
    cannot be converted exactly.
    """
    converted, reason = _convert_rule(rule, is_exclude=False)
    if reason is not None or converted is None or not converted.patterns:
        return None
    return converted.patterns[0]


def _convert_rule(rule: dict, *, is_exclude: bool) -> tuple[_Rule | None, str | None]:
    """Convert one Burp scope rule to its pattern(s).

    Returns ``(_Rule, None)`` or ``(None, reason)`` when the rule cannot be
    converted exactly; ``(None, None)`` for a rule with no host.
    """
    for key in ("prefix", "url", "pattern"):
        if key in rule:
            value = rule[key]
            return _Rule([value]), None

    protocol = (rule.get("protocol") or "").strip().lower()
    host = rule.get("host", "")
    port = rule.get("port", "")
    file_pattern = rule.get("file", "")

    if not host:
        return None, None

    host_glob, reason = _host_to_glob(host, is_exclude=is_exclude)
    if reason:
        return None, reason

    port_value, reason = _port_text(port)
    if reason:
        return None, reason

    path_glob, is_all_path, reason = _file_to_glob(file_pattern, is_exclude=is_exclude)
    if reason:
        return None, reason

    if protocol in ("", "any"):
        owner = _ANY_PROTOCOL_PORTS.get(port_value)
        if owner is not None:
            # A standard port names the scheme that owns it (port 80 is http
            # alone, 443 is https alone) — a bare host would allow both.
            return _Rule([f"{owner}://{host_glob}{path_glob}"]), None
        if is_all_path and port_value in ("", "80", "443"):
            # Whole host, every scheme: the bare host pattern.
            return _Rule([host_glob], host_key=None, scheme=""), None
        suffixes = {scheme: _suffix(scheme, port_value) for scheme in ("http", "https")}
        patterns = [f"{scheme}://{host_glob}{suffixes[scheme]}{path_glob}" for scheme in ("http", "https")]
        return _Rule(patterns), None
    if protocol in _SCHEMES:
        suffix = _suffix(protocol, port_value)
        if is_all_path:
            # Whole host on one scheme: collapses only if its twin is present
            # under the same host and port, so the key carries the suffix.
            return (
                _Rule(
                    [f"{protocol}://{host_glob}{suffix}/*"],
                    host_key=f"{host_glob}{suffix}",
                    scheme=protocol,
                ),
                None,
            )
        return _Rule([f"{protocol}://{host_glob}{suffix}{path_glob}"]), None
    return None, f"unknown protocol {protocol!r}"


def _suffix(scheme: str, port_value: str) -> str:
    """``:port`` when the port is not the scheme's default, else ``""``."""
    if port_value in ("", _DEFAULT_PORT.get(scheme, "")):
        return ""
    return f":{port_value}"
