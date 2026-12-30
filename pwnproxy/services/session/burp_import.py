"""Burp Suite project-config scope import.

Parses the ``target.scope`` section of a Burp project JSON export into the
``{"include": [...], "exclude": [...]}`` shape pwnproxy stores as session
scope. Used by both the CLI (``pwnproxy import burp``) and the REST
``POST /import/burp`` endpoint.
"""

from __future__ import annotations


def parse_burp_scope(data: dict) -> dict | None:
    """Extract include/exclude scope rules from a Burp project config dict.

    Args:
        data: Parsed Burp project JSON. The scope may live under
            ``target.scope`` or at the top level under ``scope``; rules are
            read from ``include``/``in_scope`` and ``exclude``/``out_of_scope``.

    Returns:
        ``{"include": [...], "exclude": [...]}`` with empty rules dropped, or
        ``None`` when the config carries no usable scope rules.
    """
    target = data.get("target", {})
    scope = target.get("scope", {})
    if not scope:
        scope = data.get("scope", {})

    include_raw = scope.get("include", scope.get("in_scope", []))
    exclude_raw = scope.get("exclude", scope.get("out_of_scope", []))

    include = [_parse_url_rule(r) for r in include_raw if isinstance(r, dict)]
    exclude = [_parse_url_rule(r) for r in exclude_raw if isinstance(r, dict)]

    if not include and not exclude:
        return None

    return {
        "include": [i for i in include if i],
        "exclude": [e for e in exclude if e],
    }


def _strip_regex(s: str) -> str:
    return s.removeprefix("^").removesuffix("$")


def _unescape_regex(s: str) -> str:
    return s.replace("\\.", ".").replace("\\/", "/").replace("\\*", "*")


def _parse_url_rule(rule: dict) -> str | None:
    if "prefix" in rule:
        return rule["prefix"]
    if "url" in rule:
        return rule["url"]
    if "pattern" in rule:
        return rule["pattern"]

    protocol = rule.get("protocol", "")
    host = rule.get("host", "")
    port = rule.get("port", "")
    file_pattern = rule.get("file", "")

    if not host:
        return None

    host_clean = _unescape_regex(_strip_regex(host))
    file_clean = _unescape_regex(_strip_regex(file_pattern)) if file_pattern else "/*"

    if not file_clean.startswith("/"):
        file_clean = "/*"

    port_suffix = ""
    if port:
        port_clean = _unescape_regex(_strip_regex(port))
        if port_clean not in ("80", "443", ""):
            port_suffix = f":{port_clean}"

    return f"{protocol}://{host_clean}{port_suffix}{file_clean}"
