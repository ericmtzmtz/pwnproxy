"""Export-boundary redaction: strip session cookies and credentials from report artifacts.

Redaction happens ONLY when building the report context — never on persisted
findings. It is conservative best-effort hygiene (no NER, no external deps):
values whose key/format clearly marks them as secrets are replaced with
``[redacted]``; technical evidence (SQL errors, reflected HTML) is left intact.
CSRF tokens are NOT redacted: clients legitimately echo them per request.

What is covered:

* session cookie values whose name is a known session cookie, anywhere (a
  ``Cookie:`` line, a shell snippet, JSON);
* any compact JWT/JWE (an ``eyJ...`` header segment, then a non-empty payload
  segment, then any further segments -- a signature, a JOSE ``kid`` segment,
  a five-segment JWE) as a dot-run token, even outside a header
  (``token eyJ...``, a bare value, a sentence ending in a period). A token
  glued to a word or punctuation (``x_eyJ...``, ``-eyJ...``, ```_eyJ..._```) is
  redacted whole, prefix included: leaking is worse than redacting too much;
* ``Authorization``/``Proxy-Authorization`` header values (line, quoted
  ``-H``, JSON member);
* a bare ``token=value`` pair in a cookie, query string or body (``_token``
  and ``csrf_token`` are deliberately left intact) and the other sensitive
  ``key=value`` pairs (password, secret, api_key, ...).

Every pattern is linear in the length of the text (disjoint prefixes or
bounded classes, no nested quantifiers); the JWT/JWE pass is one greedy
dot/word run judged by splitting it on dots, never a lookbehind chain.
"""
from __future__ import annotations

import re
from typing import Any

MARKER = "[redacted]"

# Cookie names whose VALUE is a bearer credential for the session. The list
# covers the framework defaults and the common session-cookie names a report
# quotes in a ``Cookie:`` line; a non-secret cookie of the same line (for
# example ``security=high``) is left intact on purpose. ``_token``/``csrf``
# are deliberately ABSENT: they are echoed per request, not session secrets.
_SESSION_COOKIE_RE = re.compile(
    r"(?ix)(?P<name>PHPSESSID|JSESSIONID|sessionid?|connect\.sid|"
    r"auth(?:_token)?|access_token|id_token|refresh_token|session|"
    r"sessid|jwt)"
    r"\s*=\s*(?P<value>[^;\s,\"']+)"
)

# Authorization header lines: scheme + token. Whole value (after optional
# scheme word) is redacted; the scheme (Bearer/Basic/Digest) is kept. The
# value never crosses a quote or a line break: a report quotes ``-H '...'``
# and a JSON member, and eating the closing quote would unbalance the text.
#
# A report writes Markdown, so the header name can carry emphasis or code
# decoration around it and around the colon (``**Authorization:** Bearer x``,
# ``**Authorization**: Bearer x``, ``Authorization: Bearer x``, and the same
# with backticks), and a code span can close right after the value
# (```Authorization: Bearer x````). The decoration is matched outside the
# ``value`` capture (possessive quantifiers, so a run of asterisks is consumed
# once and never backtracked); a trailing ``**``/``*``/backtick that the value
# class swallowed is put back after the marker by :func:`_redact_auth_header`.
_AUTH_HEADER_RE = re.compile(
    r"(?ix)(?P<name>Authorization|Proxy-Authorization)[`*]*+"
    r"\s*:\s*[`*]*+\s*"
    r"(?P<value>(?:(?:Bearer|Basic|Digest)\s+)?[^\s'\"\r\n]+)"
)

# ``-H 'Authorization: Bearer x'`` / ``-H "Cookie: a=b"`` in a shell snippet.
# The quote is kept, the value is replaced (the value stops at the quote, so
# the pattern stays linear: the two alternatives are disjoint prefixes).
_CURL_HEADER_RE = re.compile(
    r"(?ix)(?P<quote>['\"])"
    r"(?P<name>Authorization|Proxy-Authorization|Cookie|Set-Cookie)\s*:\s*"
    r"(?P<value>(?:(?:Bearer|Basic|Digest)\s+)?[^'\"\r\n]*)"
    r"(?P=quote)"
)

# JSON object members whose VALUE is a credential (``"Authorization": "..."``,
# ``"cookie": "..."``, ``"password": "..."``). The value is a quoted string.
_JSON_SECRET_RE = re.compile(
    r"(?ix)(?P<quote1>\")(?P<name>Authorization|Proxy-Authorization|Cookie|Set-Cookie|"
    r"password|passwd|pwd|secret|client_secret|api[_-]?key|apikey|access[_-]?token|"
    r"refresh[_-]?token|auth[_-]?token|session[_-]?id|token|credentials?)"
    r"(?P<quote2>\")(?P<sep>\s*:\s*)(?P<quote3>\")(?P<value>[^\"\r\n]*)"
    r"(?P<quote4>\")"
)

# key=value pairs in query strings / bodies whose VALUE is a credential.
#
# The sensitive names (password, secret, api_key, ...) match as a suffix, as
# they always have (``user_password=``, ``x-api-key=``). A bare ``token=`` is
# covered as a WHOLE name (JWTs and bearer tokens are quoted that way in a
# cookie, a query string or a body): the lookbehind applies to ``token`` only,
# so ``_token`` and ``csrf_token`` (a legitimate per-request echo) stay intact.
# The value needs at least one byte, so ``token=&security=high`` stays readable.
_SECRET_PAIR_RE = re.compile(
    r"(?ix)(?P<key>password|passwd|pwd|secret|client_secret|api[_-]?key|apikey|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|session[_-]?id|"
    r"authorization|creds?|credentials|(?<![A-Za-z0-9_-])token)\s*=\s*"
    r"(?P<value>[^&\s;\"']+)"
)

# A compact JWT/JWE standing alone in the text (``token eyJ...``, a bare value,
# a header value not caught by the lines above).
#
# The pattern matches one whole, plain run of dot/word characters and the
# decision is made in :func:`_redact_dot_run` by splitting that run on dots. It
# is a single greedy class with no optional prefix and no lookbehind (the
# earlier lookbehind-prefixed pattern was flagged as polynomial-ReDoS and
# rejected a sentence period or a JOSE ``kid`` segment right next to the
# token), so the work is linear in the run length and there is nothing for a
# backtracking engine to do.
_DOT_RUN_RE = re.compile(r"[A-Za-z0-9_.-]+")


def _redact_match(match: re.Match[str]) -> str:
    """Rebuild the match replacing the ``value`` capture with [redacted].

    A short auth scheme (Bearer/Basic/Digest) prefix is kept so the reader still
    sees the credential type without the secret itself.
    """
    start, end = match.span("value")
    value = match.group("value")
    prefix = ""
    scheme = re.match(r"(?i)^(Bearer|Basic|Digest)\s+", value)
    if scheme:
        prefix = scheme.group(0)
    text = match.group(0)
    return text[: start - match.start()] + prefix + MARKER + text[end - match.start() :]


def _redact_auth_header(match: re.Match[str]) -> str:
    """Rebuild an ``Authorization`` line, keeping a closing Markdown decoration.

    Same scheme-preserving rule as :func:`_redact_match`, but a trailing run of
    ``*``/backtick characters (the close of an emphasis or code span written
    right after the value, e.g. ```Authorization: Bearer x````) is kept outside
    the marker instead of being swallowed by the value class.
    """
    start, end = match.span("value")
    value = match.group("value")
    suffix = ""
    stripped = value
    while stripped and stripped[-1] in "*`":
        suffix = stripped[-1] + suffix
        stripped = stripped[:-1]
    prefix = ""
    scheme = re.match(r"(?i)^(Bearer|Basic|Digest)\s+", stripped)
    if scheme:
        prefix = scheme.group(0)
    text = match.group(0)
    return (
        text[: start - match.start()]
        + prefix
        + MARKER
        + suffix
        + text[end - match.start() :]
    )


def _redact_dot_run(match: re.Match[str]) -> str:
    """Replace a dot/word run that is (or holds) a JWT/JWE token with [redacted].

    The run is split on ``.`` and it is a token when some segment is followed
    by a non-empty segment AND either

    * that segment starts with ``eyJ`` (base64url of a JOSE header's ``{``) and
      has at least one more character, or
    * it CONTAINS ``eyJ`` anywhere ("a word or punctuation glued to the header":
      ``x_eyJheader``, ``-eyJheader``, ``token_eyJheader``) followed by at
      least ten more characters in that same segment.

    The WHOLE run is then replaced by the marker, so a leading JOSE ``kid``
    segment, a five-segment JWE and a token glued to Markdown emphasis
    (``_<JWT>_``) are covered and no byte of the token survives. A run whose
    only ``eyJ`` is short (``eyJabc``, ``x_eyJabc.def``) or that has no such
    segment at all (``eyJ``, ``1.2.3``, a hostname, a file name) is returned
    unchanged: the ten-character tail keeps a stray ``eyJ`` substring from
    turning ordinary text into a token.

    Trailing dots: a run that ends in exactly ONE dot and has three or more
    non-empty segments gets that dot back after the marker as sentence
    punctuation (``the token is [redacted].``); every other shape -- an
    ellipsis after a token and a two-segment ``alg: none`` token ending in a
    dot -- is replaced INCLUDING its dots, as the previous pattern did.
    """
    run = match.group(0)
    segments = run.split(".")
    if not _is_token_run(segments):
        return run
    non_empty = [segment for segment in segments if segment]
    dots = len(run) - len(run.rstrip("."))
    if dots == 1 and len(non_empty) >= 3:
        return MARKER + "."
    return MARKER


#: Minimum characters after ``eyJ`` inside one segment for a glued prefix
#: (``x_eyJheader``, ``token_eyJheader``) to count as a token header.
_GLUED_HEADER_TAIL = 10


def _is_token_run(segments: list[str]) -> bool:
    """Whether a dot-split run is (or holds) a JWT/JWE token.

    See :func:`_redact_dot_run`: a segment followed by a non-empty segment and
    either starting with ``eyJ`` (+1 char) or containing ``eyJ`` (+10 chars).
    """
    for index, segment in enumerate(segments):
        if index + 1 >= len(segments) or segments[index + 1] == "":
            continue
        if segment.startswith("eyJ") and len(segment) > 3:
            return True
        position = segment.find("eyJ")
        if position >= 0 and len(segment) - position - 3 >= _GLUED_HEADER_TAIL:
            return True
    return False


def _redact_whole_value(match: re.Match[str]) -> str:
    """Rebuild the match replacing the WHOLE ``value`` (header/JSON string).

    Unlike :func:`_redact_match`, the scheme is not kept: the surrounding text
    says which header it is (``Authorization:`` / ``"Authorization":``), and
    keeping ``Bearer`` would leave a scheme word in a value that is now a bare
    marker. The quote characters (if any) survive because they sit outside
    ``value``.
    """
    start, end = match.span("value")
    text = match.group(0)
    return text[: start - match.start()] + MARKER + text[end - match.start() :]


def redact_secrets(text: str) -> str:
    """Replace session credentials appearing in ``text`` with ``[redacted]``.

    Covers session cookies, Authorization/Proxy-Authorization header values
    (in a header line, inside a quoted ``-H '…'`` of a shell snippet, or as a
    JSON string member), any compact JWT standing alone and sensitive
    ``key=value`` pairs (including a bare ``token=``). Everything else is
    preserved verbatim.
    """
    if not text:
        return text
    out = _SESSION_COOKIE_RE.sub(_redact_match, text)
    out = _CURL_HEADER_RE.sub(_redact_whole_value, out)
    out = _AUTH_HEADER_RE.sub(_redact_auth_header, out)
    out = _JSON_SECRET_RE.sub(_redact_whole_value, out)
    out = _SECRET_PAIR_RE.sub(_redact_match, out)
    return _DOT_RUN_RE.sub(_redact_dot_run, out)


def redact_request_data(rd: Any) -> Any:
    """Return a deep copy of request_data with credentials redacted.

    The original structure is never mutated; dicts/headers are copied so the
    underlying finding stays intact.
    """
    if rd is None:
        return None
    if isinstance(rd, dict):
        return {str(k): _redact_value(k, v) for k, v in rd.items()}
    if isinstance(rd, list):
        return [redact_request_data(item) for item in rd]
    if isinstance(rd, str):
        return redact_secrets(rd)
    return rd


def redact_response_data(rd: Any) -> Any:
    """Return a deep copy of response_data with credentials redacted.

    Same rules as :func:`redact_request_data` (``set-cookie`` is in
    ``_HEADER_SECRET_KEYS``); the original structure is never mutated.
    """
    return redact_request_data(rd)


# Header/value keys that are credentials outright: their entire value is a secret.
_HEADER_SECRET_KEYS = {
    "cookie", "set-cookie",
    "authorization", "proxy-authorization",
    "x-api-key", "api-key",
}

_STRUCTURED_SECRET_KEYS = {
    "password", "passwd", "pwd", "secret", "client_secret", "clientsecret",
    "api_key", "apikey", "access_token", "accesstoken", "refresh_token",
    "auth_token", "authtoken", "session_id", "sessionid", "authorization",
    "credentials", "credential", "token",
}


def _redact_value(key: Any, value: Any) -> Any:
    key_l = str(key).lower()
    if isinstance(value, dict):
        return {str(k): _redact_value(k, v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_request_data(item) for item in value]
    if isinstance(value, str):
        if key_l in _STRUCTURED_SECRET_KEYS:
            return MARKER
        if key_l in _HEADER_SECRET_KEYS:
            return redact_secrets(value)
        return redact_secrets(value)
    return value
