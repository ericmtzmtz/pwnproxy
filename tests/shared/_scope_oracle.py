"""Frozen oracle for the scope gate.

Copy of the scope matching rule in
``pwnproxy/services/session/manager.py`` as of commit
``dbdf2df20065a385c5d581daa3b4af6d9ec7521f`` (2026-12-27), the commit
before ``scope_match.py`` replaced the per-pattern evaluation. The methods
that decide ``is_in_scope`` / ``is_out_of_scope`` are kept verbatim (only the
class is renamed and non-matching helpers such as ``to_dict`` or the active
scan gate are omitted). Do not update it to follow later rule changes: it is
the reference the new compiled matcher is compared against.

``fnmatch`` normalizes with ``os.path.normcase`` on every call, so a test can
substitute ``ntpath.normcase`` or ``posixpath.normcase`` on ``os.path`` to
exercise both platforms.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from fnmatch import fnmatch, fnmatchcase
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

#: Same gate codes as ``pwnproxy.services.session.target_policy``.
_TARGET_SCOPE_OFF = "scope_off"
_TARGET_SCOPE_NO_RULES = "scope_no_rules"


class OracleScopeConfig:
    """Frozen copy of ``ScopeConfig``'s matching rule at commit dbdf2df."""

    def __init__(self, data: dict | None = None) -> None:
        d = data or {}
        self.in_scope: list[str] = d.get("in_scope", [])
        self.out_of_scope: list[str] = d.get("out_of_scope", [])
        enabled = d.get("enabled")
        if enabled is None:
            self.enabled = len(self.in_scope) > 0
        else:
            self.enabled = enabled
        if self.enabled and not self.in_scope:
            logger.warning("ScopeConfig enabled with empty in_scope list")

    @staticmethod
    def _match(pattern: str, target: str) -> bool:
        """Legacy whole-string matcher (kept broad for ``out_of_scope`` and as
        the narrowing guard of ``in_scope``): fnmatch over the whole target,
        with the ``*.x`` apex fallback.
        """
        if fnmatch(target, pattern):
            return True
        return bool(pattern.startswith("*.") and fnmatch(target, pattern[2:]))

    @staticmethod
    def _candidates(url: str) -> tuple[str, str, str]:
        """Return (netloc, hostname, full URL) candidates for the legacy matcher."""
        from urllib.parse import urlparse

        parsed = urlparse(url)
        netloc = parsed.netloc or ""
        host = parsed.hostname or ""
        return netloc, host, url

    def _matches_any_pattern(self, patterns: Iterable[str], url: str) -> bool:
        candidates = self._candidates(url)
        return any(self._match(pattern, candidate) for pattern in patterns for candidate in candidates)

    @classmethod
    def _legacy_in_scope_guard(cls, pattern: str, url: str) -> bool:
        """Legacy match, case-folded so host matching is case-insensitive on
        every platform (``fnmatch`` is case-sensitive on POSIX)."""
        text = pattern.lower()
        candidates = tuple(candidate.lower() for candidate in cls._candidates(url))
        return any(cls._match(text, candidate) for candidate in candidates)

    @staticmethod
    def _url_components(url: str) -> tuple[str, str, str | None, str, str] | None:
        """Return ``(scheme, hostname, port, path, query)`` for *url*.

        ``None`` when the authority cannot be trusted — a backslash, an empty
        or non-numeric port, or a malformed host — so the scope fails closed.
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
                port_text = remainder[1:]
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

    @staticmethod
    def _host_matches(host_pattern: str, hostname: str, port: str | None) -> bool:
        """fnmatch the pattern's host part against the URL hostname.

        When the pattern names a port (``host:port``, ``host:*``) the URL's
        ``host:port`` is the target; without a URL port there is no match.
        """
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
        # ``*.x`` still includes the apex ``x``.
        return bool(pattern.startswith("*.") and fnmatchcase(target, pattern[2:]))

    @classmethod
    def _in_scope_pattern_matches(
        cls,
        pattern: str,
        components: tuple[str, str, str | None, str, str],
        url: str,
    ) -> bool:
        """Match one ``in_scope`` pattern by URL components.

        The host part is compared only against the hostname (or ``host:port``
        when the pattern names a port), never against path, query, fragment or
        userinfo. A pattern carrying a scheme or ``/`` (Burp import shape) also
        compares scheme and path; the path only against the URL path and query.
        The legacy whole-URL match is required as well so the rule can only
        narrow what ``is_in_scope`` accepted before.
        """
        text = (pattern or "").strip()
        if not text:
            return False
        if not cls._legacy_in_scope_guard(text, url):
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
        if not cls._host_matches(host_pattern, hostname, port):
            return False
        if path_pattern is not None:
            target = path + (f"?{query}" if query else "")
            if not fnmatchcase(target, path_pattern):
                return False
        return True

    def _matches_in_scope(self, url: str) -> bool:
        components = self._url_components(url)
        if components is None:
            return False
        return any(self._in_scope_pattern_matches(pattern, components, url) for pattern in self.in_scope)

    def _matches_out_of_scope(self, url: str) -> bool:
        if not self.out_of_scope:
            return False
        try:
            return self._matches_any_pattern(self.out_of_scope, url)
        except ValueError:
            return False

    def target_gate_code(self) -> str | None:
        if not self.enabled:
            return _TARGET_SCOPE_OFF
        if not self.in_scope:
            return _TARGET_SCOPE_NO_RULES
        return None

    def is_out_of_scope(self, url: str) -> bool:
        """Whether a defined scope explicitly excludes *url* via an ``out_of_scope`` rule.

        Returns ``False`` when no scope is defined (scope off or no include
        rules) — the gate is closed and nothing is excluded then. The verdict
        always agrees with :meth:`is_in_scope`: a URL is out of scope only when
        the gate rejects it and an exclusion rule matches it.
        """
        if self.target_gate_code() is not None:
            return False
        if self.is_in_scope(url):
            return False
        return self._matches_out_of_scope(url)

    def is_in_scope(self, url: str) -> bool:
        if not self.enabled:
            return True
        if not self.in_scope:
            return True
        if self._matches_out_of_scope(url):
            return False
        return self._matches_in_scope(url)
