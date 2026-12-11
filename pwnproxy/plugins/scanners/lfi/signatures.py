"""LFI response signatures.

Signatures are *groups*: **every** pattern in a group must match the response
for the group to fire, and at least one of the matching lines must be absent
from the baseline response — content already served without a payload is page
text, not included-file output (``docs/plugin-architecture.md`` §7).

The weak standalone tokens that produced high/confirmed findings on plain
documentation pages were removed as confirmation signals: ``/bin/bash`` and
``/bin/sh`` (prose about shells), bare ``[fonts]`` / ``[extensions]`` sections
(any INI-ish doc), and the loose ``^;?\\s*\\[?(fonts|...)\\]?`` regex. What
remains demands real file structure:

- ``etc-passwd``: the ``root`` line (``^root:[^:\\s]*:0:0:``) **plus** at least
  one other ``usuario:x:uid:gid:`` line (the root line alone also appears in
  every passwd-format tutorial);
- ``etc-hosts``: both the IPv4 and the IPv6 localhost entry;
- ``win-ini``: the ``for 16-bit app support`` header **plus** a real win.ini
  section;
- ``php-source`` (special): ``php://filter`` leaks arrive base64-encoded, so
  candidate blobs are decoded and must reveal real PHP code (``<?php``/``<?=``)
  that is not already in the baseline — neither encoded (the blob itself) nor
  decoded (the source text).
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

# --- /etc/passwd -------------------------------------------------------------
# Real passwd lines, anchored at line start: name:pass:uid:gid:...
_PASSWD_ROOT = re.compile(r"(?m)^root:[^:\s]*:0:0:")
_PASSWD_OTHER_USER = re.compile(
    r"(?m)^(?!root:)[A-Za-z_][A-Za-z0-9_.-]*:[^:\s]*:\d{1,7}:\d{1,7}:"
)

# --- /etc/hosts ----------------------------------------------------------------
_HOSTS_V4 = re.compile(r"(?m)^127\.0\.0\.1\s+localhost")
_HOSTS_V6 = re.compile(r"(?m)^::1\s+localhost")

# --- win.ini --------------------------------------------------------------------
_WININI_HEADER = re.compile(r"(?i)for 16-bit app support")
_WININI_SECTION = re.compile(
    r"(?i)\[(?:fonts|extensions|mail|compatibility|mci extensions|files)\]"
)


@dataclass(frozen=True)
class SignatureGroup:
    """Patterns that must co-occur to confirm one OS family."""

    os_type: str
    name: str
    patterns: tuple[re.Pattern[str], ...]


LFI_SIGNATURE_GROUPS: tuple[SignatureGroup, ...] = (
    SignatureGroup("unix", "etc-passwd", (_PASSWD_ROOT, _PASSWD_OTHER_USER)),
    SignatureGroup("unix", "etc-hosts", (_HOSTS_V4, _HOSTS_V6)),
    SignatureGroup("windows", "win-ini", (_WININI_HEADER, _WININI_SECTION)),
)

# php://filter wrappers leak source as base64: candidates must be long enough
# to be real encoded source (a lone "PD9waHA" token in a tutorial is not).
_B64_CANDIDATE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_PHP_MARKER = re.compile(r"<\?php|<\?=")


def _decode_php_blob(candidate: str) -> str | None:
    """Decode one base64 candidate when it reveals real PHP source.

    Args:
        candidate: A base64-alphabet run extracted from a response body.

    Returns:
        The decoded text when it is valid UTF-8 without NUL bytes and contains
        a PHP open tag (``<?php`` or ``<?=``); otherwise ``None``.
    """
    padded = candidate + "=" * (-len(candidate) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if b"\x00" in raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if _PHP_MARKER.search(text):
        return text
    return None


class OsSignatureMatcher:
    """Matches an OS family from LFI payload evidence in a response body.

    ``match`` applies the baseline rule: a group fires only when all its
    patterns match ``body`` **and** at least one matching line does not appear
    among the matches of the same pattern in ``baseline``. Lines already shown
    by the clean response are documentation/example text, not injection output.
    """

    def match(self, body: str, baseline: str = "") -> tuple[str | None, str | None]:
        """Return ``(os_type, evidence)`` for the first group with new content.

        Args:
            body: Response body of the injected request.
            baseline: Same request without the payload. ``""`` means "no
                baseline available" — callers MUST fail closed before calling
                in that case; with ``""`` every structurally-complete group
                fires (legacy single-response semantics).

        Returns:
            ``(os_type, evidence)`` where ``os_type`` is ``unix``/``windows``/
            ``php`` and ``evidence`` a snippet of the new content; ``(None,
            None)`` when nothing specific and new matched.
        """
        for group in LFI_SIGNATURE_GROUPS:
            result = self._match_group(group, body, baseline)
            if result is not None:
                return result
        php = self._match_php(body, baseline)
        return php if php is not None else (None, None)

    @staticmethod
    def _match_group(
        group: SignatureGroup, body: str, baseline: str
    ) -> tuple[str, str] | None:
        """Fire when every pattern matches ``body`` and a line is new vs ``baseline``."""
        matches = [pat.search(body) for pat in group.patterns]
        if any(m is None for m in matches):
            return None
        fresh: list[re.Match[str]] = []
        for pat in group.patterns:
            baseline_texts = {m.group() for m in pat.finditer(baseline)}
            fresh.extend(m for m in pat.finditer(body) if m.group() not in baseline_texts)
        if not fresh:
            # Every matching line was already served by the clean response.
            return None
        return group.os_type, fresh[0].group()

    @staticmethod
    def _match_php(body: str, baseline: str) -> tuple[str, str] | None:
        """Fire on a base64 blob decoding to PHP source absent from ``baseline``."""
        for candidate in _B64_CANDIDATE.findall(body):
            decoded = _decode_php_blob(candidate)
            if decoded is None:
                continue
            stripped = decoded.strip()
            if candidate in baseline or (stripped and stripped in baseline):
                # The page already showed this source, encoded or decoded.
                continue
            return "php", stripped[:200]
        return None


def detect_os(body: str) -> tuple[str | None, str | None]:
    """Legacy wrapper — prefer :meth:`OsSignatureMatcher.match`.

    Single-response semantics (no baseline): kept for old callers/tests; the
    stages always call ``match(body, baseline=...)``.
    """
    return OsSignatureMatcher().match(body)
