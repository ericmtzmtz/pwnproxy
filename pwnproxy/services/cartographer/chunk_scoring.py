"""Priority scoring heuristics for lazy chunks discovered in captured bundles.

Extracted from :mod:`pwnproxy.services.cartographer.chunk_manifest` to keep
that module focused on extraction. The scoring vocabulary:

- ``+10`` per distinct security keyword present in the lowercased URL
  (``admin``, ``billing``, ...);
- ``+5`` when the chunk looks like a Next.js App Router application chunk
  (``/_next/static/chunks/`` path or an application-flavored label such as
  ``Chat.client-...`` / ``page-...`` / ``settings-...``);
- ``-10`` when the label matches a known Shiki/Monaco syntax-highlighting
  theme or grammar: Vite emits hundreds of those chunks on sites like
  ``studio.arc.io``, and at score 0 they tie with — and bury — the real
  application chunks.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

#: Substring hits that raise a chunk's priority score (case-insensitive).
PRIORITY_KEYWORDS = (
    "admin", "role", "oauth", "audit", "billing", "org", "institution",
    "internal", "staff", "auth", "member", "invite", "provisioning", "scim",
    "agent", "token", "webhook", "settings",
)
_PRIORITY_POINTS_PER_KEYWORD = 10

#: Path markers of Next.js App Router application chunks.
APP_PATH_MARKERS = ("/_next/static/chunks/",)

#: Label substrings that mark an application chunk (case-insensitive).
APP_LABEL_MARKERS = (
    ".client", "page", "layout", "modal", "settings", "dashboard",
    "org", "team", "billing", "wallet", "key", "secret", "sandbox",
)
_APP_ROUTE_POINTS = 5

#: Shiki/Monaco theme and grammar label prefixes (lowercased). A chunk whose
#: label starts with one of these is a syntax-highlighting payload, not
#: application code.
SHIKI_LABEL_PREFIXES = (
    # Themes.
    "catppuccin-", "dracula", "everforest-", "github-dark", "github-light",
    "gruvbox-", "kanagawa-", "material-theme", "monokai", "night-owl",
    "nord", "one-dark", "one-light", "rose-pine", "solarized-",
    "tokyo-night", "vitesse-", "ayu-", "aurora-x", "dark-plus",
    "light-plus", "slack-", "min-dark", "min-light", "poimandres",
    "synthwave-84", "andromeeda", "houston", "vesper",
    # Obvious pure-language grammars.
    "abap", "actionscript-3", "applescript", "asciidoc", "cobol",
    "fortran-", "haskell", "latex", "matlab", "pascal", "prolog",
    "verilog", "vhdl",
)
_SHIKI_PENALTY = -10

_EXTENSION_RE = re.compile(r"(?:\.chunk|\.min)?\.(?:m?js|css)$", re.IGNORECASE)
_HASH_TAIL_RE = re.compile(r"[-.][0-9a-fA-F]{6,}$")


def compute_chunk_label(url: str) -> str:
    """Human label for a chunk URL: file stem minus extension and hash tail."""
    path = urlsplit(url).path
    stem = path.rsplit("/", 1)[-1]
    stem = _EXTENSION_RE.sub("", stem)
    # Drop trailing build-hash segments ("RoleEditor-a1b2c3d4" -> "RoleEditor").
    stem = _HASH_TAIL_RE.sub("", stem)
    return stem or path


def compute_priority_score(url: str, label: str = "") -> int:
    """Keyword score + app-route boost + Shiki/highlighter penalty."""
    if not label:
        label = compute_chunk_label(url)
    haystack = url.lower()
    label_lower = label.lower()
    score = (
        sum(1 for keyword in PRIORITY_KEYWORDS if keyword in haystack)
        * _PRIORITY_POINTS_PER_KEYWORD
    )
    if any(marker in haystack for marker in APP_PATH_MARKERS) or any(
        marker in label_lower for marker in APP_LABEL_MARKERS
    ):
        score += _APP_ROUTE_POINTS
    if label_lower.startswith(SHIKI_LABEL_PREFIXES):
        score += _SHIKI_PENALTY
    return score