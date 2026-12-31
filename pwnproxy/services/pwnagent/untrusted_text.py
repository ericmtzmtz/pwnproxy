"""One shared clean-up for target-derived text placed in fenced blocks.

The evidence block and the compact map block both put text that came from
other agents and from the target inside a delimited, explicitly untrusted
block whose delimiters are ``<<<PWNPROXY-...>>>`` markers.  A hostile value
could itself contain one of those markers and close the block early, so
every untrusted value goes through :func:`untrusted_text` first:

1. :func:`pwnproxy.services.hunt.sanitize.sanitize_text` redacts secrets;
2. :func:`pwnproxy.services.pwnagent.content_guard.strip_hidden_chars`
   replaces invisible/bidi characters with visible ``[U+XXXX]`` markers, so a
   marker split by a zero-width character is visibly broken and no longer
   reads as one;
3. any remaining ``<<<PWNPROXY-`` sequence (case-insensitive) is neutralized
   (its hyphen becomes ``~``) so it can never open or close a fenced block.
"""
from __future__ import annotations

import re

from pwnproxy.services.hunt.sanitize import sanitize_text
from pwnproxy.services.pwnagent.content_guard import strip_hidden_chars

#: The prefix shared by every fence marker of the prompts (``<<<PWNPROXY-...``).
_MARKER_PREFIX_RE = re.compile(r"<<<PWNPROXY-", re.IGNORECASE)

#: Replacement prefix: the hyphen is gone, so it is not a marker any more.
_NEUTRALIZED_PREFIX = "<<<PWNPROXY~"


def untrusted_text(value: str) -> str:
    """Sanitize, strip hidden characters and neutralize fence markers.

    The result is safe to put inside a ``<<<PWNPROXY-...>>>`` fenced block:
    it cannot contain that marker prefix (case-insensitive), its invisible
    characters are visible ``[U+XXXX]`` placeholders, and textual secrets are
    redacted.
    """
    text = sanitize_text(value)
    text = strip_hidden_chars(text)
    return _MARKER_PREFIX_RE.sub(_NEUTRALIZED_PREFIX, text)


__all__ = ["untrusted_text"]
