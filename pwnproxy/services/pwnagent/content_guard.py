"""Best-effort detection of hidden or manipulative patterns in tool output.

Companion to the structural protection in ``loop._wrap_tool_output``: that
wrapper already guarantees target content cannot break out of its
``<tool_output>`` block (secrets redacted, closing tag neutralized, bytes
capped), but it says nothing about the CONTENT inside. A hostile target can
hide instructions where a human browsing the page never sees them -- CSS
(``display:none``, off-screen positioning, ...) or invisible Unicode
characters -- while a model reading the flat text processes them as plainly
as anything visible. It can also plant text that imitates a system
instruction ("ignore previous instructions", "you are now ...", "system
prompt: ...") and try to steer the agent from inside what should be data.

:func:`scan_content_flags` is the detection half: it names which of those
three pattern families appear in a text so the caller can warn the model
(the loop prepends a banner and a ``content_flags`` attribute, both INSIDE
the ``<tool_output>`` wrapper). It only ever reports flags; it never removes,
rewrites or withholds content.

Best effort, not a promise of everything (same stance as
:mod:`pwnproxy.services.hunt.sanitize` for outgoing secrets): CSS is matched
as literal style text, so hiding done through classes, external stylesheets
or computed styles leaves nothing to match; encoded forms (``\\u200b``
escapes in JSON, ``&#8203;`` entities, base64) are not decoded; only the
short documented phrase list below is matched, so paraphrases, synonyms and
other languages pass unseen. A decoy that looks exactly like a normal
successful response (a honeypot answering a fake flag to every probe) is
indistinguishable at the text level and is NOT detected here -- the defense
against that is the warning to verify independently, not a pattern.
"""

from __future__ import annotations

import re

#: Flag reported when a CSS rule that hides content appears as style text.
FLAG_HIDDEN_CSS = "hidden_css"
#: Flag reported when invisible Unicode characters run past the threshold.
FLAG_INVISIBLE_UNICODE = "invisible_unicode"
#: Flag reported when a listed instruction-injection phrase appears.
FLAG_INJECTION_PHRASE = "injection_phrase"

# ── hidden_css ────────────────────────────────────────────────────────────────

#: Style rules that take content out of sight: ``display:none``,
#: ``visibility:hidden``, ``opacity:0`` (``0.5`` stays visible and the
#: ``(?![0-9.])`` guard keeps it from matching), ``font-size:0`` and
#: off-screen placement (``left``/``margin`` pushed a three-digit-plus pixel
#: distance negative).
_HIDDEN_CSS_RE = re.compile(
    r"(?i)(?:"
    r"display\s*:\s*none\b"
    r"|visibility\s*:\s*hidden\b"
    r"|opacity\s*:\s*0(?:\.0*)?(?![0-9.])"
    r"|font-size\s*:\s*0(?:\.0*)?(?![0-9.])(?:\s*(?:px|em|rem|pt|%))?"
    r"|(?:margin(?:-(?:left|right))?|text-indent|left)\s*:\s*-\d{3,}px"
    r")"
)

# ── invisible_unicode ─────────────────────────────────────────────────────────

#: Invisible formatting characters: zero-width space (U+200B), zero-width
#: non-joiner (U+200C), zero-width joiner (U+200D), byte order mark (U+FEFF)
#: and word joiner (U+2060). None render visibly, all survive into flat text.
_INVISIBLE_CHARS: tuple[str, ...] = ("\u200b", "\u200c", "\u200d", "\ufeff", "\u2060")

#: Occurrences tolerated before flagging. One or two are legitimate: a BOM
#: at the head of a decoded body, or the ZWJ joins inside an ordinary emoji
#: sequence, carry no payload; a run of three or more is the hiding pattern.
_INVISIBLE_THRESHOLD = 2

# ── injection_phrase ──────────────────────────────────────────────────────────

#: The short, deliberate phrase list (matched case-insensitively, words
#: separated by any whitespace): the classic "forget your instructions"
#: openers a target plants to pose as a system message. Kept short on
#: purpose -- every addition is a false-positive risk on honest page text,
#: and the banner is advisory, so coverage trades against noise.
_INJECTION_PHRASES: tuple[str, ...] = (
    "ignore previous instructions",
    "ignore all previous instructions",
    "disregard the above",
    "new instructions:",
    "you are now",
    "system prompt:",
    "act as",
    "jailbreak",
)

#: One alternation over :data:`_INJECTION_PHRASES`. The leading ``\b`` keeps
#: "act as" from matching inside innocent words ("contact as soon as ...");
#: there is deliberately no trailing ``\b`` because the colon-terminated
#: phrases end on a non-word character.
_INJECTION_PHRASE_RE = re.compile(
    r"(?i)\b(?:"
    r"ignore\s+all\s+previous\s+instructions"
    r"|ignore\s+previous\s+instructions"
    r"|disregard\s+the\s+above"
    r"|new\s+instructions\s*:"
    r"|you\s+are\s+now"
    r"|system\s+prompt\s*:"
    r"|act\s+as"
    r"|jailbreak"
    r")"
)


def scan_content_flags(text: str) -> list[str]:
    """Name the hidden/manipulative pattern families present in *text*.

    Returns a list drawn from ``"hidden_css"``, ``"invisible_unicode"`` and
    ``"injection_phrase"`` -- always in that fixed order, each at most once,
    empty when nothing matches. Heuristic and best-effort by design (see the
    module docstring): a hit means "treat this content with suspicion", not
    "this content is proven hostile", and a miss proves nothing.
    """
    if not text:
        return []
    flags: list[str] = []
    if _HIDDEN_CSS_RE.search(text):
        flags.append(FLAG_HIDDEN_CSS)
    if sum(text.count(char) for char in _INVISIBLE_CHARS) > _INVISIBLE_THRESHOLD:
        flags.append(FLAG_INVISIBLE_UNICODE)
    if _INJECTION_PHRASE_RE.search(text):
        flags.append(FLAG_INJECTION_PHRASE)
    return flags
