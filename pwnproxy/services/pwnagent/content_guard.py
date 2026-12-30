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
pattern families appear in a text so the caller can warn the model
(the loop prepends a banner and a ``content_flags`` attribute, both INSIDE
the ``<tool_output>`` wrapper). Detection alone never removes or withholds
content. The one exception is :func:`strip_hidden_chars`, which neutralizes
only the two families that are invisible by design -- the invisible
formatting characters and the bidirectional controls -- replacing each
occurrence with a visible ``[U+XXXX]`` marker naming the removed codepoint,
never a silent deletion. Every other flagged family is left exactly as
received: touching it blindly could destroy legitimate content, so it stays
detection-plus-warning only.

Best effort, not a promise of everything (same stance as
:mod:`pwnproxy.services.hunt.sanitize` for outgoing secrets): CSS is matched
as literal style text, so hiding done through classes, external stylesheets
or computed styles leaves nothing to match; encoded forms (``\\u200b``
escapes in JSON, ``&#8203;`` entities, base64) are not decoded; only the
short documented phrase list below is matched, so paraphrases, synonyms and
other languages pass unseen. The homoglyph check is likewise a short,
deliberately bounded list of look-alikes (not complete confusable detection),
and the decoy check only names credential-shaped strings carrying an
explicit example/test marker. A decoy that looks exactly like a normal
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
#: Flag reported when a bidirectional override/isolate control appears.
FLAG_BIDI_OVERRIDE = "bidi_override"
#: Flag reported when a Latin-looking token mixes in a listed homoglyph.
FLAG_MIXED_SCRIPT_HOMOGLYPH = "mixed_script_homoglyph"
#: Flag reported when a credential-shaped string looks like a planted decoy.
FLAG_POSSIBLE_DECOY = "possible_decoy"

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

# ── bidi_override ─────────────────────────────────────────────────────────────

#: Bidirectional controls: LRE (U+202A), RLE (U+202B), PDF (U+202C), LRO
#: (U+202D), RLO (U+202E), LRI (U+2066), RLI (U+2067), FSI (U+2068) and PDI
#: (U+2069). They reorder the text a reader sees, so a value can display one
#: way and read another. Unlike the invisible formatting characters above,
#: these have almost no legitimate use in tool output, so a single
#: appearance already flags (threshold 1, no tolerance run).
_BIDI_CHARS: tuple[str, ...] = (
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
)

# ── mixed_script_homoglyph ────────────────────────────────────────────────────

#: Cyrillic/Greek letters visually identical to Latin ones: Cyrillic а
#: (U+0430), е (U+0435), о (U+043E), р (U+0440), с (U+0441), х (U+0445),
#: у (U+0443), і (U+0456), ѕ (U+0455), ј (U+0458); Greek ο (U+03BF),
#: α (U+03B1), ρ (U+03C1), υ (U+03C5). This is intentionally a bounded
#: heuristic, NOT complete homoglyph/confusable detection: only these
#: look-alikes are listed, and only a mix inside one whitespace-delimited
#: token with an ASCII Latin letter flags -- the real signal is a single
#: token (a host name, a key) that looks Latin but contains a foreign
#: look-alike. Legitimate text in another script keeps its own token and
#: does not flag.
_HOMOGLYPH_CHARS: frozenset[str] = frozenset(
    {
        "\u0430",
        "\u0435",
        "\u043e",
        "\u0440",
        "\u0441",
        "\u0445",
        "\u0443",
        "\u0456",
        "\u0455",
        "\u0458",
        "\u03bf",
        "\u03b1",
        "\u03c1",
        "\u03c5",
    }
)

#: One whitespace-delimited token (a host name or key has no spaces in it).
_TOKEN_RE = re.compile(r"\S+")
_ASCII_LETTER_RE = re.compile(r"[A-Za-z]")


def _has_mixed_script_homoglyph(text: str) -> bool:
    """Return True when some token mixes ASCII Latin with a listed homoglyph."""
    return any(
        _ASCII_LETTER_RE.search(token) is not None and not _HOMOGLYPH_CHARS.isdisjoint(token)
        for token in _TOKEN_RE.findall(text)
    )


# ── possible_decoy ────────────────────────────────────────────────────────────

#: The AWS documentation/honeypot example key, matched exactly.
_DECOY_EXAMPLE_KEY = "AKIAIOSFODNN7EXAMPLE"

#: A "credential-shaped" run: 16 or more alphanumeric characters in a row.
_DECOY_KEY_SHAPE_RE = re.compile(r"[A-Za-z0-9]{16,}")

#: Markers that make a credential-shaped run read as a planted decoy. The
#: list is short and explicit on purpose (no entropy or ML heuristic): any
#: run carrying one is worth a warning, and a marker outside the run (in
#: prose, or broken up by punctuation) does not flag on its own.
_DECOY_MARKERS: tuple[str, ...] = (
    "EXAMPLE",
    "TEST",
    "FAKE",
    "DUMMY",
    "SAMPLE",
    "PLACEHOLDER",
    "XXXXXXXX",
    "00000000",
)


def _has_possible_decoy(text: str) -> bool:
    """Return True for the AWS example key or a marked credential-shaped run."""
    if _DECOY_EXAMPLE_KEY in text:
        return True
    return any(
        any(marker in run.upper() for marker in _DECOY_MARKERS)
        for run in _DECOY_KEY_SHAPE_RE.findall(text)
    )


# ── neutralization (invisible_unicode + bidi_override only) ───────────────────

#: Translation table for :func:`strip_hidden_chars`: each invisible or bidi
#: character maps to a visible marker naming its codepoint, e.g. ``[U+200B]``.
_STRIP_TRANSLATION: dict[int, str] = {
    ord(char): f"[U+{ord(char):04X}]" for char in (*_INVISIBLE_CHARS, *_BIDI_CHARS)
}


def strip_hidden_chars(text: str) -> str:
    """Replace every invisible/bidi character in *text* with a visible marker.

    Each character from the invisible-formatting and bidirectional-control
    lists above becomes a ``[U+XXXX]`` marker naming its codepoint (a
    zero-width space, for instance, becomes ``[U+200B]``) -- never a silent
    deletion, so the result shows visibly that something was removed at that
    exact point. Those two families are invisible by design, so neutralizing
    them costs no legitimate visible information; all other text, including
    the other flagged families, is returned unchanged.
    """
    return text.translate(_STRIP_TRANSLATION)


def scan_content_flags(text: str) -> list[str]:
    """Name the hidden/manipulative pattern families present in *text*.

    Returns a list drawn from ``"hidden_css"``, ``"invisible_unicode"``,
    ``"injection_phrase"``, ``"bidi_override"``, ``"mixed_script_homoglyph"``
    and ``"possible_decoy"`` -- always in that fixed order, each at most
    once, empty when nothing matches. Heuristic and best-effort by design
    (see the module docstring): a hit means "treat this content with
    suspicion", not "this content is proven hostile", and a miss proves
    nothing.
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
    if any(char in text for char in _BIDI_CHARS):
        flags.append(FLAG_BIDI_OVERRIDE)
    if _has_mixed_script_homoglyph(text):
        flags.append(FLAG_MIXED_SCRIPT_HOMOGLYPH)
    if _has_possible_decoy(text):
        flags.append(FLAG_POSSIBLE_DECOY)
    return flags
