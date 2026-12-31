r"""Host-mention scanner tests (D12/D13, ``pwnagent-framework-gaps``).

Covers the token scanner in ``pwnproxy.services.pwnagent.host_mentions``:

- the linear-time scanner that replaced the compiled token regex (the CodeQL
  "polynomial regular expression used on uncontrolled data" finding): a long
  run of prefix characters (``'-' * n``) must be walked in linear time, and a
  host hidden after a long run of padding must still be detected;
- the spans the scanner returns are the ones the retired grammar matched, so
  no host that was detected before can stop being detected — Unicode class
  characters (``\u0131``, ``\u017f``, ``\u212a``, ``\u0661``, ``\u00a0``)
  included, because ``(?i)``, ``\d`` and ``\s`` are ``re``'s, not an ASCII
  table's.

Expected values come from the contract: what "names a host" means is spelled
out in the module docstring (URLs, bare hosts, ``host:port``, ``user@host``,
``host/path``, dotted names; a path's last segment and a known file extension
are not hosts). No test touches ``~/.pwnproxy``.
"""

from __future__ import annotations

import random
import re
import time

import pytest

from pwnproxy.services.pwnagent import host_mentions as hm
from pwnproxy.services.session.manager import ScopeConfig

#: Long enough that the retired regex took seconds (its optional prefix is
#: retried from every position of the run), and short enough to keep the test
#: fast: the linear scanner finishes it in milliseconds.
LONG_RUN = 20000

#: A generous ceiling for the linear scan. The retired implementation needed
#: ~6.6 s for 20000 dashes and ~10 s for 20000 at-signs on the same machine;
#: the linear scanner needs ~20 ms. 1.5 s leaves room for a slow CI box while
#: still failing against the old code.
LINEAR_BUDGET_SECONDS = 1.5

#: The pattern the scanner replaces, kept in the module as a spec string. It is
#: compiled here only to compare spans, never on user text.
_RETIRED_TOKEN_RE = re.compile(hm._HOST_TOKEN_GRAMMAR)


@pytest.fixture
def scope() -> ScopeConfig:
    """An enabled scope with one include rule (``*.example.test``)."""
    return ScopeConfig({"in_scope": ["*.example.test"], "enabled": True})


def _candidate_hosts(text: str) -> list[str]:
    return hm._candidate_hosts(text)


# ── linear time (the CodeQL alert's shape) ───────────────────────────────────


def test_the_token_scan_is_linear_in_a_long_run_of_prefix_characters():
    """A long ``'-'`` run must not be quadratic (the CodeQL alert's shape)."""
    text = "-" * LONG_RUN
    start = time.perf_counter()
    hosts = _candidate_hosts(text)
    elapsed = time.perf_counter() - start
    assert (hosts, elapsed < LINEAR_BUDGET_SECONDS) == ([], True)


def test_the_token_scan_is_linear_for_every_prefix_character():
    """Every character of the prefix class gets the same bound (``@`` and ``_``
    beside ``-`` were the worst offenders: the retired regex retried the
    optional prefix from each position of the run)."""
    for char in ":-_@":
        text = char * LONG_RUN
        start = time.perf_counter()
        hosts = _candidate_hosts(text)
        elapsed = time.perf_counter() - start
        assert (hosts, elapsed < LINEAR_BUDGET_SECONDS) == ([], True)


def test_a_host_after_a_long_padding_run_is_still_detected():
    """A host hidden behind a long run of padding is a leak, not noise: the
    scanner must not trade it for speed. A run of ``-`` (or ``@``/``:``) before
    the host still ends the token at the padding, so the host after it is the
    next token and stays detected."""
    for pad in "-" * LONG_RUN, "@" * LONG_RUN, ":" * LONG_RUN:
        assert _candidate_hosts(pad + "api.example.test") == ["api.example.test"]


def test_a_host_before_a_long_padding_run_is_still_detected():
    """Padding after the host must not hide it either: a run the token body
    class accepts (``_``, ``@``) ends the token, so the host is still found;
    a run of ``-`` is part of the 253-character body and eats it — that cap is
    the retired grammar's own and stays untouched."""
    for pad in "_" * LONG_RUN, "@" * LONG_RUN:
        assert _candidate_hosts("api.example.test" + pad) == ["api.example.test"]
    assert _candidate_hosts("api.example.test" + "-" * LONG_RUN) == []


def test_a_scope_host_after_long_padding_is_refused(scope):
    """End to end: the web_search / lesson rule still refuses the target's
    name when the padding is long (the refusal is the point of the guard)."""
    text = "-" * LONG_RUN + "see api.example.test now"
    verdict = hm.mention_verdict(scope, text)
    assert (verdict.ok, verdict.reason, verdict.host) == (False, "host_in_scope", "api.example.test")


# ── the documented forms keep their verdict ──────────────────────────────────


@pytest.mark.parametrize(
    "text,expected",
    [
        ("api.example.test", ["api.example.test"]),
        ("api.example.test:8443", ["api.example.test:8443"]),
        ("https://api.example.test/x", ["api.example.test"]),
        ("http://192.168.1.5:3000/rest", ["192.168.1.5", "192.168.1.5:3000"]),
        ("localhost:3000", ["localhost:3000"]),
        # ``user@host/x`` is grabbed as one whole-path token, so it is judged as
        # the last segment of a path (``x``) and names no host; ``user@host``
        # without a dot splits into two words and names no host either.
        ("user@host/x", []),
        ("user@host", []),
        ("user@api.example.test", ["api.example.test"]),
        ("a.b_c/x", ["a.b"]),
        ("/tmp/report.txt", []),
        ("host:port", []),
        ("a.tar.gz", []),
        ("plain word", []),
        ("", []),
    ],
)
def test_the_documented_token_forms_keep_their_verdict(text, expected):
    """The forms the module docstring names keep the exact answer."""
    assert _candidate_hosts(text) == expected


# ── the spans the scanner returns are the retired grammar's spans ─────────────

#: Characters where ``re`` with ``(?i)``/``\d``/``\s`` behaves differently from
#: an ASCII table: ``\u0130``/``\u0131``/``\u017f``/``\u212a`` fold onto
#: ``i``/``i``/``s``/``k``, ``\u0661`` is a ``\d`` digit, ``\u00a0`` a ``\s``
#: space, and ``\u00e9`` neither. A hand-rolled ASCII class loses a token next
#: to these; the scanner must use ``re``'s classes.
_UNICODE_CLASS_CHARS = "\u0130\u0131\u017f\u212a\u0661\u00e9\u00a0"

#: Separators and quotes the grammar treats specially, kept in the corpus too.
_GRAMMAR_SPECIALS = ".-_:@/\\ \n\t\"'<>%"


def test_the_scanner_spans_equal_the_retired_grammar_on_a_fixed_corpus():
    """The scanner must return the same spans the retired regex did, so no
    host detected before stops being detected now. The corpus is generated
    with a fixed seed over the grammar's alphabet (Unicode class characters,
    separators, quotes and whitespace included), a run of separators, and a
    host bolted after padding."""
    rng = random.Random(20261231)
    alphabet = "abc012" + _GRAMMAR_SPECIALS + _UNICODE_CLASS_CHARS
    corpus = [
        "a.b_c/x",
        "user@host/x",
        "/tmp/report.txt",
        "host:port",
        "api.example.test:8443/x",
        "https://api.example.test/x",
        "a.tar.gz",
        "x" * 300 + ".example.test",
        "api.example.test" + "y" * 300,
    ]
    for _ in range(4000):
        length = rng.randint(1, 60)
        corpus.append("".join(rng.choice(alphabet) for _ in range(length)))
    for pad in "-_:@a":
        for size in (10, 253, 254, 300):
            corpus.append(pad * size + "api.example.test")
            corpus.append("api.example.test" + pad * size)
    mismatches = [
        (text, list(hm._iter_host_tokens(text)))
        for text in corpus
        if [(m.start(), m.end()) for m in _RETIRED_TOKEN_RE.finditer(text)] != list(hm._iter_host_tokens(text))
    ]
    assert mismatches == []


@pytest.mark.parametrize(
    "case",
    [
        # ``(?i)`` folds the dotted i and long s and Kelvin sign onto [a-z]:
        # those must start a token, not fall out of the alphabet.
        "\u0131",
        "\u0130",
        "\u017f",
        "\u212a",
        "9@\"\u0131",
        "a\u0131b",
        "\u0131.example.test",
        # ``\d`` is a Unicode digit: the port may be Arabic-Indic.
        "host:\u0661",
        "api.example.test:\u0661\u0661",
        # ``\s`` is a Unicode space: it ends a token, so the \u00a0 run in
        # front of the host is padding and the host still appears.
        "x\u00a0api.example.test",
        "api.example.test\u00a0x",
        # ``\u00e9`` is neither a class character nor a boundary.
        "\u00e9api.example.test",
        "api.example.test\u00e9",
        # All of them in one line: whichever way the tokens fall, the scanner
        # must agree with the retired regex on every span.
        "\u0661_\u0661\\09 \u0131\u017f\u212a\u0661 \u00a0 a\u00e9\u212ab",
    ],
)
def test_the_unicode_class_characters_keep_the_retired_grammar_spans(case):
    """Every span around a Unicode class character must equal the retired
    grammar's, so a host next to ``ı``/``ſ``/``K``/``١``/``\u00a0`` is still
    detected."""
    assert [(m.start(), m.end()) for m in _RETIRED_TOKEN_RE.finditer(case)] == list(hm._iter_host_tokens(case))


def test_a_unicode_class_char_next_to_a_host_still_yields_the_host():
    """The concrete shapes that matter: the host is still reported when ``ı``,
    ``ſ``, ``K``, ``١`` or ``\u00a0`` sits next to it (``K`` normalises to
    ``k``; ``ſ``/``ı`` labels fail the label check and add nothing, exactly
    as they did under the retired regex)."""
    assert _candidate_hosts("9@\"\u0131 api.example.test") == ["api.example.test"]
    assert _candidate_hosts("\u0131.example.test") == []
    assert _candidate_hosts("\u017f.example.test") == []
    assert _candidate_hosts("\u212a.example.test") == ["k.example.test"]
    assert _candidate_hosts("api.example.test:\u0661") == ["api.example.test:\u0661"]
    assert _candidate_hosts("\u00a0api.example.test\u00a0") == ["api.example.test"]


def test_the_scanner_does_not_need_the_compiled_token_regex():
    """The scanner is a regex-driven walk: the module keeps the grammar only
    as a spec string, so no compiled pattern with the quadratic prefix is left
    on the hot path."""
    assert isinstance(hm._HOST_TOKEN_GRAMMAR, str)
    assert not hasattr(hm, "_HOST_TOKEN_RE")
