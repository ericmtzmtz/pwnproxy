"""Redaction of bare JWTs and bare ``token=`` pairs (D13 review).

Proves the behaviour of ``pwnproxy.ai.reports.redact.redact_secrets``:

* a compact JWT standing alone in the text (``token eyJ...`` a value in a
  cookie, a query string, or bare between words), including a trailing
  sentence period and a leading JOSE ``kid`` segment (``TestJwtDotRunRule``);
  a token glued to a word or punctuation (``x_eyJ...``, ``token_eyJ...``,
  ``-eyJ...``, Markdown emphasis) is redacted whole, prefix included;

and that the patterns stay linear on 200 KB of adversarial input.

CSRF names (``_token``, ``csrf_token``, ``csrf``) and non-secret cookies stay
intact, as ``tests/ai/test_report_hygiene.py`` already requires.
"""

from __future__ import annotations

import time

import pytest

from pwnproxy.ai.reports.redact import redact_secrets

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.abc123DEF456"
#: A compact JWT whose third segment is empty (an ``alg: none`` token).
JWT_NO_SIGNATURE = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0NSJ9."


class TestBareJwt:
    @pytest.mark.parametrize(
        "line,expected",
        [
            (f"Cookie: language=en; token={JWT}", "Cookie: language=en; token=[redacted]"),
            (f"token {JWT}", "token [redacted]"),
            (f"Authorization: Bearer {JWT}", "Authorization: Bearer [redacted]"),
            (f"alg=none token: {JWT_NO_SIGNATURE}", "alg=none token: [redacted]"),
            (
                f"curl -H 'Cookie: token={JWT}' https://h/api",
                "curl -H 'Cookie: [redacted]' https://h/api",
            ),
            (f'{{"authentication": "{JWT}"}}', '{"authentication": "[redacted]"}'),
            (f"leaked={JWT}&other=1", "leaked=[redacted]&other=1"),
        ],
    )
    def test_a_compact_jwt_is_redacted_wherever_it_stands_alone(self, line, expected):
        assert redact_secrets(line) == expected

    @pytest.mark.parametrize(
        "line",
        [
            # Markdown emphasis: underscores around the token are one dot/word
            # run with it, so the whole run is replaced and nothing leaks.
            f"_{JWT}_",
            f"__{JWT}__",
            # Hyphens, underscores and a word glued to the header: any run in
            # which an ``eyJ`` segment is followed by a payload longer than 10
            # characters is the token, prefix included.
            f"-{JWT}",
            f"token-{JWT}",
            f"token_{JWT}",
            f"x{JWT}",
            f"x_{JWT}",
        ],
    )
    def test_a_jwt_glued_to_a_word_or_punctuation_is_still_redacted_whole(self, line):
        assert redact_secrets(line) == "[redacted]"

    def test_two_segments_with_no_signature_still_redacts(self):
        assert redact_secrets("eyJhbGciOiJIUzI1NiJ9.abcdef") == "[redacted]"

    def test_a_header_without_a_payload_is_not_a_jwt(self):
        assert redact_secrets("eyJ.eyJ") == "eyJ.eyJ"


class TestSensitivePairNames:
    """The lookbehind applies to the bare ``token`` key only: a suffix of a
    sensitive name (``user_password=``, ``x-api-key=``) keeps matching as it
    always did on ``master``."""

    @pytest.mark.parametrize(
        "line,expected",
        [
            ("user_password=x", "user_password=[redacted]"),
            ("newpassword=x", "newpassword=[redacted]"),
            ("db_secret=x", "db_secret=[redacted]"),
            ("x-api-key=x", "x-api-key=[redacted]"),
            ("password=x", "password=[redacted]"),
            ("GET /x?token=abc123&user_password=y", "GET /x?token=[redacted]&user_password=[redacted]"),
            ("token=abc", "token=[redacted]"),
            ("&csrf=abc123def&_token=xyz789", "&csrf=abc123def&_token=xyz789"),
            ("?csrf_token=keep-me", "?csrf_token=keep-me"),
            ("token=&security=high", "token=&security=high"),
        ],
    )
    def test_only_a_bare_token_key_gets_the_lookbehind(self, line, expected):
        assert redact_secrets(line) == expected


class TestMarkdownDecorationAroundAuthHeader:
    """A report is Markdown: the header name can be wrapped in ``**`` or code
    spans, and the decoration must survive while the value is redacted."""

    @pytest.mark.parametrize(
        "line,expected",
        [
            (
                "**Authorization:** Bearer opaque-123",
                "**Authorization:** Bearer [redacted]",
            ),
            (
                "**Authorization**: Bearer x",
                "**Authorization**: Bearer [redacted]",
            ),
            (
                "`Authorization`: Bearer x",
                "`Authorization`: Bearer [redacted]",
            ),
            (
                "`Authorization: Bearer x`",
                "`Authorization: Bearer [redacted]`",
            ),
            (
                "Authorization: Bearer opaque-123",
                "Authorization: Bearer [redacted]",
            ),
            (
                "**Proxy-Authorization:** Basic dXNlcjpwYXNz",
                "**Proxy-Authorization:** Basic [redacted]",
            ),
        ],
    )
    def test_markdown_wrapped_authorization_is_redacted(self, line, expected):
        assert redact_secrets(line) == expected


class TestBareTokenPair:
    @pytest.mark.parametrize(
        "line,expected",
        [
            ("GET /x?token=abc123 HTTP/1.1", "GET /x?token=[redacted] HTTP/1.1"),
            ("?token=abc123&next=/", "?token=[redacted]&next=/"),
            ("Cookie: language=en; token=abc123", "Cookie: language=en; token=[redacted]"),
            ("body=token=abc123&x=1", "body=token=[redacted]&x=1"),
        ],
    )
    def test_a_bare_token_pair_is_redacted(self, line, expected):
        assert redact_secrets(line) == expected

    @pytest.mark.parametrize(
        "line",
        [
            "&csrf=abc123def&_token=xyz789",
            "?csrf_token=keep-me",
            "?token=&security=high",
            "Cookie: security=high",
        ],
    )
    def test_csrf_names_empty_values_and_safe_cookies_survive(self, line):
        assert redact_secrets(line) == line


class TestJwtDotRunRule:
    """A whitespace-free run of ``[A-Za-z0-9_.-]+`` is judged by splitting it on
    dots: it is a JWT if some segment starts with ``eyJ``, that segment has at
    least one more character, and the segment right after it is non-empty.

    Every expectation here is the FULL output string: the whole run is replaced
    (or kept verbatim), never a substring of it.
    """

    @pytest.mark.parametrize(
        "line,expected",
        [
            # --- the two real leaks this fixes ---------------------------------
            # A sentence period right after the signature used to reject the
            # trailing dot in the lookahead and leak the whole token.
            (
                f"the token is {JWT}.",
                "the token is [redacted].",
            ),
            # A JOSE key id segment before the header: the inner lookbehind used
            # to reject the dot right before ``eyJ`` and leak the whole token.
            (
                f"kid:{'mykid'}.{JWT} done",
                "kid:[redacted] done",
            ),
            # --- a full signature with sentence punctuation --------------------
            (
                f"Cookie: session={JWT}; path=/",
                "Cookie: session=[redacted]; path=/",
            ),
            # --- JWE: five segments, same rule --------------------------------
            (
                "jwe=eyJhbGciOiJSU0EtT0FFUCJ9.encryptedKey.iv.ciphertext.tag.",
                "jwe=[redacted].",
            ),
            (
                "jwe eyJhbGciOiJSU0EtT0FFUCJ9.encryptedKey.iv.ciphertext.tag end",
                "jwe [redacted] end",
            ),
            ("jwe eyJhbGciOiJSU0EtT0FFUCJ9.encryptedKey.iv.ciphertext", "jwe [redacted]"),
            # --- alg: none token (empty third segment) -------------------------
            (f"alg=none token: {JWT_NO_SIGNATURE}", "alg=none token: [redacted]"),
            # --- ellipsis: nothing of the token leaks (the dots go with the
            # token; the sentence-period rule only applies to a single dot) --
            (f"{JWT}...", "[redacted]"),
            (f"the token is {JWT}…", "the token is [redacted]…"),
            # --- Markdown code span and URL query -----------------------------
            (f"see `{JWT}` in the log", "see `[redacted]` in the log"),
            (
                f"GET /api?x=1&q={JWT}&y=2 HTTP/1.1",
                "GET /api?x=1&q=[redacted]&y=2 HTTP/1.1",
            ),
        ],
    )
    def test_a_dot_run_with_a_jwt_segment_is_redacted_whole(self, line, expected):
        assert redact_secrets(line) == expected

    def test_a_redacted_jwt_leaks_none_of_its_segments(self):
        out = redact_secrets(f"the token is {JWT}.")
        assert "eyJhbGciOiJIUzI1NiJ9" not in out
        assert "eyJzdWIiOiIxMjM0NSJ9" not in out
        assert "abc123DEF456" not in out

    @pytest.mark.parametrize(
        "line",
        [
            # A bare ``eyJ`` prefix with no payload segment: not a JWT.
            "eyJ",
            "eyJabc",
            # ``x_eyJ...`` is one segment that does not start with ``eyJ``.
            "x_eyJabc.def",
            # A version number, a hostname, a file name and a dash run are not JWTs.
            "release 1.2.3",
            "Requests go to api.example.com today",
            "open report.tar.gz now",
            "---------------- ----------------",
        ],
    )
    def test_a_run_that_is_not_a_jwt_survives_unchanged(self, line):
        assert redact_secrets(line) == line

    def test_a_consecutive_run_of_alg_none_tokens_is_one_run(self):
        # Each token's trailing dot joins the next token into a single run of
        # dot/word characters: the whole run is replaced once. Nothing of
        # either token survives.
        out = redact_secrets(f"a {JWT_NO_SIGNATURE} b")
        assert out == "a [redacted] b"
        assert "eyJ" not in out

    def test_a_token_inside_a_dot_run_is_replaced_with_the_whole_run(self):
        # ``a.eyJh.eyJz.b`` is one run of dot/word characters; the whole run is
        # replaced, so nothing of the ``a``/``b`` neighbours or the token
        # survives. This is the cost of judging the run instead of trying to
        # cut token-shaped substrings out of it.
        assert redact_secrets("a.eyJh.eyJz.b") == "[redacted]"


class TestPatternsAreLinear:
    def test_long_dot_runs_grow_linearly(self):
        # No absolute time: compare the growth between two sizes of the same
        # shape. Linear work roughly doubles (a 4x size is ~4x time); a
        # quadratic pattern would grow ~16x. A generous 8x ceiling separates
        # the two without flaking on a loaded machine.
        patterns = [
            "-",
            "eyJ",
            "eyJ.",
            "eyJa.",
            "x_eyJabc.def.",
        ]
        small, large = 20_000, 80_000  # 4x
        for unit in patterns:
            small_payload = (unit * (small // len(unit) + 1))[:small]
            large_payload = (unit * (large // len(unit) + 1))[:large]
            started = time.perf_counter()
            redact_secrets(small_payload)
            small_elapsed = time.perf_counter() - started
            started = time.perf_counter()
            redact_secrets(large_payload)
            large_elapsed = time.perf_counter() - started
            # Guard against dividing by a timer resolution artefact.
            floor = max(small_elapsed, 0.0005)
            assert large_elapsed / floor < 8.0, (unit, small_elapsed, large_elapsed)

    def test_200kb_of_adversarial_input_finishes_well_under_two_seconds(self):
        payloads = [
            "eyJ" * (200_000 // 3),
            ("eyJa.eyJa." * (200_000 // 11 + 1))[:200_000],
            "token " * (200_000 // 6),
            "token=" * (200_000 // 6),
            ("eyJ." * (200_000 // 4))[:200_000],
            "Authorization:" + ("*" * 200_000),
            "**Authorization:**" + ("*" * 200_000),
        ]
        for payload in payloads:
            started = time.perf_counter()
            redact_secrets(payload)
            elapsed = time.perf_counter() - started
            assert elapsed < 2.0, (len(payload), elapsed)
