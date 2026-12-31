"""Redaction of bare JWTs and bare ``token=`` pairs (D13 review).

Proves the two gaps found in ``pwnproxy.ai.reports.redact.redact_secrets``:

* a compact JWT standing alone in the text (``token eyJ...`` a value in a
  cookie, a query string, or bare between words);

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

    def test_a_jwt_inside_a_longer_word_is_not_touched(self):
        # A namespace/word boundary keeps the pattern to whole tokens.
        assert redact_secrets(f"x_{JWT}") == f"x_{JWT}"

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


class TestPatternsAreLinear:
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
