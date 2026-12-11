"""Signature-group tests for the LFI matcher (post false-positive fix).

Contract under test (``docs/plugin-architecture.md`` §7 applied to lfi):
a group confirms only when ALL its patterns are present in the body AND at
least one matching line is absent from the baseline. The weak standalone
tokens of the old signature list (``/bin/bash``, ``/bin/sh``, bare
``[fonts]``/``[extensions]``) must NOT confirm anything on their own — they
are prose on documentation pages.

Tests marked ``baseline`` exercise the second argument of
:meth:`OsSignatureMatcher.match`.
"""

import base64

from pwnproxy.plugins.scanners.lfi.signatures import OsSignatureMatcher, detect_os

# A real /etc/passwd excerpt: root line + other user lines.
PASSWD_BODY = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:1:1:bin:/bin:/sbin/nologin\n"
)
ROOT_LINE_ONLY = "root:x:0:0:root:/root:/bin/bash\n"
# The live false positive shape: a documentation page talking about shells.
DOC_PAGE_SHELLS = (
    "<html><body><h1>Shell scripting guide</h1>"
    "<p>Always prefer /bin/bash over /bin/sh for portable scripts.</p>"
    "</body></html>"
)
WININI_BODY = (
    "for 16-bit app support\r\n[fonts]\r\n[extensions]\r\nmru=1\r\n"
)
HOSTS_BOTH = "127.0.0.1\tlocalhost\n::1\tlocalhost\n"
HOSTS_V4_ONLY = "127.0.0.1\tlocalhost\n"
PHP_SOURCE = '<?php\n$config = ["db" => "localhost"];\necho "ok";\n?>'
PHP_B64 = base64.b64encode(PHP_SOURCE.encode()).decode()


class TestDetectOsGroups:
    def test_unix_passwd_root_and_other_user_confirms(self):
        os_type, evidence = detect_os(PASSWD_BODY)
        assert os_type == "unix"
        assert evidence == "root:x:0:0:"

    def test_unix_passwd_root_line_alone_does_not_confirm(self):
        # Every passwd-format tutorial prints the root line: not enough.
        os_type, evidence = detect_os(ROOT_LINE_ONLY)
        assert os_type is None
        assert evidence is None

    def test_doc_page_shell_tokens_do_not_confirm(self):
        # Old signatures counted /bin/bash + /bin/sh -> high/confirmed.
        os_type, evidence = detect_os(DOC_PAGE_SHELLS)
        assert os_type is None
        assert evidence is None

    def test_windows_needs_header_and_real_section(self):
        os_type, _evidence = detect_os(WININI_BODY)
        assert os_type == "windows"

    def test_windows_bare_section_does_not_confirm(self):
        os_type, evidence = detect_os("[extensions]\r\nmru=1\r\n")
        assert os_type is None
        assert evidence is None

    def test_hosts_needs_both_loops(self):
        os_type, _evidence = detect_os(HOSTS_BOTH)
        assert os_type == "unix"

    def test_hosts_v4_alone_does_not_confirm(self):
        os_type, evidence = detect_os(HOSTS_V4_ONLY)
        assert os_type is None
        assert evidence is None

    def test_php_base64_decodes_to_php(self):
        os_type, evidence = detect_os(PHP_B64)
        assert os_type == "php"
        assert evidence.startswith("<?php")

    def test_php_base64_multiline(self):
        body = f"line1\n{PHP_B64}\nline3"
        os_type, _evidence = detect_os(body)
        assert os_type == "php"

    def test_php_base64_of_non_php_does_not_confirm(self):
        blob = base64.b64encode(b"just some prose, no php here at all").decode()
        os_type, evidence = detect_os(blob)
        assert os_type is None
        assert evidence is None

    def test_lone_pd9waHA_token_does_not_confirm(self):
        # The old signature list matched the bare base64-of-"<?php" token,
        # which appears in base64 tutorials.
        os_type, evidence = detect_os("see PD9waHA for encoding details")
        assert os_type is None
        assert evidence is None

    def test_no_match_returns_none(self):
        body = "<html><body>Hello world</body></html>"
        os_type, evidence = detect_os(body)
        assert os_type is None
        assert evidence is None


class TestMatcherBaseline:
    """Content already served without the payload is page text, not LFI."""

    def test_new_passwd_lines_confirm_against_clean_baseline(self):
        matcher = OsSignatureMatcher()
        os_type, evidence = matcher.match(
            PASSWD_BODY, baseline="<html><h1>Welcome</h1></html>",
        )
        assert os_type == "unix"
        assert evidence == "root:x:0:0:"

    def test_passwd_already_in_baseline_does_not_confirm(self):
        matcher = OsSignatureMatcher()
        os_type, evidence = matcher.match(PASSWD_BODY, baseline=PASSWD_BODY)
        assert os_type is None
        assert evidence is None

    def test_extra_users_beyond_baseline_example_still_confirm(self):
        # Baseline shows a two-line passwd example; the leak adds more users:
        # the added lines are new content even though the example lines repeat.
        extra = PASSWD_BODY + "ubuntu:x:1000:1000:ubuntu:/home/ubuntu:/bin/sh\n"
        matcher = OsSignatureMatcher()
        os_type, evidence = matcher.match(extra, baseline=PASSWD_BODY)
        assert os_type == "unix"
        assert evidence.startswith("ubuntu:")

    def test_win_ini_already_in_baseline_does_not_confirm(self):
        matcher = OsSignatureMatcher()
        os_type, _evidence = matcher.match(WININI_BODY, baseline=WININI_BODY)
        assert os_type is None

    def test_php_blob_already_in_baseline_does_not_confirm(self):
        matcher = OsSignatureMatcher()
        os_type, evidence = matcher.match(
            f"<pre>{PHP_B64}</pre>", baseline=f"<div>{PHP_B64}</div>",
        )
        assert os_type is None
        assert evidence is None

    def test_php_source_already_rendered_in_baseline_does_not_confirm(self):
        # Baseline serves the decoded source (misconfigured display); the
        # base64 wrapper leaks the very same code -> nothing new.
        matcher = OsSignatureMatcher()
        os_type, evidence = matcher.match(PHP_B64, baseline=PHP_SOURCE)
        assert os_type is None
        assert evidence is None

    def test_php_blob_absent_from_baseline_confirms(self):
        matcher = OsSignatureMatcher()
        os_type, evidence = matcher.match(
            PHP_B64, baseline="<html><h1>Home</h1></html>",
        )
        assert os_type == "php"
        assert evidence.startswith("<?php")
