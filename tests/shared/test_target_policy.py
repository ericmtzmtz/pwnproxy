"""Unit tests of the target policy: the single rule for self-generated traffic.

Contract (Eric, 10-dic-2026): nothing that generates traffic on its own starts
without the scope **on** and at least one include rule, and every URL it will
touch must be in scope. These tests pin the verdicts on ``ScopeConfig``
(``target_gate_code`` / ``target_allowed`` / ``target_blocked_reason`` /
``targets_blocked``) and the exact sentences built by
``build_target_blocked_message`` — the texts are part of the API contract
(``detail`` of the two start endpoints and the ``crawl.blocked`` event), so
they are asserted literally.

Every case here fails against the pre-change code: the methods and the module
did not exist (``is_in_scope`` alone returned ``True`` with the scope off or
with no rules, which is the bug being fixed).
"""

import pytest

from pwnproxy.services.session.manager import ScopeConfig
from pwnproxy.services.session.target_policy import (
    TARGET_JOB_LABELS,
    TARGET_OUT_OF_SCOPE,
    TARGET_SCOPE_NO_RULES,
    TARGET_SCOPE_OFF,
    build_target_blocked_message,
)


def _scope(in_scope: list[str], out: list[str] | None = None, enabled: bool = True) -> ScopeConfig:
    return ScopeConfig({"enabled": enabled, "in_scope": in_scope, "out_of_scope": out or []})


class TestTargetVerdict:
    def test_scope_off_blocks_every_url(self):
        config = _scope(["allowed.example"], enabled=False)

        assert (
            config.target_blocked_reason("https://allowed.example/x"),
            config.target_allowed("https://allowed.example/x"),
            config.target_gate_code(),
        ) == (TARGET_SCOPE_OFF, False, TARGET_SCOPE_OFF)

    def test_scope_on_without_rules_blocks_every_url(self):
        """Enabled with an empty rule list matches nothing — must not pass."""
        config = _scope([], enabled=True)

        assert (
            config.target_blocked_reason("http://anything.example/x"),
            config.target_allowed("http://anything.example/x"),
        ) == (TARGET_SCOPE_NO_RULES, False)

    def test_scope_on_with_a_rule_and_url_inside_is_allowed(self):
        config = _scope(["*://allowed.example/*"])

        assert (
            config.target_blocked_reason("https://allowed.example/app/login"),
            config.target_allowed("https://allowed.example/app/login"),
            config.target_gate_code(),
        ) == (None, True, None)

    def test_url_excluded_by_out_of_scope_rule_is_blocked(self):
        config = _scope(["*://allowed.example/*"], out=["*://allowed.example/admin*"])

        assert (
            config.target_blocked_reason("https://allowed.example/admin/panel"),
            config.target_allowed("https://allowed.example/admin/panel"),
            config.target_allowed("https://allowed.example/public"),
        ) == (TARGET_OUT_OF_SCOPE, False, True)

    def test_loopback_seed_is_out_of_scope_when_rules_cover_another_host(self):
        """The audit case: scope restricted to allowed.example, seed
        http://127.0.0.1:8000/admin must NOT be reachable by the crawler."""
        config = _scope(["*://allowed.example/*"])

        assert (
            config.target_blocked_reason("http://127.0.0.1:8000/admin"),
            config.target_allowed("http://127.0.0.1:8000/admin"),
        ) == (TARGET_OUT_OF_SCOPE, False)

    def test_private_ip_is_out_of_scope_when_rules_cover_another_host(self):
        config = _scope(["*://allowed.example/*"])

        assert config.target_blocked_reason("http://192.168.1.93:3000/rest/user/login") == (
            TARGET_OUT_OF_SCOPE
        )

    def test_default_scope_is_off_and_blocks(self):
        """A fresh session has no scope: nothing may generate traffic."""
        config = ScopeConfig()

        assert (config.enabled, config.target_gate_code()) == (False, TARGET_SCOPE_OFF)


class TestTargetsBlockedAggregation:
    def test_all_urls_inside_the_scope_proceeds(self):
        config = _scope(["*://allowed.example/*"])

        assert config.targets_blocked(
            ["https://allowed.example/a", "https://allowed.example/b"]
        ) == (None, [])

    def test_offending_urls_are_listed_in_order_deduped(self):
        config = _scope(["*://allowed.example/*"])

        assert config.targets_blocked([
            "https://allowed.example/a",
            "http://127.0.0.1:8000/admin",
            "https://allowed.example/b",
            "http://127.0.0.1:8000/admin",
        ]) == (TARGET_OUT_OF_SCOPE, ["http://127.0.0.1:8000/admin"])

    def test_closed_gate_wins_and_lists_no_urls_even_with_a_bad_list(self):
        config = _scope([], enabled=False)

        assert config.targets_blocked(["http://evil.example/x", "http://also-bad.example/"]) == (
            TARGET_SCOPE_OFF,
            [],
        )

    def test_closed_gate_reports_even_for_an_empty_list(self):
        config = _scope(["allowed.example"], enabled=True)
        empty_rules = _scope([], enabled=True)

        assert (
            config.targets_blocked([]),
            empty_rules.targets_blocked([]),
        ) == ((None, []), (TARGET_SCOPE_NO_RULES, []))


class TestBlockedMessages:
    #: Exact contract sentences, per job type and generic (server state).
    CASES = [
        (
            TARGET_SCOPE_OFF,
            (),
            {
                "Crawl": "Crawl not started: the scope is off. "
                         "Turn the scope on and add at least one target.",
                "Brute force": "Brute force not started: the scope is off. "
                               "Turn the scope on and add at least one target.",
                None: "The scope is off. Turn the scope on and add at least one target.",
            },
        ),
        (
            TARGET_SCOPE_NO_RULES,
            (),
            {
                "Crawl": "Crawl not started: the scope has no include rules. "
                         "Add at least one target.",
                "Brute force": "Brute force not started: the scope has no include rules. "
                               "Add at least one target.",
                None: "The scope has no include rules. Add at least one target.",
            },
        ),
        (
            TARGET_OUT_OF_SCOPE,
            ("http://127.0.0.1:8000/admin", "http://192.168.1.93:3000/"),
            {
                "Crawl": "Crawl not started: out of scope: "
                         "http://127.0.0.1:8000/admin, http://192.168.1.93:3000/. "
                         "Add them to the scope or remove them.",
                "Brute force": "Brute force not started: out of scope: "
                               "http://127.0.0.1:8000/admin, http://192.168.1.93:3000/. "
                               "Add them to the scope or remove them.",
                None: "Out of scope: http://127.0.0.1:8000/admin, "
                      "http://192.168.1.93:3000/. Add them to the scope or remove them.",
            },
        ),
    ]

    @pytest.mark.parametrize("reason,urls,expected", CASES, ids=[c[0] for c in CASES])
    def test_sentence_per_job_label_and_generic_form(self, reason, urls, expected):
        assert {
            job: build_target_blocked_message(reason, job=job, urls=urls)
            for job in ("Crawl", "Brute force", None)
        } == expected

    def test_job_labels_match_the_contract_vocabulary(self):
        assert TARGET_JOB_LABELS == {
            "crawl": "Crawl",
            "bruteforce": "Brute force",
            "repeater": "Repeater",
            "intruder": "Intruder",
            "replay": "Replay",
            "scan": "Scan",
            "cartographer_capture": "Capture",
        }

    def test_unknown_reason_fails_loudly(self):
        with pytest.raises(ValueError, match="Unknown target-policy reason"):
            build_target_blocked_message("whatever", job="Crawl")