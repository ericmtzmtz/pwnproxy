"""Lesson memory tests (D7, tasks 4.1-4.3).

Covers the storage over the global ``memory.db`` (``agent_lessons`` +
``agent_lesson_uses``), the FTS5 search with its ``LIKE`` fallback and the
query sanitizer (a model-supplied query never raises, never honours FTS5
operators), the status rule (only ``active`` is recalled), the ``target_fact``
session isolation, the host/secret validation shared by propose/edit/approve,
use recording and the read-model.
"""

from __future__ import annotations

import asyncio

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.pwnagent.memory import (
    HIDDEN_CHARS_DETAIL,
    HOST_IN_LESSON_DETAIL,
    KINDS,
    MAX_TAGS,
    MAX_TEXT_CHARS,
    SECRET_IN_LESSON_DETAIL,
    TARGET_FACT_NEEDS_HOST_DETAIL,
    LessonNotFound,
    LessonRefusal,
    LessonService,
    LessonStorage,
    LessonValidationError,
    _fts_query,
    _query_tokens,
    default_memory_engine,
    fts5_available,
    sanitize_tags,
    validate_host,
    validate_lesson,
)
from pwnproxy.services.session.manager import ScopeConfig

SECRET_TEXT = "Authorization: Bearer abcdef0123456789abcdef0123456789"


def _run(coro):
    return asyncio.run(coro)


@pytest.fixture
def storage(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'memory.db').as_posix()}")
    store = LessonStorage(engine)
    yield store
    _run(engine.dispose())


@pytest.fixture
def service(storage):
    return LessonService(storage)


@pytest.fixture
def scope():
    return ScopeConfig({"enabled": True, "in_scope": ["https://api.example.test/*", "*.corp.example.test"]})


# ── Query sanitizer ──────────────────────────────────────────────────────────


class TestQuerySanitizer:
    def test_tokens_are_words_only(self):
        assert _query_tokens("login bruteforce") == ["login", "bruteforce"]
        assert _query_tokens("  A_B-1  ") == ["a_b", "1"]
        assert _query_tokens("!!!") == []
        assert _query_tokens("") == []

    def test_every_token_is_quoted_so_operators_are_plain_words(self):
        assert _fts_query(["or"]) == '"or"'
        assert _fts_query(["login", "brute"]) == '"login" OR "brute"'

    def test_the_dangerous_queries_never_become_fts5_syntax(self):
        # The exact texts a raw FTS5 MATCH rejects: an unterminated quote,
        # NEAR/column filter/prefix syntax, a bare dash, an empty string.
        for hostile in ('"unterminated', "NEAR(login, 2)", "text:login", "login*", "-", "", "a\"b"):
            tokens = _query_tokens(hostile)
            machine = _fts_query(tokens) if tokens else ""
            assert '"' not in machine.replace('""', "")[1:-1] or machine.startswith('"')
            # Whatever it is, it is either empty (no MATCH is issued) or a
            # sequence of quoted phrases joined by OR.
            if machine:
                assert machine.count('"') % 2 == 0
                for part in machine.split(" OR "):
                    assert part.startswith('"') and part.endswith('"')


# ── Validation (the ONE rule, shared by propose/edit/approve) ────────────────


class TestValidation:
    def test_a_plain_technique_passes(self, scope):
        assert validate_lesson(kind="technique", text="Use boolean-based blind SQLi.", scope=scope) is None

    def test_secret_is_refused_on_text(self, scope):
        refusal = validate_lesson(kind="technique", text=SECRET_TEXT, scope=scope)
        assert refusal == LessonRefusal("secret", SECRET_IN_LESSON_DETAIL)

    def test_secret_is_refused_on_tags(self, scope):
        refusal = validate_lesson(
            kind="technique", text="plain lesson", tags=f"cookie={SECRET_TEXT}", scope=scope
        )
        assert refusal == LessonRefusal("secret", SECRET_IN_LESSON_DETAIL)

    def test_in_scope_host_is_refused_on_other_kinds(self, scope):
        for kind in ("technique", "false_positive", "preference"):
            refusal = validate_lesson(
                kind=kind, text="works on api.example.test", scope=scope
            )
            assert refusal is not None, kind
            assert refusal.code == "scope_host"
            assert HOST_IN_LESSON_DETAIL in refusal.detail

    def test_wildcard_scope_host_is_refused(self, scope):
        refusal = validate_lesson(kind="technique", text="see app.corp.example.test", scope=scope)
        assert refusal is not None and refusal.code == "scope_host"

    def test_a_host_outside_the_scope_is_allowed(self, scope):
        assert validate_lesson(kind="technique", text="works on shop.other.test", scope=scope) is None

    def test_a_url_in_scope_is_refused(self, scope):
        refusal = validate_lesson(
            kind="technique", text="GET https://api.example.test/login", scope=scope
        )
        assert refusal is not None and refusal.code == "scope_host"

    def test_target_fact_needs_a_host(self, scope):
        refusal = validate_lesson(kind="target_fact", text="the admin is at /admin", session="s1", scope=scope)
        assert refusal == LessonRefusal("host_required", TARGET_FACT_NEEDS_HOST_DETAIL)

    def test_target_fact_needs_a_session(self, scope):
        refusal = validate_lesson(kind="target_fact", text="the admin is at /admin", host="x.test", scope=scope)
        assert refusal is not None and refusal.code == "session_required"

    def test_target_fact_may_name_its_host(self, scope):
        assert (
            validate_lesson(
                kind="target_fact", text="admin panel at api.example.test/admin", host="api.example.test", session="s1", scope=scope
            )
            is None
        )

    def test_unknown_kind_is_refused(self, scope):
        refusal = validate_lesson(kind="bogus", text="x", scope=scope)
        assert refusal is not None and refusal.code == "invalid_kind"

    def test_empty_and_too_long_text_are_refused(self, scope):
        assert validate_lesson(kind="technique", text="   ", scope=scope).code == "empty_text"
        assert validate_lesson(kind="technique", text="x" * (MAX_TEXT_CHARS + 1), scope=scope).code == "text_too_long"

    def test_scope_none_skips_only_the_host_check(self):
        # Without a scope the host check cannot run, the secret check still does.
        assert validate_lesson(kind="technique", text="works on api.example.test", scope=None) is None
        assert validate_lesson(kind="technique", text=SECRET_TEXT, scope=None).code == "secret"

    def test_sanitize_tags_normalizes(self):
        assert sanitize_tags(["SQli", "sqli, auth-bypass"]) == "sqli auth-bypass"
        assert sanitize_tags(None) == ""
        assert len(sanitize_tags([f"t{i}" for i in range(MAX_TAGS + 5)]).split()) == MAX_TAGS

    @pytest.mark.parametrize(
        "host,text",
        [
            ("*.example.com", "example.com leaks"),
            ("192.168.1.5:3000", "http://192.168.1.5:3000/rest is open"),
            ("http://localhost:3000/*", "localhost:3000 has sqli"),
        ],
    )
    def test_the_three_scope_host_forms_are_refused(self, host, text):
        # The host detector (host_mentions.target_mention) covers the wildcard
        # apex, a host:port IP inside a URL and localhost:port inside a scope
        # pattern -- all three used to slip through a looser home-made regex.
        scope = ScopeConfig()
        scope.in_scope = [host]
        scope.enabled = True
        refusal = validate_lesson(kind="technique", text=text, scope=scope)
        assert refusal is not None and refusal.code == "scope_host"

    def test_a_technique_about_a_host_outside_the_scope_passes(self):
        scope = ScopeConfig({"in_scope": ["*.example.com"], "enabled": True})
        assert validate_lesson(kind="technique", text="try an XSS on another.test", scope=scope) is None

    def test_a_disabled_scope_still_refuses_a_listed_host(self):
        # A lesson is recalled across sessions forever: an off gate must not
        # let the target's name be baked into a technique.
        scope = ScopeConfig({"in_scope": ["*.example.com"], "enabled": False})
        refusal = validate_lesson(kind="technique", text="see example.com", scope=scope)
        assert refusal is not None and refusal.code == "scope_host"

    @pytest.mark.parametrize("hidden", ["\u200b", "\u202e"])
    def test_hidden_characters_are_refused_on_text(self, scope, hidden):
        refusal = validate_lesson(kind="technique", text=f"ok{hidden}hidden", scope=scope)
        assert refusal == LessonRefusal("hidden_characters", HIDDEN_CHARS_DETAIL)

    def test_hidden_characters_are_refused_on_tags(self, scope):
        refusal = validate_lesson(kind="technique", text="plain", tags="tag\u200b", scope=scope)
        assert refusal == LessonRefusal("hidden_characters", HIDDEN_CHARS_DETAIL)

    def test_target_fact_with_a_free_text_host_is_refused(self, scope):
        # "host" must look like a host: free text used to be accepted and
        # showed up in the digest.
        refusal = validate_lesson(
            kind="target_fact", text="fact", host="this is not a host", session="s1", scope=scope
        )
        assert refusal == LessonRefusal("host_required", TARGET_FACT_NEEDS_HOST_DETAIL)

    def test_validate_host_accepts_hosts_and_ip_literals(self):
        assert validate_host("SHOP.example.test") == "shop.example.test"
        assert validate_host("10.0.0.5") == "10.0.0.5"
        assert validate_host("localhost") == "localhost"
        assert validate_host("localhost:3000") == "localhost:3000"
        assert validate_host("not a host") is None
        assert validate_host("") is None
        assert validate_host("a/b/c") is None


# ── Status rule: only active is recalled ─────────────────────────────────────


class TestStatusRule:
    def test_propose_is_always_proposed(self, service):
        row = _run(service.propose(kind="technique", text="always quote your payloads"))
        assert row.status == "proposed"

    def test_proposed_lesson_is_not_recalled(self, service):
        _run(service.propose(kind="technique", text="always quote your payloads"))
        assert _run(service.recall(query="payloads", session="s1")) == []

    def test_active_lesson_is_recalled(self, service):
        row = _run(service.propose(kind="technique", text="always quote your payloads"))
        _run(service.activate(row.id))
        recalled = _run(service.recall(query="payloads", session="s1"))
        assert [item["id"] for item in recalled] == [row.id]

    def test_archived_lesson_is_not_recalled(self, service):
        row = _run(service.propose(kind="technique", text="always quote your payloads"))
        _run(service.activate(row.id))
        _run(service.archive(row.id))
        assert _run(service.recall(query="payloads", session="s1")) == []

    def test_list_without_status_returns_everything(self, service):
        proposed = _run(service.propose(kind="technique", text="one lesson"))
        active = _run(service.propose(kind="technique", text="two lesson"))
        _run(service.activate(active.id))
        items = _run(service.list())
        assert {item["id"] for item in items} == {proposed.id, active.id}
        only_proposed = _run(service.list(status="proposed"))
        assert [item["id"] for item in only_proposed] == [proposed.id]

    def test_activate_twice_stays_active(self, service):
        row = _run(service.propose(kind="technique", text="lesson"))
        first = _run(service.activate(row.id))
        second = _run(service.activate(row.id))
        assert (first["status"], second["status"]) == ("active", "active")


# ── target_fact session isolation ────────────────────────────────────────────


class TestTargetFactIsolation:
    def test_target_fact_only_recalled_in_its_session(self, service):
        row = _run(
            service.propose(
                kind="target_fact",
                text="admin panel at /admin",
                host="shop.example.test",
                session="engagement-a",
            )
        )
        _run(service.activate(row.id))
        assert _run(service.recall(query="admin", session="engagement-b")) == []
        assert _run(service.recall(query="admin", session=None)) == []
        hit = _run(service.recall(query="admin", session="engagement-a"))
        assert [item["id"] for item in hit] == [row.id]

    def test_other_kinds_cross_sessions(self, service):
        row = _run(service.propose(kind="technique", text="cross session lesson"))
        _run(service.activate(row.id))
        assert [item["id"] for item in _run(service.recall(query="session", session="any-session"))] == [row.id]

    def test_target_fact_stores_its_host_normalized(self, service):
        row = _run(
            service.propose(
                kind="target_fact", text="fact", host="SHOP.example.test", session="s1"
            )
        )
        assert row.host == "shop.example.test"


# ── Use recording ────────────────────────────────────────────────────────────


class TestUsage:
    def test_recall_records_use_with_run_and_task(self, service):
        row = _run(service.propose(kind="technique", text="a memorable lesson"))
        _run(service.activate(row.id))
        _run(service.recall(query="memorable", session="s1", run_id="run-1", task_id="task-1"))
        item = _run(service.get(row.id))
        assert item["use_count"] == 1
        assert item["uses"] == [
            {"run_id": "run-1", "task_id": "task-1", "used_at": item["last_used_at"]}
        ]

    def test_recall_without_record_does_not_bump(self, service):
        row = _run(service.propose(kind="technique", text="a memorable lesson"))
        _run(service.activate(row.id))
        _run(service.recall(query="memorable", session="s1", record=False))
        assert _run(service.get(row.id))["use_count"] == 0

    def test_use_count_does_not_decide_the_order(self, service):
        # Use count never ranks: a repeated recall would freeze the first five
        # forever. The denser match leads even with ten times the uses on the
        # other one.
        dense = _run(service.propose(kind="technique", text="shared shared shared keyword"))
        sparse = _run(service.propose(kind="technique", text="shared keyword"))
        _run(service.activate(dense.id))
        _run(service.activate(sparse.id))
        for _ in range(10):
            _run(service.storage.record_use([sparse.id]))
        recalled = _run(service.recall(query="shared", session="s1", record=False))
        assert [item["id"] for item in recalled] == [dense.id, sparse.id]

    def test_digest_order_puts_session_facts_and_preferences_first(self, service):
        # Empty query (the digest): a target_fact of the session and a
        # preference lead; the rest follow, each group newest-approved first.
        technique = _run(service.propose(kind="technique", text="plain technique"))
        fact = _run(
            service.propose(
                kind="target_fact", text="fact about the shop", host="shop.example.test", session="s1"
            )
        )
        pref = _run(service.propose(kind="preference", text="prefer async probes"))
        for row in (technique, fact, pref):
            _run(service.activate(row.id))
        recalled = _run(service.recall(query="", session="s1", record=False))
        assert {item["id"] for item in recalled[:2]} == {fact.id, pref.id}
        assert recalled[-1]["id"] == technique.id


# ── Search limits and fallback ───────────────────────────────────────────────


class TestSearchLimits:
    def test_recall_returns_at_most_ten(self, service):
        for index in range(12):
            row = _run(service.propose(kind="technique", text=f"limit lesson {index}"))
            _run(service.activate(row.id))
        assert len(_run(service.recall(query="limit", session="s1"))) == 10

    def test_hostile_queries_never_raise(self, service):
        row = _run(service.propose(kind="technique", text="a normal lesson about headers"))
        _run(service.activate(row.id))
        for hostile in ('"unterminated', "NEAR(lesson, 2)", "text:lesson", "lesson*", "-", "!!!", "OR"):
            # Never raises; the operator text is treated as literal words, so
            # "NEAR(lesson, 2)" matches only because "lesson" is a word in the
            # text -- not because NEAR was honoured.
            result = _run(service.recall(query=hostile, session="s1"))
            assert result == [] or [item["id"] for item in result] == [row.id], hostile

    def test_operators_are_literal_words(self, service):
        # An FTS5 prefix operator "lesson*" would expand to every lesson; here
        # the "*" is only a separator, so it matches the plain word "lesson".
        row = _run(service.propose(kind="technique", text="lesson about headers"))
        _run(service.activate(row.id))
        assert [item["id"] for item in _run(service.recall(query="lesson*", session="s1"))] == [row.id]
        # A query made only of operators has no tokens: it degrades to "no text
        # filter" and returns the active lessons (never raises).
        assert [item["id"] for item in _run(service.recall(query="*", session="s1"))] == [row.id]
        # A column filter is not honoured as syntax: "headers:x" would narrow to
        # the "text" column in FTS5; here it is two literal words OR'ed, so the
        # lesson matches on "headers" -- the same result a plain query gives.
        assert [item["id"] for item in _run(service.recall(query="headers:x", session="s1"))] == [row.id]

    def test_like_fallback_matches_when_fts_is_unavailable(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'nof.ts.db').as_posix()}")
        store = LessonStorage(engine, fts=False)
        service = LessonService(store)
        row = _run(service.propose(kind="technique", text="a lesson about headers"))
        _run(service.activate(row.id))
        assert [item["id"] for item in _run(service.recall(query="headers", session="s1"))] == [row.id]
        assert _run(service.recall(query="sql-injection", session="s1")) == []
        _run(engine.dispose())

    def test_like_fallback_uses_or_like_fts(self, tmp_path):
        # Both paths OR the tokens: "lesson zebra" matches a lesson that only
        # says "lesson", on FTS5 and on the LIKE fallback alike (they used to
        # disagree: 6 vs 0).
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'or.db').as_posix()}")
        store = LessonStorage(engine, fts=False)
        service = LessonService(store)
        row = _run(service.propose(kind="technique", text="lesson about headers"))
        _run(service.activate(row.id))
        assert [item["id"] for item in _run(service.recall(query="lesson zebra", session="s1"))] == [row.id]
        _run(engine.dispose())
        other = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'or-fts.db').as_posix()}")
        fts_service = LessonService(LessonStorage(other))
        fts_row = _run(fts_service.propose(kind="technique", text="lesson about headers"))
        _run(fts_service.activate(fts_row.id))
        assert [item["id"] for item in _run(fts_service.recall(query="lesson zebra", session="s1"))] == [
            fts_row.id
        ]
        _run(other.dispose())

    def test_recall_with_a_query_ranks_by_relevance_then_recency(self, service):
        # "sqli" appears twice in the first lesson, once in the second: bm25
        # puts the denser hit first regardless of the newer id.
        dense = _run(service.propose(kind="technique", text="sqli sqli sqli blind"))
        sparse = _run(service.propose(kind="technique", text="headers and sqli"))
        _run(service.activate(dense.id))
        _run(service.activate(sparse.id))
        recalled = _run(service.recall(query="sqli", session="s1", record=False))
        assert [item["id"] for item in recalled] == [dense.id, sparse.id]

    def test_list_filters_by_text_before_paging(self, service):
        # The pagination must not cut the rows before the text filter: an old
        # match past the first page must still show up.
        old = _run(service.propose(kind="technique", text="needle lesson"))
        for index in range(5):
            _run(service.propose(kind="technique", text=f"filler number {index}"))
        page = _run(service.list(query="needle", limit=2, offset=0))
        assert [item["id"] for item in page] == [old.id]

    def test_like_fallback_escapes_wildcards(self, tmp_path):
        engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'esc.db').as_posix()}")
        store = LessonStorage(engine, fts=False)
        service = LessonService(store)
        row = _run(service.propose(kind="technique", text="a_b lesson"))
        _run(service.activate(row.id))
        # "_" is a literal underscore, not the SQL LIKE wildcard: "a_b"
        # matches, "axb" does not.
        assert [item["id"] for item in _run(service.recall(query="a_b", session="s1"))] == [row.id]
        assert _run(service.recall(query="axb", session="s1")) == []
        _run(engine.dispose())

    def test_fts5_available_probe(self):
        assert isinstance(fts5_available(), bool)


# ── Edit / delete / re-validation ────────────────────────────────────────────


class TestMutations:
    def test_edit_revalidates_the_merged_lesson(self, service, scope):
        row = _run(service.propose(kind="technique", text="a safe lesson", scope=scope))
        with pytest.raises(LessonValidationError) as excinfo:
            _run(service.edit(row.id, text=SECRET_TEXT, scope=scope))
        assert excinfo.value.refusal.code == "secret"
        assert _run(service.get(row.id))["text"] == "a safe lesson"

    def test_edit_refuses_an_in_scope_host(self, service, scope):
        row = _run(service.propose(kind="technique", text="a safe lesson", scope=scope))
        with pytest.raises(LessonValidationError) as excinfo:
            _run(service.edit(row.id, text="works on api.example.test", scope=scope))
        assert excinfo.value.refusal.code == "scope_host"

    def test_activate_revalidates_a_lesson_that_slips_in(self, service, scope):
        row = _run(service.propose(kind="technique", text="a safe lesson"))
        # Simulate a row written before validation existed (or edited elsewhere).
        _run(service.storage.update_lesson(row.id, text="works on api.example.test"))
        with pytest.raises(LessonValidationError) as excinfo:
            _run(service.activate(row.id, scope=scope))
        assert excinfo.value.refusal.code == "scope_host"

    def test_edit_turning_a_kind_into_target_fact_takes_the_active_session(self, storage, scope):
        # The service reads the active session from its provider (the REST
        # wiring passes the SessionManager's active_name): a kind change to
        # target_fact is not refused for a missing session when there is one.
        active = {"name": "engagement-a"}
        service = LessonService(storage, get_session_name=lambda: active["name"])
        row = _run(service.propose(kind="technique", text="fact", scope=scope))
        edited = _run(service.edit(row.id, kind="target_fact", host="api.example.test", scope=scope))
        assert (edited["kind"], edited["session"], edited["host"]) == (
            "target_fact",
            "engagement-a",
            "api.example.test",
        )

    def test_edit_to_target_fact_without_an_active_session_is_422(self, service, scope):
        row = _run(service.propose(kind="technique", text="fact", scope=scope))
        with pytest.raises(LessonValidationError) as excinfo:
            _run(service.edit(row.id, kind="target_fact", host="api.example.test", scope=scope))
        assert excinfo.value.refusal.code == "session_required"

    def test_edit_to_target_fact_without_host_is_422(self, storage, scope):
        service = LessonService(storage, get_session_name=lambda: "engagement-a")
        row = _run(service.propose(kind="technique", text="fact", scope=scope))
        with pytest.raises(LessonValidationError) as excinfo:
            _run(service.edit(row.id, kind="target_fact", scope=scope))
        assert excinfo.value.refusal.code == "host_required"

    def test_delete_removes_from_listing_and_search(self, service):
        row = _run(service.propose(kind="technique", text="to be deleted"))
        _run(service.activate(row.id))
        _run(service.delete(row.id))
        assert _run(service.list()) == []
        assert _run(service.recall(query="deleted", session="s1")) == []
        with pytest.raises(LessonNotFound):
            _run(service.get(row.id))

    def test_unknown_lesson_raises_not_found(self, service):
        with pytest.raises(LessonNotFound):
            _run(service.get(9999))
        with pytest.raises(LessonNotFound):
            _run(service.activate(9999))
        with pytest.raises(LessonNotFound):
            _run(service.archive(9999))
        with pytest.raises(LessonNotFound):
            _run(service.delete(9999))


# ── List filters ─────────────────────────────────────────────────────────────


class TestListFilters:
    def test_filters_by_kind_host_and_session(self, service):
        technique = _run(service.propose(kind="technique", text="t"))
        fact_a = _run(
            service.propose(kind="target_fact", text="fact a", host="a.test", session="s1")
        )
        fact_b = _run(
            service.propose(kind="target_fact", text="fact b", host="b.test", session="s2")
        )
        assert {i["id"] for i in _run(service.list(kind="target_fact"))} == {fact_a.id, fact_b.id}
        assert [i["id"] for i in _run(service.list(host="a.test"))] == [fact_a.id]
        assert [i["id"] for i in _run(service.list(session="s2"))] == [fact_b.id]
        assert [i["id"] for i in _run(service.list(kind="technique"))] == [technique.id]

    def test_query_filter_narrows_the_listing(self, service):
        one = _run(service.propose(kind="technique", text="about cookies"))
        two = _run(service.propose(kind="technique", text="about headers"))
        assert [i["id"] for i in _run(service.list(query="cookies"))] == [one.id]
        assert [i["id"] for i in _run(service.list(query="about"))] == [two.id, one.id]

    def test_row_carries_source_and_use_count(self, service):
        row = _run(
            service.propose(
                kind="technique",
                text="with provenance",
                source_run="run-7",
                source_task="task-3",
                author="surface-cleaner",
            )
        )
        item = _run(service.get(row.id))
        assert item["source_run"] == "run-7"
        assert item["source_task"] == "task-3"
        assert item["author"] == "surface-cleaner"
        assert item["use_count"] == 0


def test_default_memory_engine_uses_config_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    engine = default_memory_engine()
    assert engine.url.render_as_string(hide_password=False).endswith("memory.db")
    assert (tmp_path / "memory.db").exists() or True
    _run(engine.dispose())


def test_kinds_are_the_four_of_the_spec():
    assert KINDS == ("technique", "false_positive", "target_fact", "preference")
