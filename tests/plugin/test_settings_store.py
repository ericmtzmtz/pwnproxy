"""The plugin settings store: one flat JSON file per plugin, read/write/resolve.

Contract (``openspec/changes/opencore-premium-scanners``, scanner-settings spec):
settings are machine-wide, written atomically, resolved with the precedence
stored > context config > schema default (a manual scan's ``depth`` wins and is
never stored), and a whole write is validated before anything is persisted. The
store names no scanner: every case here drives it with a generic ``FieldSpec``
list, exactly as a plugin would.
"""

from __future__ import annotations

import json
import logging

import pytest

from pwnproxy.plugins.core import settings_store
from pwnproxy.plugins.core.config_schema import (
    FieldSpec,
    PluginValidationError,
    SchemaViolation,
)

FIELDS: tuple[FieldSpec, ...] = (
    FieldSpec(key="depth", type="enum", choices=("fast", "standard"), default="standard"),
    FieldSpec(key="max_requests_per_flow", type="integer", minimum=1, maximum=20, default=10),
)


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    """Point the settings store at a throwaway directory for this test."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    return tmp_path


def test_a_missing_file_reads_as_nothing_at_all(config_dir):
    assert settings_store.read("hpp", FIELDS) == {}


def test_the_stored_object_is_read_and_filtered_to_the_declared_keys(config_dir, caplog):
    path = settings_store.settings_path("hpp")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"depth": "fast", "pollute_headers": ["Host"], "junk": 1}), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        stored = settings_store.read("hpp", FIELDS)

    assert stored == {"depth": "fast"}
    assert "pollute_headers" in caplog.text and "junk" in caplog.text


def test_a_file_that_is_not_a_json_object_falls_back_with_a_warning(config_dir, caplog):
    path = settings_store.settings_path("hpp")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("[1, 2, 3]", encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        stored = settings_store.read("hpp", FIELDS)

    assert stored == {}
    assert "JSON object" in caplog.text


def test_an_unreadable_file_falls_back_with_a_warning(config_dir, caplog):
    path = settings_store.settings_path("hpp")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not json", encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        stored = settings_store.read("hpp", FIELDS)

    assert stored == {}
    assert "documented defaults" in caplog.text


def test_the_precedence_is_stored_then_context_then_default():
    stored = {"depth": "fast"}
    context = {"depth": "standard", "max_requests_per_flow": 5}

    values = settings_store.resolve(FIELDS, context_config=context, stored=stored)

    assert values == {"depth": "fast", "max_requests_per_flow": 5}


def test_without_a_stored_value_the_context_wins_and_the_default_fills_the_rest():
    values = settings_store.resolve(FIELDS, context_config={"max_requests_per_flow": 3}, stored=None)

    assert values == {"depth": "standard", "max_requests_per_flow": 3}


def test_a_manual_scan_depth_wins_over_the_stored_one_and_is_not_stored(config_dir):
    stored = {"depth": "fast"}
    context = {"depth": "hunt"}

    values = settings_store.resolve(FIELDS, context_config=context, stored=stored, manual=True)

    assert values["depth"] == "hunt"
    assert settings_store.read("hpp", FIELDS) == {}  # resolve never writes


def test_an_auto_scan_keeps_the_stored_depth_over_the_context_one():
    values = settings_store.resolve(
        FIELDS, context_config={"depth": "standard"}, stored={"depth": "fast"}, manual=False
    )

    assert values["depth"] == "fast"


def test_a_write_merges_over_the_base_and_persists_every_key(config_dir):
    base = {"depth": "standard", "max_requests_per_flow": 10}

    saved = settings_store.write("hpp", FIELDS, {"depth": "fast"}, base=base)

    assert saved == {"depth": "fast", "max_requests_per_flow": 10}
    assert settings_store.read("hpp", FIELDS) == saved
    # The file holds the whole document, not just the written key.
    document = json.loads(settings_store.settings_path("hpp").read_text(encoding="utf-8"))
    assert document == saved


def test_an_invalid_key_rejects_the_whole_write_and_nothing_is_written(config_dir):
    base = {"depth": "standard", "max_requests_per_flow": 10}

    with pytest.raises(SchemaViolation):
        settings_store.write(
            "hpp", FIELDS, {"depth": "ultra", "max_requests_per_flow": 4}, base=base
        )

    assert settings_store.read("hpp", FIELDS) == {}


def test_an_unknown_key_is_a_schema_violation(config_dir):
    base = {"depth": "standard", "max_requests_per_flow": 10}

    with pytest.raises(SchemaViolation) as error:
        settings_store.write("hpp", FIELDS, {"junk": 1}, base=base)

    assert str(error.value) == "junk: unknown field"


def test_the_normalize_hook_can_adjust_the_document_before_it_is_saved(config_dir):
    # The schema sees the values first, so the hook adjusts what the schema
    # accepts but cannot judge: a header name in any capitalization.
    fields = FIELDS + (FieldSpec(key="pollute_headers", type="array", items="string", default=[]),)

    def canonicalize(document: dict) -> dict:
        # The hook must tolerate a single-key document (repair runs it per key).
        if "pollute_headers" in document:
            document["pollute_headers"] = [name.title() for name in document["pollute_headers"]]
        return document

    base = {"depth": "standard", "max_requests_per_flow": 10, "pollute_headers": []}

    saved = settings_store.write(
        "hpp", fields, {"pollute_headers": ["x-forwarded-host"]}, base=base, normalize=canonicalize
    )

    assert saved["pollute_headers"] == ["X-Forwarded-Host"]
    assert settings_store.read("hpp", fields)["pollute_headers"] == ["X-Forwarded-Host"]


def test_a_hook_refusal_rejects_the_write_and_nothing_is_written(config_dir):
    def refuse(document: dict) -> dict:
        raise PluginValidationError("pollute_headers", "invalid entry")

    base = {"depth": "standard", "max_requests_per_flow": 10}

    with pytest.raises(PluginValidationError):
        settings_store.write("hpp", FIELDS, {}, base=base, normalize=refuse)

    assert settings_store.read("hpp", FIELDS) == {}


def test_an_unwritable_file_answers_with_a_validation_error_and_changes_nothing(
    config_dir, monkeypatch
):
    base = {"depth": "standard", "max_requests_per_flow": 10}
    real_replace = settings_store.os.replace

    def broken_replace(source, target):
        raise OSError("disk on fire")

    monkeypatch.setattr(settings_store.os, "replace", broken_replace)

    with pytest.raises(PluginValidationError):
        settings_store.write("hpp", FIELDS, {"depth": "fast"}, base=base)

    monkeypatch.setattr(settings_store.os, "replace", real_replace)
    assert settings_store.read("hpp", FIELDS) == {}
    # The temporary file did not survive the failed write.
    leftovers = [p.name for p in settings_store.settings_path("hpp").parent.iterdir()]
    assert leftovers == []


def test_each_plugin_has_its_own_file(config_dir):
    settings_store.write("hpp", FIELDS, {"depth": "fast"}, base={"depth": "standard", "max_requests_per_flow": 10})

    assert settings_store.read("header-pollution", FIELDS) == {}
    assert settings_store.settings_path("hpp").name == "hpp.json"
    assert settings_store.settings_path("hpp").parent.name == "plugin-settings"


# --- repair: the write path's way back into a broken file -------------------------


def test_repair_replaces_each_invalid_key_with_its_default_and_keeps_the_valid_ones(
    config_dir, caplog
):
    broken = {"depth": "bogus", "max_requests_per_flow": 5}

    with caplog.at_level(logging.WARNING):
        repaired = settings_store.repair(FIELDS, broken)

    assert repaired == {"depth": "standard", "max_requests_per_flow": 5}
    assert "depth" in caplog.text


def test_repair_applies_the_plugins_own_rule_to_the_base(config_dir):
    # The hook judges what the schema cannot: an entry outside the allowed list.
    fields = FIELDS + (
        FieldSpec(key="pollute_headers", type="array", items="string", default=["Host"]),
    )

    def canonicalize(document: dict) -> dict:
        if document.get("pollute_headers") == ["X-Bogus"]:
            raise PluginValidationError("pollute_headers", "invalid entry")
        return document

    base = {"depth": "standard", "max_requests_per_flow": 5, "pollute_headers": ["X-Bogus"]}

    assert settings_store.repair(fields, base, normalize=canonicalize) == {
        "depth": "standard",
        "max_requests_per_flow": 5,
        "pollute_headers": ["Host"],
    }


def test_repair_keeps_keys_that_are_valid_and_drops_unknown_ones():
    assert settings_store.repair(FIELDS, {"depth": "fast", "junk": 1}) == {"depth": "fast"}


def test_a_write_repairs_a_broken_base_before_merging_the_client_values(config_dir):
    # The reported failure: a stored value the load path refuses used to make
    # every write fail too. Now the write repairs it and the valid stored keys
    # survive; a value the CLIENT writes is still refused (nothing is written).
    base = {"depth": "bogus", "max_requests_per_flow": 5}

    saved = settings_store.write("hpp", FIELDS, {"depth": "fast"}, base=base)

    assert saved == {"depth": "fast", "max_requests_per_flow": 5}
    assert settings_store.read("hpp", FIELDS) == saved

    with pytest.raises(SchemaViolation):
        settings_store.write("hpp", FIELDS, {"depth": "ultra"}, base=base)
    assert settings_store.read("hpp", FIELDS) == saved  # the refused write changed nothing
