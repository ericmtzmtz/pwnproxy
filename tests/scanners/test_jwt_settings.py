"""The run settings the jwt scanner publishes and how a write reaches a scan.

Three things are pinned here:

* the **declaration** - the four settings, their types, defaults and limits, matching
  the run-configuration constants, and the absence of ``secret``/``read_only``/
  ``immutable``: an operator may change any of them at any moment and none of them
  is a credential;
* the **refusals** - the core rejects a value outside the published shape with the
  schema's words, and a hand-edited file that broke the rule is refused at load with
  the load path's words; neither leaves a file behind;
* the **live application** - a write made while the plugin is loaded reaches the next
  scan without reloading it, and the plugin's memories (probed slots, fetched
  public keys) survive the swap.

The scanner keeps its own file (``plugin-settings/jwt.json``): writing it must leave
every other plugin's file exactly as it was.
"""

from __future__ import annotations

import json

import pytest

from pwnproxy.plugins.core import settings_store
from pwnproxy.plugins.core.base import PluginContext
from pwnproxy.plugins.core.config_schema import (
    SchemaViolation,
    validate_schema,
    validate_values,
)
from pwnproxy.plugins.scanners.jwt.config import (
    DEFAULT_MAX_REQUESTS_PER_FLOW,
    MAX_REQUESTS_CEILING,
)
from pwnproxy.plugins.scanners.jwt.plugin import SETTINGS, JwtPlugin
from pwnproxy.shared.scan.run_depth import DEFAULT_DEPTH, DEPTHS


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    """Point the settings store at a throwaway directory for this test."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    return tmp_path


def _plugin(**config) -> JwtPlugin:
    """One instance of the plugin (no context: every default)."""
    return JwtPlugin(context=PluginContext(config=dict(config)))


def test_the_scanner_publishes_the_four_settings():
    schema = JwtPlugin().config_schema()
    validate_schema(schema)

    declared = {
        spec.key: (
            spec.type,
            spec.default,
            tuple(spec.choices),
            spec.minimum,
            spec.maximum,
            spec.secret,
            spec.read_only,
            spec.immutable,
        )
        for spec in schema.settings
    }

    assert (schema.plugin, schema.collections, schema.actions) == ("jwt", (), ())
    assert declared == {
        "depth": ("enum", DEFAULT_DEPTH, DEPTHS, None, None, False, False, False),
        "max_requests_per_flow": (
            "integer",
            DEFAULT_MAX_REQUESTS_PER_FLOW,
            (),
            1,
            MAX_REQUESTS_CEILING,
            False,
            False,
            False,
        ),
        "weak_secret_check": ("boolean", True, (), None, None, False, False, False),
        "discover_public_key": ("boolean", True, (), None, None, False, False, False),
    }


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ({"depth": "ultra"}, ("depth", "value is not one of the declared choices")),
        ({"max_requests_per_flow": 0}, ("max_requests_per_flow", "value is below the minimum 1")),
        (
            {"max_requests_per_flow": MAX_REQUESTS_CEILING + 1},
            ("max_requests_per_flow", f"value is above the maximum {MAX_REQUESTS_CEILING}"),
        ),
        ({"weak_secret_check": "yes"}, ("weak_secret_check", "expected a boolean")),
        ({"discover_public_key": 1}, ("discover_public_key", "expected a boolean")),
    ],
)
def test_the_core_refuses_a_write_outside_the_published_shape(values, expected):
    with pytest.raises(SchemaViolation) as error:
        validate_values(SETTINGS, values, partial=True)

    assert (error.value.field, error.value.message) == expected


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ({"depth": "ultra"}, "invalid depth 'ultra' - expected one of fast, standard, deep"),
        (
            {"max_requests_per_flow": MAX_REQUESTS_CEILING + 1},
            f"invalid max_requests_per_flow '{MAX_REQUESTS_CEILING + 1}' - expected 1..{MAX_REQUESTS_CEILING}",
        ),
        ({"weak_secret_check": "yes"}, "invalid weak_secret_check 'yes' - expected true or false"),
        ({"discover_public_key": "no"}, "invalid discover_public_key 'no' - expected true or false"),
    ],
)
@pytest.mark.asyncio
async def test_a_hand_edited_file_is_refused_at_load_in_the_words_of_the_load_path(
    config_dir, values, expected
):
    # The store reads what is there; the load path is where a hand-edited value is
    # refused with the product's own words (the write path refuses it earlier, with
    # the schema's words - see the test above).
    path = settings_store.settings_path("jwt")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(dict(values)), encoding="utf-8")

    plugin = _plugin()
    with pytest.raises(ValueError) as error:
        await plugin.on_load()

    assert str(error.value) == expected
    assert path.exists()  # the load path never repairs: the write is the way back in


def test_a_write_is_persisted_and_reported(config_dir):
    plugin = _plugin()

    plugin.config_write({"depth": "fast", "weak_secret_check": False})

    written = {
        "depth": "fast",
        "max_requests_per_flow": DEFAULT_MAX_REQUESTS_PER_FLOW,
        "weak_secret_check": False,
        "discover_public_key": True,
    }
    assert (plugin.config_read(), _plugin().config_read()) == (written, written)
    document = json.loads(settings_store.settings_path("jwt").read_text(encoding="utf-8"))
    assert document == written


def test_a_deep_write_is_stored_and_reported_as_deep(config_dir):
    """``deep`` is one of the published depths and a declared choice here: the write
    is accepted and stored as written. Running ``deep`` as ``standard`` is the
    detector's job at run time, not the store's.
    """
    plugin = _plugin()

    plugin.config_write({"depth": "deep"})

    path = settings_store.settings_path("jwt")
    expected = {
        "depth": "deep",
        "max_requests_per_flow": DEFAULT_MAX_REQUESTS_PER_FLOW,
        "weak_secret_check": True,
        "discover_public_key": True,
    }
    assert (plugin.config_read(), json.loads(path.read_text(encoding="utf-8"))) == (
        expected,
        expected,
    )


def test_an_invalid_client_write_is_refused_and_nothing_is_written(config_dir):
    plugin = _plugin()
    path = settings_store.settings_path("jwt")

    with pytest.raises(SchemaViolation):
        plugin.config_write({"depth": "ultra"})

    assert path.exists() is False


@pytest.mark.asyncio
async def test_a_settings_write_reaches_the_next_scan_without_a_reload(config_dir):
    plugin = _plugin()
    await plugin.on_load()
    before = plugin.detector
    probes, keys = plugin.probes, plugin.keys

    plugin.config_write({"depth": "fast", "max_requests_per_flow": 5, "weak_secret_check": False})

    assert (
        plugin.config_read(),
        plugin.detector is before,
        plugin.detector.max_requests_per_flow,
        plugin.probes is probes,
        plugin.keys is keys,
        _plugin().config_read()["max_requests_per_flow"],
    ) == (
        {
            "depth": "fast",
            "max_requests_per_flow": 5,
            "weak_secret_check": False,
            "discover_public_key": True,
        },
        False,  # the detector was replaced...
        5,  # ...and the replacement obeys the new ceiling
        True,  # ...while both memories survived the swap
        True,
        5,  # a fresh instance reads the same stored file
    )
    await plugin.on_unload()


def test_a_write_repairs_a_broken_stored_file_and_keeps_the_valid_keys(config_dir):
    """A stored value the load path refuses must not make every write fail too: the
    write repairs the invalid stored key (with a warning) and keeps the valid ones;
    the read path keeps showing the error until the repair happens.
    """
    path = settings_store.settings_path("jwt")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"depth": "bogus", "max_requests_per_flow": 5}), encoding="utf-8"
    )
    plugin = _plugin()

    # Reading still shows the error (the load path refuses the file too).
    with pytest.raises(ValueError):
        plugin.config_read()

    plugin.config_write({"depth": "fast"})

    expected = {
        "depth": "fast",
        "max_requests_per_flow": 5,
        "weak_secret_check": True,
        "discover_public_key": True,
    }
    assert plugin.config_read() == expected
    assert json.loads(path.read_text(encoding="utf-8")) == expected
