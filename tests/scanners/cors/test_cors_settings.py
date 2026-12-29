"""The run settings the cors scanner publishes and how a write reaches a scan.

Three things are pinned here:

* the **declaration** - the five settings, their types, defaults and limits,
  matching the run-configuration constants, and the absence of
  ``secret``/``read_only``/``immutable``: none of them is a credential;
* the **refusals** - the core rejects a value outside the published shape with the
  schema's words, and a hand-edited file that broke the rule is refused at load with
  the load path's words; neither leaves a file behind;
* the **live application** - a write made while the plugin is loaded reaches the
  next scan without reloading it, and the plugin's probe memory survives the swap:
  changing ``depth`` does not change which endpoints were already probed.

The scanner keeps its own file (``plugin-settings/cors.json``): writing it must
leave every other plugin's file exactly as it was.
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
from pwnproxy.plugins.scanners.cors.config import (
    DEFAULT_MAX_REQUESTS_PER_FLOW,
    MAX_REQUESTS_CEILING,
)
from pwnproxy.plugins.scanners.cors.plugin import SETTINGS, CorsPlugin
from pwnproxy.shared.scan.run_depth import DEFAULT_DEPTH, DEPTHS


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    """Point the settings store at a throwaway directory for this test."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    return tmp_path


def _plugin(**config) -> CorsPlugin:
    """One instance of the plugin (no context: every default)."""
    return CorsPlugin(context=PluginContext(config=dict(config)))


def test_the_scanner_publishes_the_five_settings_of_the_design():
    schema = CorsPlugin().config_schema()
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

    assert (schema.plugin, schema.collections, schema.actions) == ("cors", (), ())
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
        "check_null_origin": ("boolean", True, (), None, None, False, False, False),
        "check_trusted_suffix": ("boolean", True, (), None, None, False, False, False),
        "check_untrusted_domain": ("boolean", True, (), None, None, False, False, False),
    }
    assert tuple(schema.settings) == tuple(SETTINGS)


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ({"depth": "ultra"}, ("depth", "value is not one of the declared choices")),
        ({"max_requests_per_flow": 0}, ("max_requests_per_flow", "value is below the minimum 1")),
        (
            {"max_requests_per_flow": MAX_REQUESTS_CEILING + 1},
            ("max_requests_per_flow", f"value is above the maximum {MAX_REQUESTS_CEILING}"),
        ),
        ({"check_null_origin": "yes"}, ("check_null_origin", "expected a boolean")),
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
        (
            {"check_null_origin": "yes"},
            "invalid check_null_origin 'yes' - expected true or false",
        ),
    ],
)
@pytest.mark.asyncio
async def test_a_hand_edited_file_is_refused_at_load_in_the_words_of_the_load_path(
    config_dir, values, expected
):
    # The store reads what is there; the load path is where a hand-edited value is
    # refused with the product's own words (the write path refuses it earlier, with
    # the schema's words - see the test above).
    path = settings_store.settings_path("cors")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(dict(values)), encoding="utf-8")

    plugin = _plugin()
    with pytest.raises(ValueError) as error:
        await plugin.on_load()

    assert str(error.value) == expected
    assert path.exists()  # the load path never repairs: the write is the way back in


def test_a_write_is_persisted_and_reported(config_dir):
    plugin = _plugin()

    plugin.config_write({"depth": "fast", "check_null_origin": False})

    written = {
        "depth": "fast",
        "max_requests_per_flow": DEFAULT_MAX_REQUESTS_PER_FLOW,
        "check_null_origin": False,
        "check_trusted_suffix": True,
        "check_untrusted_domain": True,
    }
    assert (plugin.config_read(), plugin.detector, _plugin().config_read()) == (
        written,
        None,
        written,
    )
    assert json.loads(settings_store.settings_path("cors").read_text(encoding="utf-8")) == written


def test_a_deep_write_is_stored_and_reported_as_deep(config_dir):
    """``deep`` is one of the published depths and a declared choice here: the write
    is accepted and stored as written. Running ``deep`` as ``standard`` is the
    detector's job at run time, not the store's.
    """
    plugin = _plugin()

    plugin.config_write({"depth": "deep"})

    path = settings_store.settings_path("cors")
    expected = {
        "depth": "deep",
        "max_requests_per_flow": DEFAULT_MAX_REQUESTS_PER_FLOW,
        "check_null_origin": True,
        "check_trusted_suffix": True,
        "check_untrusted_domain": True,
    }
    assert (plugin.config_read(), json.loads(path.read_text(encoding="utf-8"))) == (
        expected,
        expected,
    )


def test_an_invalid_client_write_is_refused_and_nothing_is_written(config_dir):
    plugin = _plugin()
    path = settings_store.settings_path("cors")

    with pytest.raises(SchemaViolation):
        plugin.config_write({"depth": "ultra"})

    assert path.exists() is False


@pytest.mark.asyncio
async def test_a_settings_write_reaches_the_next_scan_without_a_reload(config_dir):
    plugin = _plugin()
    await plugin.on_load()
    before = plugin.detector
    probes = plugin.probes

    plugin.config_write({"depth": "fast", "max_requests_per_flow": 5, "check_null_origin": False})

    assert (
        plugin.config_read(),
        plugin.detector is before,
        plugin.detector.max_requests_per_flow,
        plugin.detector._config.depth,  # noqa: SLF001 - the live detector's own configuration
        plugin.detector._config.check_null_origin,  # noqa: SLF001
        plugin.probes is probes,
        _plugin().config_read()["max_requests_per_flow"],
    ) == (
        {
            "depth": "fast",
            "max_requests_per_flow": 5,
            "check_null_origin": False,
            "check_trusted_suffix": True,
            "check_untrusted_domain": True,
        },
        False,  # the detector was replaced...
        5,  # ...and the replacement obeys the new ceiling
        "fast",
        False,
        True,  # ...while the probe memory survived the swap
        5,  # a fresh instance reads the same stored file
    )
    await plugin.on_unload()
