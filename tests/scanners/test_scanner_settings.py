"""The run settings both pollution scanners publish, and how a write reaches a scan.

Three things are pinned here:

* the **declaration** - each scanner's settings, their types, defaults and limits, and
  the absence of ``secret``/``read_only``/``immutable``: an operator may change any of
  them at any moment and none of them is a credential;
* the **refusals** - a value outside the published shape is rejected with the schema's
  words (``422`` ``SchemaViolation``), a header outside the allowed list with the
  scanner's words (``422`` ``PluginValidationError``), and neither leaves a file; a
  hand-edited file that broke the rule is refused at load with the load path's words;
* the **live application** - a write made while the plugin is loaded reaches the next
  scan without reloading it.

Each scanner keeps its own file (``plugin-settings/<plugin>.json``): writing one must
leave the other exactly as it was, which is why every test here writes through one
plugin and reads both.
"""

from __future__ import annotations

import json

import pytest

from pwnproxy.plugins.core import settings_store
from pwnproxy.plugins.core.base import PluginContext
from pwnproxy.plugins.core.config_schema import (
    PluginValidationError,
    SchemaViolation,
    validate_schema,
    validate_values,
)
from pwnproxy.plugins.scanners.header_pollution import DEFAULT_POLLUTE_HEADERS
from pwnproxy.plugins.scanners.header_pollution.plugin import (
    SETTINGS as HEADER_SETTINGS,
)
from pwnproxy.plugins.scanners.header_pollution.plugin import (
    HeaderPollutionPlugin,
)
from pwnproxy.plugins.scanners.hpp.plugin import (
    HppPlugin,
)
from pwnproxy.shared.scan.pollution.config import (
    DEFAULT_MAX_REQUESTS_PER_FLOW,
    MAX_REQUESTS_CEILING,
)
from pwnproxy.shared.scan.run_depth import DEFAULT_DEPTH, DEPTHS

SCANNERS = (HppPlugin, HeaderPollutionPlugin)
ALL_HEADERS = list(DEFAULT_POLLUTE_HEADERS)
HEADER_ENTRY_MESSAGE = (
    "invalid pollute_headers entry 'X-Bogus' - expected one of "
    f"{', '.join(DEFAULT_POLLUTE_HEADERS)}"
)


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    """Point the settings store at a throwaway directory for this test."""
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    return tmp_path


def _plugin(plugin_class, **config):
    """One instance of ``plugin_class`` (no context: every default)."""
    return plugin_class(context=PluginContext(config=dict(config)))


@pytest.mark.parametrize("plugin_class", SCANNERS)
def test_both_scanners_publish_the_settings_of_the_design(plugin_class):
    schema = plugin_class().config_schema()
    validate_schema(schema)

    declared = {
        spec.key: (
            spec.type,
            spec.default,
            spec.choices,
            spec.minimum,
            spec.maximum,
            spec.max_items,
            spec.items,
            spec.secret,
            spec.read_only,
            spec.immutable,
        )
        for spec in schema.settings
    }

    assert (schema.plugin, schema.collections, schema.actions) == (
        plugin_class.metadata.name,
        (),
        (),
    )
    assert declared["depth"] == (
        "enum",
        DEFAULT_DEPTH,
        DEPTHS,
        None,
        None,
        None,
        None,
        False,
        False,
        False,
    )
    assert declared["max_requests_per_flow"] == (
        "integer",
        DEFAULT_MAX_REQUESTS_PER_FLOW,
        (),
        1,
        MAX_REQUESTS_CEILING,
        None,
        None,
        False,
        False,
        False,
    )
    if plugin_class is HeaderPollutionPlugin:
        assert declared["pollute_headers"] == (
            "array",
            ALL_HEADERS,
            (),
            None,
            None,
            len(DEFAULT_POLLUTE_HEADERS),
            "string",
            False,
            False,
            False,
        )
    else:
        # hpp never reads a header list: it does not publish the setting at all.
        assert "pollute_headers" not in declared


def test_hpp_publishes_exactly_two_settings():
    assert [spec.key for spec in HppPlugin().config_schema().settings] == [
        "depth",
        "max_requests_per_flow",
    ]


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ({"depth": "ultra"}, ("depth", "value is not one of the declared choices")),
        ({"depth": 2}, ("depth", "value is not one of the declared choices")),
        ({"max_requests_per_flow": 0}, ("max_requests_per_flow", "value is below the minimum 1")),
        (
            {"max_requests_per_flow": MAX_REQUESTS_CEILING + 1},
            ("max_requests_per_flow", f"value is above the maximum {MAX_REQUESTS_CEILING}"),
        ),
        ({"max_requests_per_flow": "10"}, ("max_requests_per_flow", "expected an integer")),
        (
            {"pollute_headers": ["Host"] * (len(DEFAULT_POLLUTE_HEADERS) + 1)},
            ("pollute_headers", f"array is longer than {len(DEFAULT_POLLUTE_HEADERS)} items"),
        ),
        ({"pollute_headers": "Host"}, ("pollute_headers", "expected an array")),
    ],
)
def test_the_core_refuses_a_write_outside_the_published_shape(values, expected):
    with pytest.raises(SchemaViolation) as error:
        validate_values(HEADER_SETTINGS, values, partial=True)

    assert (error.value.field, error.value.message) == expected


@pytest.mark.parametrize(
    ("plugin_class", "values", "expected"),
    [
        (HppPlugin, {"depth": "ultra"}, ("depth", "value is not one of the declared choices")),
        (
            HppPlugin,
            {"max_requests_per_flow": 0},
            ("max_requests_per_flow", "value is below the minimum 1"),
        ),
        (
            HeaderPollutionPlugin,
            {"max_requests_per_flow": MAX_REQUESTS_CEILING + 1},
            ("max_requests_per_flow", f"value is above the maximum {MAX_REQUESTS_CEILING}"),
        ),
        (
            HeaderPollutionPlugin,
            {"pollute_headers": ["X-Bogus"]},
            ("pollute_headers", HEADER_ENTRY_MESSAGE),
        ),
        (
            HeaderPollutionPlugin,
            {"pollute_headers": "Host"},
            ("pollute_headers", "expected an array"),
        ),
    ],
)
def test_an_invalid_write_is_refused_and_nothing_is_written(
    config_dir, plugin_class, values, expected
):
    plugin = _plugin(plugin_class)
    path = settings_store.settings_path(plugin_class.metadata.name)

    with pytest.raises((SchemaViolation, PluginValidationError)) as error:
        plugin.config_write(values)

    assert (error.value.field, error.value.message, path.exists()) == (*expected, False)


@pytest.mark.parametrize(
    ("plugin_class", "values", "expected"),
    [
        (HppPlugin, {"depth": "ultra"}, "invalid depth 'ultra' - expected one of fast, standard, deep"),
        (
            HppPlugin,
            {"max_requests_per_flow": 0},
            "invalid max_requests_per_flow '0' - expected 1..20",
        ),
        (
            HeaderPollutionPlugin,
            {"pollute_headers": ["X-Bogus"]},
            HEADER_ENTRY_MESSAGE,
        ),
        (
            HeaderPollutionPlugin,
            {"pollute_headers": "Host"},
            "invalid pollute_headers - expected a list of header names, got 'str'",
        ),
    ],
)
@pytest.mark.asyncio
async def test_a_hand_edited_file_is_refused_at_load_in_the_words_of_the_load_path(
    config_dir, plugin_class, values, expected
):
    # The store reads what is there; the load path is where a hand-edited value is
    # refused with the product's own words (the write path refuses it earlier, with
    # the schema's words - see the test above).
    path = settings_store.settings_path(plugin_class.metadata.name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({**values}), encoding="utf-8")

    plugin = _plugin(plugin_class)
    with pytest.raises(ValueError) as error:
        await plugin.on_load()

    assert str(error.value) == expected


def test_a_write_is_persisted_and_reported(config_dir):
    plugin = _plugin(HppPlugin)

    plugin.config_write({"depth": "fast"})

    written = {"depth": "fast", "max_requests_per_flow": DEFAULT_MAX_REQUESTS_PER_FLOW}
    assert (plugin.config_read(), _plugin(HppPlugin).config_read()) == (written, written)
    document = json.loads(settings_store.settings_path("hpp").read_text(encoding="utf-8"))
    assert document == written


def test_a_deep_write_is_stored_and_reported_as_deep(config_dir):
    """``deep`` is one of the three published depths and a declared choice here: the
    write is accepted and stored as written. Running ``deep`` as ``standard`` is the
    detector's job at run time (``runs_as``), not the store's.
    """
    plugin = _plugin(HppPlugin)

    plugin.config_write({"depth": "deep"})

    path = settings_store.settings_path(HppPlugin.metadata.name)
    expected = {"depth": "deep", "max_requests_per_flow": DEFAULT_MAX_REQUESTS_PER_FLOW}
    assert (plugin.config_read(), json.loads(path.read_text(encoding="utf-8"))) == (
        expected,
        expected,
    )


@pytest.mark.asyncio
async def test_a_settings_write_reaches_the_next_scan_of_each_scanner_alone(config_dir):
    hpp = _plugin(HppPlugin)
    header = _plugin(HeaderPollutionPlugin)
    await hpp.on_load()
    await header.on_load()
    loaded = (hpp.detector, header.detector)

    hpp.config_write({"depth": "fast", "max_requests_per_flow": 4})
    header.config_write({"pollute_headers": ["Host"]})

    assert (
        (
            hpp.config_read(),
            hpp.detector is loaded[0],
            hpp.detector.round_requests,
            hpp.detector.max_requests_per_flow,
        ),
        (
            header.config_read(),
            header.detector is loaded[1],
            header.detector.cache_requests,
            header.detector.max_requests_per_flow,
        ),
        _plugin(HppPlugin).config_read(),
        _plugin(HeaderPollutionPlugin).config_read(),
    ) == (
        (
            {"depth": "fast", "max_requests_per_flow": 4},
            False,
            2,
            4,
        ),
        (
            {
                "depth": DEFAULT_DEPTH,
                "max_requests_per_flow": DEFAULT_MAX_REQUESTS_PER_FLOW,
                "pollute_headers": ["Host"],
            },
            False,
            4,
            DEFAULT_MAX_REQUESTS_PER_FLOW,
        ),
        {"depth": "fast", "max_requests_per_flow": 4},
        {
            "depth": DEFAULT_DEPTH,
            "max_requests_per_flow": DEFAULT_MAX_REQUESTS_PER_FLOW,
            "pollute_headers": ["Host"],
        },
    )
    await hpp.on_unload()
    await header.on_unload()


# --- Repairing a broken file: the write is the way back in -----------------------------


@pytest.mark.parametrize("plugin_class", SCANNERS)
def test_a_write_repairs_a_broken_stored_file_and_keeps_the_valid_keys(config_dir, plugin_class):
    """The reported failure: a stored value the load path refuses used to make every
    write fail too, so the operator could not fix the file from the application. The
    write repairs the invalid stored key (with a warning) and keeps the valid ones;
    the read path keeps showing the error until the repair happens.
    """
    path = settings_store.settings_path(plugin_class.metadata.name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"depth": "bogus", "max_requests_per_flow": 5}), encoding="utf-8"
    )
    plugin = _plugin(plugin_class)

    # Reading still shows the error (the load path refuses the file too).
    with pytest.raises(ValueError):
        plugin.config_read()

    plugin.config_write({"depth": "fast"})

    if plugin_class is HeaderPollutionPlugin:
        expected = {
            "depth": "fast",
            "max_requests_per_flow": 5,
            "pollute_headers": ALL_HEADERS,
        }
    else:
        expected = {"depth": "fast", "max_requests_per_flow": 5}
    assert plugin.config_read() == expected
    assert json.loads(path.read_text(encoding="utf-8")) == expected


@pytest.mark.parametrize("plugin_class", SCANNERS)
def test_an_invalid_client_write_is_still_refused_over_a_broken_file(
    config_dir, plugin_class
):
    """Repairing the base never relaxes the write: a value the CLIENT sends that
    breaks the rule is refused and nothing is persisted - the broken file stays.
    """
    path = settings_store.settings_path(plugin_class.metadata.name)
    path.parent.mkdir(parents=True, exist_ok=True)
    broken = {"depth": "bogus", "max_requests_per_flow": 5}
    path.write_text(json.dumps(broken), encoding="utf-8")
    plugin = _plugin(plugin_class)

    with pytest.raises(SchemaViolation):
        plugin.config_write({"depth": "ultra"})

    assert json.loads(path.read_text(encoding="utf-8")) == broken


@pytest.mark.asyncio
async def test_a_repaired_file_loads(config_dir):
    """After the repair the plugin starts: the next ``on_load`` reads the file the
    write persisted (it loads again once enabled).
    """
    path = settings_store.settings_path(HppPlugin.metadata.name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"depth": "bogus", "max_requests_per_flow": 5}), encoding="utf-8"
    )
    _plugin(HppPlugin).config_write({"depth": "fast"})

    reloaded = _plugin(HppPlugin)
    await reloaded.on_load()

    assert reloaded.config_read() == {"depth": "fast", "max_requests_per_flow": 5}
    await reloaded.on_unload()


def test_a_write_repairs_a_broken_header_list_with_the_plugins_own_rule(config_dir):
    """The plugin's own rule (an entry outside the allowed list) is repaired too:
    the write path runs it over the base, so a stored ``X-Bogus`` falls back to the
    canonical default while the valid keys survive.
    """
    path = settings_store.settings_path(HeaderPollutionPlugin.metadata.name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "depth": "fast",
                "max_requests_per_flow": 5,
                "pollute_headers": ["X-Bogus"],
            }
        ),
        encoding="utf-8",
    )
    plugin = _plugin(HeaderPollutionPlugin)

    with pytest.raises(ValueError):
        plugin.config_read()

    plugin.config_write({"max_requests_per_flow": 8})

    assert plugin.config_read() == {
        "depth": "fast",
        "max_requests_per_flow": 8,
        "pollute_headers": ALL_HEADERS,
    }
