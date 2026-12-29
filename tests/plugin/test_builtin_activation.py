"""The one activation rule: built-in by default, off when its metadata says so.

Whether a plugin with no ``[plugin.activation]`` entry runs is decided in
``pwnproxy.plugins.core.catalog``: a built-in is on unless its own metadata
declares ``enabled_by_default=False``; an installed package is never on by
default, whatever its metadata claims. The user's entry always wins. These
tests pin the rule itself (``enabled_by_default`` / ``record_enabled``), the
metadata field position, and its consumers with a built-in that ships off. The
tree now carries four of them (``cors``, ``hpp``, ``header-pollution`` and ``jwt``); the
rule-level tests still write their own off built-ins to a temporary scanners
folder so they never depend on the tree's list.
"""

from __future__ import annotations

from dataclasses import fields
from pathlib import Path

import pytest

from pwnproxy.plugins.core import catalog, config
from pwnproxy.plugins.core.base import PluginMetadata
from pwnproxy.plugins.core.catalog import (
    SOURCE_BUILTIN,
    SOURCE_INSTALLED,
    PluginRecord,
    enabled_by_default,
    record_enabled,
)
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.shared.hooks import HookBus

#: A built-in whose metadata can declare whether it ships on or off.
_BUILTIN_SOURCE = '''\
from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin


class GatePlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name={name!r},
        version="0.1.0",
        author="pwnproxy",
        consumes=["flow"],
        produces=["finding"],
        enabled_by_default={enabled!r},
    )

    async def on_flow(self, flow):
        if False:
            yield None
'''

#: An installed package that claims (falsely) to be on by default.
_INSTALLED_ON_SOURCE = '''\
from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin


class InstalledOn(ScannerPlugin):
    metadata = PluginMetadata(
        name="installed-on",
        version="1.0.0",
        author="fixture",
        consumes=["flow"],
        produces=["finding"],
        enabled_by_default=True,
    )

    async def on_flow(self, flow):
        if False:
            yield None
'''


def _write_builtin(root: Path, folder: str, *, name: str, enabled: bool) -> None:
    """Write a minimal built-in plugin into ``root/<folder>/plugin.py``."""
    folder_path = root / folder
    folder_path.mkdir(parents=True)
    (folder_path / "plugin.py").write_text(
        _BUILTIN_SOURCE.format(name=name, enabled=enabled), encoding="utf-8"
    )


def _record(
    name: str,
    source: str = SOURCE_BUILTIN,
    *,
    enabled_by_default_flag: bool = True,
    with_metadata: bool = True,
) -> PluginRecord:
    """Build a catalog record with the metadata the rule reads."""
    metadata = (
        PluginMetadata(
            name=name, version="1.0.0", enabled_by_default=enabled_by_default_flag
        )
        if with_metadata
        else None
    )
    return PluginRecord(
        name=name,
        source=source,
        package="pwnproxy" if source == SOURCE_BUILTIN else "pwnproxy-example",
        version="1.0.0",
        entry_point=f"{name}:Plugin",
        factory=type("P", (), {"metadata": metadata}) if metadata else None,
        metadata=metadata,
    )


class TestMetadataField:
    def test_enabled_by_default_is_the_last_field_and_defaults_to_true(self):
        assert (
            fields(PluginMetadata)[-1].name,
            PluginMetadata(name="a", version="1").enabled_by_default,
        ) == ("enabled_by_default", True)

    def test_positional_metadatas_keep_their_field_order(self):
        storage = type("Store", (), {})

        metadata = PluginMetadata(
            "a", "1.0.0", "me", "scanner", "desc", False, {}, ["cap"], [{"x": 1}],
            ["flow"], ["finding"], storage,
        )

        assert (
            metadata.storage,
            metadata.produces,
            metadata.enabled_by_default,
        ) == (storage, ["finding"], True)

    def test_the_old_copies_of_the_rule_are_gone(self):
        assert (hasattr(config, "plugin_enabled"), hasattr(catalog, "_catalog_enabled")) == (
            False,
            False,
        )


class TestDefaultRule:
    def test_builtin_is_enabled_and_installed_is_disabled_by_default(self):
        assert (
            enabled_by_default(_record("sqli")),
            record_enabled(_record("sqli"), {}),
            record_enabled(_record("example-plugin", SOURCE_INSTALLED), {}),
        ) == (True, True, False)

    def test_the_table_overrides_the_default(self):
        assert (
            record_enabled(_record("sqli"), {"sqli": False}),
            record_enabled(_record("example-plugin", SOURCE_INSTALLED), {"example-plugin": True}),
        ) == (False, True)

    def test_a_builtin_that_ships_off_stays_off_until_the_user_turns_it_on(self):
        gated = _record("gated", enabled_by_default_flag=False)

        assert (
            enabled_by_default(gated),
            record_enabled(gated, {}),
            record_enabled(gated, {"gated": True}),
        ) == (False, False, True)

    def test_an_installed_plugin_is_never_on_by_its_metadata(self):
        claims_on = _record("installed-on", SOURCE_INSTALLED, enabled_by_default_flag=True)

        assert (
            enabled_by_default(claims_on),
            record_enabled(claims_on, {}),
        ) == (False, False)

    def test_a_builtin_without_metadata_counts_as_enabled(self):
        # Its import failed; staying enabled is what lets the failure show.
        assert (
            enabled_by_default(_record("ghost", with_metadata=False)),
            record_enabled(_record("ghost", with_metadata=False), {}),
        ) == (True, True)


class TestLoaderWithABuiltinThatShipsOff:
    def _scanners(self, tmp_path: Path) -> Path:
        scanners = tmp_path / "scanners"
        _write_builtin(scanners, "gated", name="gated", enabled=False)
        _write_builtin(scanners, "open", name="open", enabled=True)
        return scanners

    @pytest.mark.asyncio
    async def test_it_is_discovered_but_not_loaded(self, tmp_path, activation_config):
        activation_config("")
        loader = PluginLoader(HookBus())

        await loader.refresh_catalog(str(self._scanners(tmp_path)))

        assert (
            loader.list_plugins(),
            loader.plugin_enabled("gated"),
            loader.get_record("gated").error,
            loader.disabled_names(),
        ) == (["open"], False, None, ["gated"])
        await loader.shutdown()

    @pytest.mark.asyncio
    async def test_the_user_turns_it_on_in_the_activation_table(self, tmp_path, activation_config):
        activation_config("[plugin.activation]\ngated = true\n")
        loader = PluginLoader(HookBus())

        await loader.refresh_catalog(str(self._scanners(tmp_path)))

        assert (sorted(loader.list_plugins()), loader.plugin_enabled("gated"), loader.disabled_names()) == (
            ["gated", "open"],
            True,
            [],
        )
        await loader.shutdown()

    @pytest.mark.asyncio
    async def test_the_plugins_endpoint_lists_it_off_without_an_error(
        self, tmp_path, activation_config
    ):
        from pwnproxy.transport.rest.plugins import _plugin_payload

        activation_config("")
        loader = PluginLoader(HookBus())
        await loader.refresh_catalog(str(self._scanners(tmp_path)))

        payload = _plugin_payload(loader, loader.get_record("gated"))

        assert (payload["name"], payload["enabled"], payload["error"], payload["loaded"]) == (
            "gated",
            False,
            None,
            False,
        )
        await loader.shutdown()

    @pytest.mark.asyncio
    async def test_an_installed_plugin_counting_on_its_metadata_stays_off(
        self, activation_config, install_fake_plugin
    ):
        fake = install_fake_plugin(
            dist="pwnproxy-example",
            plugin_name="installed-on",
            class_name="InstalledOn",
            source=_INSTALLED_ON_SOURCE,
        )
        activation_config("")
        loader = PluginLoader(HookBus())

        await loader.refresh_catalog()

        assert (
            loader.plugin_enabled(fake.plugin_name),
            loader.get_record(fake.plugin_name).error,
            fake.plugin_name in loader.list_plugins(),
            fake.plugin_name in loader.disabled_names(),
        ) == (False, None, False, True)
        await loader.shutdown()
