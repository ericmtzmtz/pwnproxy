"""One-shot scans: what happens when a requested scanner is off, and when it is broken.

Requesting a scanner by name never turns it on. A requested scanner that is off
does not run and is reported in the coverage as ``skipped`` with the reason and
the exact ``config.toml`` line that turns it on; when every requested scanner is
off the scan fails before loading anything. A scan without named scanners stays
silent about the scanners that are off, but reports an enabled one that is
broken as ``failed`` — whether it was launched from the API or the CLI. And a
plugin the running process never discovered does not run until the user turns
it on.
"""

from __future__ import annotations

import asyncio
from unittest.mock import patch

import pytest

from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin
from pwnproxy.plugins.core.catalog import (
    SOURCE_BUILTIN,
    PluginRecord,
    build_scan_loader,
)
from pwnproxy.plugins.core.loader import PluginLoader
from pwnproxy.shared.hooks import HookBus

#: The reason a requested scanner that is off is reported with.
OFF_REASON = (
    "Scanner is off: turn it on in Settings, or set gated = true under "
    "[plugin.activation] in config.toml"
)

_BUILTIN_GATED_SOURCE = '''\
from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin


class GatedPlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name="gated",
        version="1.0.0",
        author="pwnproxy",
        consumes=["flow"],
        produces=["finding"],
        enabled_by_default=False,
    )

    async def on_flow(self, flow):
        if False:
            yield None
'''

_BUILTIN_OPEN_SOURCE = '''\
from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin


class OpenPlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name="open",
        version="1.0.0",
        author="pwnproxy",
        consumes=["flow"],
        produces=["finding"],
    )

    async def on_flow(self, flow):
        if False:
            yield None
'''

_EXPLODING_SOURCE = '''\
from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin


class Exploding(ScannerPlugin):
    metadata = PluginMetadata(
        name="exploding",
        version="0.0.1",
        author="fixture",
        consumes=["flow"],
        produces=["finding"],
    )

    async def on_load(self) -> None:
        raise RuntimeError("boom")

    async def on_flow(self, flow):
        if False:
            yield None
'''

_SILENT_SOURCE = '''\
from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin


class Silent(ScannerPlugin):
    metadata = PluginMetadata(
        name="silent-new",
        version="0.0.1",
        author="fixture",
        consumes=["flow"],
        produces=["finding"],
    )

    async def on_flow(self, flow):
        if False:
            yield None
'''


class _Quiet(ScannerPlugin):
    """Healthy scanner: reports one point so its entry in the coverage says ``ran``."""

    metadata = PluginMetadata(name="quiet", version="1.0.0")

    async def on_load(self) -> None:
        self.coverage_accumulator.add_ran(points_total=1, requests_sent=1)

    async def on_flow(self, flow):
        if False:
            yield None


class _Gated(ScannerPlugin):
    """A built-in that ships off."""

    metadata = PluginMetadata(name="gated", version="1.0.0", enabled_by_default=False)

    async def on_flow(self, flow):
        if False:
            yield None


class _Plain(ScannerPlugin):
    """A scanner with no behaviour at all, for records that only need a factory."""

    metadata = PluginMetadata(name="plain", version="1.0.0")

    async def on_flow(self, flow):
        if False:
            yield None


def _record(
    name: str,
    factory=None,
    *,
    error: str | None = None,
    enabled: bool = True,
) -> PluginRecord:
    """A built-in catalog record whose default state ``enabled`` declares."""
    metadata = PluginMetadata(name=name, version="1.0.0", enabled_by_default=enabled)
    if factory is None and error is None:
        # A plug-in that publishes the record's own name, so ``list_plugins``
        # (keyed by metadata.name) lines up with the catalog record.
        factory = type(f"RecordPlugin_{abs(hash(name))}", (_Plain,), {"metadata": metadata})
    return PluginRecord(
        name=name,
        source=SOURCE_BUILTIN,
        package="pwnproxy",
        version="1.0.0",
        entry_point=f"{name}:Plugin",
        factory=factory,
        error=error,
        metadata=metadata,
    )


async def _build(
    records: list[PluginRecord],
    scanners: set[str] | None,
    activation: dict[str, bool],
    disabled_plugins: list[str] | None = None,
):
    """Run ``build_scan_loader`` over ``records`` with ``activation`` as the config."""
    with patch("pwnproxy.plugins.core.catalog.discover_plugins", return_value=list(records)), \
         patch("pwnproxy.plugins.core.catalog.load_activation", return_value=dict(activation)):
        return await build_scan_loader(scanners, disabled_plugins=disabled_plugins)


class TestRequestedOffScanner:
    def test_one_requested_off_is_reported_skipped_and_the_other_runs(self):
        records = [_record("gated", _Gated, enabled=False), _record("quiet", _Quiet)]

        loader = asyncio.run(_build(records, {"gated", "quiet"}, {}))

        assert loader.list_plugins() == ["quiet"]
        assert loader.collect_coverage() == {
            "gated": {
                "scanner": "gated",
                "status": "skipped",
                "points_total": 0,
                "points_truncated": 0,
                "requests_sent": 0,
                "requests_failed": 0,
                "points": [],
                "capped": False,
                "skip_reason": OFF_REASON,
                "error": None,
            },
            "quiet": {
                "scanner": "quiet",
                "status": "ran",
                "points_total": 1,
                "points_truncated": 0,
                "requests_sent": 1,
                "requests_failed": 0,
                "points": [],
                "capped": False,
                "skip_reason": None,
                "error": None,
            },
        }

    def test_the_skip_is_read_once(self):
        records = [_record("gated", _Gated, enabled=False), _record("quiet", _Quiet)]
        loader = asyncio.run(_build(records, {"gated", "quiet"}, {}))

        loader.collect_coverage()
        second = loader.collect_coverage()

        assert second == {}

    def test_a_runtime_pause_counts_as_off(self):
        records = [_record("gated", _Gated, enabled=True), _record("quiet", _Quiet)]

        loader = asyncio.run(
            _build(records, {"gated", "quiet"}, {}, disabled_plugins=["gated"])
        )

        assert (loader.list_plugins(), loader.collect_coverage()["gated"]["status"]) == (
            ["quiet"],
            "skipped",
        )

    def test_only_off_requested_raises_with_the_exact_message(self):
        records = [_record("gated", _Gated, enabled=False), _record("quiet", _Quiet)]

        with pytest.raises(ValueError) as excinfo:
            asyncio.run(_build(records, {"gated"}, {}))

        assert str(excinfo.value) == (
            "Scanner 'gated' is off: turn it on in Settings, or set gated = true under "
            "[plugin.activation] in config.toml"
        )

    def test_nothing_is_loaded_when_every_requested_scanner_is_off(self):
        loaded: list[str] = []

        class _Tracker(ScannerPlugin):
            metadata = PluginMetadata(name="tracker", version="1.0.0", enabled_by_default=False)

            async def on_load(self) -> None:
                loaded.append(self.metadata.name)

            async def on_flow(self, flow):
                if False:
                    yield None

        records = [_record("tracker", _Tracker, enabled=False)]

        with pytest.raises(ValueError):
            asyncio.run(_build(records, {"tracker"}, {}))

        assert loaded == []

    def test_several_off_requested_are_named_alphabetically_whatever_the_set_order(self):
        records = [_record("hpp", enabled=False), _record("jwt", enabled=False)]

        messages = []
        for ordered in (["jwt", "hpp"], ["hpp", "jwt"]):
            with pytest.raises(ValueError) as excinfo:
                asyncio.run(_build(records, set(ordered), {}))
            messages.append(str(excinfo.value))

        expected = (
            "Scanners 'hpp', 'jwt' are off: turn them on in Settings, or set hpp = true, "
            "jwt = true under [plugin.activation] in config.toml"
        )
        assert messages == [expected, expected]

    def test_a_name_that_is_not_a_bare_toml_key_is_quoted(self):
        records = [_record("auth.matrix", enabled=False)]

        with pytest.raises(ValueError) as excinfo:
            asyncio.run(_build(records, {"auth.matrix"}, {}))

        assert str(excinfo.value) == (
            "Scanner 'auth.matrix' is off: turn it on in Settings, or set "
            '"auth.matrix" = true under [plugin.activation] in config.toml'
        )

    def test_an_unknown_name_is_still_unknown(self):
        with pytest.raises(ValueError) as excinfo:
            asyncio.run(_build([_record("quiet", _Quiet)], {"nope"}, {}))

        assert str(excinfo.value) == "Unknown scanner: nope"

    def test_a_broken_scanner_fails_the_scan_even_when_it_is_off(self):
        records = [_record("broken", None, error="ImportError: boom", enabled=False)]

        with pytest.raises(ValueError) as excinfo:
            asyncio.run(_build(records, {"broken"}, {}))

        assert str(excinfo.value) == "Scanner 'broken' failed to load: ImportError: boom"

    def test_a_requested_off_builtin_runs_once_the_activation_table_turns_it_on(self):
        records = [_record("gated", _Gated, enabled=False)]

        loader = asyncio.run(_build(records, {"gated"}, {"gated": True}))

        assert loader.list_plugins() == ["gated"]

    def test_underscore_stands_for_dash_in_any_requested_name(self):
        records = [_record("custom-scanner")]

        loader = asyncio.run(_build(records, {"custom_scanner"}, {}))

        assert loader.list_plugins() == ["custom-scanner"]


class TestImplicitScan:
    def test_it_stays_silent_about_the_scanners_that_are_off(self):
        records = [_record("gated", _Gated, enabled=False), _record("quiet", _Quiet)]

        loader = asyncio.run(_build(records, None, {}))

        assert (loader.list_plugins(), sorted(loader.collect_coverage())) == (["quiet"], ["quiet"])

    def test_a_builtin_that_ships_off_written_to_a_temporary_folder_does_not_run(self, tmp_path):
        from pwnproxy.plugins.core import catalog as catalog_module

        scanners = tmp_path / "scanners"
        for folder, source in (("gated", _BUILTIN_GATED_SOURCE), ("open", _BUILTIN_OPEN_SOURCE)):
            (scanners / folder).mkdir(parents=True)
            (scanners / folder / "plugin.py").write_text(source, encoding="utf-8")
        real_discover = catalog_module.discover_plugins

        with patch.object(
            catalog_module, "discover_plugins", lambda path=None: real_discover(scanners)
        ), patch.object(catalog_module, "load_activation", return_value={}):
            loader = asyncio.run(build_scan_loader())

        assert (loader.list_plugins(), loader.collect_coverage()) == (["open"], {})


class TestEnabledBrokenPlugin:
    def test_the_live_loader_does_not_hide_it_in_disabled_names(
        self, install_fake_plugin, activation_config
    ):
        fake = install_fake_plugin(
            plugin_name="exploding", class_name="Exploding", source=_EXPLODING_SOURCE
        )
        activation_config(f"[plugin.activation]\n{fake.plugin_name} = true\n")
        loader = PluginLoader(HookBus())

        async def _main():
            await loader.refresh_catalog()
            try:
                disabled = loader.disabled_names()
                scan_loader = await build_scan_loader(disabled_plugins=disabled)
                return (
                    fake.plugin_name in disabled,
                    loader.plugin_enabled(fake.plugin_name),
                    scan_loader.list_plugins(),
                    scan_loader.collect_coverage(),
                )
            finally:
                await loader.shutdown()

        in_disabled, enabled, loaded, coverage = asyncio.run(_main())

        assert (in_disabled, enabled, fake.plugin_name in loaded) == (False, False, False)
        assert coverage[fake.plugin_name]["status"] == "failed"
        assert coverage[fake.plugin_name]["error"] == "Plugin failed to start (RuntimeError)"
        assert "sqli" in loaded

    def test_a_plugin_the_live_process_never_saw_does_not_run_without_activation(
        self, install_fake_plugin, activation_config
    ):
        fake = install_fake_plugin(
            plugin_name="silent-new", class_name="Silent", source=_SILENT_SOURCE
        )
        activation_config("")

        async def _main():
            # The list comes from a live process that never discovered the fake.
            return await build_scan_loader(disabled_plugins=["sqli"])

        scan_loader = asyncio.run(_main())

        assert (
            fake.plugin_name in scan_loader.list_plugins(),
            fake.plugin_name in scan_loader.collect_coverage(),
            "sqli" in scan_loader.list_plugins(),
        ) == (False, False, False)

    def test_a_plugin_the_live_process_never_saw_runs_once_activated(
        self, install_fake_plugin, activation_config
    ):
        fake = install_fake_plugin(
            plugin_name="silent-new", class_name="Silent", source=_SILENT_SOURCE
        )
        activation_config(f"[plugin.activation]\n{fake.plugin_name} = true\n")

        scan_loader = asyncio.run(build_scan_loader(disabled_plugins=["sqli"]))

        assert fake.plugin_name in scan_loader.list_plugins()

    def test_an_installed_plugin_that_is_off_does_not_run_in_an_implicit_scan(
        self, install_fake_plugin, activation_config
    ):
        fake = install_fake_plugin(
            plugin_name="silent-new", class_name="Silent", source=_SILENT_SOURCE
        )
        activation_config("")

        scan_loader = asyncio.run(build_scan_loader(disabled_plugins=[]))

        assert (
            fake.plugin_name in scan_loader.list_plugins(),
            fake.plugin_name in scan_loader.collect_coverage(),
        ) == (False, False)


class TestSkipRegistry:
    def test_a_skip_becomes_a_skipped_entry_with_the_nine_keys(self):
        loader = PluginLoader()
        loader.record_plugin_skip("gated", OFF_REASON)

        assert loader.collect_coverage() == {
            "gated": {
                "scanner": "gated",
                "status": "skipped",
                "points_total": 0,
                "points_truncated": 0,
                "requests_sent": 0,
                "requests_failed": 0,
                "points": [],
                "capped": False,
                "skip_reason": OFF_REASON,
                "error": None,
            }
        }

    def test_the_skip_registry_is_consumed_by_collect_coverage(self):
        loader = PluginLoader()
        loader.record_plugin_skip("gated", OFF_REASON)

        loader.collect_coverage()

        assert loader.collect_coverage() == {}

    def test_a_failure_wins_over_a_skip_in_either_order(self):
        skip_then_failure = PluginLoader()
        skip_then_failure.record_plugin_skip("x", OFF_REASON)
        skip_then_failure.record_plugin_failure("x", "boom")
        failure_then_skip = PluginLoader()
        failure_then_skip.record_plugin_failure("x", "boom")
        failure_then_skip.record_plugin_skip("x", OFF_REASON)

        assert [
            (skip_then_failure.collect_coverage()["x"]["status"], skip_then_failure.collect_coverage()),
            (failure_then_skip.collect_coverage()["x"]["status"], failure_then_skip.collect_coverage()),
        ] == [("failed", {}), ("failed", {})]

    def test_a_recorded_skip_is_sanitized(self):
        loader = PluginLoader()
        loader.record_plugin_skip("gated", r"off at C:\Users\someone\secret\config.toml now")

        reason = loader.collect_coverage()["gated"]["skip_reason"]

        assert ("C:\\" in reason, "someone" in reason) == (False, False)
