"""Catalog tests: one discovery function for built-ins and installed plugins.

Every case here is about the contract of ``discover_plugins``:

* built-ins come from the tree, installed plugins from the ``pwnproxy.plugins``
  entry-point group only (a ``pwnproxy-*`` package without an entry point is
  invisible, which is the whole point of not guessing by name);
* a broken package is an entry with ``error``, never an exception that hides the
  rest;
* a name collision keeps the built-in and reports the installed one.

The "installed" side uses a real distribution: a module plus a ``*.dist-info``
directory on ``sys.path`` (no ``pip install``), so ``importlib.metadata`` — the
production path — is what resolves the entry point.
"""

import importlib

from pwnproxy.plugins.core.catalog import (
    ENTRY_POINT_GROUP,
    SOURCE_BUILTIN,
    SOURCE_INSTALLED,
    discover_plugins,
)

#: Built-in scanners shipped in ``pwnproxy/plugins/scanners``. Asserting the exact
#: set on purpose: adding or losing one must be a deliberate change.
#: ``authorization-matrix``, ``cors``, ``hpp``, ``header-pollution`` and ``jwt``
#: ship **disabled by default** (``enabled_by_default=False``): they are discovered
#: and listed, but not loaded until the operator turns them on.
BUILTIN_NAMES = [
    "authorization-matrix",
    "command-injection",
    "cors",
    "header-pollution",
    "hpp",
    "jwt",
    "lfi",
    "sqli",
    "ssrf",
    "xss",
    "xxe",
]


def _plugin_source(class_name: str, plugin_name: str, version: str = "1.0.0") -> str:
    """Return the source of a minimal built-in plugin module."""
    return (
        "from pwnproxy.plugins.core.base import PluginMetadata, ScannerPlugin\n"
        "\n"
        f"class {class_name}(ScannerPlugin):\n"
        "    metadata = PluginMetadata(\n"
        f"        name={plugin_name!r},\n"
        f"        version={version!r},\n"
        "        consumes=['flow'],\n"
        "        produces=['finding'],\n"
        "    )\n"
        "\n"
        "    async def on_flow(self, flow):\n"
        "        if False:\n"
        "            yield None\n"
    )


class TestBuiltinDiscovery:
    def test_builtins_are_listed_with_source_and_package(self):
        records = discover_plugins()

        assert [(r.name, r.source, r.package) for r in records] == [
            (name, SOURCE_BUILTIN, "pwnproxy") for name in BUILTIN_NAMES
        ]
        assert [r.error for r in records] == [None] * len(BUILTIN_NAMES)
        assert all(callable(r.factory) for r in records)

    def test_metadata_version_and_category_come_from_the_plugin(self):
        records = {record.name: record for record in discover_plugins()}

        assert (records["sqli"].version, records["sqli"].metadata.category) == ("0.3.0", "scanner")
        assert records["sqli"].metadata.consumes == ["flow"]
        assert records["sqli"].metadata.produces == ["finding"]

    def test_entry_point_reference_is_the_repo_relative_module_path(self):
        records = {record.name: record for record in discover_plugins()}

        assert records["sqli"].entry_point == "pwnproxy/plugins/scanners/sqli/plugin.py"

    def test_a_broken_builtin_is_reported_without_hiding_the_others(self, tmp_path):
        scanners = tmp_path / "scanners"
        (scanners / "good").mkdir(parents=True)
        (scanners / "good" / "plugin.py").write_text(
            _plugin_source("GoodPlugin", "good"), encoding="utf-8"
        )
        (scanners / "broken").mkdir()
        (scanners / "broken" / "plugin.py").write_text(
            "import a_module_that_does_not_exist\n", encoding="utf-8"
        )

        records = discover_plugins(scanners)

        assert [(r.name, r.error is None) for r in records] == [("broken", False), ("good", True)]
        assert records[0].error.startswith("ModuleNotFoundError")
        assert callable(records[1].factory)


class TestInstalledDiscovery:
    def test_entry_point_class_is_discovered_as_installed(self, install_fake_plugin):
        fake = install_fake_plugin()

        record = {r.name: r for r in discover_plugins()}[fake.plugin_name]

        assert (
            record.source,
            record.package,
            record.version,
            record.entry_point,
            record.error,
        ) == (SOURCE_INSTALLED, "pwnproxy-pro", "2.0.0", f"{fake.module}:FakeScanner", None)
        assert callable(record.factory)

    def test_entry_point_may_be_an_instance(self, install_fake_plugin):
        fake = install_fake_plugin()
        fake.module_path.write_text(
            fake.module_path.read_text(encoding="utf-8") + "\nINSTANCE = FakeScanner()\n",
            encoding="utf-8",
        )
        # Rewrite the entry point to the module-level instance.
        (fake.dist_info / "entry_points.txt").write_text(
            f"[{ENTRY_POINT_GROUP}]\n{fake.plugin_name} = {fake.module}:INSTANCE\n", encoding="utf-8"
        )

        record = {r.name: r for r in discover_plugins()}[fake.plugin_name]

        assert (record.source, record.error) == (SOURCE_INSTALLED, None)
        assert callable(record.factory)

    def test_package_without_entry_point_is_not_in_the_catalog(self, install_fake_plugin):
        fake = install_fake_plugin()
        (fake.dist_info / "entry_points.txt").unlink()

        assert {record.source for record in discover_plugins()} == {SOURCE_BUILTIN}

    def test_entry_point_in_another_group_is_ignored(self, install_fake_plugin):
        fake = install_fake_plugin(group="pwnproxy.not-plugins")

        assert fake.plugin_name not in {record.name for record in discover_plugins()}

    def test_a_module_that_does_not_import_is_an_error_entry(self, install_fake_plugin):
        fake = install_fake_plugin(target="module_that_does_not_exist:Thing")

        record = {r.name: r for r in discover_plugins()}[fake.plugin_name]

        assert (record.source, record.factory, record.error.startswith("import failed")) == (
            SOURCE_INSTALLED,
            None,
            True,
        )

    def test_a_target_that_is_not_a_plugin_is_an_error_entry(self, install_fake_plugin):
        fake = install_fake_plugin(source="OBJECT = 42\n", class_name="OBJECT")

        record = {r.name: r for r in discover_plugins()}[fake.plugin_name]

        assert (record.factory, "PwnPlugin subclass or instance" in record.error) == (None, True)

    def test_a_plugin_without_metadata_is_an_error_entry(self, install_fake_plugin):
        fake = install_fake_plugin(
            source="from pwnproxy.plugins.core.base import PwnPlugin\n\nclass Bare(PwnPlugin):\n    pass\n",
            class_name="Bare",
        )

        record = {r.name: r for r in discover_plugins()}[fake.plugin_name]

        assert (record.factory, record.error) == (None, "plugin has no metadata (name/version are required)")

    def test_version_falls_back_to_the_package_version(self, install_fake_plugin):
        fake = install_fake_plugin(plugin_version="")

        record = {r.name: r for r in discover_plugins()}[fake.plugin_name]

        assert (record.version, record.package) == (fake.package_version, fake.package)

    def test_name_collision_keeps_the_builtin_and_renames_the_installed(self, install_fake_plugin):
        install_fake_plugin(dist="pwnproxy-shadow", plugin_name="sqli")

        records = discover_plugins()
        sqli = [record for record in records if record.name == "sqli"]
        collided = [record for record in records if record.source == SOURCE_INSTALLED]

        assert (len(sqli), sqli[0].source, sqli[0].error, callable(sqli[0].factory)) == (
            1,
            SOURCE_BUILTIN,
            None,
            True,
        )
        assert [
            (r.name, r.package, r.error, r.factory) for r in collided
        ] == [
            (
                "sqli@pwnproxy-shadow",
                "pwnproxy-shadow",
                "name collision with builtin 'sqli': pwnproxy's own is used and this copy "
                "is ignored; uninstall pwnproxy-shadow only if you need nothing else from it",
                None,
            )
        ]

    def test_two_installed_packages_with_the_same_name_rename_the_loser_and_name_the_winner(
        self, install_fake_plugin
    ):
        install_fake_plugin(dist="pwnproxy-pkg-a", plugin_name="x")
        install_fake_plugin(dist="pwnproxy-pkg-b", plugin_name="x")

        records = discover_plugins()
        by_name = {record.name: record for record in records if record.source == SOURCE_INSTALLED}
        winner = by_name["x"]
        loser = next(record for name, record in by_name.items() if name != "x")

        assert sorted(by_name) == sorted(["x", f"x@{loser.package}"])
        assert (winner.factory is not None, loser.factory) == (True, None)
        assert loser.error == (
            f"name collision with 'x' from package '{winner.package}': that one is used and "
            f"this copy is ignored; uninstall {loser.package} only if you need nothing else from it"
        )
        assert "builtin" not in loser.error
        # The winner of a collision is the same on every discovery.
        again = {record.name: record.package for record in discover_plugins()}
        assert again == {record.name: record.package for record in records}

    def _same_package_copies(self, monkeypatch, install_fake_plugin, package: str, count: int,
                             *, plugin_name: str = "x", dist: str | None = None):
        """Patch the entry-point seam with ``count`` copies from the same package.

        ``install_fake_plugin`` writes one ``*.dist-info`` per package name, so
        three copies of one package are built as entry points that all point at
        the fake module instead.
        """
        from types import SimpleNamespace

        from pwnproxy.plugins.core import catalog

        fake = install_fake_plugin(dist=dist or package, plugin_name=plugin_name)
        plugin_class = importlib.import_module(fake.module).FakeScanner
        entry_points = [
            SimpleNamespace(
                name=plugin_name,
                value=f"{fake.module}:FakeScanner",
                dist=SimpleNamespace(name=package, version="1.2.0"),
                load=lambda: plugin_class,
            )
            for _ in range(count)
        ]
        monkeypatch.setattr(catalog, "_iter_entry_points", lambda: entry_points)
        return entry_points

    def test_a_third_copy_of_the_same_name_gets_a_numbered_suffix(
        self, install_fake_plugin, monkeypatch
    ):
        self._same_package_copies(monkeypatch, install_fake_plugin, "pwnproxy-dup", 3)

        names = sorted(
            record.name for record in discover_plugins() if record.source == SOURCE_INSTALLED
        )

        assert names == ["x", "x@pwnproxy-dup", "x@pwnproxy-dup.2"]

    def test_every_catalog_name_is_unique(self, install_fake_plugin, monkeypatch):
        from types import SimpleNamespace

        copies = self._same_package_copies(
            monkeypatch, install_fake_plugin, "pwnproxy-dup", 2, plugin_name="x"
        )
        shadow = install_fake_plugin(dist="pwnproxy-shadow", plugin_name="sqli")
        shadow_class = importlib.import_module(shadow.module).FakeScanner
        copies.append(
            SimpleNamespace(
                name="sqli",
                value=f"{shadow.module}:FakeScanner",
                dist=SimpleNamespace(name="pwnproxy-shadow", version="1.2.0"),
                load=lambda: shadow_class,
            )
        )

        names = [record.name for record in discover_plugins()]

        assert len(names) == len(set(names))
        assert sorted(name for name in names if name not in BUILTIN_NAMES) == [
            "sqli@pwnproxy-shadow",
            "x",
            "x@pwnproxy-dup",
        ]

    def test_a_broken_copy_keeps_its_own_error_and_still_gets_a_name_of_its_own(
        self, install_fake_plugin
    ):
        install_fake_plugin(dist="pwnproxy-broken", plugin_name="x", target="module_that_does_not_exist:Thing")
        install_fake_plugin(dist="pwnproxy-healthy", plugin_name="x")

        records = [r for r in discover_plugins() if r.source == SOURCE_INSTALLED]
        by_name = {r.name: r for r in records}
        loser = next(r for name, r in by_name.items() if name != "x")

        assert loser.name == f"x@{loser.package}"
        assert loser.error.startswith("import failed (ModuleNotFoundError:")


class TestBuiltinNames:
    """The published name of a built-in: its metadata's, else the folder with ``-``."""

    def test_every_builtin_folder_publishes_the_name_its_metadata_declares(self):
        from pwnproxy.plugins.core.catalog import builtin_scanners_path

        folders = [
            path for path in builtin_scanners_path().iterdir() if (path / "plugin.py").exists()
        ]
        records = discover_plugins()

        assert len(records) == len(folders)
        assert [(r.name, r.name == r.metadata.name) for r in records] == [
            (r.name, True) for r in records
        ]

    def test_a_broken_builtin_folder_publishes_a_dashed_name(self, tmp_path):
        scanners = tmp_path / "scanners"
        (scanners / "my_broken").mkdir(parents=True)
        (scanners / "my_broken" / "plugin.py").write_text(
            "import a_module_that_does_not_exist\n", encoding="utf-8"
        )

        records = discover_plugins(scanners)

        assert [(r.name, r.error.startswith("ModuleNotFoundError:")) for r in records] == [
            ("my-broken", True)
        ]

    def test_a_working_builtin_uses_its_declared_metadata_name(self, tmp_path):
        scanners = tmp_path / "scanners"
        (scanners / "folder_name").mkdir(parents=True)
        (scanners / "folder_name" / "plugin.py").write_text(
            _plugin_source("DeclaredPlugin", "declared-name"), encoding="utf-8"
        )

        records = discover_plugins(scanners)

        assert [(r.name, r.error, callable(r.factory)) for r in records] == [
            ("declared-name", None, True)
        ]


class TestCatalogOrder:
    def test_builtins_come_first_then_name_ascending_and_installed_last(self, install_fake_plugin):
        install_fake_plugin(dist="pwnproxy-zeta", plugin_name="zeta-plugin")
        install_fake_plugin(dist="pwnproxy-alpha", plugin_name="alpha-plugin")

        names = [(record.source, record.name) for record in discover_plugins()]

        assert names == [
            *[(SOURCE_BUILTIN, name) for name in BUILTIN_NAMES],
            (SOURCE_INSTALLED, "alpha-plugin"),
            (SOURCE_INSTALLED, "zeta-plugin"),
        ]

    def test_two_calls_return_the_same_order(self, install_fake_plugin):
        install_fake_plugin()

        first = [(r.source, r.name, r.package, r.error) for r in discover_plugins()]
        second = [(r.source, r.name, r.package, r.error) for r in discover_plugins()]

        assert first == second

    def test_builtins_can_be_discovered_from_a_custom_directory(self, tmp_path):
        scanners = tmp_path / "scanners"
        (scanners / "only-one").mkdir(parents=True)
        (scanners / "only-one" / "plugin.py").write_text(
            _plugin_source("OnlyOnePlugin", "only-one"), encoding="utf-8"
        )

        records = discover_plugins(scanners)

        assert [(r.name, r.source) for r in records] == [("only-one", SOURCE_BUILTIN)]

    def test_a_missing_scanners_directory_is_not_an_error(self, tmp_path):
        assert discover_plugins(tmp_path / "nope") == []


class TestFakePluginHelper:
    def test_the_installed_module_is_really_importable(self, install_fake_plugin):
        """Guard the fixture itself: the entry point must reference real code."""
        fake = install_fake_plugin()

        module = importlib.import_module(fake.module)

        assert module.FakeScanner().metadata.name == fake.plugin_name


class TestInstalledPluginIsolation:
    """The suite must not depend on which plugins the machine has installed.

    ``isolated_installed_plugins`` (``tests/conftest.py``) is autouse for the
    whole session: only the fake distributions :func:`install_fake_plugin` put
    under ``tmp_path`` reach ``discover_plugins``. A real package installed in
    the environment (``pip install pwnproxy-pro``) is still importable and still
    declares its entry point, but it must not appear in the catalog a test sees.
    """

    def test_a_distribution_outside_the_test_tree_is_invisible(self, monkeypatch):
        import importlib.metadata
        import shutil
        import tempfile
        from pathlib import Path

        tree = Path(tempfile.mkdtemp(prefix="pwnproxy-real-plugin-"))
        try:
            module = "real_pwnproxy_plugin_probe"
            (tree / f"{module}.py").write_text(
                _plugin_source("RealPlugin", "real-plugin"), encoding="utf-8"
            )
            dist_info = tree / "pwnproxy_real_probe-9.9.9.dist-info"
            dist_info.mkdir()
            (dist_info / "METADATA").write_text(
                "Metadata-Version: 2.1\nName: pwnproxy-real-probe\nVersion: 9.9.9\n",
                encoding="utf-8",
            )
            (dist_info / "entry_points.txt").write_text(
                f"[{ENTRY_POINT_GROUP}]\nreal-plugin = {module}:RealPlugin\n", encoding="utf-8"
            )
            monkeypatch.syspath_prepend(str(tree))

            # Production enumeration (not the patched seam) does see it: the
            # distribution is a valid one, the filter is what hides it.
            enumerated = [ep.name for ep in importlib.metadata.entry_points(group=ENTRY_POINT_GROUP)]
            names = [record.name for record in discover_plugins()]

            assert ("real-plugin" in enumerated, "real-plugin" in names) == (True, False)
        finally:
            shutil.rmtree(tree, ignore_errors=True)

