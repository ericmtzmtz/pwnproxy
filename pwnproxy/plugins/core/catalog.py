"""Single source of truth for plugin discovery.

Everything that needs to know *which plugins exist* asks this module:
the live proxy (:meth:`UniversalPluginLoader.refresh_catalog`), the one-shot
scan path (``POST /api/v1/scan`` and ``pwnproxy scan url``), the scanner
trigger endpoint, ``GET /api/v1/plugins``, the TUI and ``pwnproxy plugin list``.
No other module (and no client) keeps its own list of names.

Two sources feed the catalog:

* **built-ins** — the ``plugin.py`` modules under ``pwnproxy/plugins/scanners/``
  (the same tree the loader used to walk on its own);
* **installed packages** — distributions that declare an entry point in the
  ``pwnproxy.plugins`` group::

      [project.entry-points."pwnproxy.plugins"]
      authorization-matrix = "pwnproxy_pro.matrix:AuthorizationMatrixPlugin"

  The value resolves to a :class:`~pwnproxy.plugins.core.base.PwnPlugin`
  subclass (instantiated without arguments) or to an already built instance.

Failure isolation is a hard requirement: importing, instantiating or resolving
a broken plugin must never abort the discovery of the others. Every failure is
captured in the record's ``error`` and surfaced by ``GET /api/v1/plugins``. Note
that resolving an entry point *imports* the package (module-level code runs even
while the plugin stays disabled); that is part of the contract and is documented
in ``docs/plugin-architecture.md``. A class entry point is only *instantiated*
when the loader actually loads it (or when its metadata is not a class
attribute), so a disabled or colliding plugin never runs its constructor.

The module also owns the one-shot scan primitives (``scan_config`` and
``build_scan_loader``) that used to live in ``apps/terminal/cli/scan.py`` — the
transport layer must not import ``apps/`` (see ``tests/architecture``).
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from pwnproxy.plugins.core.base import PluginMetadata, PwnPlugin
from pwnproxy.plugins.core.config import activation_line, load_activation

logger = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "pwnproxy.plugins"
SOURCE_BUILTIN = "builtin"
SOURCE_INSTALLED = "installed"
BUILTIN_PACKAGE = "pwnproxy"

#: Values of :attr:`PluginRecord.failed_phase` — the *runtime* phases a plugin
#: can fail in. A record whose discovery failed (import, entry point, metadata)
#: keeps ``failed_phase`` at ``None``: it never got a factory in the first place.
#:
#: ``FAILURE_ON_LOAD`` is the only one that **keeps** ``factory``, and on purpose:
#: the plugin cannot run (the loader never loads a record whose ``error`` is set),
#: but the configuration API can still build a disposable instance and let the
#: user fix the setting that made ``on_load()`` fail. A plugin whose
#: ``on_load()`` fails because of its own configuration or because an external
#: requirement is not met yet must remain configurable.
FAILURE_INSTANTIATION = "instantiation"
FAILURE_ON_LOAD = "on_load"


@dataclass(frozen=True)
class PluginRecord:
    """One plugin as the catalog sees it.

    Attributes:
        name: Plugin name from its metadata; unique in the catalog.
        source: ``"builtin"`` (shipped in the tree) or ``"installed"`` (from a
            distribution entry point).
        package: Distribution that provides it (``"pwnproxy"`` for built-ins).
        version: Plugin version when it declares one, otherwise the package's.
        entry_point: ``"module:Class"`` for installed plugins; the module path
            for built-ins.
        factory: Callable returning a plugin instance, or ``None`` when the
            plugin could not be resolved (see ``error``). A plugin that failed
            ``on_load()`` keeps its factory: it cannot run, but it can still be
            configured through a disposable instance (see ``failed_phase``).
        error: Why discovery failed, or ``None`` when the plugin is usable.
        metadata: Metadata captured at discovery time (``None`` for a plugin
            whose import or entry point failed). Used to publish the optional
            fields of ``GET /api/v1/plugins`` even when the plugin is disabled
            and therefore not instantiated by the loader.
        failed_phase: Runtime phase that failed — ``FAILURE_INSTANTIATION``,
            ``FAILURE_ON_LOAD`` — or ``None`` when the plugin was never loaded
            or never failed at runtime. Together with ``error`` it is the one
            datum that says whether a broken plugin can still be configured:
            only ``FAILURE_ON_LOAD`` can.
    """

    name: str
    source: str
    package: str
    version: str
    entry_point: str
    factory: Any | None = None
    error: str | None = None
    metadata: PluginMetadata | None = None
    failed_phase: str | None = None


def builtin_scanners_path() -> Path:
    """Return the directory that holds the built-in scanner packages."""
    from pwnproxy import __file__ as _pwnproxy_init

    return Path(_pwnproxy_init).parent / "plugins" / "scanners"


def enabled_by_default(record: PluginRecord) -> bool:
    """Built-in, unless its own metadata says it ships off. Installed packages: never.

    A built-in whose metadata could not be read (import failed) counts as
    enabled: that is what lets its failure reach the catalog and the scans
    instead of leaving the plugin silently off.
    """
    if record.source != SOURCE_BUILTIN:
        return False
    if record.metadata is None:
        return True
    return bool(record.metadata.enabled_by_default)


def record_enabled(record: PluginRecord, activation: Mapping[str, bool]) -> bool:
    """The user's decision in ``[plugin.activation]``, else the default."""
    return bool(activation.get(record.name, enabled_by_default(record)))


def discover_plugins(scanners_path: str | Path | None = None) -> list[PluginRecord]:
    """Build the catalog: built-ins first, then installed plugins, by name.

    Names are unique: the first record with a name keeps it (built-ins come
    first; among installed packages, the entry-point order) and every later one
    is republished as ``<name>@<package>`` — ``.2``, ``.3``… if that is taken
    too — without a factory and with the collision in ``error``. A copy that was
    already broken keeps its own error.

    Args:
        scanners_path: Directory to scan for built-in plugins; defaults to
            ``pwnproxy/plugins/scanners``.

    Returns:
        Every discovered plugin, sorted by ``source`` (built-ins first) and then
        ``name`` ascending. Broken plugins are included with ``error`` set and
        ``factory`` ``None``; they are never dropped silently.
    """
    builtins = _discover_builtins(scanners_path)
    taken: dict[str, PluginRecord] = {record.name: record for record in builtins}
    installed: list[PluginRecord] = []
    for record in _discover_installed():
        original = record.name
        winner = taken.get(original)
        if winner is not None:
            name = _collision_name(original, record.package, taken)
            taken[name] = record
            installed.append(
                replace(
                    record,
                    name=name,
                    factory=None,
                    error=record.error or _collision_reason(original, winner, record.package),
                )
            )
            continue
        taken[original] = record
        installed.append(record)
    return sorted([*builtins, *installed], key=lambda r: (0 if r.source == SOURCE_BUILTIN else 1, r.name))


def _collision_name(name: str, package: str, taken: Mapping[str, PluginRecord]) -> str:
    """A unique ``<name>@<package>`` (``.2``, ``.3``… when that one is taken)."""
    base = f"{name}@{package}"
    candidate = base
    suffix = 2
    while candidate in taken:
        candidate = f"{base}.{suffix}"
        suffix += 1
    return candidate


def _collision_reason(name: str, winner: PluginRecord, package: str) -> str:
    """The catalog error of a plugin whose name is already used by ``winner``."""
    if winner.source == SOURCE_BUILTIN:
        head = f"name collision with builtin '{name}'"
        used = "pwnproxy's own"
    else:
        head = f"name collision with '{name}' from package '{winner.package}'"
        used = "that one"
    return (
        f"{head}: {used} is used and this copy is ignored; "
        f"uninstall {package} only if you need nothing else from it"
    )


def _error_text(exc: BaseException) -> str:
    """Render an exception as ``Type: message`` for the catalog/log."""
    return f"{type(exc).__name__}: {exc}"


def _normalized_metadata(plugin: PwnPlugin) -> PluginMetadata | None:
    """Return the plugin metadata, filling ``category`` from the class default.

    Built-in plugins declare ``ScannerPlugin.category = "scanner"`` on the class
    but leave ``PluginMetadata.category`` empty, so ``GET /plugins`` would report
    no category at all. Clients (the Web UI scanner picker) filter on it.
    """
    metadata = getattr(plugin, "metadata", None)
    if metadata is None:
        return None
    if not metadata.category:
        class_category = getattr(plugin, "category", "")
        if class_category:
            return replace(metadata, category=class_category)
    return metadata


def _first_scanner_class(module: Any) -> type[PwnPlugin] | None:
    """Return the first plugin class defined in a built-in ``plugin.py`` module."""
    from pwnproxy.plugins.core.base import ScannerPlugin

    for obj in vars(module).values():
        if isinstance(obj, type) and issubclass(obj, ScannerPlugin) and obj is not ScannerPlugin:
            return obj
    return None


def _discover_builtins(scanners_path: str | Path | None = None) -> list[PluginRecord]:
    """Discover the plugins that ship inside ``pwnproxy/plugins/scanners/``."""
    root = Path(scanners_path) if scanners_path is not None else builtin_scanners_path()
    if not root.is_dir():
        logger.warning("Scanners directory not found: %s", root)
        return []

    records: list[PluginRecord] = []
    for entry in sorted(root.iterdir()):
        if not entry.is_dir():
            continue
        plugin_file = entry / "plugin.py"
        if not plugin_file.exists():
            continue
        reference = _relative_reference(plugin_file, root)
        # The folder is only a fallback name (metadata wins): ``_`` becomes
        # ``-`` so the published name matches the built-ins' convention and a
        # saved ``[plugin.activation]`` entry for the dashed name applies even
        # to a folder whose import fails.
        fallback_name = entry.name.replace("_", "-")
        try:
            spec = importlib.util.spec_from_file_location(f"{entry.name}.plugin", str(plugin_file))
            if spec is None or spec.loader is None:
                records.append(PluginRecord(
                    name=fallback_name, source=SOURCE_BUILTIN, package=BUILTIN_PACKAGE,
                    version="", entry_point=reference,
                    error=f"could not build an import spec for {reference}",
                ))
                continue
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            plugin_class = _first_scanner_class(module)
            if plugin_class is None:
                continue
            instance = plugin_class()
            metadata = _normalized_metadata(instance)
            name = (metadata.name if metadata else "") or fallback_name
            records.append(PluginRecord(
                name=name, source=SOURCE_BUILTIN, package=BUILTIN_PACKAGE,
                version=(metadata.version if metadata else "") or "",
                entry_point=reference, factory=plugin_class, metadata=metadata,
            ))
        except Exception as exc:  # one broken built-in must not hide the rest
            logger.warning("Failed to discover builtin plugin %s: %s", entry.name, exc)
            records.append(PluginRecord(
                name=fallback_name, source=SOURCE_BUILTIN, package=BUILTIN_PACKAGE,
                version="", entry_point=reference, error=_error_text(exc),
            ))
    return records


def _relative_reference(plugin_file: Path, root: Path) -> str:
    """Return a repo-relative path for a built-in plugin module.

    ``root`` is the scanners directory (``<repo>/pwnproxy/plugins/scanners``), so
    its great-grandparent is the repo root. Falls back to the absolute path for
    an out-of-tree scanners directory (tests point it at ``tmp_path``).
    """
    try:
        return plugin_file.relative_to(root.parent.parent.parent).as_posix()
    except ValueError:
        return plugin_file.as_posix()


def _iter_entry_points() -> list[importlib.metadata.EntryPoint]:
    """Return every entry point declared in :data:`ENTRY_POINT_GROUP`.

    Single seam for the enumeration: the tests patch this function so the
    catalog only sees the fake distributions a test installed, instead of
    depending on which plugin packages happen to be installed in the developer's
    environment. Production behaviour is exactly ``importlib.metadata``.
    """
    return list(importlib.metadata.entry_points(group=ENTRY_POINT_GROUP))


def _discover_installed() -> list[PluginRecord]:
    """Discover plugins declared by installed distributions' entry points."""
    try:
        entry_points = _iter_entry_points()
    except Exception as exc:  # metadata backend broken: built-ins still work
        logger.warning("Could not enumerate the %s entry points: %s", ENTRY_POINT_GROUP, exc)
        return []

    records: list[PluginRecord] = []
    for entry_point in sorted(entry_points, key=lambda ep: (ep.name, ep.value)):
        distribution = getattr(entry_point, "dist", None)
        package = (getattr(distribution, "name", "") or "") or entry_point.name
        package_version = (getattr(distribution, "version", "") or "") or ""
        try:
            target = entry_point.load()
        except Exception as exc:
            logger.warning("Plugin import failed for %s (%s): %s", entry_point.name, package, exc)
            records.append(PluginRecord(
                name=entry_point.name, source=SOURCE_INSTALLED, package=package,
                version=package_version, entry_point=entry_point.value,
                error=f"import failed ({_error_text(exc)})",
            ))
            continue
        plugin, error = _coerce_plugin(target)
        if plugin is None:
            records.append(PluginRecord(
                name=entry_point.name, source=SOURCE_INSTALLED, package=package,
                version=package_version, entry_point=entry_point.value, error=error,
            ))
            continue
        metadata = _normalized_metadata(plugin)
        records.append(PluginRecord(
            name=(metadata.name if metadata else "") or entry_point.name,
            source=SOURCE_INSTALLED,
            package=package,
            version=(metadata.version if metadata else "") or package_version,
            entry_point=entry_point.value,
            factory=(lambda target=target: target() if isinstance(target, type) else target),
            metadata=metadata,
        ))
    return records


def _coerce_plugin(target: Any) -> tuple[Any | None, str | None]:
    """Validate an entry-point target without running a plugin that will not load.

    Returns:
        ``(plugin, None)`` on success or ``(None, reason)`` when the target is
        not a plugin, not a ``PwnPlugin`` subclass/instance, has no metadata or
        cannot be instantiated.

    A subclass that publishes ``metadata`` as a class attribute (every built-in
    does) is returned **as the class**: discovery must not execute the
    constructor of a plugin that ends up disabled or in collision with a
    built-in. The loader instantiates it later through ``record.factory``.
    """
    try:
        if isinstance(target, PwnPlugin):
            plugin = target
        elif isinstance(target, type) and issubclass(target, PwnPlugin):
            class_metadata = getattr(target, "metadata", None)
            usable = isinstance(class_metadata, PluginMetadata)
            plugin = target if usable else target()
        else:
            return None, (
                "entry point must resolve to a PwnPlugin subclass or instance, "
                f"got {type(target).__name__}"
            )
    except Exception as exc:
        return None, f"instantiation failed ({_error_text(exc)})"
    if getattr(plugin, "metadata", None) is None:
        return None, "plugin has no metadata (name/version are required)"
    return plugin, None


def scan_config(
    detection_depth: str = "fast",
    evasion_level: str = "none",
) -> dict:
    """Map request parameters to the plugin config keys read in ``on_load()``.

    The OOB callback address is a process-wide property of the global
    ``HTTPCallbackServer`` (configured at startup with ``--oob-public-host``
    and friends), not a per-scan plugin setting, so it is not part of this
    config.

    ``manual_scan`` is always ``True`` here: this config feeds the one-shot
    scan path (CLI, ``POST /scan``, MCP), which is manual by definition and
    therefore the only path allowed to ask for ``depth="hunt"``. The live
    proxy's auto-scan path builds its own config without this key.

    Args:
        detection_depth: ``fast`` | ``standard`` | ``deep`` | ``hunt``.
        evasion_level: ``none`` | ``light`` | ``aggressive``.

    Returns:
        The ``PluginContext.config`` dict handed to every loaded plugin.
    """
    return {
        "depth": detection_depth,
        "evasion_level": evasion_level,
        "manual_scan": True,
    }


def off_reason(name: str) -> str:
    """The exact text shown when ``name`` is requested but off.

    Neutral on purpose: the plugin may ship off or the user may have turned it
    off. The ``name = true`` fragment comes from the same helper that writes
    ``config.toml`` (``config.activation_line``), so quoting always matches.
    """
    return (
        f"Scanner is off: turn it on in Settings, or set {activation_line(name)} "
        "under [plugin.activation] in config.toml"
    )


def _all_off_error(names: list[str]) -> str:
    """The ``ValueError`` text when none of the requested scanners can run."""
    ordered = sorted(names)
    if len(ordered) == 1:
        name = ordered[0]
        return (
            f"Scanner '{name}' is off: turn it on in Settings, or set "
            f"{activation_line(name)} under [plugin.activation] in config.toml"
        )
    quoted = ", ".join(f"'{name}'" for name in ordered)
    lines = ", ".join(activation_line(name) for name in ordered)
    return (
        f"Scanners {quoted} are off: turn them on in Settings, or set {lines} "
        "under [plugin.activation] in config.toml"
    )


def _resolve_requested(raw: str, by_name: Mapping[str, PluginRecord]) -> PluginRecord:
    """Resolve a requested scanner name: exact first, then ``_`` as ``-``."""
    record = by_name.get(raw)
    if record is None:
        dashed = raw.replace("_", "-")
        if dashed != raw:
            record = by_name.get(dashed)
    if record is None:
        raise ValueError(f"Unknown scanner: {raw}")
    return record


async def build_scan_loader(
    scanners: set[str] | None = None,
    disabled_plugins: Iterable[str] | None = None,
    config: dict | None = None,
    session_reader: Any = None,
) -> Any:
    """Build a throw-away loader for a one-shot scan.

    The set of scanners comes from :func:`discover_plugins`, never from a
    hardcoded registry: built-ins and enabled installed plugins both qualify.
    A plugin runs only when it is not in ``disabled_plugins`` **and**
    :func:`record_enabled` says yes against the activation table read now.

    Requesting a scanner by name never turns it on. With explicit ``scanners``
    (walked in alphabetical order so the message does not depend on the order
    of a ``set``):

    1. an unknown name raises ``ValueError("Unknown scanner: ...")``;
    2. a broken plugin raises ``ValueError("Scanner '...' failed to load: ...")``
       whether it is on or off;
    3. a scanner that is off does not run and is recorded on the loader
       (``record_plugin_skip``) so its coverage entry is ``status="skipped"``
       with a reason naming the ``config.toml`` line that turns it on;
    4. when *none* of the requested scanners can run because they are off, a
       ``ValueError`` lists them and nothing is loaded (no request is sent).

    Failure isolation (glass-box, ``openspec/changes/glass-box-hunt-mode``):
    on the implicit path (no explicit ``scanners``) a plugin that is off is
    silently left out, a plugin that is on and broken is recorded
    (``record_plugin_failure``) so it surfaces in ``collect_coverage()`` with
    ``status="failed"``, and a plugin that fails to start never aborts the
    scan. An explicitly requested broken scanner still fails the whole scan
    with a ``ValueError`` (the caller asked for *that* plugin).

    Args:
        scanners: Names to load; ``None`` (or empty) means "every enabled
            plugin in the catalog". ``_`` is accepted for ``-`` in a name.
        disabled_plugins: Names that must not run even if requested. They are
            treated as off: a requested one is reported skipped like a
            configured-off scanner. The API passes the live loader's
            ``disabled_names()`` so a runtime toggle is honoured.
        config: ``PluginContext.config`` for every plugin (see
            :func:`scan_config`).
        session_reader: Read-only session window (``SessionReader``) handed to
            every plugin loaded here, ``PluginContext.session_reader``. ``None``
            keeps the historical behaviour: no reader, no live-scope verdicts.
            The live loader's ``_session_manager`` is deliberately not touched,
            so ``wire_client`` and the finding-store wiring stay as before.

    Returns:
        A ``PluginLoader`` with the requested plugins already loaded.

    Raises:
        ValueError: a requested name is not in the catalog, it could not be
            resolved (broken plugin), or none of the requested scanners can
            run because they are off.
    """
    import contextlib

    from pwnproxy.plugins.core.loader import PluginLoader

    records = discover_plugins()
    by_name = {record.name: record for record in records}
    activation = load_activation()
    blocked = set(disabled_plugins) if disabled_plugins is not None else set()
    plugin_config = config or {}

    def is_on(record: PluginRecord) -> bool:
        return record.name not in blocked and record_enabled(record, activation)

    loader = PluginLoader()
    loader._scan_session_reader = session_reader

    if scanners:
        targets: list[PluginRecord] = []
        off: list[PluginRecord] = []
        seen: set[str] = set()
        for raw in sorted(scanners):
            record = _resolve_requested(raw, by_name)
            if record.error or record.factory is None:
                raise ValueError(
                    f"Scanner '{raw}' failed to load: {record.error or 'no factory available'}"
                )
            if record.name in seen:
                continue
            seen.add(record.name)
            if is_on(record):
                targets.append(record)
            else:
                off.append(record)
        if not targets:
            raise ValueError(_all_off_error([record.name for record in off]))
        for record in off:
            loader.record_plugin_skip(record.name, off_reason(record.name))
        for record in targets:
            if record.factory is None:  # already rejected above; narrows the type
                continue
            # Explicit request: a scanner that cannot start fails the whole
            # scan (the caller asked for *that* plugin).
            await loader.load_builtin(record.factory(), config=plugin_config)
        return loader

    # Implicit catalog: every plugin that is on right now. Off -> silent;
    # on and already broken at discovery -> reported through the scan coverage
    # instead of vanishing silently; the rest run, isolated from each other.
    for record in records:
        if not is_on(record):
            continue
        if record.error:
            loader.record_plugin_failure(
                record.name, "Plugin could not be loaded (check Settings)"
            )
            continue
        if record.factory is None:
            continue
        plugin = None
        try:
            plugin = record.factory()
            await loader.load_builtin(plugin, config=plugin_config)
        except Exception as exc:
            # ``load_builtin`` registers the plugin before ``on_load``; a
            # half-loaded plugin must not stay in the loaded set, and one
            # broken scanner must not abort the rest of the scan. The failure
            # surfaces later through ``collect_coverage()``.
            if plugin is not None:
                loader._plugins.pop(record.name, None)
                with contextlib.suppress(Exception):
                    await plugin.on_unload()
            logger.warning("Scanner %s failed to start: %s", record.name, exc)
            loader.record_plugin_failure(
                record.name, f"Plugin failed to start ({type(exc).__name__})"
            )
    return loader
