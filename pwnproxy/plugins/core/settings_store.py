"""Where a plugin keeps its settings between runs: one flat JSON file per plugin.

The store is deliberately generic - it knows no scanner and no setting by name.
Everything it does is driven by the ``FieldSpec`` list a plugin publishes in its
``PluginConfigSchema``:

* :func:`read` returns what the machine stored for the plugin, filtered to the
  declared keys (an unknown key is ignored with a warning); a missing or
  unreadable file yields ``{}`` so the documented defaults keep the plugin usable;
* :func:`resolve` applies the precedence **stored > context config > schema
  default**, with the one exception a scan configuration needs: on a manual
  scan (``manual_scan: True``, only :func:`pwnproxy.plugins.core.catalog.scan_config`
  sets it) the requested ``depth`` wins over the stored file and is never stored;
* :func:`write` validates a partial write as a whole over the values in force,
  runs the plugin's optional normalize hook, and persists every key atomically
  (temporary file + ``os.replace``), so a crash never leaves a truncated file
  and two writers never interleave half documents. A **stored** value that
  broke the rule is repaired first (:func:`repair`): the write path is the
  operator's way back into a settings file they hand-edited into an invalid
  one, while the read and load paths keep showing the error.

Validation is the schema's own (:func:`~pwnproxy.plugins.core.config_schema.validate_values`):
the store repeats no rule. A plugin whose rule the schema cannot express (a list
of header names, say) passes a ``normalize`` hook that adjusts or rejects the
merged values before anything is written.

The file lives at ``config_dir()/plugin-settings/<plugin>.json``: machine-wide,
like the activation table, and unaffected by switching sessions.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from pwnproxy.plugins.core.config import config_dir
from pwnproxy.plugins.core.config_schema import (
    FieldSpec,
    PluginValidationError,
    SchemaViolation,
    validate_values,
)

logger = logging.getLogger(__name__)

#: Directory inside ``config_dir()`` that holds one settings file per plugin.
SETTINGS_DIR_NAME = "plugin-settings"

#: Normalizes or rejects a merged settings document (the plugin's own rule).
#: Takes the merged ``dict``, returns the document to persist.
SettingsNormalizer = Callable[[dict[str, Any]], dict[str, Any]]


def settings_path(plugin_name: str) -> Path:
    """Return the settings file of ``plugin_name`` inside the config directory."""
    return config_dir() / SETTINGS_DIR_NAME / f"{plugin_name}.json"


def read(plugin_name: str, fields: Sequence[FieldSpec]) -> dict[str, Any]:
    """Return the settings ``plugin_name`` stored, or ``{}`` when it never wrote any.

    Args:
        plugin_name: Plugin whose file is read.
        fields: The plugin's declared settings; only these keys are kept. An
            unknown key in the file is ignored with a warning.

    Returns:
        The stored values as stored (the caller validates them). A file that
        cannot be read, or that does not hold a JSON object, yields ``{}`` and a
        warning: the defaults keep the plugin usable.
    """
    path = settings_path(plugin_name)
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        logger.warning("could not read %s (%s); using the documented defaults", path, exc)
        return {}
    if not isinstance(stored, dict):
        logger.warning("%s does not hold a JSON object; using the documented defaults", path)
        return {}
    declared = [spec.key for spec in fields]
    known = {key: stored[key] for key in declared if key in stored}
    for key in stored:
        if key not in declared:
            logger.warning("ignoring unknown setting %r in %s", key, path)
    return known


def resolve(
    fields: Sequence[FieldSpec],
    *,
    context_config: Mapping[str, Any] | None = None,
    stored: Mapping[str, Any] | None = None,
    manual: bool = False,
) -> dict[str, Any]:
    """Return the settings in force: stored > context config > schema default.

    The one exception is ``depth`` on a manual scan: the operator asked for *this*
    scan's depth explicitly, so the requested value (which may be ``hunt``) wins
    over the stored file and is never stored back.

    Args:
        fields: The plugin's declared settings (their ``default`` is the floor).
        context_config: ``PluginContext.config`` handed by the loader; may be ``None``.
        stored: What :func:`read` returned for this plugin; may be ``None``.
        manual: Whether the scan is a manual one-shot scan (``manual_scan``).

    Returns:
        One value per declared field. The values come back unvalidated: the
        caller builds its run configuration from them and reports what is wrong.
    """
    values: dict[str, Any] = {spec.key: spec.default for spec in fields}
    context = dict(context_config or {})
    stored_map = dict(stored or {})
    for spec in fields:
        key = spec.key
        if key in stored_map:
            values[key] = stored_map[key]
        elif key in context:
            values[key] = context[key]
    if manual and "depth" in context:
        values["depth"] = context["depth"]
    return values


def write(
    plugin_name: str,
    fields: Sequence[FieldSpec],
    values: Mapping[str, Any],
    *,
    base: Mapping[str, Any],
    normalize: SettingsNormalizer | None = None,
) -> dict[str, Any]:
    """Validate a partial settings write, persist every key and return the document saved.

    The write is partial over what is in force: a key the client does not send
    keeps its value from ``base``. The base is **repaired first** (see
    :func:`repair`): a stored value that broke the rule is replaced by its
    default with a warning, so a broken file never makes the settings
    unreachable - the operator fixes it by writing. The merged document is then
    validated as a whole (schema rules first, then the plugin's ``normalize``
    hook) before anything is written, so one invalid key **from the client**
    rejects the whole write and nothing changes.

    Args:
        plugin_name: Plugin whose file is written.
        fields: The plugin's declared settings.
        values: The partial write from the client.
        base: The settings in force before the write. Stored values may be
            invalid (a hand-edited file): they are repaired, as above.
        normalize: Optional plugin hook that adjusts or rejects the merged
            document (it neither reads nor writes).

    Returns:
        The full document that was persisted.

    Raises:
        SchemaViolation: A schema rule broke (the API answers ``422``); nothing
            was written.
        PluginValidationError: The plugin's ``normalize`` hook rejected a value
            (the API answers ``422`` with the hook's words); nothing was written.
        PluginValidationError: The file could not be written (the operator has to
            know the change did not stick); nothing changed.
    """
    merged: dict[str, Any] = {**repair(fields, base, normalize=normalize), **dict(values)}
    validate_values(fields, merged, partial=False)
    if normalize is not None:
        merged = normalize(dict(merged))
    _atomic_write(settings_path(plugin_name), merged)
    return merged


def repair(
    fields: Sequence[FieldSpec],
    values: Mapping[str, Any],
    *,
    normalize: SettingsNormalizer | None = None,
) -> dict[str, Any]:
    """Return ``values`` with each invalid entry replaced by its declared default.

    The write path repairs its base here, once, for every plugin: a stored
    value that broke the rule must not make the settings unreachable. The read
    path and the load path keep showing the error; a **write** replaces the
    broken keys (a warning names them in the log) and keeps the valid ones, so
    the operator can fix the file from the application. A value the *client*
    writes is never repaired: :func:`write` validates the merge and refuses it.

    Each key is checked on its own: the schema rule (:func:`validate_values` on
    a one-key document) and, when the plugin has one, its own rule - the
    ``normalize`` hook run on a one-key document, which it must tolerate for
    the keys it does not govern.

    Args:
        fields: The plugin's declared settings; their ``default`` is the floor.
        values: The base values (they may hold invalid stored ones).
        normalize: The plugin's rule hook, when it has one.

    Returns:
        One entry per declared key present in ``values``: the stored value when
        valid, the default when it broke the rule.
    """
    repaired: dict[str, Any] = {}
    for spec in fields:
        if spec.key not in values:
            continue
        value = values[spec.key]
        try:
            validate_values(fields, {spec.key: value}, partial=True)
            if normalize is not None:
                normalize({spec.key: value})
        except (SchemaViolation, PluginValidationError, ValueError):
            logger.warning(
                "stored setting %r is invalid; the next write replaces it with the default",
                spec.key,
            )
            value = spec.default
        repaired[spec.key] = value
    return repaired


def _atomic_write(path: Path, document: Mapping[str, Any]) -> None:
    """Write ``document`` to ``path`` via a temporary file + ``os.replace``.

    Raises:
        PluginValidationError: The directory/file is not readable or writable.
    """
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".settings-", suffix=".json")
    except OSError as exc:
        raise PluginValidationError("", f"could not write {path}: {exc}") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise PluginValidationError("", f"could not write {path}: {exc}") from exc
