"""Static scanner for unpacked browser extensions (MV2 and MV3).

Walks an extension directory under strict containment (nothing reached through
a symlink or a ``..`` segment that escapes the root is ever opened), parses
``manifest.json``, detects ``web_accessible_resources`` exposure (broad in MV2
or when MV3 ``matches`` is unrestricted; restricted otherwise), expands the
resource globs with :mod:`fnmatch`, follows ``<script src>`` /
``<link rel="modulepreload" href>`` references out of every exposed HTML file
and slices every ``.js``/``.mjs`` asset through the deterministic bundle and
boundary slicers.

The slicers (:mod:`.js_slicer` and :mod:`.boundary_slicer`) are imported lazily
so this module can be tested in total isolation by injecting
``bundle_slicer``/``boundary_slicer`` callables.
"""

from __future__ import annotations

import fnmatch
import json
import os
import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from pwnproxy.services.cartographer.js_lexer import index_bundle
from pwnproxy.services.cartographer.schemas import (
    BoundaryEntry,
    EndpointEntry,
    WebSocketRouteEntry,
)

#: File suffixes this scanner reads and analyzes.
SCAN_SUFFIXES = frozenset({".json", ".html", ".js", ".mjs"})

#: Suffixes treated as JavaScript bundles by the slicers.
BUNDLE_SUFFIXES = frozenset({".js", ".mjs"})

#: MV3 ``matches`` entries that make a web-accessible resource globally
#: reachable from any web page.
BROAD_MATCH_PATTERNS = frozenset({"<all_urls>", "*://*/*", "http://*/*", "https://*/*"})

_SCRIPT_SRC_RE = re.compile(
    r"<script\b[^>]*?\bsrc\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)",
    re.IGNORECASE,
)
_LINK_TAG_RE = re.compile(r"<link\b[^>]*>", re.IGNORECASE)
_ATTR_RE = re.compile(r"\b(rel|href)\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", re.IGNORECASE)

#: URL schemes / forms that are never filesystem references.
_NON_FILE_PREFIXES = ("data:", "http://", "https://", "//", "mailto:", "javascript:")

#: An absolute Windows path (``C:\...`` / ``C:/...``): a drive letter followed
#: by ``:`` and a path separator.
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")


class ExtensionScanError(ValueError):
    """Raised when an extension directory cannot be scanned.

    ``reason`` is a stable, machine-readable slug (ready to map to a ``422``
    in the REST layer); ``str(exc)`` is a clear English message.
    """

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass
class ExtensionScanResult:
    """Outcome of one :func:`scan_extension_dir` call."""

    manifest_name: str
    manifest_version: int
    version: str
    permissions: list[str] = field(default_factory=list)
    host_permissions: list[str] = field(default_factory=list)
    war_broad_exposure: bool = False
    war_exposed_files: list[str] = field(default_factory=list)
    rejected_paths: list[str] = field(default_factory=list)
    #: Number of files whose content was read (manifest.json included).
    files_scanned: int = 0
    endpoints: list[EndpointEntry] = field(default_factory=list)
    websockets: list[WebSocketRouteEntry] = field(default_factory=list)
    boundaries: list[BoundaryEntry] = field(default_factory=list)
    slices: list[Any] = field(default_factory=list)


def scan_extension_dir(
    extension_dir: str | Path,
    *,
    max_files: int = 2500,
    max_depth: int = 10,
    bundle_slicer: Callable | None = None,
    boundary_slicer: Callable | None = None,
) -> ExtensionScanResult:
    """Scan an unpacked extension directory.

    Containment rule (strict): every candidate path — files found while
    walking and HTML-referenced scripts — is resolved with :meth:`Path.resolve`;
    anything not relative to the resolved root is recorded in ``rejected_paths``
    and NEVER opened.

    ``bundle_slicer``/``boundary_slicer`` may be injected (tests); when they
    are not, :func:`slice_js_bundle` and :func:`slice_boundaries` are imported
    lazily from their modules.
    """
    root = Path(extension_dir).resolve()
    if not root.exists():
        raise ExtensionScanError("extension_dir_not_found", f"Extension directory does not exist: {root}")
    if not root.is_dir():
        raise ExtensionScanError("not_a_directory", f"Extension path is not a directory: {root}")

    manifest = _load_manifest(root)

    rejected: list[str] = []
    all_files: list[str] = []  # relative POSIX paths of every contained file
    scan_files: list[tuple[str, Path]] = []  # (rel POSIX, absolute) scannable files

    for rel_posix, absolute in _walk_files(root, max_files, max_depth, rejected):
        all_files.append(rel_posix)
        if Path(rel_posix).suffix.lower() in SCAN_SUFFIXES:
            scan_files.append((rel_posix, absolute))

    files_scanned = 1  # manifest.json was read
    manifest_name = str(manifest.get("name", ""))
    version = str(manifest.get("version", ""))
    manifest_version = _manifest_version(manifest)
    permissions = _str_list(manifest.get("permissions"))
    host_permissions = _str_list(manifest.get("host_permissions"))

    exposed = _web_accessible_exposure(manifest, manifest_version, root, all_files, rejected)

    endpoints: list[EndpointEntry] = []
    websockets: list[WebSocketRouteEntry] = []
    boundaries: list[BoundaryEntry] = []
    slices: list[Any] = []

    for rel_posix, absolute in scan_files:
        if rel_posix == "manifest.json":
            continue  # already read and counted as the manifest
        if Path(rel_posix).suffix.lower() not in BUNDLE_SUFFIXES:
            # Non-JS scannable files are read (and counted) but not sliced.
            try:
                absolute.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            files_scanned += 1
            continue

        try:
            source = absolute.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files_scanned += 1

        is_war = rel_posix in exposed.files
        bundle_index = index_bundle(source)

        if bundle_slicer is None:
            from pwnproxy.services.cartographer.js_slicer import slice_js_bundle

            bundle_slicer = slice_js_bundle  # type: ignore[assignment]
        if boundary_slicer is None:
            from pwnproxy.services.cartographer.boundary_slicer import slice_boundaries

            boundary_slicer = slice_boundaries  # type: ignore[assignment]

        bundle_result = bundle_slicer(source, rel_posix, "", bundle_index=bundle_index)
        endpoints.extend(bundle_result.endpoints)
        websockets.extend(bundle_result.websockets)
        slices.extend(bundle_result.slices)
        boundaries.extend(
            boundary_slicer(source, rel_posix, war_exposed=is_war, bundle_index=bundle_index)
        )

    return ExtensionScanResult(
        manifest_name=manifest_name,
        manifest_version=manifest_version,
        version=version,
        permissions=permissions,
        host_permissions=host_permissions,
        war_broad_exposure=exposed.broad,
        war_exposed_files=sorted(exposed.files),
        rejected_paths=rejected,
        files_scanned=files_scanned,
        endpoints=endpoints,
        websockets=websockets,
        boundaries=boundaries,
        slices=slices,
    )


def validate_extension_dir(
    extension_dir: str | Path,
    *,
    max_files: int = 2500,
    max_depth: int = 10,
) -> Path:
    """Fast containment pre-check of an unpacked extension directory.

    Applies the same containment rules as :func:`scan_extension_dir` —
    directory checks, ``manifest.json`` load, the file walk (symlinks that
    resolve outside the root), the ``web_accessible_resources`` globs (a
    ``..`` segment is an escape attempt) and the ``<script src>`` /
    ``<link rel="modulepreload" href>`` references of exposed HTML files —
    but NEVER runs the JS slicers, so it answers in milliseconds. The REST
    layer calls it before creating any task row, turning an invalid
    directory or an escape attempt into an immediate ``422``.

    Unlike :func:`scan_extension_dir` (which records escapes in
    ``rejected_paths`` and keeps scanning the contained files), this helper
    fails closed: any escape attempt aborts the validation.

    Returns:
        The resolved root of the extension.

    Raises:
        ExtensionScanError: with a stable ``reason`` for anything wrong with
            the directory; ``"containment_escape"`` when any path tries to
            leave the root (symlink, ``..`` in a WAR entry or in an HTML
            reference). ``str(exc)`` names the first offending path.
    """
    root = Path(extension_dir).resolve()
    if not root.exists():
        raise ExtensionScanError("extension_dir_not_found", f"Extension directory does not exist: {root}")
    if not root.is_dir():
        raise ExtensionScanError("not_a_directory", f"Extension path is not a directory: {root}")

    manifest = _load_manifest(root)

    rejected: list[str] = []
    all_files: list[str] = []  # relative POSIX paths of every contained file
    for rel_posix, _absolute in _walk_files(root, max_files, max_depth, rejected):
        all_files.append(rel_posix)

    # WAR entries with ``..`` segments can never name a contained file, but
    # they are an escape attempt: fail closed instead of silently ignoring.
    manifest_version = _manifest_version(manifest)
    for pattern in _war_patterns(manifest, manifest_version):
        if _pattern_escapes_root(pattern):
            rejected.append(pattern)

    # Exposed HTML drags its referenced scripts: references resolving outside
    # the root are recorded in ``rejected`` (the scanner's own rule).
    _web_accessible_exposure(manifest, manifest_version, root, all_files, rejected)

    if rejected:
        raise ExtensionScanError(
            "containment_escape",
            f"Extension contains paths escaping root: {rejected[0]}",
        )
    return root


def _war_patterns(manifest: dict[str, Any], manifest_version: int) -> list[str]:
    """Resource globs declared in ``web_accessible_resources``.

    MV2: string list; MV3: ``resources`` list of every dict entry. Same
    extraction :func:`_web_accessible_exposure` applies, kept separate so
    the scanning path stays byte-identical.
    """
    war = manifest.get("web_accessible_resources")
    if not isinstance(war, list) or not war:
        return []
    if manifest_version <= 2:
        return [str(item) for item in war if isinstance(item, str)]
    patterns: list[str] = []
    for entry in war:
        if not isinstance(entry, dict):
            continue
        resources = entry.get("resources")
        if isinstance(resources, list):
            patterns.extend(str(item) for item in resources if isinstance(item, str))
    return patterns


def _is_absolute_reference(value: str) -> bool:
    """True when ``value`` is an absolute path: POSIX-rooted (``/...``) or an
    absolute Windows path (``C:\\...`` / ``C:/...``).

    A legitimate ``web_accessible_resources`` glob or ``<script src>`` /
    ``<link href>`` reference inside an extension is ALWAYS relative to the
    extension root — nothing a real manifest or HTML page needs ever starts
    with a POSIX root or a Windows drive letter. ``posixpath.join()`` treats
    a leading ``/`` as an override that silently discards whatever directory
    it is joined against (its documented behaviour, not a bug in this code),
    so without this check such a reference would resolve to itself instead
    of being rejected like a ``..`` segment.
    """
    return value.startswith("/") or bool(_WINDOWS_DRIVE_RE.match(value))


def _pattern_escapes_root(pattern: str) -> bool:
    """True when a WAR glob is an escape attempt: a ``..`` path segment, or
    the pattern is itself an absolute path (POSIX or Windows drive-letter)."""
    normalized = pattern.replace("\\", "/")
    if _is_absolute_reference(normalized):
        return True
    return any(part == ".." for part in PurePosixPath(normalized).parts)


# ── manifest ─────────────────────────────────────────────────────────────────


def _load_manifest(root: Path) -> dict[str, Any]:
    manifest_path = root / "manifest.json"
    if not manifest_path.exists() and not manifest_path.is_symlink():
        raise ExtensionScanError("manifest_missing", f"manifest.json not found in {root}")
    resolved = manifest_path.resolve()
    if not resolved.is_relative_to(root):
        raise ExtensionScanError(
            "manifest_outside_root",
            "manifest.json resolves outside the extension root (symlink escape)",
        )
    if not resolved.is_file():
        raise ExtensionScanError("manifest_not_a_file", f"manifest.json is not a regular file: {resolved}")
    try:
        manifest = json.loads(resolved.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError) as exc:
        raise ExtensionScanError("manifest_invalid_json", f"manifest.json is not valid JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise ExtensionScanError("manifest_invalid_json", "manifest.json must be a JSON object")
    return manifest


def _manifest_version(manifest: dict[str, Any]) -> int:
    try:
        return int(manifest.get("manifest_version", 2))
    except (TypeError, ValueError):
        return 2


def _str_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value]


# ── file walk with strict containment ────────────────────────────────────────


def _walk_files(
    root: Path,
    max_files: int,
    max_depth: int,
    rejected: list[str],
) -> list[tuple[str, Path]]:
    """Return contained files as (relative POSIX path, absolute path).

    Directory symlinks are never followed (``os.walk(followlinks=False)``).
    File symlinks (or any path) that resolve outside ``root`` are NEVER
    opened: their relative path is appended to ``rejected`` and dropped.
    At most ``max_files`` contained files are collected.
    """
    contained: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dir_rel_parts = Path(dirpath).relative_to(root).parts
        # Prune directories that would push their files past max_depth.
        dirnames[:] = [d for d in dirnames if len(dir_rel_parts) + 1 <= max_depth]
        for filename in sorted(filenames):
            if len(contained) >= max_files:
                break
            absolute = Path(dirpath) / filename
            rel_posix = absolute.relative_to(root).as_posix()
            resolved = absolute.resolve()
            if not resolved.is_relative_to(root):
                rejected.append(rel_posix)
                continue
            contained.append((rel_posix, absolute))
    return contained


# ── web_accessible_resources ─────────────────────────────────────────────────


@dataclass
class _Exposure:
    broad: bool = False
    files: set[str] = field(default_factory=set)


def _web_accessible_exposure(
    manifest: dict[str, Any],
    manifest_version: int,
    root: Path,
    all_files: list[str],
    rejected: list[str],
) -> _Exposure:
    """Compute WAR exposure and expand resource globs against ``all_files``.

    MV2: every declared resource is globally web-accessible (no ``matches``
    restriction exists), so any non-empty declaration sets ``broad=True``.
    MV3: ``broad=True`` only when some ``matches`` entry is one of
    :data:`BROAD_MATCH_PATTERNS`.

    Exposed HTML files additionally expose the ``.js``/``.mjs`` assets they
    reference via ``<script src>`` or ``<link rel="modulepreload">`` (iterated
    to a fixed point); references that escape the root are recorded in
    ``rejected`` and never opened.
    """
    exposure = _Exposure()
    war = manifest.get("web_accessible_resources")
    if not isinstance(war, list) or not war:
        return exposure

    if manifest_version <= 2:
        patterns = [str(item) for item in war if isinstance(item, str)]
        if patterns:
            exposure.broad = True
    else:
        patterns = []
        for entry in war:
            if not isinstance(entry, dict):
                continue
            matches = entry.get("matches")
            if isinstance(matches, list) and any(str(m) in BROAD_MATCH_PATTERNS for m in matches):
                exposure.broad = True
            resources = entry.get("resources")
            if isinstance(resources, list):
                patterns.extend(str(item) for item in resources if isinstance(item, str))

    for rel_posix in all_files:
        for pattern in patterns:
            if fnmatch.fnmatchcase(rel_posix, pattern):
                exposure.files.add(rel_posix)
                break

    # Exposed HTML drags its referenced scripts into the exposed set.
    changed = True
    while changed:
        changed = False
        for rel_posix in sorted(exposure.files):
            if PurePosixPath(rel_posix).suffix.lower() != ".html":
                continue
            html_path = root / rel_posix
            try:
                html_source = html_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for ref in _html_script_refs(html_source):
                status, target = _resolve_reference(rel_posix, ref)
                if status == "escape":
                    rejected.append(ref)
                    continue
                if status != "ok" or target in exposure.files:
                    continue
                exposure.files.add(target)
                changed = True
    return exposure


def _html_script_refs(html_source: str) -> list[str]:
    """Extract ``src``/``href`` values from ``<script src>`` and
    ``<link rel="modulepreload">`` tags (raw, unquoted text)."""
    refs: list[str] = []
    for match in _SCRIPT_SRC_RE.finditer(html_source):
        refs.append(_unquote(match.group(1)))
    for tag in _LINK_TAG_RE.finditer(html_source):
        attrs = {name.lower(): _unquote(value) for name, value in _ATTR_RE.findall(tag.group(0))}
        if attrs.get("rel", "").strip().lower() == "modulepreload" and attrs.get("href"):
            refs.append(attrs["href"])
    return refs


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return value.strip()


def _resolve_reference(html_rel: str, ref: str) -> tuple[str, str]:
    """Resolve an HTML-referenced script against the HTML file's directory.

    Returns ``("ok", rel_posix)`` for a local ``.js``/``.mjs`` reference,
    ``("escape", "")`` when the reference leaves the extension root — a
    ``..`` segment, or the reference is itself an absolute path (POSIX or
    Windows drive-letter), which ``posixpath.join()`` would otherwise resolve
    by silently discarding ``html_rel``'s directory instead of rejecting it
    (the raw ``ref`` text goes to ``rejected_paths``) — or ``("skip", "")``
    for remote / data URLs and non-script assets (ignored, not rejections).
    """
    ref_clean = ref.split("#", 1)[0].split("?", 1)[0].strip()
    if not ref_clean or ref_clean.lower().startswith(_NON_FILE_PREFIXES):
        return "skip", ""
    ref_posix = ref_clean.replace("\\", "/")
    if _is_absolute_reference(ref_posix):
        return "escape", ""
    base = PurePosixPath(html_rel).parent
    joined = posixpath.normpath(posixpath.join(str(base), ref_posix))
    if joined == ".." or joined.startswith("../"):
        return "escape", ""
    if PurePosixPath(joined).suffix.lower() not in BUNDLE_SUFFIXES:
        return "skip", ""
    return "ok", joined