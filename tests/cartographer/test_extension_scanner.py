"""Contract tests for :mod:`pwnproxy.services.cartographer.extension_scanner`.

Covers: MV3 broad WAR (``<all_urls>``) exposing an HTML file and dragging its
referenced ``.js`` into the exposed set, MV2 string-list WAR (always broad),
restricted MV3 WAR (not broad), containment enforcement (missing directory,
missing/invalid/escaping manifest, ``..`` script escapes, absolute-path
(POSIX and Windows drive-letter) script escapes, an absolute WAR glob
rejected by ``validate_extension_dir``, and a symlink pointing outside the
extension are rejected and never opened) and the ``max_files`` / ``max_depth``
limits. The bundle/boundary slicers are injected so this module is tested in
total isolation from ``js_slicer``/``boundary_slicer``.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from pwnproxy.services.cartographer.extension_scanner import (
    ExtensionScanError,
    scan_extension_dir,
    validate_extension_dir,
)
from pwnproxy.services.cartographer.schemas import BoundaryEntry, EndpointEntry


@dataclass
class _FakeBundleResult:
    endpoints: list[EndpointEntry] = field(default_factory=list)
    websockets: list = field(default_factory=list)
    slices: list = field(default_factory=list)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _manifest_dict(**overrides) -> dict:
    manifest = {
        "manifest_version": 3,
        "name": "Inkwell",
        "version": "1.4.2",
        "permissions": ["storage"],
        "host_permissions": ["https://app.example.com/*"],
    }
    manifest.update(overrides)
    return manifest


def _recording_slicers():
    """Return (bundle_slicer, boundary_slicer) fakes that record their calls."""
    bundle_calls: list[dict] = []
    boundary_calls: list[dict] = []

    def bundle_slicer(source, source_asset="", default_host="", *, bundle_index=None):
        bundle_calls.append(
            {"source": source, "source_asset": source_asset, "default_host": default_host, "bundle_index": bundle_index}
        )
        stem = Path(source_asset).stem
        return _FakeBundleResult(
            endpoints=[
                EndpointEntry(kind="shadow", method="GET", host="", path_template=f"/api/{stem}")
            ]
        )

    def boundary_slicer(source, source_asset="", *, war_exposed=False, bundle_index=None):
        boundary_calls.append(
            {"source_asset": source_asset, "war_exposed": war_exposed, "bundle_index": bundle_index}
        )
        return [
            BoundaryEntry(
                boundary_type="postmessage",
                source_asset=source_asset,
                offset=0,
                war_exposed=war_exposed,
            )
        ]

    return bundle_calls, boundary_calls, bundle_slicer, boundary_slicer


def _build_mv3_extension(root: Path, *, war_matches: list[str], war_resources: list[str]) -> None:
    _write(
        root / "manifest.json",
        json.dumps(
            _manifest_dict(
                web_accessible_resources=[{"resources": war_resources, "matches": war_matches}]
            )
        ),
    )
    _write(
        root / "src" / "inkwell" / "index.html",
        "<html><body><script src=\"assets/app.js\"></script></body></html>",
    )
    _write(root / "src" / "inkwell" / "assets" / "app.js", "fetch('/api/reports');")
    _write(root / "background.js", "chrome.runtime.onMessage.addListener(() => {});")


class TestBroadExposure:
    def test_mv3_all_urls_war_exposes_html_and_referenced_js(self, tmp_path):
        root = tmp_path / "ext"
        _build_mv3_extension(
            root, war_matches=["<all_urls>"], war_resources=["src/inkwell/index.html"]
        )
        bundle_calls, boundary_calls, bundle_slicer, boundary_slicer = _recording_slicers()

        result = scan_extension_dir(
            root, bundle_slicer=bundle_slicer, boundary_slicer=boundary_slicer
        )

        assert result.war_broad_exposure is True
        assert result.war_exposed_files == [
            "src/inkwell/assets/app.js",
            "src/inkwell/index.html",
        ]
        assert result.manifest_name == "Inkwell"
        assert result.manifest_version == 3
        assert result.version == "1.4.2"
        assert result.permissions == ["storage"]
        assert result.host_permissions == ["https://app.example.com/*"]
        # Every bundle file is sliced, with its POSIX relative source asset.
        assert sorted(call["source_asset"] for call in bundle_calls) == [
            "background.js",
            "src/inkwell/assets/app.js",
        ]
        assert all(call["bundle_index"] is not None for call in bundle_calls)
        # Only the WAR-referenced script is war_exposed at the boundary layer.
        war_flags = {call["source_asset"]: call["war_exposed"] for call in boundary_calls}
        assert war_flags == {
            "background.js": False,
            "src/inkwell/assets/app.js": True,
        }
        assert len(result.endpoints) == 2
        assert len(result.boundaries) == 2
        assert result.files_scanned == 4  # manifest + html + 2 js files
        assert result.rejected_paths == []

    def test_mv2_string_war_is_always_broad(self, tmp_path):
        root = tmp_path / "ext-mv2"
        _write(
            root / "manifest.json",
            json.dumps(
                {
                    "manifest_version": 2,
                    "name": "Legacy",
                    "version": "0.9",
                    "web_accessible_resources": ["*.html"],
                }
            ),
        )
        _write(root / "page.html", "<script src=\"page-app.js\"></script>")
        _write(root / "page-app.js", "console.log('page');")
        _write(root / "background.js", "console.log('bg');")
        _, _, bundle_slicer, boundary_slicer = _recording_slicers()

        result = scan_extension_dir(
            root, bundle_slicer=bundle_slicer, boundary_slicer=boundary_slicer
        )

        assert result.manifest_version == 2
        assert result.war_broad_exposure is True
        assert result.war_exposed_files == ["page-app.js", "page.html"]

    def test_mv3_restricted_war_is_not_broad(self, tmp_path):
        root = tmp_path / "ext-restricted"
        _build_mv3_extension(
            root,
            war_matches=["https://app.example.com/*"],
            war_resources=["src/inkwell/index.html"],
        )
        _, _, bundle_slicer, boundary_slicer = _recording_slicers()

        result = scan_extension_dir(
            root, bundle_slicer=bundle_slicer, boundary_slicer=boundary_slicer
        )

        assert result.war_broad_exposure is False
        # The restricted resource is still exposed (and drags its script).
        assert result.war_exposed_files == [
            "src/inkwell/assets/app.js",
            "src/inkwell/index.html",
        ]


class TestContainment:
    def test_missing_directory_raises(self, tmp_path):
        with pytest.raises(ExtensionScanError) as exc_info:
            scan_extension_dir(tmp_path / "does-not-exist")
        assert exc_info.value.reason == "extension_dir_not_found"

    def test_path_without_manifest_raises(self, tmp_path):
        root = tmp_path / "no-manifest"
        root.mkdir()
        with pytest.raises(ExtensionScanError) as exc_info:
            scan_extension_dir(root)
        assert exc_info.value.reason == "manifest_missing"

    def test_invalid_manifest_json_raises(self, tmp_path):
        root = tmp_path / "bad-manifest"
        root.mkdir()
        _write(root / "manifest.json", "{not valid json")
        with pytest.raises(ExtensionScanError) as exc_info:
            scan_extension_dir(root)
        assert exc_info.value.reason == "manifest_invalid_json"

    def test_manifest_symlink_outside_root_raises(self, tmp_path):
        root = tmp_path / "ext-symlink-manifest"
        root.mkdir()
        outside = tmp_path / "outside-manifest.json"
        _write(outside, json.dumps(_manifest_dict()))
        os.symlink(outside, root / "manifest.json")
        with pytest.raises(ExtensionScanError) as exc_info:
            scan_extension_dir(root)
        assert exc_info.value.reason == "manifest_outside_root"

    def test_script_src_escape_rejected_and_not_opened(self, tmp_path):
        root = tmp_path / "ext-escape"
        _write(
            root / "manifest.json",
            json.dumps(
                _manifest_dict(
                    web_accessible_resources=[
                        {"resources": ["*.html"], "matches": ["<all_urls>"]}
                    ]
                )
            ),
        )
        _write(
            root / "index.html",
            "<script src=\"../../outside.js\"></script><script src=\"local.js\"></script>",
        )
        _write(root / "local.js", "console.log('local');")
        outside_js = tmp_path / "outside.js"
        _write(outside_js, "console.log('ESCAPED_SECRET');")
        bundle_calls, _, bundle_slicer, boundary_slicer = _recording_slicers()

        result = scan_extension_dir(
            root, bundle_slicer=bundle_slicer, boundary_slicer=boundary_slicer
        )

        assert "../../outside.js" in result.rejected_paths
        assert all("ESCAPED_SECRET" not in call["source"] for call in bundle_calls)
        assert all(call["source_asset"] == "local.js" for call in bundle_calls)

    def test_symlink_to_external_file_not_read(self, tmp_path):
        root = tmp_path / "ext-link"
        root.mkdir()
        _write(root / "manifest.json", json.dumps(_manifest_dict()))
        outside_js = tmp_path / "outside-target.js"
        _write(outside_js, "console.log('SYMLINK_SECRET');")
        os.symlink(outside_js, root / "linked.js")
        bundle_calls, _, bundle_slicer, boundary_slicer = _recording_slicers()

        result = scan_extension_dir(
            root, bundle_slicer=bundle_slicer, boundary_slicer=boundary_slicer
        )

        assert "linked.js" in result.rejected_paths
        assert all("SYMLINK_SECRET" not in call["source"] for call in bundle_calls)
        assert all(call["source_asset"] != "linked.js" for call in bundle_calls)

    def test_script_src_absolute_posix_path_rejected_and_not_exposed(self, tmp_path):
        """``posixpath.join()`` discards its base on an absolute component.

        ``<script src="/etc/passwd.js">`` must be rejected exactly like a
        ``..`` escape, never silently treated as the local file
        ``/etc/passwd.js`` (which ``posixpath.join("", "/etc/passwd.js")``
        would otherwise resolve to, since ``posixpath.join`` drops the base
        whenever the joined component is absolute).
        """
        root = tmp_path / "ext-abs-escape"
        _write(
            root / "manifest.json",
            json.dumps(
                _manifest_dict(
                    web_accessible_resources=[
                        {"resources": ["*.html"], "matches": ["<all_urls>"]}
                    ]
                )
            ),
        )
        _write(
            root / "index.html",
            "<script src=\"/etc/passwd.js\"></script><script src=\"local.js\"></script>",
        )
        _write(root / "local.js", "console.log('local');")
        bundle_calls, _, bundle_slicer, boundary_slicer = _recording_slicers()

        result = scan_extension_dir(
            root, bundle_slicer=bundle_slicer, boundary_slicer=boundary_slicer
        )

        assert "/etc/passwd.js" in result.rejected_paths
        assert "/etc/passwd.js" not in result.war_exposed_files
        assert all(call["source_asset"] == "local.js" for call in bundle_calls)

    def test_script_src_absolute_windows_drive_path_rejected_and_not_exposed(self, tmp_path):
        """A Windows drive-letter reference is an escape too.

        Manifests and HTML are cross-platform text: nothing a real extension
        needs ever starts with ``C:\\`` or ``C:/``, and ``posixpath`` would
        NOT treat it as absolute (only a leading ``/`` is, on POSIX), so this
        must be caught by its own check rather than ``posixpath.join``.
        """
        root = tmp_path / "ext-abs-escape-win"
        _write(
            root / "manifest.json",
            json.dumps(
                _manifest_dict(
                    web_accessible_resources=[
                        {"resources": ["*.html"], "matches": ["<all_urls>"]}
                    ]
                )
            ),
        )
        _write(
            root / "index.html",
            "<script src=\"C:\\Windows\\System32\\config.js\"></script>"
            "<script src=\"local.js\"></script>",
        )
        _write(root / "local.js", "console.log('local');")
        bundle_calls, _, bundle_slicer, boundary_slicer = _recording_slicers()

        result = scan_extension_dir(
            root, bundle_slicer=bundle_slicer, boundary_slicer=boundary_slicer
        )

        assert "C:\\Windows\\System32\\config.js" in result.rejected_paths
        assert "C:\\Windows\\System32\\config.js" not in result.war_exposed_files
        assert all(call["source_asset"] == "local.js" for call in bundle_calls)

    def test_war_pattern_absolute_path_is_containment_escape(self, tmp_path):
        """``validate_extension_dir`` fails closed on an absolute WAR glob.

        ``_pattern_escapes_root`` only checked for ``..`` segments; an
        absolute pattern like ``/etc/passwd`` has none, so the pre-check
        would accept the manifest. It can never actually name a contained
        file (real contained paths are always relative), but ``validate_
        extension_dir``'s whole point is to fail closed on ANY escape
        attempt, same as a ``..`` glob.
        """
        root = tmp_path / "ext-abs-war-pattern"
        _write(
            root / "manifest.json",
            json.dumps(
                _manifest_dict(
                    web_accessible_resources=[
                        {"resources": ["/etc/passwd"], "matches": ["<all_urls>"]}
                    ]
                )
            ),
        )

        with pytest.raises(ExtensionScanError) as exc_info:
            validate_extension_dir(root)
        assert exc_info.value.reason == "containment_escape"
        assert "/etc/passwd" in str(exc_info.value)


class TestLimits:
    def test_max_depth_respected(self, tmp_path):
        root = tmp_path / "ext-limits"
        _write(root / "manifest.json", json.dumps(_manifest_dict()))
        _write(root / "top.js", "console.log('top');")
        _write(root / "deep" / "a" / "b" / "c" / "hidden.js", "console.log('deep');")
        _, _, bundle_slicer, boundary_slicer = _recording_slicers()

        result = scan_extension_dir(
            root, max_depth=2, bundle_slicer=bundle_slicer, boundary_slicer=boundary_slicer
        )
        # "deep/a/b/c/hidden.js" is 5 segments deep; only depth <= 2 is kept.
        assert result.files_scanned == 2  # manifest + top.js

    def test_max_files_respected(self, tmp_path):
        root = tmp_path / "ext-limits-files"
        _write(root / "manifest.json", json.dumps(_manifest_dict()))
        _write(root / "top.js", "console.log('top');")
        _, _, bundle_slicer, boundary_slicer = _recording_slicers()

        result = scan_extension_dir(
            root, max_files=1, bundle_slicer=bundle_slicer, boundary_slicer=boundary_slicer
        )
        # Only the first contained file (manifest.json) is collected past the cap.
        assert result.files_scanned == 1