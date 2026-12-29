"""Lazy-chunk and source-map manifest extraction from captured JS/HTML flows.

Reads bundles already captured in ``traffic.db`` (never touches the network)
and produces :class:`~pwnproxy.services.cartographer.schemas.ChunkManifestEntry`
rows for:

- bundles truncated at capture time (``response_body_truncated`` or body
  length exactly 1 MiB), flagged ``truncated_in_traffic=True`` so a later
  lot can re-download them whole;
- ``sourceMappingURL`` references — relative URLs resolved against the bundle
  URL; ``data:`` URIs are reported with ``sourcemap_status="inline"`` and no
  download URL (they must never be fetched);
- Webpack / Next.js / Vite lazy-chunk maps (``{123:"hash"}`` pair maps with
  `.chunk.js`/`.js` suffixes, ``_next/static/chunks/...`` paths, dynamic
  ``import("./...")`` and ``new URL("...", import.meta.url)``), each scored by
  security-relevant keywords and marked ``loaded_in_traffic`` when the session
  already captured that URL.

``sourcemap_status`` vocabulary: ``"none"`` (regular chunk), ``"inline"``
(data: URI, not downloadable), ``"remote"`` (fetchable source map URL).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from typing import Any
from urllib.parse import urljoin, urlsplit

from pwnproxy.services.cartographer.chunk_scoring import (
    compute_chunk_label,
    compute_priority_score,
)
from pwnproxy.services.cartographer.schemas import ChunkManifestEntry

#: Capture truncation threshold (matches ``shared.db.truncate_body``).
TRUNCATED_BODY_BYTES = 1_048_576

#: Extensions that mark a candidate as a real static asset. Routes like
#: ``/g``, ``/,`` or ``/_next/static/immutable`` (no file) are RSC/HTML junk
#: and never resolve to a fetchable asset.
VALID_CHUNK_EXTENSIONS = (".js", ".mjs", ".css", ".js.map")

#: Characters stripped from both ends of a candidate path: JSON escapes
#: (``\"/_next/...js\``), stray backslashes and control whitespace left by
#: serialized RSC/HTML payloads.
_ESCAPE_WRAP_CHARS = "\\\\\"'`\x00\x0b\x0c"

SOURCE_MAP_RE = re.compile(r"sourceMappingURL=([^\s\"'*)]+)")
WEBPACK_MAP_RE = re.compile(r"""\{((?:\d+\s*:\s*["'][0-9a-fA-F]{4,}["']\s*,?\s*){2,})\}""")
PAIR_RE = re.compile(r"""(\d+)\s*:\s*["']([0-9a-fA-F]{4,})["']""")
NEXT_CHUNK_RE = re.compile(r"""["'](/_next/[^"'\s]{2,160})["']""")
DYNAMIC_IMPORT_RE = re.compile(r"""import\s*\(\s*["'`]([^"'`\n]{2,160})["'`]\s*\)""")
NEW_URL_META_RE = re.compile(
    r"""new\s+URL\s*\(\s*["'`]([^"'`\n]{2,160})["'`]\s*,\s*import\.meta\.url"""
)
LITERAL_RE = re.compile(r"""["']([^"'\n]{1,180})["']""")


# ── Flow access helpers ───────────────────────────────────────────────────────


def _flow_field(flow: Any, name: str, default: Any = None) -> Any:
    """Read a field from a FlowRecord-like object or a plain dict."""
    if isinstance(flow, dict):
        return flow.get(name, default)
    return getattr(flow, name, default)


def _body_bytes(flow: Any) -> bytes | None:
    body = _flow_field(flow, "response_body")
    if body is None:
        return None
    if isinstance(body, str):
        return body.encode("utf-8", errors="replace")
    return body


def _is_truncated(flag: Any, body_len: int) -> bool:
    """Truncated when flagged, or when the body hit exactly the 1 MiB cap."""
    return bool(flag) or body_len == TRUNCATED_BODY_BYTES


# ── URL helpers ───────────────────────────────────────────────────────────────


def _clean(url: str) -> str:
    parts = urlsplit(url)
    return parts._replace(query="", fragment="").geturl()


def _resolve(base: str, ref: str) -> str:
    return _clean(urljoin(base, ref))


def _safe_resolve(base: str, ref: str) -> str | None:
    """``_resolve`` that refuses a reference ``urljoin`` cannot parse.

    A weird URL (``https://[zz]/a.js.map``) makes ``urljoin`` raise; such a
    reference is IGNORED — never the whole bundle: every other piece of the
    same body still surfaces. Returns ``None`` for the unparsable reference.
    """
    try:
        return _resolve(base, ref)
    except ValueError:
        return None


def normalize_url_set(urls: Iterable[str]) -> set[str]:
    """Normalized membership set: cleaned URL plus scheme/host-lowered form.

    A URL ``urlsplit`` cannot split stays out of the set instead of raising:
    one weird URL never takes the run down.
    """
    normalized: set[str] = set()
    for url in urls:
        if not url:
            continue
        try:
            cleaned = _clean(url)
        except ValueError:
            continue  # unparsable URL: out of the membership set, run goes on
        normalized.add(cleaned)
        parts = urlsplit(cleaned)
        normalized.add(parts._replace(scheme=parts.scheme.lower(), netloc=parts.netloc.lower()).geturl())
    return normalized


def _url_hostname(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


# ── Extraction ────────────────────────────────────────────────────────────────


def extract_source_map_refs(text: str, bundle_url: str) -> list[tuple[str, str]]:
    """``sourceMappingURL`` references as ``(download_url, status)`` pairs.

    ``data:`` URIs yield ``("", "inline")`` — they carry the map but are not
    fetch targets; anything else resolves against *bundle_url* as
    ``(url, "remote")``. A reference whose URL cannot be parsed is IGNORED
    (the rest of the bundle's pieces still surface), never fatal.
    """
    refs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for match in SOURCE_MAP_RE.finditer(text):
        ref = match.group(1)
        if ref.startswith("data:"):
            pair: tuple[str, str] = ("", "inline")
        else:
            resolved = _safe_resolve(bundle_url, ref)
            if resolved is None:
                continue  # unparsable reference: ignored, the bundle stays
            pair = (resolved, "remote")
        if pair not in seen:
            seen.add(pair)
            refs.append(pair)
    return refs


def _nearest_literal_before(text: str, pos: int) -> str:
    chunk = text[max(0, pos - 220) : pos]
    literals = LITERAL_RE.findall(chunk)
    return literals[-1] if literals else ""


def _nearest_js_literal_after(text: str, pos: int) -> str:
    chunk = text[pos : pos + 90]
    for match in LITERAL_RE.finditer(chunk):
        value = match.group(1)
        if ".js" in value or ".css" in value:
            return value
    return ".js"


def _webpack_prefix_base(bundle_url: str, prefix: str) -> str:
    if prefix.startswith("/"):
        parts = urlsplit(bundle_url)
        return f"{parts.scheme}://{parts.netloc}{prefix}"
    return urljoin(bundle_url, prefix)


def _sanitize_candidate(ref: str) -> str:
    """Strip JSON/serialization escape wrapping from a candidate chunk path.

    Next.js App Router RSC payloads embed paths inside double-escaped JSON
    strings (``\\"/_next/static/chunks/2m796iyaeyb9x.js\\""``); a naive
    capture keeps a trailing backslash that makes ``validate_asset_url``
    reject the URL (``does not end with ('.js', ...)``) and hides the fact
    that the chunk was already loaded in traffic.
    """
    return ref.strip().strip(_ESCAPE_WRAP_CHARS).strip()


def _is_valid_chunk_path(url: str) -> bool:
    """True when the URL path ends in a static asset extension (no junk)."""
    return urlsplit(url).path.lower().endswith(VALID_CHUNK_EXTENSIONS)


def _extract_lazy_chunks(text: str, bundle_url: str) -> list[str]:
    """Candidate lazy-chunk URLs (deduped, order preserved).

    A reference carrying a URL ``urlsplit`` cannot parse (``https://[zz]/...``)
    is IGNORED on its own: the remaining candidates of the same bundle still
    come out, one weird URL never silences the whole body.
    """
    candidates: list[str] = []
    seen: set[str] = set()

    def add(url: str) -> None:
        if not url or url in seen:
            return
        try:
            valid = _is_valid_chunk_path(url)
        except ValueError:
            return  # unparsable candidate brought by a reference: ignored
        if valid:
            seen.add(url)
            candidates.append(url)

    for match in WEBPACK_MAP_RE.finditer(text):
        pairs = PAIR_RE.findall(match.group(1))
        if len(pairs) < 2:
            continue
        prefix = _nearest_literal_before(text, match.start())
        suffix = _nearest_js_literal_after(text, match.end())
        try:
            base = (
                _webpack_prefix_base(bundle_url, prefix)
                if prefix
                else bundle_url.rsplit("/", 1)[0] + "/"
            )
        except ValueError:
            continue  # the prefix URL cannot be split: this map's chunks go
        for chunk_id, chunk_hash in pairs:
            try:
                candidate = _clean(base + chunk_id + "." + chunk_hash + suffix)
            except ValueError:
                break  # base cannot be split: the whole map's chunks go
            add(candidate)

    for match in NEXT_CHUNK_RE.finditer(text):
        resolved = _safe_resolve(bundle_url, _sanitize_candidate(match.group(1)))
        if resolved is not None:
            add(resolved)

    for match in DYNAMIC_IMPORT_RE.finditer(text):
        resolved = _safe_resolve(bundle_url, _sanitize_candidate(match.group(1)))
        if resolved is not None:
            add(resolved)

    for match in NEW_URL_META_RE.finditer(text):
        resolved = _safe_resolve(bundle_url, _sanitize_candidate(match.group(1)))
        if resolved is not None:
            add(resolved)

    return candidates


def extract_manifest_entries(
    flows: Sequence[Any],
    *,
    loaded_urls: Iterable[str] = (),
) -> list[ChunkManifestEntry]:
    """Build the chunk/source-map manifest for a sequence of captured flows.

    Args:
        flows: FlowRecord-like objects (or dicts) with ``url``,
            ``response_body`` and ``response_body_truncated`` fields.
        loaded_urls: URLs already seen in the session traffic, used to mark
            ``loaded_in_traffic`` on each candidate.

    Returns:
        Deduplicated entries (by ``chunk_url``), truncated bundles first,
        then one entry per discovered asset with its keyword priority score.
    """
    loaded = normalize_url_set(loaded_urls)
    entries: list[ChunkManifestEntry] = []
    seen_keys: set[tuple[str, str]] = set()

    def add(entry: ChunkManifestEntry) -> None:
        # Inline source maps have no download URL: they stay identifiable per
        # originating bundle instead of being dropped by the empty-URL guard.
        if entry.sourcemap_status == "inline" and not entry.chunk_url:
            key = ("inline-sourcemap", entry.from_asset)
        else:
            if not entry.chunk_url:
                return
            key = (entry.chunk_url, "")
        if key in seen_keys:
            return
        seen_keys.add(key)
        entries.append(entry)

    def was_loaded(url: str) -> bool:
        return url in loaded

    for flow in flows:
        url = _flow_field(flow, "url") or ""
        if not url:
            continue
        body = _body_bytes(flow)
        body_len = len(body) if body is not None else 0
        truncated_flag = _flow_field(flow, "response_body_truncated", False)

        if _is_truncated(truncated_flag, body_len):
            add(
                ChunkManifestEntry(
                    chunk_url=url,
                    from_asset=url,
                    chunk_label=compute_chunk_label(url),
                    priority_score=compute_priority_score(url),
                    loaded_in_traffic=was_loaded(_clean(url)),
                    truncated_in_traffic=True,
                )
            )

        if body is None:
            continue
        text = body.decode("utf-8", errors="replace")

        for ref_url, status in extract_source_map_refs(text, url):
            add(
                ChunkManifestEntry(
                    chunk_url=ref_url,
                    from_asset=url,
                    chunk_label=compute_chunk_label(ref_url) if ref_url else "inline-sourcemap",
                    priority_score=0,
                    loaded_in_traffic=was_loaded(_clean(ref_url)) if ref_url else False,
                    sourcemap_status=status,
                )
            )

        for chunk_url in _extract_lazy_chunks(text, url):
            add(
                ChunkManifestEntry(
                    chunk_url=chunk_url,
                    from_asset=url,
                    chunk_label=compute_chunk_label(chunk_url),
                    priority_score=compute_priority_score(chunk_url),
                    loaded_in_traffic=was_loaded(_clean(chunk_url)),
                )
            )

    return entries