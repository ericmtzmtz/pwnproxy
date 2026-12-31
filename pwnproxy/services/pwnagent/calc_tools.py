"""Closed deterministic transforms for the specialist tools (design D14).

``transform_data`` and ``compare_flows`` are pure functions: no network, no
LLM, no expression evaluator, and no regular expression supplied by the model
(a catastrophic-backtracking payload would hang the loop). Every code path
here is plain Python string / JSON / hashing work.

The input is capped at :data:`CALC_MAX_INPUT_BYTES` (64 KB, UTF-8) per call:
a tool argument that large is refused before any decoding, and an encoded
field that decodes to more is refused too (a base64 blob cannot be used to
smuggle past the cap).

Decoding a JWT never checks the signature: the answer says so explicitly with
``signature_verified: false`` so a model cannot mistake the decoded claims for
proven ones.

Errors are :class:`CalcError` with a message that names the problem and never
echoes the offending value (it may carry a secret).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import urllib.parse
from collections.abc import Sequence
from typing import Any, Literal

#: 64 KB cap on the total input of one call (UTF-8 bytes).
CALC_MAX_INPUT_BYTES = 64 * 1024

#: How deep JSON nesting is walked before refusing: a 10k-deep array from the
#: model would blow the recursion limit.
MAX_JSON_DEPTH = 64

#: Cap on nodes visited while diffing two JSON documents.
MAX_JSON_NODES = 20_000

#: Cap on the decoded bytes of one transform (base64/hex/url decoding).
MAX_DECODED_BYTES = CALC_MAX_INPUT_BYTES

#: Supported ``transform_data`` operations (closed vocabulary).
TRANSFORM_OPERATIONS: tuple[str, ...] = (
    "base64_decode",
    "base64_encode",
    "url_decode",
    "url_encode",
    "hex_decode",
    "hex_encode",
    "hash",
    "jwt_decode",
    "json_extract",
)

#: Base64 alphabet (standard + url-safe) AFTER the trailing ``=`` are stripped.
_BASE64_CHARS_RE = re.compile(r"[A-Za-z0-9+/_-]+")

TransformOperation = Literal[
    "base64_decode",
    "base64_encode",
    "url_decode",
    "url_encode",
    "hex_decode",
    "hex_encode",
    "hash",
    "jwt_decode",
    "json_extract",
]


class CalcError(ValueError):
    """A closed-transform refusal; the message never carries the input value."""


def _byte_len(value: str) -> int:
    return len(value.encode("utf-8"))


def check_input_size(*values: str) -> None:
    """Refuse a call whose total input text exceeds :data:`CALC_MAX_INPUT_BYTES`."""
    total = sum(_byte_len(value) for value in values)
    if total > CALC_MAX_INPUT_BYTES:
        raise CalcError(
            f"input too large: {total} bytes (limit {CALC_MAX_INPUT_BYTES})"
        )


# ── Encodings ────────────────────────────────────────────────────────────────


def _b64(text: str) -> bytes:
    """Decode URL-safe or standard base64, tolerating missing padding.

    Only characters from the base64 alphabets are accepted: anything else
    is refused instead of silently ignored by the decoder.
    """
    cleaned = text.strip()
    if not cleaned:
        return b""
    stripped = cleaned.rstrip("=")
    if not _BASE64_CHARS_RE.fullmatch(stripped):
        raise CalcError("invalid base64 input")
    if len(cleaned) - len(stripped) > 2:
        raise CalcError("invalid base64 input")
    padded = stripped + "=" * (-len(stripped) % 4)
    data = padded.encode("ascii")
    try:
        if "-" in padded or "_" in padded:
            # urlsafe_b64decode has no ``validate`` kwarg; the alphabet check
            # above already refused anything outside the expected chars.
            raw = base64.urlsafe_b64decode(data)
        else:
            raw = base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        raise CalcError("invalid base64 input") from None
    if len(raw) > MAX_DECODED_BYTES:
        raise CalcError(f"decoded value too large: more than {MAX_DECODED_BYTES} bytes")
    return raw


def _hex_decode(text: str) -> bytes:
    cleaned = "".join(text.split())
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned:
        return b""
    if len(cleaned) % 2 != 0:
        raise CalcError("invalid hex input: odd number of digits")
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        raise CalcError("invalid hex input") from None
    if len(raw) > MAX_DECODED_BYTES:
        raise CalcError(f"decoded value too large: more than {MAX_DECODED_BYTES} bytes")
    return raw


def _as_text(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


# ── JWT (never verified) ─────────────────────────────────────────────────────


def _jwt_segment(segment: str) -> Any:
    """Decode one JWT segment (b64url JSON); ``None`` when it is not JSON."""
    raw = _b64(segment)
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None


def decode_jwt(token: str) -> dict[str, Any]:
    """Decode a JWT's header and claims WITHOUT checking the signature.

    Answers ``signature_verified: false`` always, plus ``parts`` and whether
    the signature segment is present. Raises :class:`CalcError` when the token
    does not have the three dot-separated shape.
    """
    token = token.strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise CalcError("not a JWT: expected three dot-separated segments")
    header = _jwt_segment(parts[0])
    payload = _jwt_segment(parts[1])
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise CalcError("not a JWT: header or payload is not a JSON object")
    return {
        "signature_verified": False,
        "note": "Signature was NOT verified: these claims are decoded data only.",
        "header": header,
        "payload": payload,
        "has_signature": bool(parts[2]),
    }


# ── JSON extraction by path (no expressions) ─────────────────────────────────


def _split_path(path: str) -> list[Any]:
    """Split a simple JSON path (``a.b[0].c``) into steps; no expressions.

    Supports dot-separated keys and ``[N]`` integer indexes. An empty path is
    the whole document. Leading ``$.`` / ``$`` is tolerated.
    """
    cleaned = path.strip()
    if cleaned in ("", "$"):
        return []
    if cleaned.startswith("$."):
        cleaned = cleaned[2:]
    elif cleaned.startswith("$"):
        cleaned = cleaned[1:]
    steps: list[Any] = []
    current = ""
    index = 0
    while index < len(cleaned):
        char = cleaned[index]
        if char == ".":
            if current:
                steps.append(current)
                current = ""
            index += 1
        elif char == "[":
            if current:
                steps.append(current)
                current = ""
            close = cleaned.find("]", index + 1)
            if close == -1:
                raise CalcError("invalid path: unclosed '['")
            token = cleaned[index + 1 : close].strip()
            if not token.lstrip("-").isdigit():
                raise CalcError("invalid path: index must be an integer")
            steps.append(int(token))
            index = close + 1
        else:
            current += char
            index += 1
    if current:
        steps.append(current)
    return steps


def extract_json_path(document: Any, path: str) -> Any:
    """Walk *document* by *path* (keys and integer indexes); error if missing."""
    steps = _split_path(path)
    node = document
    for step in steps:
        if isinstance(step, int):
            if not isinstance(node, list):
                raise CalcError("path step indexes a non-list value")
            if step < -len(node) or step >= len(node):
                raise CalcError("path index out of range")
            node = node[step]
        else:
            if not isinstance(node, dict):
                raise CalcError("path step reads a key from a non-object value")
            if step not in node:
                raise CalcError("path key not found")
            node = node[step]
    return node


def parse_json_document(text: str) -> Any:
    """Parse JSON text with a nesting cap (a 10k-deep array is refused)."""
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        raise CalcError("input is not valid JSON") from None
    check_depth(document)
    return document


def check_depth(node: Any, depth: int = 0) -> None:
    """Refuse JSON nested deeper than :data:`MAX_JSON_DEPTH`."""
    if depth > MAX_JSON_DEPTH:
        raise CalcError(f"JSON nested deeper than {MAX_JSON_DEPTH} levels")
    if isinstance(node, dict):
        children: Sequence[Any] = list(node.values())
    elif isinstance(node, list):
        children = node
    else:
        return
    for child in children:
        check_depth(child, depth + 1)


# ── transform_data ───────────────────────────────────────────────────────────


def transform_data(
    operation: TransformOperation, value: str, *, path: str = "", algorithm: str = "sha256"
) -> dict[str, Any]:
    """Run one closed transform over *value* and return a JSON-able result.

    Args:
        operation: One of :data:`TRANSFORM_OPERATIONS`.
        value: Input text (already size-checked by the caller as a whole).
        path: JSON path for ``json_extract`` (ignored otherwise).
        algorithm: Hash algorithm for ``hash`` (``md5``, ``sha1``, ``sha256``,
            ``sha512``).

    Returns:
        A dict with the operation's own fields. Decodes set ``truncated`` when
        the decoded text had to be cut to the output budget; JWT always sets
        ``signature_verified: False``.
    """
    check_input_size(value, path)
    if operation == "base64_encode":
        return {"operation": operation, "result": base64.b64encode(value.encode("utf-8")).decode("ascii")}
    if operation == "base64_decode":
        return {"operation": operation, "result": _as_text(_b64(value))}
    if operation == "url_encode":
        return {"operation": operation, "result": urllib.parse.quote(value, safe="")}
    if operation == "url_decode":
        return {"operation": operation, "result": urllib.parse.unquote(value)}
    if operation == "hex_encode":
        return {"operation": operation, "result": value.encode("utf-8").hex()}
    if operation == "hex_decode":
        return {"operation": operation, "result": _as_text(_hex_decode(value))}
    if operation == "hash":
        name = algorithm.strip().lower()
        if name not in {"md5", "sha1", "sha256", "sha512"}:
            raise CalcError("unsupported hash algorithm")
        digest = hashlib.new(name, value.encode("utf-8")).hexdigest()
        return {"operation": operation, "algorithm": name, "result": digest}
    if operation == "jwt_decode":
        return {"operation": operation, **decode_jwt(value)}
    if operation == "json_extract":
        document = parse_json_document(value)
        return {"operation": operation, "path": path, "result": extract_json_path(document, path)}
    raise CalcError("unsupported operation")


# ── compare_flows (structural JSON diff) ─────────────────────────────────────


def _json_leaf(value: Any) -> bool:
    return not isinstance(value, dict | list)


def structural_diff(
    left: Any, right: Any, *, path: str = "$", budget: list[int] | None = None
) -> list[dict[str, Any]]:
    """List structural differences between two decoded JSON documents.

    Each row names the JSON-path where they diverge, the kind of change
    (``type``, ``value``, ``added`` or ``removed``) and both sides. Visiting
    stops at :data:`MAX_JSON_NODES` nodes so a huge document cannot loop.

    Args:
        left: First document.
        right: Second document.
        path: Current JSON path (root ``$``).
        budget: Mutable node counter shared across recursive calls.

    Returns:
        A list of difference rows; empty when the documents are equal.
    """
    counter = budget if budget is not None else [0]
    counter[0] += 1
    if counter[0] > MAX_JSON_NODES:
        raise CalcError(f"JSON diff visited more than {MAX_JSON_NODES} nodes")
    diffs: list[dict[str, Any]] = []
    if isinstance(left, dict) and isinstance(right, dict):
        for key in sorted(set(left) | set(right)):
            child = f"{path}.{key}"
            if key not in left:
                diffs.append({"path": child, "change": "added", "right": right[key]})
            elif key not in right:
                diffs.append({"path": child, "change": "removed", "left": left[key]})
            else:
                diffs.extend(structural_diff(left[key], right[key], path=child, budget=counter))
        return diffs
    if isinstance(left, list) and isinstance(right, list):
        length = max(len(left), len(right))
        for index in range(length):
            child = f"{path}[{index}]"
            if index >= len(left):
                diffs.append({"path": child, "change": "added", "right": right[index]})
            elif index >= len(right):
                diffs.append({"path": child, "change": "removed", "left": left[index]})
            else:
                diffs.extend(structural_diff(left[index], right[index], path=child, budget=counter))
        return diffs
    if type(left) is not type(right) and not (
        isinstance(left, int | float)
        and isinstance(right, int | float)
        and not isinstance(left, bool)
        and not isinstance(right, bool)
    ):
        diffs.append(
            {
                "path": path,
                "change": "type",
                "left": left,
                "right": right,
            }
        )
        return diffs
    if left != right:
        diffs.append({"path": path, "change": "value", "left": left, "right": right})
    return diffs


def _header_value(headers: Any, name: str) -> str | None:
    """Case-insensitive lookup of *name* in a flow's header map."""
    if not isinstance(headers, dict):
        return None
    needle = name.lower()
    for key, value in headers.items():
        if isinstance(key, str) and key.lower() == needle:
            return str(value)
    return None


def _body_bytes(body: Any) -> int:
    if isinstance(body, str):
        return len(body.encode("utf-8"))
    if body is None:
        return 0
    return len(str(body).encode("utf-8"))


def _try_json_body(body: Any, truncated: Any) -> Any | None:
    """Decode a body as JSON only when it was not truncated and parses.

    A truncated body is not the whole document: diffing its structure would
    report differences that are only the cut. ``None`` means "not JSON".
    """
    if not isinstance(body, str) or not body.strip() or truncated is True:
        return None
    try:
        document = json.loads(body)
    except (ValueError, RecursionError):
        return None
    try:
        check_depth(document)
    except CalcError:
        return None
    return document


def compare_flows(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    """Compare two flow projections (already redacted by the caller).

    Reports status, response headers (added / removed / changed), body size,
    duration and — when both bodies are complete JSON documents — a
    structural diff of the parsed documents.
    """
    raw_left = left.get("response_headers")
    raw_right = right.get("response_headers")
    left_headers: dict[str, Any] = raw_left if isinstance(raw_left, dict) else {}
    right_headers: dict[str, Any] = raw_right if isinstance(raw_right, dict) else {}
    left_names = {str(k).lower(): str(k) for k in left_headers}
    right_names = {str(k).lower(): str(k) for k in right_headers}
    header_added = [right_names[k] for k in sorted(right_names) if k not in left_names]
    header_removed = [left_names[k] for k in sorted(left_names) if k not in right_names]
    header_changed = []
    for key in sorted(set(left_names) & set(right_names)):
        lv = str(left_headers[left_names[key]])
        rv = str(right_headers[right_names[key]])
        if lv != rv:
            header_changed.append({"header": right_names[key], "left": lv, "right": rv})

    left_len = _body_bytes(left.get("response_body"))
    right_len = _body_bytes(right.get("response_body"))
    left_doc = _try_json_body(left.get("response_body"), left.get("response_body_truncated"))
    right_doc = _try_json_body(right.get("response_body"), right.get("response_body_truncated"))
    json_diff: list[dict[str, Any]] | None = None
    if left_doc is not None and right_doc is not None:
        json_diff = structural_diff(left_doc, right_doc)

    return {
        "left": left.get("id"),
        "right": right.get("id"),
        "status": {"left": left.get("status_code"), "right": right.get("status_code")},
        "duration_ms": {
            "left": left.get("duration_ms"),
            "right": right.get("duration_ms"),
            "delta": _duration_delta(left.get("duration_ms"), right.get("duration_ms")),
        },
        "body_bytes": {"left": left_len, "right": right_len, "delta": right_len - left_len},
        "headers": {
            "added": header_added,
            "removed": header_removed,
            "changed": header_changed,
        },
        "json_structure": json_diff,
    }


def _duration_delta(left: Any, right: Any) -> float | None:
    if isinstance(left, bool) or isinstance(right, bool):
        return None
    if isinstance(left, int | float) and isinstance(right, int | float):
        return round(float(right) - float(left), 3)
    return None


__all__ = [
    "CALC_MAX_INPUT_BYTES",
    "MAX_DECODED_BYTES",
    "MAX_JSON_DEPTH",
    "MAX_JSON_NODES",
    "TRANSFORM_OPERATIONS",
    "CalcError",
    "TransformOperation",
    "check_depth",
    "check_input_size",
    "compare_flows",
    "decode_jwt",
    "extract_json_path",
    "parse_json_document",
    "structural_diff",
    "transform_data",
]
