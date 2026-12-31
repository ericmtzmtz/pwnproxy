"""Anonymous control for access-control findings (31-dic-2026).

A validator stored finding 21 -- "confirmed BOLA", high severity -- on
``GET /api/Feedbacks/``, a list that is **public**: the very same request
without any session answered the same body. The control had even been run
earlier and was ignored. A prompt rule cannot hold that; this module is the
enforcement.

What it does, in one pure function (:func:`check_anonymous_control`):

- **Applies only when** the finding is ``confirmed``, the method is ``GET`` or
  ``HEAD``, and the finding is an access-control one (IDOR/BOLA/cross-user).
  Tentative or inferred findings, other classes and mutating methods
  (``POST``/``PUT``/``PATCH``/``DELETE``) are never blocked -- and a mutating
  request is never suggested to be repeated without a session, because it could
  change data.
- The access-control class is decided with the **existing** vocabulary
  (:mod:`pwnproxy.services.pwnagent.task_variety`), fed with the finding's
  technique and scanner: no second vocabulary.
- Both replay task ids (``access_task_id``, ``anonymous_task_id``) are required.
- The server reads both tasks itself (never the model's pasted data) and
  requires: both completed replays; the same method and URL (normalized like
  ``url_sent``, so a finding on ``/x?id=5`` matches its replay) as each other
  and as the finding; an equal ``request_sha256`` on both (same method, full
  URL with its query, same body -- a missing hash is refused); the access one
  with ``session_sent`` true and the anonymous one with ``session_sent`` false;
  ``same_identity`` not true on the access task (an **unchanged** template
  replayed with the owner's own session); the access answer 2xx; and the
  anonymous answer **not** 2xx with an equal body hash (the resource is public,
  so this is not cross-user access -- the message adds that if the data is
  sensitive the right finding is missing authentication).

Also here, because the route and the gate share them:
:func:`body_sha256` -- the canonical hash of a response body --,
:func:`request_sha256` -- the hash of the request sent, never headers --,
:func:`url_key` -- the resource comparison form -- and
:func:`access_control_class` -- "is this finding an access-control one", built
on ``task_variety``.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse as urlparsed

from pwnproxy.services.pwnagent.task_variety import classify_text

__all__ = [
    "ACCESS_CONTROL_CLASS",
    "ControlOutcome",
    "body_sha256",
    "check_anonymous_control",
    "gated_method",
    "request_sha256",
    "url_key",
]

#: The class of :data:`task_variety.VARIETY_CLASSES` that names IDOR/BOLA/
#: cross-user access. The gate looks for this exact class, so no second
#: vocabulary is ever consulted.
ACCESS_CONTROL_CLASS = "access_control"

#: Methods whose anonymous control is never demanded: a mutating request
#: repeated without a session could change data on the target.
SAFE_METHODS: tuple[str, ...] = ("GET", "HEAD")

#: Longest response body hashed (bytes). A huge answer is hashed as it comes
#: (it is memory the route already holds) but a multi-megabyte stream would
#: cost time on every replay; beyond the cap the hash is simply not computed.
_MAX_HASH_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class ControlOutcome:
    """Result of the gate: ``ok`` or a refusal ``message``."""

    ok: bool
    message: str | None = None


def _canonical(value: Any) -> Any:
    """Recursively sort object keys so key order never matters in the hash."""
    if isinstance(value, Mapping):
        return {str(key): _canonical(value[key]) for key in sorted(value, key=str)}
    if isinstance(value, list):
        return [_canonical(item) for item in value]
    return value


def body_sha256(body: Any) -> str | None:
    """SHA-256 (hex) of a full response *body*, canonical when it is JSON.

    For valid JSON the hash is computed over a canonical form -- sorted keys
    and no extra whitespace (``json.dumps(..., sort_keys=True,
    separators=(",", ":"))``) -- so two answers with the same data but a
    different key order hash equal. Anything else (bytes, text, malformed
    JSON) is hashed byte for byte as given. Never raises: an unusable body
    yields ``None``.
    """
    if body is None:
        return None
    try:
        if isinstance(body, (bytes, bytearray)):
            raw = bytes(body)
        elif isinstance(body, str):
            raw = body.encode("utf-8", errors="replace")
        else:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8", errors="replace")
        if len(raw) > _MAX_HASH_BYTES:
            return None
        text_value = raw.decode("utf-8", errors="ignore").strip()
        if text_value:
            try:
                parsed = json.loads(text_value)
            except ValueError:
                parsed = None
            if parsed is not None:
                raw = json.dumps(
                    _canonical(parsed), ensure_ascii=False, separators=(",", ":"), sort_keys=True
                ).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()
    except (TypeError, ValueError, UnicodeError):
        return None


def access_control_class(technique: Any, scanner: Any) -> str:
    """Class of a finding from its technique and scanner, in the shared vocabulary.

    Feeds :func:`task_variety.classify_text` with the finding's ``technique``
    (the most specific field) and then its ``scanner``: the finding is
    access-control when that returns :data:`ACCESS_CONTROL_CLASS`.
    """
    parts: list[str] = []
    for value in (technique, scanner):
        if isinstance(value, str) and value.strip():
            parts.append(value.strip())
    for part in parts:
        matched = classify_text(part)
        if matched is not None:
            return matched
    return "other"


def gated_method(method: Any) -> bool:
    """Whether a method can demand an anonymous control (GET/HEAD only)."""
    return isinstance(method, str) and method.upper() in SAFE_METHODS


def url_key(url: Any) -> str:
    """Comparable form of a finding/replay URL, with userinfo, query and fragment removed.

    The replay task stores ``url_sent`` through the same normalization
    (:func:`pwnproxy.transport.rest.flow_replay.url_without_secrets`), so the
    finding's URL must be normalized the same way before comparing: a finding
    on ``/x?id=5`` would otherwise never match its replay's ``/x``. Trailing
    ``/`` is dropped too, so ``/x`` and ``/x/`` compare equal.

    This is a *resource* comparison, not a request comparison: two replays of
    ``/x?id=5`` and ``/x?id=6`` have the same key, which is exactly why the
    gate also requires the two replays' ``request_sha256`` to be equal.
    """
    if not isinstance(url, str):
        return ""
    text_value = url.strip()
    if not text_value:
        return ""
    try:
        parsed = urlparsed(text_value)
    except ValueError:
        return text_value.rstrip("/")
    if parsed.scheme and parsed.netloc and "@" in parsed.netloc:
        parsed = parsed._replace(netloc=parsed.netloc.rsplit("@", 1)[1])
    clean = parsed._replace(query="", fragment="").geturl()
    return clean.rstrip("/") if clean.endswith("/") else clean


def request_sha256(method: Any, url: Any, body: Any) -> str | None:
    """SHA-256 (hex) of the request actually sent: method + full URL + body.

    Never a header: the session must not influence the hash (the access and
    anonymous replays differ exactly in their headers). The URL is the full
    final one, query included, so ``?id=5`` and ``?id=6`` hash differently.
    A body that is bytes is hashed as is; text is UTF-8 encoded. Never raises:
    an unusable input yields ``None``.
    """
    try:
        method_text = str(method or "").strip().upper()
        url_text = str(url or "").strip()
        if not method_text or not url_text:
            return None
        if body is None:
            raw_body = b""
        elif isinstance(body, (bytes, bytearray)):
            raw_body = bytes(body)
        elif isinstance(body, str):
            raw_body = body.encode("utf-8", errors="replace")
        else:
            raw_body = json.dumps(body, ensure_ascii=False).encode("utf-8", errors="replace")
        digest = hashlib.sha256()
        digest.update(method_text.encode("ascii", errors="ignore"))
        digest.update(b"\n")
        digest.update(url_text.encode("utf-8", errors="replace"))
        digest.update(b"\n")
        digest.update(raw_body)
        return digest.hexdigest()
    except (TypeError, ValueError, UnicodeError):
        return None


def _task_field(task: Mapping[str, Any], name: str) -> Any:
    """Read *name* from a task item, from its ``result`` first, then its config."""
    result = task.get("result")
    if isinstance(result, Mapping) and name in result:
        return result[name]
    config = task.get("config")
    if isinstance(config, Mapping) and name in config:
        return config[name]
    return task.get(name)


def _status(task: Mapping[str, Any]) -> int | None:
    value = _task_field(task, "status_code")
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _is_2xx(status: int | None) -> bool:
    return status is not None and 200 <= status < 300


def check_anonymous_control(
    *,
    finding: Mapping[str, Any],
    access_task: Mapping[str, Any] | None,
    anonymous_task: Mapping[str, Any] | None,
    access_task_id: Any,
    anonymous_task_id: Any,
) -> ControlOutcome:
    """Enforce the anonymous control on a confirming access-control finding.

    Pure: every fact comes from the finding and the two replay task payloads
    the caller already read server-side. Never raises; a refusal is an
    :class:`ControlOutcome` with an actionable message for the model.
    """
    confidence = str(finding.get("confidence") or "").lower()
    method = str(finding.get("method") or "")
    klass = access_control_class(finding.get("technique"), finding.get("scanner"))
    if confidence != "confirmed" or not gated_method(method) or klass != ACCESS_CONTROL_CLASS:
        return ControlOutcome(ok=True)

    if access_task_id is None and anonymous_task_id is None:
        return ControlOutcome(
            ok=False,
            message=(
                "a confirmed access-control finding on GET/HEAD needs an anonymous "
                "control: replay the request twice with replay_flow (same flow, same "
                "method), once as is (access_task_id) and once with the without_session "
                "flag (anonymous_task_id), then cite both task ids in access_task_id and "
                "anonymous_task_id. The control proves the data is not public."
            ),
        )
    if access_task_id is None or anonymous_task_id is None:
        missing = "access_task_id" if access_task_id is None else "anonymous_task_id"
        return ControlOutcome(
            ok=False,
            message=(
                f"a confirmed access-control finding on GET/HEAD needs both replay task "
                f"ids: {missing} is missing. Replay the request with replay_flow for the "
                "access answer and with the without_session flag for the anonymous one, and "
                "cite both task ids."
            ),
        )
    if access_task is None or anonymous_task is None:
        which = "access_task_id" if access_task is None else "anonymous_task_id"
        return ControlOutcome(
            ok=False,
            message=(
                f"{which} does not name a replay task of this session: read it back with "
                "get_task and cite a completed replay_flow task id."
            ),
        )
    for label, task in (("access_task_id", access_task), ("anonymous_task_id", anonymous_task)):
        if str(task.get("type") or "") != "repeater":
            return ControlOutcome(
                ok=False,
                message=f"{label} must be a replay task (repeater), not a {task.get('type') or 'unknown'} task.",
            )
        if str(task.get("status") or "") != "completed":
            return ControlOutcome(
                ok=False,
                message=f"{label} is not a completed replay task (status {task.get('status') or 'unknown'}).",
            )

    access_method = str(_task_field(access_task, "method_sent") or _task_field(access_task, "method") or "")
    anonymous_method = str(
        _task_field(anonymous_task, "method_sent") or _task_field(anonymous_task, "method") or ""
    )
    if access_method.upper() != anonymous_method.upper():
        return ControlOutcome(
            ok=False,
            message=(
                "access_task_id and anonymous_task_id must replay the same method "
                f"({access_method or '?'} vs {anonymous_method or '?'})."
            ),
        )
    if method.upper() != access_method.upper():
        return ControlOutcome(
            ok=False,
            message=(
                "access_task_id must replay the finding's own method "
                f"({method or '?'} vs {access_method or '?'})."
            ),
        )

    finding_url = url_key(finding.get("url"))
    access_url = url_key(_task_field(access_task, "url_sent"))
    anonymous_url = url_key(_task_field(anonymous_task, "url_sent"))
    if not finding_url or access_url != finding_url or anonymous_url != finding_url:
        return ControlOutcome(
            ok=False,
            message=(
                "access_task_id and anonymous_task_id must replay the finding's own URL "
                f"({finding_url or '?'}); got {access_url or '?'} and {anonymous_url or '?'}."
            ),
        )

    access_request = _task_field(access_task, "request_sha256")
    anonymous_request = _task_field(anonymous_task, "request_sha256")
    if not isinstance(access_request, str) or not access_request:
        return ControlOutcome(
            ok=False,
            message=(
                "access_task_id carries no request_sha256: it was not recorded by this "
                "replay route. Replay the request with replay_flow and cite the new task id."
            ),
        )
    if not isinstance(anonymous_request, str) or not anonymous_request:
        return ControlOutcome(
            ok=False,
            message=(
                "anonymous_task_id carries no request_sha256: it was not recorded by this "
                "replay route. Replay it with the without_session flag and cite the new task id."
            ),
        )
    if access_request != anonymous_request:
        return ControlOutcome(
            ok=False,
            message=(
                "access_task_id and anonymous_task_id are different requests "
                "(request_sha256 differs): both replays must send the same method, full URL "
                "(query included) and body -- only the session may differ."
            ),
        )
    if _task_field(access_task, "session_sent") is not True:
        return ControlOutcome(
            ok=False,
            message=(
                "access_task_id was not sent with a session (session_sent is not true): "
                "replay the finding's request with its session first."
            ),
        )
    if _task_field(anonymous_task, "session_sent") is not False:
        return ControlOutcome(
            ok=False,
            message=(
                "anonymous_task_id was sent with a session: replay it with "
                "the without_session flag set, so the anonymous control carries no session."
            ),
        )
    if _task_field(access_task, "same_identity") is True:
        return ControlOutcome(
            ok=False,
            message=(
                "access_task_id replayed the template unchanged with the owner's own "
                "session (same_identity is true, target_changed is false): re-send it with "
                "the other user's resource (a changed URL, path, query or body, which "
                "reports same_identity null), or with a session of the other user, so the "
                "answer proves cross-user access."
            ),
        )

    access_status = _status(access_task)
    if not _is_2xx(access_status):
        return ControlOutcome(
            ok=False,
            message=(
                f"access_task_id did not answer 2xx (status {access_status if access_status is not None else '?'}): "
                "a finding needs a successful access answer to be confirmed."
            ),
        )

    anonymous_status = _status(anonymous_task)
    if _is_2xx(anonymous_status):
        access_hash = _task_field(access_task, "body_sha256")
        anonymous_hash = _task_field(anonymous_task, "body_sha256")
        if isinstance(access_hash, str) and access_hash and access_hash == anonymous_hash:
            return ControlOutcome(
                ok=False,
                message=(
                    "the anonymous replay answered 2xx with the same body: the resource "
                    "is public, this is not cross-user access. If the data is sensitive "
                    "the right finding is missing authentication -- report it as missing "
                    "authentication, not as access control."
                ),
            )
    return ControlOutcome(ok=True)
