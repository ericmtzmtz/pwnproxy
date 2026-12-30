"""Trust-boundary slicing for minified JavaScript bundles (pure Python).

Detects the client/server trust crossings of a bundle and classifies each one
with static, deterministic signals:

- ``postmessage``: ``window.addEventListener("message", ...)`` / ``onmessage``
  receivers, excluding ``MessageChannel`` polyfill ports (``port1``/``port2``),
  pure-transport ``WebSocket.onmessage`` handlers, ``onmessage`` assignments
  that only CLEAR a listener (``= null``/``undefined``/``false``), and the
  non-cross-origin receivers ``BroadcastChannel`` instances, a worker's own
  ``self`` global and the ``setImmediate`` polyfill target.
- ``chrome_runtime_on_message``: ``chrome/browser.runtime.onMessage|
  onMessageExternal|onConnect`` listeners.
- ``shared_worker``: ``new SharedWorker(...)`` and its port listeners.
- ``ipc_bridge``: ``chrome.runtime.sendMessage``/``connect`` call sites in
  web-reachable contexts (``war_exposed=True`` or content scripts).
- ``custom_event_bridge``: ``CustomEvent``/``addEventListener`` bridges between
  the MAIN and ISOLATED worlds (``__``-prefixed custom names).

When the handler is a named identifier (``addEventListener("message", o)``),
the body is resolved across the WHOLE bundle with
:func:`~pwnproxy.services.cartographer.js_lexer.resolve_callback_hops` (up to
2 hops: the callback plus the validators it calls, even hundreds of KB away).
``callback_resolved_hops`` is ``0`` (unresolved), ``1`` (callback only) or
``2`` (callback + validators). Static signals are computed over the
registration window plus the resolved code:

- ``checks_origin``: a strict comparison against ``*.origin``, a literal
  origin URL or ``sender.id === chrome.runtime.id``. ``e.source`` is NOT an
  origin check.
- ``forwards_to_ipc``: visible forwarding to ``chrome.runtime.sendMessage``,
  ``SharedWorker``, ``port.postMessage`` or ``executeScript``.
- ``nullable_strict_equality_risk``: strict ``===``/``!==`` between two
  potentially-``undefined`` operands (message fields, async IPC answers) with
  no ``typeof``/non-empty guard in the resolved body; comparisons against
  literals, numbers or uppercase constants/enums (``.readyState !==
  WebSocket.OPEN``) are excluded.
"""

from __future__ import annotations

import re

from pwnproxy.services.cartographer.js_lexer import (
    BundleBindingIndex,
    balanced_window,
    index_bundle,
    resolve_callback_hops,
)
from pwnproxy.services.cartographer.schemas import BoundaryEntry, BoundaryType

WINDOW_PRE_CHARS = 220
WINDOW_MAX_CHARS = 750
#: Hard cap of the joined snippet (window + resolved hops) stored in the entry.
MAX_SNIPPET_CHARS = 3200

# ── Detectors ────────────────────────────────────────────────────────────────
#
# The receiver-prefix detectors used to carry a greedy ``([\w$.\[\]]{0,40})``
# receiver group; on word-dense minified bundles that backtracking costs
# O(40·n) per pattern (>150 ms each on an 880 KB recaptcha bundle). The scans
# below are driven by the literal call suffix and rebuild the receiver with a
# bounded backward walk — exactly equivalent match starts and group contents
# (a greedy receiver run ending at the dot is the longest ≤40-char run of
# receiver characters), at C speed. Branch B keeps the ``(?<![\w$.])`` guard
# as an explicit previous-character check.

_ADD_LISTENER_MESSAGE_LIT_RE = re.compile(r"""addEventListener\s*\(\s*["']message["']""")
_ADD_LISTENER_CUSTOM_LIT_RE = re.compile(r"""addEventListener\s*\(\s*["']__[\w.\-:]{1,80}["']""")
_ONMESSAGE_LIT_RE = re.compile(r"\.onmessage\s*=")
#: RHS values of ``X.onmessage =`` that CLEAR a listener instead of
#: registering one (``window.onmessage = null``): they are not boundaries.
_ONMESSAGE_CLEAR_RE = re.compile(r"\s*(?:null|undefined|false)\b")
_RUNTIME_LISTENER_RE = re.compile(r"(?:chrome|browser)\.runtime\.on(?:Message|MessageExternal|Connect)\b")
_ADD_LISTENER_RE = re.compile(r"\.addListener\s*\(")
_SHARED_WORKER_RE = re.compile(r"new\s+SharedWorker\s*\(")
_BROADCAST_CHANNEL_RE = re.compile(r"new\s+BroadcastChannel\s*\(")
_MESSAGE_CHANNEL_RE = re.compile(r"new\s+MessageChannel\s*\(")
_IPC_SEND_RE = re.compile(r"(?:chrome|browser)\.runtime\.(?:sendMessage|connect)\s*\(")
_CUSTOM_EVENT_RE = re.compile(r"""new\s+CustomEvent\s*\(\s*["']([^"']{1,80})["']""")


def _receiver_start(source: str, dot_pos: int) -> int:
    """Start of the ``[\\w$.\\[\\]]{0,40}`` receiver run before the dot at *dot_pos*.

    Mirrors the greedy receiver group of the detector patterns: the longest
    run of receiver characters (word chars, ``$``, ``.``, ``[``, ``]``) of at
    most 40 characters ending right before *dot_pos*.
    """
    i = dot_pos
    limit = max(0, dot_pos - 40)
    while i > limit:
        ch = source[i - 1]
        if not (ch.isalnum() or ch in "_$.[]"):
            break
        i -= 1
    return i


def _branch_b_blocked(prev: str) -> bool:
    """True when the standalone-call branch's ``(?<![\\w$.])`` lookbehind rejects *prev*."""
    return bool(prev) and (prev.isalnum() or prev in "_$.")


def _iter_add_message_listener(source: str):
    """Yield ``(start, end, receiver)`` per ``X.addEventListener("message", …)``.

    Branch A (``.`` before the call) carries the receiver; branch B
    (standalone call, not preceded by a word char/``$``/``.``) carries an
    empty receiver. *end* is the end of the ``addEventListener("message"``
    literal — where the handler argument starts.
    """
    for match in _ADD_LISTENER_MESSAGE_LIT_RE.finditer(source):
        pos = match.start()
        end = match.end()
        prev = source[pos - 1] if pos > 0 else ""
        if prev == ".":
            start = _receiver_start(source, pos - 1)
            yield start, end, source[start : pos - 1]
        elif not _branch_b_blocked(prev):
            yield pos, end, ""


def _iter_onmessage(source: str):
    """Yield ``(start, end, receiver)`` per ``X.onmessage =`` assignment."""
    for match in _ONMESSAGE_LIT_RE.finditer(source):
        dot = match.start()
        start = _receiver_start(source, dot)
        yield start, match.end(), source[start:dot]


def _onmessage_clears_listener(source: str, end: int) -> bool:
    """True when the assignment ending at *end* assigns a listener-clearing value.

    ``window.onmessage = null`` / ``= undefined`` / ``= false`` removes a
    handler; it does not register a trust boundary. Real handlers — named
    identifiers, inline functions, ``this`` (a DOM ``EventListener``) — are
    kept: only the three falsy literals are excluded, matched as whole words
    so ``falsey``/``nullable`` still count as handlers.
    """
    return bool(_ONMESSAGE_CLEAR_RE.match(source, end))


def _iter_add_custom_listener(source: str):
    """Yield match starts per ``X.addEventListener("__custom", …)``.

    Callers only read the start offset; the receiver/name groups of the
    original pattern were never consumed.
    """
    for match in _ADD_LISTENER_CUSTOM_LIT_RE.finditer(source):
        pos = match.start()
        prev = source[pos - 1] if pos > 0 else ""
        if prev == ".":
            yield _receiver_start(source, pos - 1)
        elif not _branch_b_blocked(prev):
            yield pos

#: Event names that are standard DOM events, not world-bridge customs.
_STANDARD_EVENTS = frozenset(
    {
        "click", "message", "load", "error", "change", "submit", "focus", "blur",
        "input", "keydown", "keyup", "keypress", "mousedown", "mouseup", "mousemove",
        "scroll", "resize", "DOMContentLoaded", "contextmenu", "dragstart", "drop",
        "touchstart", "touchend", "animationend", "transitionend", "hashchange",
        "popstate", "storage", "visibilitychange", "pagehide", "pageshow",
        "beforeunload", "unload", "abort", "canplay", "progress", "play", "pause",
        "ended", "wheel", "select", "copy", "paste", "cut", "drag", "dragenter",
        "dragleave", "dragover", "mouseover", "mouseout", "pointerdown", "pointerup",
    }
)

# ── Signal patterns ──────────────────────────────────────────────────────────

_ORIGIN_LEFT_RE = re.compile(r"\b\w+\.origin\b\s*(?:===|!==|==|!=)")
_ORIGIN_RIGHT_RE = re.compile(r"(?:===|!==|==|!=)\s*\b\w+\.origin\b")
_SENDER_ID_RE = re.compile(r"\bsender\.id\b\s*(?:===|!==|==|!=)")
_LITERAL_URL_STRICT_RE = re.compile(r"""(?:===|!==|==|!=)\s*["'`][a-z][a-z0-9+.-]*://[^"'`]+["'`]""")
_IPC_FORWARD_RE = re.compile(
    r"chrome\.runtime\.(?:sendMessage|connect)\s*\(|new\s+SharedWorker\b|\.postMessage\s*\(|executeScript"
)
_EXECUTE_SCRIPT_RE = re.compile(r"\bexecuteScript\b")

_STRICT_EQ_RE = re.compile(
    r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[[^\]]*\])*)\s*(===|!==)\s*"
    r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[[^\]]*\])*)"
)
_LITERAL_KEYWORDS = frozenset({"true", "false", "null", "undefined", "NaN", "Infinity"})
_UPPER_CONST_RE = re.compile(r"[A-Z][A-Z0-9_]*$")
_NUMBER_RE = re.compile(r"\d[\d_]*")


# ── Handler parsing ──────────────────────────────────────────────────────────


def _parse_handler(source: str, pos: int) -> tuple[str, str]:
    """Return ``(callback_name, handler_kind)`` for the code starting at *pos*.

    *handler_kind* is ``"named"`` for a bare identifier argument/assignment,
    ``"inline"`` for a function expression, or ``"other"``.
    """
    i = pos
    n = len(source)
    while i < n and source[i] in " \t\r\n,":
        i += 1
    if i >= n:
        return "", "other"
    if source[i] == "(":
        return "", "inline"
    start = i
    while i < n and (source[i].isalnum() or source[i] in "_$"):
        i += 1
    if i > start:
        name = source[start:i]
        # Reserved words are never callback identifiers: ``function (e) {...}``
        # and ``async (e) => ...`` are inline handlers, not named callbacks.
        if name in ("function", "async", "class", "new", "typeof", "void", "return"):
            return "", "inline"
        return name, "named"
    return "", "other"


def _receiver_last_ident(receiver: str) -> str:
    parts = re.split(r"[.\[\]]", receiver)
    return parts[-1] if parts else ""


# ── Receiver classification ──────────────────────────────────────────────────


def _port_receiver_class(source: str) -> str:
    """MessageChannel polyfill ports are noise; SharedWorker ports are boundaries."""
    if _MESSAGE_CHANNEL_RE.search(source):
        return "skip"
    if _SHARED_WORKER_RE.search(source):
        return "shared_worker"
    return "postmessage"


def _is_broadcast_channel_receiver(receiver: str, source: str, match_start: int | None) -> bool:
    """True when *receiver* is a ``BroadcastChannel`` instance.

    Three shapes count: the receiver chain names ``BroadcastChannel``
    outright, the receiver variable is assigned ``new BroadcastChannel(...)``
    anywhere in the bundle (minified names make the assignment the only
    reliable link), or an inline ``new BroadcastChannel(...).addEventListener``
    / ``.onmessage`` expression — whose receiver walk stops at ``)`` and
    yields ``""`` — has the construction right before the match.
    """
    if "BroadcastChannel" in receiver:
        return True
    last = _receiver_last_ident(receiver) if receiver else ""
    if last and re.search(rf"\b{re.escape(last)}\b\s*=\s*new\s+BroadcastChannel\s*\(", source):
        return True
    if not last and match_start is not None:
        prior = source[max(0, match_start - 160) : match_start]
        return bool(_BROADCAST_CHANNEL_RE.search(prior))
    return False


def _is_noise_receiver(receiver: str, source: str, match_start: int | None = None) -> bool:
    """True for receivers that carry no cross-origin ``postMessage`` boundary.

    - a worker's own global: ``self.addEventListener("message", ...)`` only
      ever receives from the thread that created the worker, never from an
      arbitrary origin;
    - the ``setImmediate`` polyfill target (``setImmediate$`` and its
      bundler-suffixed spellings): its message listener just drains a local
      callback queue;
    - a ``BroadcastChannel`` instance: same-origin channel traffic between
      cooperating contexts of one app, not a cross-origin trust crossing.
    """
    if receiver.strip() == "self":
        return True
    last = _receiver_last_ident(receiver) if receiver else ""
    if last.startswith("setImmediate"):
        return True
    return _is_broadcast_channel_receiver(receiver, source, match_start)


def _classify_onmessage(receiver: str, source: str, match_start: int) -> str:
    last = _receiver_last_ident(receiver)
    if last in ("port1", "port2", "port"):
        return _port_receiver_class(source)
    if _is_noise_receiver(receiver, source, match_start):
        return "skip"
    # Pure-transport WebSocket handler: `sock = new WebSocket(...)` followed by
    # `sock.onmessage = ...` within the previous 400 characters.
    if last:
        prior = source[max(0, match_start - 400) : match_start]
        if re.search(r"new\s+WebSocket\s*\(", prior):
            assign_re = re.compile(rf"\b{re.escape(last)}\b\s*=\s*new\s+WebSocket\s*\(")
            if assign_re.search(prior):
                return "skip"
    return "postmessage"


def _classify_add_message_listener(
    receiver: str, source: str, match_start: int | None = None
) -> str:
    last = _receiver_last_ident(receiver) if receiver else ""
    if last in ("port1", "port2", "port"):
        return _port_receiver_class(source)
    if _is_noise_receiver(receiver, source, match_start):
        return "skip"
    return "postmessage"


# ── Static signals ───────────────────────────────────────────────────────────


def _checks_origin(snippet: str) -> bool:
    """True on a real origin/allowlist check; ``e.source === win`` does NOT count."""
    if _ORIGIN_LEFT_RE.search(snippet):
        return True
    if _ORIGIN_RIGHT_RE.search(snippet):
        return True
    if _SENDER_ID_RE.search(snippet):
        return True
    return bool(_LITERAL_URL_STRICT_RE.search(snippet))


def _forwards_to_ipc(snippet: str) -> bool:
    return bool(_IPC_FORWARD_RE.search(snippet))


def _is_constant_operand(operand: str) -> bool:
    """True for literals, pure numbers and uppercase constants/enums (``WebSocket.OPEN``)."""
    if operand in _LITERAL_KEYWORDS:
        return True
    if _NUMBER_RE.fullmatch(operand):
        return True
    parts = [p for p in re.split(r"[.\[\]]", operand) if p]
    return bool(parts) and bool(_UPPER_CONST_RE.match(parts[-1]))


def _has_nullability_guard(snippet: str, operands: list[str]) -> bool:
    """True when any operand has a typeof / non-empty / non-null guard."""
    for operand in operands:
        head = re.split(r"[.\[\]]", operand)[0]
        names = [operand] if not head or head == operand else [operand, head]
        for name in names:
            pattern = re.escape(name)
            guards = (
                rf"typeof\s+{pattern}\s*===?\s*[\"']string[\"']",
                rf"typeof\s+{pattern}\s*!==?\s*[\"']undefined[\"']",
                rf"{pattern}\s*\.\s*length\s*(?:>|>=)\s*[0-9]",
                rf"Boolean\s*\(\s*{pattern}\s*\)",
                rf"{pattern}\s*!=\s*null",
                rf"{pattern}\s*!==?\s*[\"'][\"']",
                rf"\b{pattern}\b\s*&&",
            )
            for guard in guards:
                if re.search(guard, snippet):
                    return True
    return False


def _nullable_strict_equality_risk(snippet: str) -> bool:
    """Strict === / !== between two nullable operands without a nullability guard.

    Excludes comparisons against literals, numbers and uppercase
    constants/enums (``e.readyState !== WebSocket.OPEN``, ``s.OPEN``,
    ``Node.ELEMENT_NODE``).
    """
    for match in _STRICT_EQ_RE.finditer(snippet):
        left, right = match.group(1), match.group(3)
        if _is_constant_operand(left) or _is_constant_operand(right):
            continue
        if _has_nullability_guard(snippet, [left, right]):
            continue
        return True
    return False


# ── Snippet assembly ─────────────────────────────────────────────────────────


def _make_snippet(
    source: str,
    offset: int,
    callback_name: str,
    index: BundleBindingIndex | None,
) -> tuple[str, str, int]:
    """Registration window + resolved hop code. Returns ``(snippet, name, hops)``."""
    _start, _end, window = balanced_window(source, offset, WINDOW_PRE_CHARS, WINDOW_MAX_CHARS)
    if not callback_name or index is None:
        return window, callback_name, 0
    resolved, hops = resolve_callback_hops(
        source, index, callback_name, anchor_offset=offset, max_hops=2, max_total_chars=2400
    )
    if not resolved:
        return window, callback_name, 0  # unresolved: name kept, hops = 0
    snippet = f"{window}\n{resolved}"
    if len(snippet) > MAX_SNIPPET_CHARS:
        snippet = snippet[:MAX_SNIPPET_CHARS]
    return snippet, callback_name, min(hops, 2)


def _risk_level(
    boundary_type: BoundaryType,
    war_exposed: bool,
    checks_origin: bool,
    forwards: bool,
    nullable_risk: bool,
    snippet: str,
) -> str:
    sender_checked = bool(_SENDER_ID_RE.search(snippet)) or "chrome.runtime.id" in snippet
    exec_script_issue = (
        boundary_type == "chrome_runtime_on_message"
        and bool(_EXECUTE_SCRIPT_RE.search(snippet))
        and not sender_checked
    )
    if (war_exposed and not checks_origin) or nullable_risk or exec_script_issue:
        return "high"
    if checks_origin and not nullable_risk and not exec_script_issue and not forwards:
        return "low"
    return "medium"


# ── Public API ───────────────────────────────────────────────────────────────


def slice_boundaries(
    source: str,
    source_asset: str = "",
    *,
    war_exposed: bool = False,
    bundle_index: BundleBindingIndex | None = None,
) -> list[BoundaryEntry]:
    """Detect and classify every trust boundary crossing of one JS bundle."""
    if not source:
        return []

    index: BundleBindingIndex | None = bundle_index
    entries: list[BoundaryEntry] = []
    seen_offsets: set[tuple[str, int]] = set()

    def ensure_index() -> None:
        nonlocal index
        if index is None:
            index = index_bundle(source)

    def add(
        boundary_type: BoundaryType,
        offset: int,
        callback_name: str,
        hops: int,
        snippet: str,
    ) -> None:
        key = (boundary_type, offset)
        if key in seen_offsets:
            return
        seen_offsets.add(key)
        checks_origin = _checks_origin(snippet)
        forwards = _forwards_to_ipc(snippet)
        nullable_risk = _nullable_strict_equality_risk(snippet)
        entries.append(
            BoundaryEntry(
                boundary_type=boundary_type,
                source_asset=source_asset,
                offset=offset,
                callback_name=callback_name,
                callback_resolved_hops=hops,
                war_exposed=war_exposed,
                checks_origin=checks_origin,
                forwards_to_ipc=forwards,
                nullable_strict_equality_risk=nullable_risk,
                risk=_risk_level(
                    boundary_type, war_exposed, checks_origin, forwards, nullable_risk, snippet
                ),
                slice_snippet=snippet,
            )
        )

    def resolve_and_slice(offset: int, handler_pos: int) -> tuple[str, str, int]:
        name, kind = _parse_handler(source, handler_pos)
        if kind == "named":
            ensure_index()
        return _make_snippet(source, offset, name, index)

    # -- postMessage receivers -------------------------------------------------
    for start, end, receiver in _iter_add_message_listener(source):
        classification = _classify_add_message_listener(receiver, source, start)
        if classification == "skip":
            continue
        snippet, callback_name, hops = resolve_and_slice(start, end)
        boundary_type: BoundaryType = (
            "shared_worker" if classification == "shared_worker" else "postmessage"
        )
        add(boundary_type, start, callback_name, hops, snippet)

    for start, end, receiver in _iter_onmessage(source):
        if _onmessage_clears_listener(source, end):
            continue  # clears a listener, does not register a trust boundary
        classification = _classify_onmessage(receiver, source, start)
        if classification == "skip":
            continue
        snippet, callback_name, hops = resolve_and_slice(start, end)
        boundary_type: BoundaryType = (
            "shared_worker" if classification == "shared_worker" else "postmessage"
        )
        add(boundary_type, start, callback_name, hops, snippet)

    # -- chrome.runtime listeners -----------------------------------------------
    for match in _RUNTIME_LISTENER_RE.finditer(source):
        tail = source[match.end() : match.end() + 80]
        add_listener = _ADD_LISTENER_RE.search(tail)
        handler_pos = match.end() + add_listener.end() if add_listener else match.end()
        snippet, callback_name, hops = resolve_and_slice(match.start(), handler_pos)
        add("chrome_runtime_on_message", match.start(), callback_name, hops, snippet)

    # -- SharedWorker construction -----------------------------------------------
    for match in _SHARED_WORKER_RE.finditer(source):
        _s, _e, snippet = balanced_window(source, match.start(), WINDOW_PRE_CHARS, WINDOW_MAX_CHARS)
        add("shared_worker", match.start(), "", 0, snippet)

    # -- IPC bridges (web-reachable contexts only) ---------------------------------
    if war_exposed:
        for match in _IPC_SEND_RE.finditer(source):
            _s, _e, snippet = balanced_window(
                source, match.start(), WINDOW_PRE_CHARS, WINDOW_MAX_CHARS
            )
            add("ipc_bridge", match.start(), "", 0, snippet)

    # -- Custom-event world bridges ---------------------------------------------------
    for match in _CUSTOM_EVENT_RE.finditer(source):
        if match.group(1) in _STANDARD_EVENTS:
            continue
        _s, _e, snippet = balanced_window(
            source, match.start(), WINDOW_PRE_CHARS, WINDOW_MAX_CHARS
        )
        add("custom_event_bridge", match.start(), "", 0, snippet)

    for start in _iter_add_custom_listener(source):
        _s, _e, snippet = balanced_window(
            source, start, WINDOW_PRE_CHARS, WINDOW_MAX_CHARS
        )
        add("custom_event_bridge", start, "", 0, snippet)

    entries.sort(key=lambda entry: entry.offset)
    return entries