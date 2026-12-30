"""Cartographer query/body builders shared by both MCP paths.

Split out of ``server.py`` with the flag-coercion helpers they rely on:
``run_cartographer``/``get_app_map``/``get_app_tree`` (FastMCP) and
``handle_call`` (JSON-RPC) build through these functions, so they can never
drift apart. ``cartographer_tools.py`` holds the registrations.
"""

from __future__ import annotations

from typing import Any


def build_cartographer_run_body(
    *,
    fetch_static_assets: bool = False,
    use_llm: bool = False,
    max_llm_slices: int = 40,
    max_static_requests: int = 35,
) -> dict[str, Any]:
    """Build the ``POST /cartographer/run`` body shared by both MCP paths.

    ``run_cartographer`` (FastMCP) and ``handle_call`` (JSON-RPC) must send the
    same body, so both go through this one builder. ``extension_dir`` is never
    part of it: the MCP token is the ``agent`` one and the API rejects an
    extension directory from any scope but ``full`` (design D6), so the tool
    must not even offer it — a human passes it through
    ``pwnproxy cartographer run --extension-dir``.
    """
    return {
        "fetch_static_assets": fetch_static_assets,
        "use_llm": use_llm,
        "max_llm_slices": max_llm_slices,
        "max_static_requests": max_static_requests,
    }


def _coerce_flag(value: Any) -> Any:
    """Coerce a boolean-ish MCP argument for the wire.

    The texts ``true``/``false`` (any case, trimmed) become their booleans —
    ``bool("false")`` would be ``True``, INVERTING what the caller asked.
    Real booleans pass through; ANY other value travels untouched so the
    server answers its own ``422`` instead of MCP guessing.
    """
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return value


def _given(value: Any) -> bool:
    """Whether *value* was GIVEN at all (as opposed to left out).

    ``None`` and a BLANK text (spaces/tabs only) are the absence of the
    argument — exactly like an empty ``kind``/``host``: nothing travels and
    the server default answers. Anything else (including ``"true"``/
    ``"false"`` texts and garbage) counts as given.
    """
    if value is None:
        return False
    return not (isinstance(value, str) and not value.strip())


def _flag_param(value: Any) -> Any:
    """What ``include_hidden``/``include_discarded`` travel as.

    Not given (``None`` or a blank text), and anything coercing to ``False``
    (including the text ``false``), omit the parameter — the server default
    is ``False`` anyway; anything else (including garbage) is sent as-is.
    """
    if not _given(value):
        return None
    coerced = _coerce_flag(value)
    if coerced is False:
        return None
    return coerced


def build_cartographer_map_params(
    *,
    section: str = "all",
    risk: str = "",
    kind: str = "",
    host: str = "",
    category: str = "",
    include_hidden: Any = False,
    include_discarded: Any = False,
    limit: int = 100,
    offset: int = 0,
    run_id: str = "",
    tested: Any = None,
) -> dict[str, Any]:
    """Build the ``GET /cartographer/map`` query params shared by both MCP paths.

    ``section``, ``limit`` and ``offset`` are always sent; ``risk``, ``kind``,
    ``host``, ``category`` and ``run_id`` are omitted when empty (or ``None``);
    ``include_hidden`` / ``include_discarded`` go through :func:`_flag_param`
    (the ``true``/``false`` texts mean themselves, garbage reaches the server
    to be rejected there); and ``tested`` only when it was GIVEN (a blank
    text is the absence of the argument; otherwise coerced by
    :func:`_coerce_flag`, ``False`` STILL sent — it is a filter), so an
    unfiltered request carries no empty filter values.
    """
    params: dict[str, Any] = {"section": section, "limit": limit, "offset": offset}
    if risk:
        params["risk"] = risk
    if kind:
        params["kind"] = kind
    if host:
        params["host"] = host
    if category:
        params["category"] = category
    hidden = _flag_param(include_hidden)
    if hidden is not None:
        params["include_hidden"] = hidden
    discarded = _flag_param(include_discarded)
    if discarded is not None:
        params["include_discarded"] = discarded
    if run_id:
        params["run_id"] = run_id
    if _given(tested):
        params["tested"] = _coerce_flag(tested)
    return params


def build_cartographer_tree_params(
    *,
    node: str = "",
    category: str = "",
    include_hidden: Any = False,
    include_discarded: Any = False,
    risk: str = "",
    kind: str = "",
    host: str = "",
    limit: int = 100,
    offset: int = 0,
    run_id: str = "",
    tested: Any = None,
) -> dict[str, Any]:
    """Build the ``GET /cartographer/tree`` query params shared by both MCP paths.

    Same omission rule as :func:`build_cartographer_map_params`: ``limit`` and
    ``offset`` always travel; ``node`` (absent = root), ``category``, ``risk``,
    ``kind``, ``host`` and ``run_id`` are omitted when empty (or ``None``);
    ``include_hidden`` / ``include_discarded`` go through :func:`_flag_param`
    and ``tested`` through :func:`_coerce_flag` (sent even when ``False``).
    """
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    if node:
        params["node"] = node
    if category:
        params["category"] = category
    hidden = _flag_param(include_hidden)
    if hidden is not None:
        params["include_hidden"] = hidden
    discarded = _flag_param(include_discarded)
    if discarded is not None:
        params["include_discarded"] = discarded
    if risk:
        params["risk"] = risk
    if kind:
        params["kind"] = kind
    if host:
        params["host"] = host
    if run_id:
        params["run_id"] = run_id
    if _given(tested):
        params["tested"] = _coerce_flag(tested)
    return params


def build_discard_list_params(
    *,
    status: str = "",
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    """Build the ``GET /cartographer/discards`` query params shared by both MCP paths.

    ``limit`` and ``offset`` are always sent; ``status`` is omitted when empty
    (all statuses, pending first). The default page is 50 (not the API's 200)
    so the whole answer fits an agent's context.
    """
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    if status:
        params["status"] = status
    return params


def build_discard_body(*, node: str, reason: str, detail: str = "") -> dict[str, Any]:
    """Build the ``POST /cartographer/discards`` body shared by both MCP paths.

    ``node`` and ``reason`` always travel; an empty ``detail`` is omitted.
    """
    body: dict[str, Any] = {"node": node, "reason": reason}
    if detail:
        body["detail"] = detail
    return body
