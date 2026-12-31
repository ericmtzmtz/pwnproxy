"""Server-computed coverage of a pwnagent run (design D6, tasks.md 2.8).

``coverage`` crosses the application tree of the active session (in scope and
without active discards) with the ``done`` work task hosts of the run. A host
counts as covered when it is in the map, in scope, not discarded, and has at
least one ``work`` task in ``done``. It does NOT mean the host was tested in
full: the label is "hosts with finished work", never "safe" or "complete".

Contract (``contracts/board-api.md`` section 4)::

    GET /api/v1/pwnagent/coverage?run_id=   (any token; no run_id = active run; 404 unknown)

    {
      "run_id": "r-1",
      "available": true,
      "reason": null,
      "hosts": { "covered": 3, "total": 5, "percent": 60.0 },
      "gaps": [{ "host": "api.shop.test", "reason": "No finished task" }],
      "gaps_total": 2
    }

Without a map (no cartographer run of the session) ``available`` is
``false`` with its own ``reason`` and ``hosts``/``gaps``/``gaps_total`` are
``null`` -- "no data", never ``0 %``. A map with no in-scope host answers the
same, with its own reason.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from pwnproxy.services.cartographer.storage import NodeNotFound
from pwnproxy.services.hunt.sanitize import normalize_host
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.session.manager import ScopeConfig

#: Up to this many gaps travel in the answer (``gaps_total`` carries the rest).
GAPS_LIMIT = 10

#: Reasons the contract publishes for the "no data" answers.
NO_MAP_REASON = "No application map for this session"
NO_IN_SCOPE_HOSTS_REASON = "The application map has no in-scope host"
GAP_REASON_NO_FINISHED_TASK = "No finished task"

#: Hosts exposed by one tree read page: a category with more hosts than this
#: is paginated with ``offset`` until every page is read.
_TREE_PAGE = 1000


@dataclass(frozen=True)
class MapHost:
    """One host of the application tree, plus whether an active discard covers it."""

    host: str
    discarded: bool = False


def _normalize(host: str | None) -> str:
    """Normalized host for display (case, default port of a scheme, path)."""
    return normalize_host(host or "")


def host_key(host: str | None) -> str:
    """Comparison key of a host: case -, default port gone.

    ``normalize_host`` only strips a default port when the input carries the
    scheme (``https://host:443`` -> ``host``), while task and map hosts are
    bare ``host[:port]``. To make a default port count the same as no port,
    normalize through both schemes and keep the shortest form whose port is
    the scheme's default: ``api.shop.test:443`` -> ``api.shop.test``,
    ``api.shop.test:80`` -> ``api.shop.test``, ``api.shop.test:8443`` stays
    ``api.shop.test:8443`` and ``API.shop.test`` -> ``api.shop.test``.
    """
    if not host:
        return ""
    text = str(host).strip()
    if not text:
        return ""
    forms = {normalize_host(text), normalize_host(f"https://{text}"), normalize_host(f"http://{text}")}
    forms.discard("")
    if not forms:
        return ""
    return min(forms, key=len)


def host_in_scope(scope: ScopeConfig, host: str) -> bool:
    """Whether *host* is in scope, using the strict verdict of the target policy.

    Delegates to :func:`pwnproxy.services.pwnagent.orchestrator.host_scope_refusal`
    so the coverage and the task-creation gate share ONE verdict: the host is
    in scope when either ``https://<host>`` or ``http://<host>`` passes
    ``ScopeConfig.target_blocked_reason`` (a scope that is off or has no
    include rule refuses everything, never accepts all).
    """
    from pwnproxy.services.pwnagent.orchestrator import host_scope_refusal

    key = host_key(host) or host
    return host_scope_refusal(scope, key) is None


def done_work_hosts(tasks: Sequence[dict[str, Any]]) -> set[str]:
    """Comparison keys of the hosts with a ``kind = "work"`` task in ``done``.

    ONE helper for both the digest (``orchestrator._collect_coverage``) and
    ``collect_coverage``: the run's tasks are read once and the same rule
    (work kind, done status, a host) decides which hosts count as finished.
    """
    return {
        host_key(str(task.get("host")))
        for task in tasks
        if task.get("kind") == "work"
        and task.get("status") == "done"
        and task.get("host")
    }


def compute_coverage(
    *,
    run_id: str,
    hosts_in_map: list[MapHost] | None,
    scope: ScopeConfig,
    done_work_hosts: Iterable[str],
    gaps_limit: int = GAPS_LIMIT,
) -> dict[str, Any]:
    """Pure coverage of *run_id* over the hosts that go in *the map*.

    Args:
        run_id: The run this coverage describes.
        hosts_in_map: Every host the cartographer map shows (with its active
            discard flag); ``None`` when the session has no map run.
        scope: The session's LIVE scope.
        done_work_hosts: The hosts that have at least one ``kind = "work"``
            task in ``done`` in this run (compared by :func:`host_key` on both
            sides, so ``API.shop.test`` or a default-port host counts as the
            same host).
        gaps_limit: How many gaps to include in ``gaps``.

    Returns:
        The contract's coverage object (section 4).
    """
    if hosts_in_map is None:
        return {
            "run_id": run_id,
            "available": False,
            "reason": NO_MAP_REASON,
            "hosts": None,
            "gaps": None,
            "gaps_total": None,
        }
    candidates: list[str] = []
    seen: set[str] = set()
    for item in hosts_in_map:
        key = host_key(item.host)
        if not key or item.discarded or not host_in_scope(scope, key):
            continue
        if key in seen:
            continue
        seen.add(key)
        candidates.append(key)
    done = {host_key(host) for host in done_work_hosts}
    if not candidates:
        return {
            "run_id": run_id,
            "available": False,
            "reason": NO_IN_SCOPE_HOSTS_REASON,
            "hosts": None,
            "gaps": None,
            "gaps_total": None,
        }
    covered = [host for host in candidates if host in done]
    gaps = [
        {"host": host, "reason": GAP_REASON_NO_FINISHED_TASK}
        for host in candidates
        if host not in done
    ]
    total = len(candidates)
    return {
        "run_id": run_id,
        "available": True,
        "reason": None,
        "hosts": {
            "covered": len(covered),
            "total": total,
            "percent": round(100.0 * len(covered) / total, 1),
        },
        "gaps": gaps[:gaps_limit],
        "gaps_total": len(gaps),
    }


async def _host_children(cartographer_storage: Any, category_id: str) -> list[dict[str, Any]]:
    """Every host child of one category, paginated when over ``_TREE_PAGE``."""
    children: list[dict[str, Any]] = []
    offset = 0
    while True:
        try:
            level = await cartographer_storage.get_tree(
                node=category_id, limit=_TREE_PAGE, offset=offset
            )
        except NodeNotFound:
            return children
        page = [child for child in level.get("children", []) if isinstance(child, dict)]
        children.extend(page)
        total = level.get("total_children")
        if not isinstance(total, int) or len(children) >= total or not page:
            return children
        offset += len(page)


async def read_map_hosts(cartographer_storage: Any) -> list[MapHost] | None:
    """Every host of the application tree, or ``None`` when there is no map run.

    Reads the tree root (categories) and, for each category, its host-level
    children (paginated when a category has more than one page of hosts). A
    host node whose ``discard`` annotation is an ACTIVE discard is marked
    ``discarded``: proposed discards do not count (a host is "without discard"
    only when an active discard covers it). Only a missing category node
    (``NodeNotFound``) is skipped; any other read error propagates.
    """
    root = await cartographer_storage.get_tree(limit=_TREE_PAGE)
    if not root.get("has_run"):
        return None
    hosts: dict[str, MapHost] = {}
    for child in root.get("children", []):
        category_id = child.get("id") if isinstance(child, dict) else None
        if not isinstance(category_id, str):
            continue
        for host_child in await _host_children(cartographer_storage, category_id):
            host_value = host_child.get("host")
            host = host_value if isinstance(host_value, str) and host_value else None
            if not host:
                continue
            discard = host_child.get("discard")
            active = isinstance(discard, dict) and discard.get("status") == "active"
            previous = hosts.get(host)
            hosts[host] = MapHost(host=host, discarded=active or (previous.discarded if previous else False))
    return list(hosts.values())


async def collect_coverage(
    service: PwnAgentService,
    cartographer_storage: Any,
    scope: ScopeConfig,
    *,
    run_id: str,
) -> dict[str, Any]:
    """Read the data and compute :func:`compute_coverage` for *run_id*.

    Reads the run's tasks (one list) and the map hosts (tree), then delegates
    the arithmetic to the pure function. The hosts with finished work come
    from the shared :func:`done_work_hosts` (same helper the digest uses).
    """
    tasks = (await service.list_tasks(run_id)).item["tasks"]
    hosts = await read_map_hosts(cartographer_storage) if cartographer_storage is not None else None
    return compute_coverage(
        run_id=run_id,
        hosts_in_map=hosts,
        scope=scope,
        done_work_hosts=done_work_hosts(tasks),
    )


__all__ = [
    "GAPS_LIMIT",
    "GAP_REASON_NO_FINISHED_TASK",
    "NO_IN_SCOPE_HOSTS_REASON",
    "NO_MAP_REASON",
    "MapHost",
    "collect_coverage",
    "compute_coverage",
    "done_work_hosts",
    "host_in_scope",
    "read_map_hosts",
]
