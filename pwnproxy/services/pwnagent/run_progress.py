"""Server-decided progress of a pwnagent run (pure marks, never model text).

A model cannot fake progress: this module derives it from the rows the server
already stores, and a run that only chats, creates tasks or closes tasks with
no evidence leaves the mark unchanged.

A mark (:class:`ProgressMark`) is four SETS of stable keys -- never counts, so
a key that vanishes is not progress and a re-run that rediscovers the same
thing is not either. The four sets:

``evidence_tasks``
    ``done`` tasks that produced new evidence, judged by the ONE rule the
    repeat cutoff already uses
    (:func:`pwnproxy.services.pwnagent.task_lines.line_states`,
    ``LineState.evidenced``): a closed ``candidate`` task linked to a live
    candidate, or a task closed on a line whose confirmed evidence falls
    inside the task's own window.
``coverage``
    one key per investigation line already tested:
    ``host|METHOD route|class``, read from
    :func:`pwnproxy.services.pwnagent.task_lines.line_of` on the run's finished
    work, kept only for the hosts coverage reports as covered
    (:func:`pwnproxy.services.pwnagent.coverage.compute_coverage` crossed with
    :func:`pwnproxy.services.pwnagent.coverage.done_work_hosts`). The route is
    the normalised one, so ``/api/BasketItems/5`` and ``/api/BasketItems/6``
    are the same key and a second route on the same class is new progress. A
    covered host whose finished work has no line at all is keyed ``host|`` --
    no class is invented.
``candidates``
    ``"<id>:<status>"`` of every chain candidate of the run, so a new candidate
    or a status change counts.
``reviews``
    ``"<id>:<verdict>"`` of every review row whose verdict is recorded.

The module is NOT wired: nothing calls it yet.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from pwnproxy.services.pwnagent.coverage import collect_coverage, done_work_hosts
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.task_lines import line_of, line_states
from pwnproxy.services.session.manager import ScopeConfig

#: The JSON shape version of :class:`ProgressMark`. Bumping it rejects marks
#: written by an older shape instead of reading them as an empty one.
MARK_VERSION = 1

_FIELDS = ("evidence_tasks", "coverage", "candidates", "reviews")


def _sorted_unique(items: Iterable[str]) -> tuple[str, ...]:
    """The mark's canonical key form: deduplicated and sorted."""
    return tuple(sorted({str(item) for item in items if str(item)}))


@dataclass(frozen=True)
class ProgressMark:
    """Server-computed snapshot of what a run has produced so far.

    Every field is a sorted tuple of stable string keys; equality of two
    marks is equality of these four sets.
    """

    evidence_tasks: tuple[str, ...] = ()
    coverage: tuple[str, ...] = ()
    candidates: tuple[str, ...] = ()
    reviews: tuple[str, ...] = ()

    def keys(self) -> frozenset[str]:
        """Every key of the mark, namespaced by set, as one flat set."""
        return frozenset(
            [
                *(f"evidence_task:{key}" for key in self.evidence_tasks),
                *(f"coverage:{key}" for key in self.coverage),
                *(f"candidate:{key}" for key in self.candidates),
                *(f"review:{key}" for key in self.reviews),
            ]
        )

    def to_json(self) -> str:
        """Serialise the mark (stable key order, ASCII only)."""
        return json.dumps(
            {
                "version": MARK_VERSION,
                "evidence_tasks": list(self.evidence_tasks),
                "coverage": list(self.coverage),
                "candidates": list(self.candidates),
                "reviews": list(self.reviews),
            },
            sort_keys=True,
            separators=(",", ":"),
        )

    @classmethod
    def from_json(cls, raw: str) -> ProgressMark:
        """Parse a mark written by :meth:`to_json`.

        Raises:
            ValueError: *raw* is not a JSON object, its ``version`` is not
                :data:`MARK_VERSION`, or a field is not a list of strings.
        """
        try:
            loaded = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"not a progress mark: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ValueError("not a progress mark: expected an object")
        version = loaded.get("version")
        if version != MARK_VERSION:
            raise ValueError(f"unsupported progress mark version {version!r}")
        values: dict[str, tuple[str, ...]] = {}
        for field in _FIELDS:
            raw_list = loaded.get(field)
            if not isinstance(raw_list, list) or not all(
                isinstance(item, str) for item in raw_list
            ):
                raise ValueError(f"progress mark field {field!r} must be a list of strings")
            values[field] = _sorted_unique(raw_list)
        return cls(**values)


def _task_evidence_ids(
    tasks: Sequence[dict[str, Any]],
    candidates: Sequence[Mapping[str, Any]],
    finding_evidence: Sequence[Mapping[str, Any]],
) -> list[str]:
    """Ids of the ``done`` tasks the repeat cutoff counts as evidenced.

    The ONE rule is :func:`pwnproxy.services.pwnagent.task_lines.line_states`
    (``LineState.evidenced``); this only reads its result, it does not decide
    again. Tasks on no line (undetermined) have no class and can never be
    evidenced.
    """
    states = line_states(
        tasks, findings=finding_evidence, candidates=candidates, reopened_lines=None
    )
    evidenced: list[str] = []
    for state in states.values():
        evidenced.extend(state.evidenced)
    return evidenced


def _line_key_text(key: tuple[str, str, str, str]) -> str:
    """``host|METHOD route|class`` of one normalised line key."""
    method, host, route, failure_class = key
    return f"{host}|{method} {route}|{failure_class}"


def _coverage_keys(
    coverage: Mapping[str, Any] | None, tasks: Sequence[dict[str, Any]]
) -> list[str]:
    """``host|METHOD route|class`` of every line already tested.

    The line comes from :func:`pwnproxy.services.pwnagent.task_lines.line_of`
    on the run's finished work tasks, so the route is already normalised:
    ``/api/BasketItems/5`` and ``/api/BasketItems/6`` are one key. Only hosts
    coverage reports as covered count (the ``hosts`` section of
    :func:`pwnproxy.services.pwnagent.coverage.compute_coverage`, crossed with
    :func:`pwnproxy.services.pwnagent.coverage.done_work_hosts`). A covered
    host whose finished work has no line at all still counts, keyed
    ``"<host>|"`` -- the host is recorded without inventing a class.
    """
    if not isinstance(coverage, Mapping) or not coverage.get("available"):
        return []
    totals = coverage.get("hosts")
    if not isinstance(totals, Mapping) or not isinstance(totals.get("covered"), int):
        return []
    if totals["covered"] <= 0:
        return []
    done = done_work_hosts(tasks)
    if not done:
        return []
    lines: dict[str, set[str]] = {host: set() for host in done}
    for task in tasks:
        if task.get("kind") != "work" or task.get("status") != "done":
            continue
        key = line_of(task)
        if key is None or key[1] not in lines:
            continue
        lines[key[1]].add(_line_key_text(key))
    keys: list[str] = []
    for host in sorted(lines):
        keys.extend(sorted(lines[host]) if lines[host] else [f"{host}|"])
    return keys


def _candidate_keys(candidates: Sequence[Mapping[str, Any]]) -> list[str]:
    """``"<id>:<status>"`` of every chain candidate of the run."""
    keys: list[str] = []
    for candidate in candidates:
        candidate_id = candidate.get("id")
        if candidate_id is None:
            continue
        status = str(candidate.get("status") or "").strip().lower()
        if not status:
            continue
        keys.append(f"{candidate_id}:{status}")
    return keys


def _review_keys(tasks: Sequence[dict[str, Any]]) -> list[str]:
    """``"<id>:<verdict>"`` of every review row whose verdict is recorded."""
    keys: list[str] = []
    for task in tasks:
        if str(task.get("kind") or "work") != "review":
            continue
        verdict = task.get("verdict")
        if not isinstance(verdict, str) or not verdict.strip():
            continue
        keys.append(f"{str(task.get('id'))}:{verdict.strip().lower()}")
    return keys


def compute_progress(
    *,
    tasks: Sequence[dict[str, Any]],
    candidates: Sequence[Mapping[str, Any]],
    coverage: Mapping[str, Any] | None,
    finding_evidence: Sequence[Mapping[str, Any]] = (),
) -> ProgressMark:
    """The run's progress mark from the rows the server already stores.

    Args:
        tasks: Every task item of the run (``PwnAgentService.list_tasks``).
        candidates: Every chain candidate of the run
            (``HuntService.list_candidates``).
        coverage: The coverage object of
            :func:`pwnproxy.services.pwnagent.coverage.compute_coverage` (or
            ``None`` when the session has no map).
        finding_evidence: The session's findings with timestamps (the
            ``finding_evidence`` rows of the digest), used only by the repeat
            cutoff's evidence rule. Empty means no finding confirms a line, so
            only an explicit ``candidate`` close can be evidenced.
    """
    return ProgressMark(
        evidence_tasks=_sorted_unique(_task_evidence_ids(tasks, candidates, finding_evidence)),
        coverage=_sorted_unique(_coverage_keys(coverage, tasks)),
        candidates=_sorted_unique(_candidate_keys(candidates)),
        reviews=_sorted_unique(_review_keys(tasks)),
    )


def made_progress(before: ProgressMark | None, after: ProgressMark) -> bool:
    """Whether *after* contains a key *before* does not.

    ``before=None`` (a run with no earlier mark) counts as progress only when
    *after* is not empty. Losing keys is never progress: a mark that shrinks
    answers ``False``. A key's value changing (a candidate status moving
    ``proposed -> rejected``) answers ``True``, because the new ``id:status``
    key was not present before.
    """
    if before is None:
        return bool(after.keys())
    return bool(after.keys() - before.keys())


async def collect_progress(
    service: PwnAgentService,
    cartographer_storage: Any,
    scope: ScopeConfig,
    *,
    run_id: str,
    hunt: Any = None,
    finding_evidence: Sequence[Mapping[str, Any]] = (),
) -> ProgressMark:
    """Read the data and compute :func:`compute_progress` for *run_id*.

    Mirrors :func:`pwnproxy.services.pwnagent.coverage.collect_coverage`: the
    same reads, the same signature style. ``hunt`` is the session's
    ``HuntService`` (the candidate read); ``None`` leaves the candidate set
    empty rather than failing the read -- a missing reader only knows less.
    """
    tasks = (await service.list_tasks(run_id)).item["tasks"]
    candidates: list[dict[str, Any]] = []
    if hunt is not None:
        candidates = list((await hunt.list_candidates(run_id)).item["candidates"])
    coverage = await collect_coverage(service, cartographer_storage, scope, run_id=run_id)
    return compute_progress(
        tasks=tasks,
        candidates=candidates,
        coverage=coverage,
        finding_evidence=finding_evidence,
    )


__all__ = [
    "MARK_VERSION",
    "ProgressMark",
    "collect_progress",
    "compute_progress",
    "made_progress",
]
