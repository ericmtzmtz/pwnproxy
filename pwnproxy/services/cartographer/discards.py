"""Pure discard rules for the cartographer view (D19, J2a).

No SQL and no engine here: :mod:`pwnproxy.services.cartographer.storage`
reads the live discard rows (``proposed``/``active``) and hands them over as
:class:`LiveDiscard` values; the CPU work (coverage index and row placement)
runs in ``asyncio.to_thread`` just like the cached view build.

Contract (D19):

- **Key**: ``host`` + the prefix stored in the table, split on ``/`` and NEVER
  recanonicalized. A discard covers a host when the host matches and those raw
  segments are a prefix of the row's canonical segments (``/api`` never covers
  ``/apiary``); an empty prefix covers the whole host.
- **Placement** (one per request, shared by ``get_map`` and ``get_tree``): the
  hosts of a row are its ``candidate_hosts`` (``[""]`` when it has none).
  No host covered -> the cached record itself; every host covered -> the row
  is discarded (kept on its original host with its full candidate list),
  except when the request opens a host/path node whose host is one of the
  row's candidates: the row is placed on that host taking that candidate's
  ``host``/``host_source``/``category``/``source_asset``. Some hosts covered ->
  a new record keeping only the remaining candidates in their order; when the
  primary host was covered it moves to the first remaining candidate and takes
  its attributes, recalculating ``can_target`` (the rest of the row stays the
  union of the group). Only moved rows recalculate their D12 sort key, and
  with the cached view frequencies (rarity is never recomputed).
- **Annotations**: the ``discard`` of a node or row is the most specific
  active discard covering it, else the most specific ``proposed`` one, else
  ``None``; its ``node`` is the id of the discarded branch in the displayed
  category.
- **New rows**: a discarded row covered by several active discards is new only
  when it is new for ALL of them (``first_run_ordinal`` strictly after the
  ordinal of each ``decided_run_id``); if none saw it and one of the runs is
  unknown (explicit ``run_id`` read or ``decided_run_id`` not among the runs
  read) the state is unknown and the total is ``None``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from pwnproxy.services.cartographer.classification import is_targetable_host
from pwnproxy.services.cartographer.merge import MergeRecord
from pwnproxy.services.cartographer.merge_sections import endpoint_sort_key
from pwnproxy.services.cartographer.tree import canonical_segments, encode_node_id

#: Statuses that stay alive (a proposed discard is visible, an active one hides).
LIVE_STATUSES: tuple[str, ...] = ("proposed", "active")


def prefix_segments(path_prefix: str) -> tuple[str, ...]:
    """Raw segments of a stored prefix: split on ``/``, never recanonicalized."""
    return tuple(segment for segment in (path_prefix or "").split("/") if segment)


@dataclass(frozen=True)
class LiveDiscard:
    """One persisted live discard row reduced to what the read rules need."""

    id: int
    host: str
    path_prefix: str
    status: str
    reason: str
    decided_run_id: str | None = None


class DiscardSet:
    """Coverage index over the live discards of a session.

    Dictionary keyed by ``(host, raw prefix segments)``: covering a ``(host,
    segments)`` pair walks at most ``len(segments) + 1`` prefixes, so the
    cross-check is O(rows x depth) and free when there are no live discards
    (every lookup guards on ``has_live``/the empty maps first).
    """

    def __init__(self, discards: Iterable[LiveDiscard] = ()) -> None:
        self.items: tuple[LiveDiscard, ...] = tuple(discards)
        self._active: dict[tuple[str, tuple[str, ...]], LiveDiscard] = {}
        self._proposed: dict[tuple[str, tuple[str, ...]], LiveDiscard] = {}
        for discard in self.items:
            key = (discard.host, prefix_segments(discard.path_prefix))
            if discard.status == "active":
                self._active.setdefault(key, discard)
            elif discard.status == "proposed":
                self._proposed.setdefault(key, discard)

    @property
    def has_live(self) -> bool:
        return bool(self._active or self._proposed)

    @staticmethod
    def _deepest(
        mapping: Mapping[tuple[str, tuple[str, ...]], LiveDiscard],
        host: str,
        segments: tuple[str, ...],
    ) -> LiveDiscard | None:
        for depth in range(len(segments), -1, -1):
            found = mapping.get((host, segments[:depth]))
            if found is not None:
                return found
        return None

    def is_covered(self, host: str, segments: Sequence[str]) -> bool:
        """Whether an ACTIVE discard covers this host + canonical segments."""
        if not self._active:
            return False
        return self._deepest(self._active, host, tuple(segments)) is not None

    def has_active_cover(self, host: str, segments: Sequence[str]) -> bool:
        """Whether an active discard covers the whole node/row (same as covered)."""
        return self.is_covered(host, segments)

    def active_covering(self, host: str, segments: Sequence[str]) -> list[LiveDiscard]:
        """Every active discard that covers this host + segments, deepest first."""
        if not self._active:
            return []
        segs = tuple(segments)
        found: list[LiveDiscard] = []
        for depth in range(len(segs), -1, -1):
            discard = self._active.get((host, segs[:depth]))
            if discard is not None:
                found.append(discard)
        return found

    def best_discard(self, host: str, segments: Sequence[str]) -> LiveDiscard | None:
        """Most specific active discard covering it, else the proposed one."""
        if not self.has_live:
            return None
        segs = tuple(segments)
        active = self._deepest(self._active, host, segs)
        if active is not None:
            return active
        return self._deepest(self._proposed, host, segs)

    def discard_at(
        self, host: str, segments: Sequence[str], category: str
    ) -> dict[str, Any] | None:
        """``{id, status, reason, node}`` for a node or row at that location."""
        discard = self.best_discard(host, segments)
        if discard is None:
            return None
        return {
            "id": discard.id,
            "status": discard.status,
            "reason": discard.reason,
            "node": encode_node_id(
                category, discard.host, discard.path_prefix or None
            ),
        }

    def ghost_field_discarded(self, ghost: Mapping[str, Any]) -> bool:
        """A ghost field is hidden when its WRITE side falls in the branch."""
        if not self._active:
            return False
        write_host = ghost.get("write_host")
        host = write_host if isinstance(write_host, str) else ""
        write_path = ghost.get("write_path_template")
        path = write_path if isinstance(write_path, str) else ""
        return self.is_covered(host, canonical_segments(path))


@dataclass(frozen=True)
class PlacedRows:
    """Result of one placement pass: records keep alive the ``id()`` maps."""

    rows: tuple[MergeRecord, ...]
    discarded: frozenset[int]
    sort_keys: Mapping[int, tuple]
    segments: Mapping[int, tuple[str, ...]]


def _str_field(data: Mapping[str, Any], name: str) -> str:
    value = data.get(name)
    return value if isinstance(value, str) else ""


def row_hosts(data: Mapping[str, Any]) -> list[str]:
    """Candidate hosts of a row; a row without any candidate belongs to ``""``."""
    candidates = data.get("candidate_hosts")
    if isinstance(candidates, list):
        hosts = [host for host in candidates if isinstance(host, str)]
        if hosts:
            return hosts
    return [""]


def candidate_attrs(record: MergeRecord, host: str) -> tuple[str, str, str, str]:
    """``(host, host_source, category, source_asset)`` of one candidate host.

    Uses the aligned ``MergeRecord.alternatives`` when present; falls back to
    the record's own fields (single-candidate rows and legacy records).
    """
    data = record.data
    candidates = data.get("candidate_hosts")
    if isinstance(candidates, list):
        for index, candidate in enumerate(candidates):
            if candidate == host and index < len(record.alternatives):
                alternative = record.alternatives[index]
                if alternative[0] == host:
                    return alternative
    return (
        host,
        _str_field(data, "host_source"),
        _str_field(data, "category"),
        _str_field(data, "source_asset"),
    )


def _placed_record(
    record: MergeRecord,
    *,
    host: str,
    host_source: str,
    category: str,
    source_asset: str,
    candidate_hosts: Sequence[str],
    alternatives: tuple[tuple[str, str, str, str], ...],
) -> MergeRecord:
    data = dict(record.data)
    data["host"] = host
    data["host_source"] = host_source
    data["category"] = category
    data["source_asset"] = source_asset
    data["candidate_hosts"] = list(candidate_hosts)
    data["can_target"] = is_targetable_host(host)
    return MergeRecord(
        data=data,
        row_id=record.row_id,
        run_ordinal=record.run_ordinal,
        run_rules_version=record.run_rules_version,
        first_run_ordinal=record.first_run_ordinal,
        alternatives=alternatives,
    )


def _record_on_opened_host(
    record: MergeRecord, opened_host: str, hosts: Sequence[str]
) -> MergeRecord:
    """Fully-covered row opened from a node whose host is one of its candidates."""
    data = record.data
    host, host_source, category, source_asset = candidate_attrs(record, opened_host)
    candidates = data.get("candidate_hosts")
    full = list(candidates) if isinstance(candidates, list) else list(hosts)
    return _placed_record(
        record,
        host=host,
        host_source=host_source,
        category=category,
        source_asset=source_asset,
        candidate_hosts=full,
        alternatives=record.alternatives,
    )


def _remaining_alternatives(
    record: MergeRecord, remaining: Sequence[str]
) -> tuple[tuple[str, str, str, str], ...]:
    data = record.data
    candidates = data.get("candidate_hosts")
    aligned: list[Any] | None = (
        candidates
        if isinstance(candidates, list)
        and candidates
        and len(record.alternatives) == len(candidates)
        else None
    )
    output: list[tuple[str, str, str, str]] = []
    for host in remaining:
        if aligned is not None:
            alternative = record.alternatives[aligned.index(host)]
            if alternative[0] == host:
                output.append(alternative)
                continue
        output.append(candidate_attrs(record, host))
    return tuple(output)


def _record_on_remaining_hosts(
    record: MergeRecord, remaining: Sequence[str], covered: Sequence[str]
) -> MergeRecord:
    """Partially-covered row: keep the remaining candidates, move if needed."""
    data = record.data
    primary = _str_field(data, "host")
    if primary in covered and primary not in remaining:
        new_primary = remaining[0]
        host, host_source, category, source_asset = candidate_attrs(record, new_primary)
    else:
        new_primary = primary
        host, host_source, category, source_asset = (
            primary,
            _str_field(data, "host_source"),
            _str_field(data, "category"),
            _str_field(data, "source_asset"),
        )
    return _placed_record(
        record,
        host=host,
        host_source=host_source,
        category=category,
        source_asset=source_asset,
        candidate_hosts=list(remaining),
        alternatives=_remaining_alternatives(record, remaining),
    )


def place_rows(
    records: Sequence[MergeRecord],
    *,
    discards: DiscardSet,
    segments: Mapping[int, tuple[str, ...]],
    frequencies: Mapping[str, int],
    sort_keys: Mapping[int, tuple] | None = None,
    opened_host: str | None = None,
) -> PlacedRows:
    """One placement pass over the rows of the cached view (D19)."""
    if not discards.has_live:
        ordered = tuple(records)
        if sort_keys is not None:
            return PlacedRows(ordered, frozenset(), sort_keys, segments)
        return PlacedRows(
            ordered,
            frozenset(),
            {id(record): endpoint_sort_key(record, frequencies) for record in ordered},
            segments,
        )

    placed: list[MergeRecord] = []
    new_sort_keys: dict[int, tuple] = {}
    new_segments: dict[int, tuple[str, ...]] = {}
    discarded: set[int] = set()

    def key_for(record: MergeRecord) -> tuple:
        if sort_keys is not None:
            cached = sort_keys.get(id(record))
            if cached is not None:
                return cached
        return endpoint_sort_key(record, frequencies)

    for record in records:
        data = record.data
        row_segments = segments.get(id(record))
        if row_segments is None:
            row_segments = canonical_segments(str(data.get("path_template") or ""))
        hosts = row_hosts(data)
        covered = [host for host in hosts if discards.is_covered(host, row_segments)]
        if not covered:
            placed.append(record)
            new_sort_keys[id(record)] = key_for(record)
            new_segments[id(record)] = row_segments
            continue
        if len(covered) == len(hosts):
            if opened_host is not None and opened_host in hosts:
                new_record = _record_on_opened_host(record, opened_host, hosts)
            else:
                new_record = record
            placed.append(new_record)
            new_sort_keys[id(new_record)] = (
                key_for(new_record)
                if new_record is record
                else endpoint_sort_key(new_record, frequencies)
            )
            new_segments[id(new_record)] = row_segments
            discarded.add(id(new_record))
            continue
        remaining = [host for host in hosts if host not in covered]
        new_record = _record_on_remaining_hosts(record, remaining, covered)
        placed.append(new_record)
        new_sort_keys[id(new_record)] = endpoint_sort_key(new_record, frequencies)
        new_segments[id(new_record)] = row_segments

    return PlacedRows(
        rows=tuple(placed),
        discarded=frozenset(discarded),
        sort_keys=new_sort_keys,
        segments=new_segments,
    )


def _row_new_state(
    record: MergeRecord,
    *,
    discards: DiscardSet,
    segments: Mapping[int, tuple[str, ...]],
    ordinals: Mapping[str, int] | None,
    explicit_read: bool,
) -> bool | None:
    """New/not-new/unknown for one discarded row across its active discards."""
    data = record.data
    row_segments = segments.get(id(record))
    if row_segments is None:
        row_segments = canonical_segments(str(data.get("path_template") or ""))
    covering: dict[int, LiveDiscard] = {}
    for host in row_hosts(data):
        for discard in discards.active_covering(host, row_segments):
            covering[discard.id] = discard
    if not covering:
        return None
    any_unknown = False
    for discard in covering.values():
        ordinal: int | None = None
        if (
            not explicit_read
            and ordinals is not None
            and discard.decided_run_id is not None
        ):
            ordinal = ordinals.get(discard.decided_run_id)
        if ordinal is None:
            any_unknown = True
            continue
        if record.first_run_ordinal <= ordinal:
            return False
    return None if any_unknown else True


def count_new_discarded(
    rows: Sequence[MergeRecord],
    *,
    discards: DiscardSet,
    segments: Mapping[int, tuple[str, ...]],
    ordinals: Mapping[str, int] | None,
    explicit_read: bool,
) -> int | None:
    """``discarded_new_count`` over the discarded rows that pass the filters.

    ``0`` when no discarded row is shown (even for an explicit ``run_id``);
    ``None`` when any discarded row's newness is unknown (never a false zero).
    """
    if not rows:
        return 0
    new_rows = 0
    for record in rows:
        state = _row_new_state(
            record,
            discards=discards,
            segments=segments,
            ordinals=ordinals,
            explicit_read=explicit_read,
        )
        if state is None:
            return None
        if state:
            new_rows += 1
    return new_rows
