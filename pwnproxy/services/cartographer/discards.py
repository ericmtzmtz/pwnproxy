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

The decision rules of J2b live here too, still pure (no SQL, no engine):

- **Key from a node**: the API accepts the opaque tree ``node`` and derives the
  key from it (:func:`discard_key_from_node`, ``parse_node_id`` of the tree
  plus ``canonical_segments``); a category node and the whole hostless node
  cannot be discarded (:class:`InvalidDiscardNode`); a prefix under the
  hostless node is fine.
- **Published reasons and detail cleaning** (:data:`DISCARD_REASONS`,
  :func:`prepare_discard_detail`).
- **One function decides who may do what** (:func:`allowed_actions`): the API
  refusals and the ``can_confirm``/``can_reject``/``can_revoke`` fields both
  read it.
- **Per-item counts in ONE pass over the cached rows**
  (:func:`count_discard_targets`).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from pwnproxy.services.cartographer.classification import is_targetable_host
from pwnproxy.services.cartographer.merge import MergeRecord
from pwnproxy.services.cartographer.merge_sections import category_rank, endpoint_sort_key
from pwnproxy.services.cartographer.route_evidence import (
    UNCONFIRMED_CATEGORY,
    confirmed_or_in_js,
    is_unconfirmed,
)
from pwnproxy.services.cartographer.tree import (
    LEVEL_CATEGORY,
    LEVEL_HOST,
    LEVEL_PATH,
    InvalidNodeId,
    canonical_segments,
    encode_node_id,
    parse_node_id,
    prefix_from_segments,
)

#: Statuses that stay alive (a proposed discard is visible, an active one hides).
LIVE_STATUSES: tuple[str, ...] = ("proposed", "active")

#: The four statuses a discard row can be in, in published order.
DISCARD_STATUSES: tuple[str, ...] = ("proposed", "active", "rejected", "revoked")

#: Closed statuses (a decision was already made; never live again).
CLOSED_STATUSES: tuple[str, ...] = ("rejected", "revoked")

#: Per-session caps; exceeding one is a ``too_many_*`` conflict (D19).
MAX_PENDING_PROPOSALS = 100
MAX_LIVE_DISCARDS = 500

#: Raw ``detail`` limit (before cleaning) and limit of the cleaned text.
MAX_DETAIL_RAW = 4096
MAX_DETAIL_CLEAN = 500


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

    @property
    def has_active(self) -> bool:
        """Whether any ACTIVE discard exists (a live set may hold only proposals)."""
        return bool(self._active)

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

    def covers_endpoint(self, host: str, path_template: str) -> bool:
        """Whether an ACTIVE discard covers this endpoint (host + path template).

        Canonicalizes the template (``/users/123`` -> ``/users/{id}``) and
        delegates to :meth:`is_covered`; the coverage rule lives here only.
        """
        return self.is_covered(host, canonical_segments(path_template))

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

    D20 novelty rule (J3c2, both view paths): it looks only at rows that are
    ``confirmed`` or mentioned by the JS — hidden categories included, since
    an image that only ever answered 404 carries no ``first_run_id`` and would
    otherwise surface as new in every run. If none of them remains the answer
    is ``0``, even when the decision run is gone (``None`` is for real rows
    whose newness is unknown, never a false zero).
    """
    if not rows:
        return 0
    real_rows = [
        record
        for record in rows
        if confirmed_or_in_js(record.data.get("evidence"), record.data.get("in_js"))
    ]
    if not real_rows:
        return 0
    new_rows = 0
    for record in real_rows:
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


# ── J2b: key from a tree node ────────────────────────────────────────────────


class InvalidDiscardNode(ValueError):
    """A well-formed node id that cannot key a discard (fixed message).

    Two shapes only: a category node (use the ``category`` filter instead) and
    the whole hostless node ``(no host)`` (it is not a host, it is the mix of
    routes of many bundles; under it only prefixes are discarded). Fixed text,
    never the input.
    """


def discard_key_from_node(node: str) -> tuple[str, str]:
    """Discard key ``(host, path_prefix)`` of an opaque tree node id (D19).

    The client sends the ``node`` the tree handed it and the server derives
    the key: the host of the node and the canonical path prefix
    (``/users/123`` is stored as ``/users/{id}``); a host node keys the whole
    host (``""`` prefix). The node's category never enters the key (a row's
    category can change between runs).

    Args:
        node: Opaque node id returned by the tree endpoint.

    Returns:
        ``(host, path_prefix)`` ready to store.

    Raises:
        InvalidNodeId: Malformed node id (``parse_node_id``; message fixed).
        InvalidDiscardNode: Category node or the whole hostless node.
    """
    ref = parse_node_id(node)
    if ref.level == LEVEL_CATEGORY:
        raise InvalidDiscardNode("a category node cannot be discarded")
    if ref.level == LEVEL_HOST:
        if ref.host == "":
            raise InvalidDiscardNode(
                "the hostless node cannot be discarded as a whole"
            )
        return ref.host, ""
    if ref.level == LEVEL_PATH:
        segments = canonical_segments(ref.path_prefix)
        return ref.host, prefix_from_segments(segments)
    raise InvalidNodeId("node must be a tree node id")


# ── J2b: published reasons and detail cleaning ───────────────────────────────


@dataclass(frozen=True)
class DiscardReason:
    """One reason the server publishes (key, English label, detail needed?)."""

    key: str
    label: str
    requires_detail: bool

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe shape published by ``GET /discards``."""
        return {
            "key": self.key,
            "label": self.label,
            "requires_detail": self.requires_detail,
        }


#: Every reason a discard may carry, in published order (D19).
DISCARD_REASONS: tuple[DiscardReason, ...] = (
    DiscardReason("third_party_service", "Third-party service", False),
    DiscardReason("static_content", "Static content", False),
    DiscardReason("telemetry", "Telemetry", False),
    DiscardReason("framework_internal", "Framework internal", False),
    DiscardReason("dead_route", "Dead route", False),
    DiscardReason("already_tested", "Already tested", False),
    DiscardReason("out_of_program", "Out of program", False),
    DiscardReason("other", "Other", True),
)

#: Reason key -> published reason.
REASON_BY_KEY: Mapping[str, DiscardReason] = {r.key: r for r in DISCARD_REASONS}


class UnknownDiscardReason(ValueError):
    """Reason key outside the published vocabulary (fixed message)."""


class InvalidDiscardDetail(ValueError):
    """``detail`` over a limit, or empty for a reason that requires it."""


def reason_label(reason: str) -> str:
    """English label of a stored reason key (the key itself if unknown)."""
    entry = REASON_BY_KEY.get(reason)
    return entry.label if entry is not None else reason


def clean_detail(raw: str) -> str:
    """Clean client ``detail`` text for the human who will read it (D19).

    Step 1 drops everything that is neither printable nor whitespace
    (``str.isprintable()`` or ``str.isspace()``): control characters, bidi
    overrides and zero-width characters disappear, while every whitespace
    character — ASCII or not (no-break space, em space, line separator, ...) —
    survives this step so words are never glued together. Step 2 collapses
    every whitespace run into one ASCII space and strips both ends.
    """
    kept = "".join(ch for ch in raw if ch.isprintable() or ch.isspace())
    return " ".join(kept.split())


def prepare_discard_detail(reason: str, raw_detail: str | None) -> str:
    """Validate ``reason``/``detail`` and return the cleaned detail to store.

    The raw length is measured before cleaning (:data:`MAX_DETAIL_RAW`); the
    clean length after (:data:`MAX_DETAIL_CLEAN`). A reason that requires
    detail (``other``) with nothing left after cleaning is invalid.

    Args:
        reason: Reason key sent by the client.
        raw_detail: Raw detail text (``None`` counts as empty).

    Returns:
        The detail as it must be stored.

    Raises:
        UnknownDiscardReason: ``reason`` is not in :data:`REASON_BY_KEY`.
        InvalidDiscardDetail: Raw or clean length over the limit, or empty
            detail for a reason that requires it. Messages are fixed and never
            echo the input.
    """
    entry = REASON_BY_KEY.get(reason)
    if entry is None:
        valid = ", ".join(r.key for r in DISCARD_REASONS)
        raise UnknownDiscardReason(f"reason must be one of: {valid}")
    raw = raw_detail or ""
    if len(raw) > MAX_DETAIL_RAW:
        raise InvalidDiscardDetail(
            f"detail must be at most {MAX_DETAIL_RAW} characters"
        )
    cleaned = clean_detail(raw)
    if len(cleaned) > MAX_DETAIL_CLEAN:
        raise InvalidDiscardDetail(
            f"detail must be at most {MAX_DETAIL_CLEAN} characters"
        )
    if entry.requires_detail and not cleaned:
        raise InvalidDiscardDetail("detail is required for this reason")
    return cleaned


# ── J2b: who may do what ─────────────────────────────────────────────────────

#: Scope published by the auth middleware; anything else fails closed as ``agent``.
FULL_SCOPE = "full"
AGENT_SCOPE = "agent"


def normalize_scope(scope: str | None) -> str:
    """Token scope, failing closed: only ``"full"`` is full, all else ``agent``."""
    return FULL_SCOPE if scope == FULL_SCOPE else AGENT_SCOPE


def author_for_scope(scope: str | None) -> str:
    """``created_by``/``decided_by`` value of a token scope (``user``|``agent``)."""
    return "user" if normalize_scope(scope) == FULL_SCOPE else "agent"


def initial_status(scope: str | None) -> str:
    """Status a newly created discard gets: ``active`` for full, ``proposed`` for agent."""
    return "active" if normalize_scope(scope) == FULL_SCOPE else "proposed"


@dataclass(frozen=True)
class AllowedActions:
    """What the caller may do with one discard right now (D19 table)."""

    confirm: bool
    reject: bool
    revoke: bool


def allowed_actions(*, status: str, created_by: str, scope: str | None) -> AllowedActions:
    """THE function that decides confirm/reject/revoke for one row (D19).

    Used both by the ``can_confirm``/``can_reject``/``can_revoke`` fields the
    UI reads and by the refusal of the API routes: the two can never disagree.

    - ``full`` (a person): confirm/reject a ``proposed`` row; revoke any live
      row (``proposed`` or ``active``).
    - ``agent``: never confirms or rejects; revokes only its own ``proposed``
      row (``created_by == "agent"``).

    Closed rows accept nothing. An unknown or missing scope fails closed as
    ``agent``.

    Args:
        status: Stored status of the row.
        created_by: Author of the row (``agent`` or ``user``).
        scope: Token scope of the caller (``full``/``agent``/missing).

    Returns:
        Which actions are allowed.
    """
    if normalize_scope(scope) == FULL_SCOPE:
        return AllowedActions(
            confirm=status == "proposed",
            reject=status == "proposed",
            revoke=status in LIVE_STATUSES,
        )
    return AllowedActions(
        confirm=False,
        reject=False,
        revoke=status == "proposed" and created_by == "agent",
    )


# ── J2b: conflict vocabulary ─────────────────────────────────────────────────

CONFLICT_ALREADY_LIVE = "already_live"
CONFLICT_COVERED_BY_ACTIVE = "covered_by_active"
CONFLICT_DECIDED_BY_USER = "decided_by_user"
CONFLICT_TOO_MANY_PROPOSED = "too_many_proposed"
CONFLICT_TOO_MANY_LIVE = "too_many_live"
CONFLICT_NOT_PROPOSED = "not_proposed"
CONFLICT_NOT_LIVE = "not_live"

#: Fixed client-facing sentence per conflict reason (shown verbatim; clients
#: never translate ``reason``). Order of the D19 table: when several apply the
#: first one wins.
CONFLICT_MESSAGES: Mapping[str, str] = {
    CONFLICT_ALREADY_LIVE: "This branch already has a live discard",
    CONFLICT_COVERED_BY_ACTIVE: "An active discard already covers this branch",
    CONFLICT_DECIDED_BY_USER: (
        "A person already rejected or revoked this branch; only a person can "
        "discard it again"
    ),
    CONFLICT_TOO_MANY_PROPOSED: "Too many pending discard proposals in this session",
    CONFLICT_TOO_MANY_LIVE: "Too many live discards in this session",
    CONFLICT_NOT_PROPOSED: "This discard is not waiting for a decision",
    CONFLICT_NOT_LIVE: "This discard is already closed",
}


# ── J2b: per-item counts (ONE pass over the cached rows) ─────────────────────

#: Risk buckets of an item's ``risk_counts``.
RISK_KEYS: tuple[str, ...] = ("high", "medium", "low")


@dataclass(frozen=True)
class CountTarget:
    """One discard row whose today's counts are computed in the shared pass."""

    id: int
    host: str
    path_prefix: str
    status: str
    decided_run_id: str | None = None


@dataclass(frozen=True)
class DiscardCounts:
    """``endpoint_count``/``shared_count``/``risk_counts``/``new_since_count``/``node``."""

    endpoint_count: int = 0
    shared_count: int = 0
    risk_counts: Mapping[str, int] = field(
        default_factory=lambda: {key: 0 for key in RISK_KEYS}
    )
    new_since_count: int | None = None
    node: str | None = None


def count_discard_targets(
    targets: Sequence[CountTarget],
    *,
    rows: Sequence[MergeRecord],
    segments: Mapping[int, tuple[str, ...]],
    discards: DiscardSet,
    ordinals: Mapping[str, int] | None,
) -> dict[int, DiscardCounts]:
    """Count every target over the cached rows in ONE pass (D19, J2b).

    Every target's key ``(host, prefix)`` is indexed in a dictionary; the pass
    walks each row's hosts and canonical-segment prefixes (same cost model as
    :class:`DiscardSet`), never the other way around.

    Per row and target covering it (the key covers one of the row's possible
    hosts): ``free`` are the row's hosts that no ACTIVE discard covers
    (``DiscardSet.is_covered``). The target itself would cover its own host,
    so the host that matters is every other free host:

    - no free host left -> the target hides the row today (or would hide it
      on confirm, counting the other actives): ``endpoint_count`` and its
      ``risk_counts`` bucket;
    - another host stays free -> the row remains visible because of that host:
      ``shared_count``.

    ``endpoint_count + shared_count`` is always the number of rows the branch
    covers, and ``endpoint_count`` is the same just before and just after
    confirming. ``node`` is the branch id in the category with the most rows
    of the branch today (category of the row AT THAT HOST; tie:
    ``category_rank``), ``None`` when no row covers the branch.
    ``new_since_count`` exists only for ``active`` targets (``None`` otherwise):
    the hidden rows that are ``confirmed`` or mentioned by the JS (D20 novelty
    rule, J3c2 — hidden categories included) whose ``first_run_ordinal`` is
    strictly after the ordinal of ``decided_run_id``; ``None`` when that run is
    not among the runs read (and 0 when none of the covering rows qualifies).

    Args:
        targets: Discard rows to count (any status).
        rows: Rows of the cached endpoint view (all runs, all categories).
        segments: Cached canonical segments per ``id(row)``.
        discards: Live discards of the session (only its active rows cover).
        ordinals: Run ordinal per run id of the read, or ``None``.

    Returns:
        ``{target.id: DiscardCounts}``.
    """
    if not targets:
        return {}

    by_key: dict[tuple[str, tuple[str, ...]], list[CountTarget]] = {}
    for target in targets:
        by_key.setdefault((target.host, prefix_segments(target.path_prefix)), []).append(
            target
        )

    # Decided-run ordinal per target (None = unknown -> new_since_count null).
    decided_ordinal: dict[int, int | None] = {}
    for target in targets:
        ordinal: int | None = None
        if (
            target.status == "active"
            and target.decided_run_id is not None
            and ordinals is not None
        ):
            ordinal = ordinals.get(target.decided_run_id)
        decided_ordinal[target.id] = ordinal

    endpoint: dict[int, int] = {target.id: 0 for target in targets}
    shared: dict[int, int] = {target.id: 0 for target in targets}
    new_rows: dict[int, int] = {target.id: 0 for target in targets}
    # D20 novelty rule (J3c2): ``new_since_count`` looks only at rows that
    # are ``confirmed`` or mentioned by the JS — hidden categories included;
    # ``node``/categories keep the J3a ``unconfirmed`` exclusion untouched.
    # ``endpoint_count``, ``shared_count`` and ``risk_counts`` count them all.
    real_endpoint: dict[int, int] = {target.id: 0 for target in targets}
    any_row: dict[int, bool] = {target.id: False for target in targets}
    risk: dict[int, dict[str, int]] = {
        target.id: {key: 0 for key in RISK_KEYS} for target in targets
    }
    categories: dict[int, dict[str, int]] = {target.id: {} for target in targets}

    for record in rows:
        data = record.data
        row_segments = segments.get(id(record))
        if row_segments is None:
            row_segments = canonical_segments(str(data.get("path_template") or ""))
        hosts = list(dict.fromkeys(row_hosts(data)))
        free = [host for host in hosts if not discards.is_covered(host, row_segments)]
        unconfirmed_row = is_unconfirmed(data)
        novel_row = confirmed_or_in_js(data.get("evidence"), data.get("in_js"))
        matched: set[int] = set()
        for host in hosts:
            for depth in range(len(row_segments), -1, -1):
                bucket = by_key.get((host, row_segments[:depth]))
                if not bucket:
                    continue
                for target in bucket:
                    tid = target.id
                    if tid in matched:
                        continue
                    matched.add(tid)
                    any_row[tid] = True
                    other_free = [h for h in free if h != host]
                    if not unconfirmed_row:
                        category = candidate_attrs(record, host)[2] or "unknown"
                        per_category = categories[tid]
                        per_category[category] = per_category.get(category, 0) + 1
                    if other_free:
                        shared[tid] += 1
                        continue
                    endpoint[tid] += 1
                    risk_value = data.get("risk")
                    if isinstance(risk_value, str) and risk_value in risk[tid]:
                        risk[tid][risk_value] += 1
                    if not novel_row:
                        continue
                    real_endpoint[tid] += 1
                    ordinal = decided_ordinal[tid]
                    if ordinal is not None and record.first_run_ordinal > ordinal:
                        new_rows[tid] += 1

    results: dict[int, DiscardCounts] = {}
    for target in targets:
        tid = target.id
        if categories[tid]:
            best = min(
                categories[tid].items(), key=lambda kv: (-kv[1], category_rank(kv[0]))
            )
            node: str | None = encode_node_id(
                best[0], target.host, target.path_prefix or None
            )
        elif any_row[tid]:
            # Every covering row is ``unconfirmed``: the branch is shown there.
            node = encode_node_id(
                UNCONFIRMED_CATEGORY, target.host, target.path_prefix or None
            )
        else:
            node = None
        if target.status == "active":
            if real_endpoint[tid] == 0:
                new_since: int | None = 0
            elif decided_ordinal[tid] is None:
                new_since = None
            else:
                new_since = new_rows[tid]
        else:
            new_since = None
        results[tid] = DiscardCounts(
            endpoint_count=endpoint[tid],
            shared_count=shared[tid],
            risk_counts=risk[tid],
            new_since_count=new_since,
            node=node,
        )
    return results
