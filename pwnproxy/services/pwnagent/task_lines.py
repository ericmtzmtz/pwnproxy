"""Investigation lines and the repeat cutoff (design D11, approved 31-dic-2026).

The first real run looped over the same basket: 74 of 127 tasks named it.
D11's first half is a **line**: the unit an investigation repeats on.

    method + normalized route + failure class + host, within one run

* **Route**: the project's one route normalizer,
  :func:`pwnproxy.shared.scan.urls.endpoint_pattern` (numeric ids, UUIDs and
  hex keys collapse to ``{id}``; the query string is dropped). The host comes
  from ``normalize_host`` and is part of the line, so
  ``api.example.com/orders/1`` and ``web.example.com/orders/1`` differ.
* **Class**: :func:`pwnproxy.services.pwnagent.task_variety.classify_task`
  (the shared failure-class vocabulary of the digest's ``variety`` section).
* **Method and route in task text**: a task row has no method/route column,
  so both are read from the task's own text (see :func:`_extract_request`):
  an absolute URL is parsed (path only, its host wins over the task's
  ``host``), a bare path is accepted only at a token start, and prose like
  ``IDOR/BOLA``, ``GET/HEAD`` or ``"get the basket"`` never fakes a method or
  a route. When a field names several routes the line is ambiguous and the
  task gets **no line**.

**Undetermined line.** A task whose text names no method, no path-like token
or no class of the vocabulary has **no line** (:func:`line_of` returns
``None``): no check and nothing in the digest, never a false positive.

**State derived on read.** Nothing is stored except a reopen
(``hunt_line_reopens``, additive table): :func:`line_states` recomputes every
line of the run from its rows, and :func:`creation_verdict` is the ONE
decision used by both the creation guard and the digest row.

Counting rules (from D11, "3 tareas seguidas sin evidencia nueva"):

* Only a **finished** task counts: ``status == "done"``. A ``discarded`` task
  was dropped without a result; a task still ``proposed``/``in_progress``/
  ``awaiting_human``/``blocked`` has not finished. This is a reading of D11,
  which only says "finished" (it is silent on failed/cancelled tasks).
* **Evidence is attributed by time.** A counting task *produced new
  evidence* when a confirmed finding or a confirmed candidate of the line was
  created between the task's creation and its close (``created_at <= stamp <=
  closed_at``). A row with no usable timestamp counts as *not* new evidence;
  it is never dropped either. See :func:`_task_new_evidence`.
* **Evidence belongs to this run.** A finding or candidate dated before the
  run's first task came from an earlier run (findings are session-wide) and
  never counts as evidence of this run nor confirms the line for the cutoff
  (:func:`_run_start`); a finding already confirmed by a previous run may
  still be shown as confirmed by the digest, but it does not block this
  run's own work.
* A line is **confirmed** when a confirmed finding of the session (dated in
  this run) matches it or a chain candidate of the run is ``confirmed`` and
  names it; *discarded* (``rejected``) candidates never count as anything,
  and a candidate that is only *proposed*/*testing* (a lead, even with
  ``evidence_flow_ids``) never confirms a line. ``confirmed`` depends only on
  the finding/candidate, never on the role or status of the counting task:
  the ``exploit-validator`` task that produces a finding may also be the one
  that confirms the line.
* A line is **exhausted** after :data:`EXHAUSTED_AFTER` (3) finished tasks
  without new evidence **in a row** (the trailing run of unproductive
  counting tasks). An unproductive task after the exhaustion is refused on
  the 4th.
* **Validation and report.** An *unconfirmed* line still accepts ONE
  validation task (role ``exploit-validator``) for free — that is the only
  role that can turn what specialists found into a stored finding — and its
  first report task (role ``pentest-report``) too. Every later validation or
  report task on a line with no confirmed finding counts as an ordinary
  attempt. On a **confirmed** line the one validation and one report are free
  and anything further is refused. Neither role is ever an attempt when the
  line is confirmed.

**Reopen.** Only the orchestrator may reopen an exhausted line, ONCE, citing
evidence later than the exhaustion: the ``create_task`` action carries
``reopen_evidence_task_ids`` (task ids of THIS run). The server checks the
run and the time, never the model's text: at least one cited task must be of
this run, must exist, must have **finished after** the exhaustion
(``closed_at`` > the exhaustion stamp, the ``closed_at`` of the last counting
task), and its own line must carry evidence (a confirmed finding or a
confirmed candidate of its line). The accepted reopen is written as a
``hunt_line_reopens`` row in the same transaction as the task;
:func:`line_states` then counts only tasks created after ``reopened_at``, so
the line gets one fresh 3-task allowance. A second reopen of the same line is
refused.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from pwnproxy.services.hunt.sanitize import normalize_host
from pwnproxy.services.pwnagent.content_guard import strip_hidden_chars
from pwnproxy.services.pwnagent.task_variety import classify_task
from pwnproxy.shared.findings.storage import is_confirmed_finding
from pwnproxy.shared.scan.urls import endpoint_pattern

__all__ = [
    "EXHAUSTED_AFTER",
    "LINE_DIGEST_ROWS",
    "REPORT_ROLE",
    "VALIDATION_ROLE",
    "LineState",
    "creation_verdict",
    "digest_section",
    "line_key_digest",
    "line_key_text",
    "line_of",
    "line_states",
    "reopen_verdict",
]

#: Finished tasks without new evidence in a row that close a line as
#: ``exhausted`` (D11: "3 tareas seguidas sin evidencia nueva").
EXHAUSTED_AFTER = 3

#: Roles that are not an attempt on a confirmed line: the impact validation
#: and the report of a confirmed line (D11: "Confirmada, admite una validación
#: y un informe"). A confirmed line accepts one of each, then refuses.
VALIDATION_ROLE = "exploit-validator"
REPORT_ROLE = "pentest-report"

#: Rows of the ``lines`` section of the digest, and the characters kept from
#: a line text: a bounded short section (routes are target-controlled text).
LINE_DIGEST_ROWS = 6
_DIGEST_TEXT_CHARS = 120

#: Task text read for the line; longer text is cut (the classifier and the
#: route pattern are linear and bounded).
_TEXT_CUT_CHARS = 2048

#: The HTTP methods, in the only spelling a task may use as a method: the
#: word must be upper case in the text or sit right next to a route.
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")

#: A method token: upper case ``GET``/``POST``/... not glued to a word or a
#: path (``GET/HEAD`` is not a method followed by a route).
_METHOD_RE = re.compile(r"(?<![\w/])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)(?![\w/])")

#: An absolute URL (scheme + ``://`` + authority + optional path/query).
#: The scheme is bounded (``{0,15}`` after its first letter) and must start at
#: a non-word boundary, so a long run of scheme characters cannot make the
#: match quadratic; a real scheme is at most 15 characters (``javascript:``
#: aside, never ``://``).
_URL_RE = re.compile(r"(?<![\w])[A-Za-z][A-Za-z0-9+.\-]{0,15}://[^\s\"'`<>()\[\]{}]+")

#: A bare path token: it must start at a token boundary (text start,
#: whitespace, quote, backtick, bracket, ``(``, ``,``, ``:``, ``;``, ``=``)
#: so a path glued inside a word (``IDOR/BOLA``) or a URL's ``//host`` is not
#: a route. The character set is what ``endpoint_pattern`` keeps intact.
_PATH_TOKEN = r"/[A-Za-z0-9._~/{}\-]{0,511}"
_BARE_PATH_RE = re.compile(r"(?:(?<![\w:/]))" + _PATH_TOKEN)

#: Seconds kept when deciding whether an evidence row lies inside a task.
TS = str | None

LineKey = tuple[str, str, str, str]


def _line_key(
    method: str | None,
    host: str | None,
    route: str | None,
    failure_class: str | None,
) -> LineKey | None:
    """Normalized line key, or ``None`` when any component is missing.

    ``method`` upper-cased, ``host`` through ``normalize_host``, ``route``
    through ``endpoint_pattern`` (identifiers collapse, query dropped), and
    the class must be a real failure class (``"other"`` is not one).
    """
    if not method or not host or not route or not failure_class:
        return None
    if failure_class == "other":
        return None
    normalized_method = method.strip().upper()
    if not normalized_method:
        return None
    normalized_host = normalize_host(host)
    if not normalized_host:
        return None
    normalized_route = endpoint_pattern(route)
    return (normalized_method, normalized_host, normalized_route, failure_class)


def _route_from_url(url: str) -> tuple[str, str] | None:
    """``(host, path)`` of an absolute URL, or ``None`` when unparsable."""
    try:
        split = urlsplit(url)
    except ValueError:
        return None
    if not split.netloc:
        return None
    return split.netloc, split.path or "/"


def _blank_urls(text: str) -> str:
    """Replace absolute URLs with spaces (so their ``//host`` is not a path)."""
    return _URL_RE.sub(lambda match: " " * len(match.group(0)), text)


def _bare_routes(text: str) -> list[str]:
    """Bare path-like tokens of *text* (absolute URLs masked out first)."""
    return [
        match.group(0).rstrip(".")
        for match in _BARE_PATH_RE.finditer(_blank_urls(text))
    ]


def _method_route_pairs(text: str) -> list[tuple[str, str]]:
    """Every method keyword followed by a route in *text*, in order.

    ``"POST /api/x"`` or ``"GET http://h/api/x"``: the method and the route
    are two tokens that sit next to each other, so a field with a method
    keyword has an unambiguous route (the one right after it). The route is
    matched at a position (``pos``), never by slicing the rest of the text
    for every method token.
    """
    pairs: list[tuple[str, str]] = []
    for match in _METHOD_RE.finditer(text):
        pos = match.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
        url = _URL_RE.match(text, pos)
        if url is not None:
            parsed = _route_from_url(url.group(0))
            if parsed is not None and parsed[1] != "/":
                pairs.append((match.group(1), parsed[1]))
                continue
        path = _BARE_PATH_RE.match(text, pos)
        if path is not None:
            candidate = path.group(0).rstrip(".")
            if candidate and candidate != "/":
                pairs.append((match.group(1), candidate))
    return pairs


def _routes_in(source: str) -> list[str]:
    """Every route of one text: absolute URLs (path only) and bare paths."""
    routes: list[str] = []
    for match in _URL_RE.finditer(source):
        parsed = _route_from_url(match.group(0))
        if parsed is not None and parsed[1] != "/":
            routes.append(parsed[1])
    routes.extend(_bare_routes(source))
    return routes


def _extract_request(task: Mapping[str, Any]) -> tuple[str, str, str] | None:
    """``(method, host, route)`` read from the task's text, or ``None``.

    Method: an upper-case method token (``GET``/``POST``/...) of ``title`` or
    ``request``, or one sitting right next to a route. ``Controller`` or
    ``get the basket`` is never a method. Route: the path of an absolute URL
    or a bare path token at a token boundary (``IDOR/BOLA`` and a URL's
    ``//host`` are never routes); an absolute URL's host wins over the task's
    ``host``. When the text names several different normalized routes the
    task is ambiguous and gets no line, unless a method keyword is directly
    followed by one route (``POST /api/x`` wins; on a tie ``title`` wins over
    ``request``).
    """
    title = task.get("title")
    request = task.get("request")
    title_text = title[:_TEXT_CUT_CHARS] if isinstance(title, str) else ""
    request_text = request[:_TEXT_CUT_CHARS] if isinstance(request, str) else ""
    host = task.get("host")
    base_host = normalize_host(host) if isinstance(host, str) and host else None
    sources = (title_text, request_text)

    title_pairs = _method_route_pairs(title_text)
    request_pairs = _method_route_pairs(request_text)
    title_routes = {
        endpoint_pattern(route): route for route in _routes_in(title_text)
    }
    request_routes = {
        endpoint_pattern(route): route for route in _routes_in(request_text)
    }

    # 1. A method keyword directly followed by a route wins. Two disagreeing
    # pairs in the title (or, without title pairs, in the request) are
    # ambiguous. A request pair must name a route the title mentions when the
    # title names one: the request usually carries a template flow next to
    # the task and must not hijack the line.
    chosen: tuple[str, str] | None = None
    for pairs, own_routes, guard_routes in (
        (title_pairs, title_routes, title_routes),
        (request_pairs, request_routes, title_routes),
    ):
        if not pairs:
            continue
        distinct_pairs = {endpoint_pattern(route) for _method, route in pairs}
        if len(distinct_pairs) > 1:
            return None
        pair_method, pair_route = pairs[0]
        if own_routes and endpoint_pattern(pair_route) not in own_routes:
            return None
        # A request pair must agree with the title's stated route when the
        # title names one (the request usually carries a template flow).
        if guard_routes and endpoint_pattern(pair_route) not in guard_routes:
            return None
        chosen = (pair_method, pair_route)
        break
    if chosen is not None:
        method, route = chosen
        host_out = _url_host_for(sources, route) or base_host
        return method, host_out or "", route

    # 2. No method+route pair: the title decides the route when it names one
    # (one route); a method token in either field may complete it.
    if title_routes:
        if len(title_routes) > 1:
            return None  # several routes in the title: ambiguous
        key_route, route = next(iter(title_routes.items()))
        method = _method_for_route(title_text, key_route) or _method_for_route(
            request_text, key_route
        )
        if method is None:
            return None
        host_out = _url_host_for(sources, key_route) or base_host
        return method, host_out or "", route

    # 3. The title names no route: the request decides, with the same rules.
    if not request_routes or len(request_routes) > 1:
        return None
    key_route, route = next(iter(request_routes.items()))
    method = _method_for_route(request_text, key_route)
    if method is None:
        return None
    host_out = _url_host_for(sources, key_route) or base_host
    return method, host_out or "", route


def _url_host_for(sources: Sequence[str], route: str) -> str | None:
    """The host of an absolute URL in *sources* whose path is *route*."""
    wanted = endpoint_pattern(route)
    for source in sources:
        for match in _URL_RE.finditer(source):
            parsed = _route_from_url(match.group(0))
            if parsed is not None and parsed[1] and endpoint_pattern(parsed[1]) == wanted:
                host = normalize_host(parsed[0])
                if host:
                    return host
    return None


def _method_for_route(text: str, route: str) -> str | None:
    """The method keyword of *text* that belongs to *route*, if any.

    A method keyword directly before the route (``POST /api/x``) wins; else
    any upper-case method token of *text* (``IDOR on /api/x`` with ``GET``
    elsewhere in the same field). A lowercase prose word is never a method.
    *route* may be raw or already normalized (both compare through
    ``endpoint_pattern``).
    """
    wanted = endpoint_pattern(route)
    for method, pair_route in _method_route_pairs(text):
        if endpoint_pattern(pair_route) == wanted:
            return method
    match = _METHOD_RE.search(text)
    if match is not None:
        return match.group(1)
    return None


def line_of(task: Mapping[str, Any]) -> LineKey | None:
    """The line of one task item, or ``None`` when it cannot be determined.

    Reads only the task row: method and route from its text
    (:func:`_extract_request`), class from :func:`classify_task` (the shared
    vocabulary, precedence ``title`` > ``hypothesis`` > ``request``), host
    from ``host`` (or the one of an absolute URL in the text). Any missing
    piece -> ``None`` (no line, never blocked).
    """
    extracted = _extract_request(task)
    if extracted is None:
        return None
    method, host, route = extracted
    return _line_key(method, host or None, route, classify_task(task))


def _timestamp(value: Any) -> str | None:
    """A comparable ISO timestamp string, or ``None`` when unusable.

    Findings store SQLite's ``2026-12-31 16:03:41.556847`` (naive UTC, space);
    tasks and candidates use ``2026-12-31T16:15:14+00:00``. Both become the
    same comparable ISO-8601 UTC string with microseconds.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        moment = value
    else:
        text = str(value).strip()
        if not text:
            return None
        try:
            moment = datetime.fromisoformat(text.replace(" ", "T", 1))
        except ValueError:
            return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).isoformat()


def _between(stamp: str | None, start: str | None, end: str | None) -> bool:
    """Whether *stamp* lies within ``[start, end]`` (all comparable ISO)."""
    if stamp is None or start is None or end is None:
        return False
    return start <= stamp <= end


@dataclass(frozen=True)
class LineState:
    """Derived state of one line in one run.

    ``tasks`` are the counting attempts in creation order (``done`` tasks of
    the line that are not validation/report paperwork); ``unproductive`` is
    the trailing run of them without new evidence; ``evidenced`` whichever
    counting tasks produced new evidence; ``validation``/``report`` whether
    the line already used its one validation / one report task; ``reopened``
    whether the orchestrator reopened it (a ``hunt_line_reopens`` row).
    ``exhaustion_stamp`` is the ``closed_at`` of the last counting task when
    the line is exhausted (the time a reopen must beat), else ``None``.
    """

    key: LineKey
    tasks: tuple[str, ...]
    unproductive: int
    evidenced: tuple[str, ...]
    validation: bool
    report: bool
    reopened: bool
    exhaustion_stamp: str | None
    confirmed: bool = False

    @property
    def exhausted(self) -> bool:
        return self.unproductive >= EXHAUSTED_AFTER

    @property
    def closed(self) -> bool:
        return self.exhausted or self.confirmed


def _is_review(task: Mapping[str, Any]) -> bool:
    """Whether *task* is a D5 review row (``kind == "review"``).

    A review row is created and dispatched by the verification layer, never
    by the orchestrator, never blocked and never an attempt of the line.
    """
    return str(task.get("kind") or "work") == "review"


def _candidate_matches_line(candidate: Mapping[str, Any], key: LineKey) -> bool:
    for endpoint_name in ("write_endpoint", "read_endpoint"):
        endpoint = candidate.get(endpoint_name)
        if not isinstance(endpoint, Mapping):
            continue
        method = endpoint.get("method")
        host = endpoint.get("host")
        route = endpoint.get("route_template")
        if not (isinstance(method, str) and isinstance(host, str) and isinstance(route, str)):
            continue
        if _line_key(method, host, route, key[3]) == key:
            return True
    return False


def _candidate_confirmed(candidate: Mapping[str, Any]) -> bool:
    """A candidate confirms a line only when its status is ``confirmed``."""
    return str(candidate.get("status") or "").strip().lower() == "confirmed"


def _candidate_discarded(candidate: Mapping[str, Any]) -> bool:
    return str(candidate.get("status") or "").strip().lower() in {"rejected", "discarded"}


def _finding_matches_line(finding: Mapping[str, Any], key: LineKey) -> bool:
    """A stored finding's method and URL give the same line key."""
    method = finding.get("method")
    url = finding.get("url")
    if not isinstance(method, str) or not isinstance(url, str):
        return False
    try:
        split = urlsplit(url)
    except ValueError:
        return False
    if not split.netloc:
        return False
    return _line_key(method, split.netloc, split.path or "/", key[3]) == key


def _finding_stamp(finding: Mapping[str, Any]) -> str | None:
    """The moment a finding was stored: ``timestamp``, else ``last_seen``."""
    return _timestamp(finding.get("timestamp") or finding.get("last_seen"))


def _candidate_stamp(candidate: Mapping[str, Any]) -> str | None:
    """The moment a candidate was confirmed: ``updated_at``, else ``created_at``."""
    return _timestamp(candidate.get("updated_at") or candidate.get("created_at"))


def _run_start(tasks: Sequence[Mapping[str, Any]]) -> str | None:
    """Earliest task creation of the run (comparable ISO), or ``None``.

    A run's ``started_at`` is not part of the task list the cutoff receives, so
    the earliest task of the run is the run's start: a finding stored before
    it came from an earlier run (or a scan of its own) and is **not** evidence
    of this run.
    """
    stamps = [
        stamp for stamp in (_timestamp(task.get("created_at")) for task in tasks) if stamp
    ]
    return min(stamps) if stamps else None


def _evidence_stamps(
    key: LineKey,
    *,
    findings: Sequence[Mapping[str, Any]] = (),
    candidates: Sequence[Mapping[str, Any]] = (),
    run_start: str | None = None,
) -> list[str]:
    """Timestamps of the evidence rows of *key* that belong to this run.

    A confirmed finding of the session whose method and URL are this line
    (its ``timestamp``, else ``last_seen``), or a ``confirmed`` candidate of
    the run naming the line (its ``updated_at``, else ``created_at``), dated
    at or after ``run_start``: a finding stored before the run's first task
    came from an earlier run or a prior scan and never counts as evidence of
    this run. A rejected/discarded candidate never counts. Rows without a
    usable timestamp are skipped here (they cannot reset a counter, and they
    do not confirm a line either: confirmation needs dated evidence).
    """
    stamps: list[str] = []
    for finding in findings:
        if not (_finding_matches_line(finding, key) and is_confirmed_finding(dict(finding))):
            continue
        stamp = _finding_stamp(finding)
        if stamp is not None and (run_start is None or stamp >= run_start):
            stamps.append(stamp)
    for candidate in candidates:
        if _candidate_discarded(candidate) or not _candidate_confirmed(candidate):
            continue
        if not _candidate_matches_line(candidate, key):
            continue
        stamp = _candidate_stamp(candidate)
        if stamp is not None and (run_start is None or stamp >= run_start):
            stamps.append(stamp)
    return stamps


def line_has_evidence(
    key: LineKey,
    *,
    findings: Sequence[Mapping[str, Any]] = (),
    candidates: Sequence[Mapping[str, Any]] = (),
    run_start: str | None = None,
) -> bool:
    """Whether a confirmed row of THIS run confirms *key* (lines 1 and 2).

    A ``confirmed`` candidate of the run naming this line, or a confirmed
    finding of the session whose method and URL are this line, **dated at or
    after the run's start** (``run_start``). A finding stored before the run
    came from an earlier run and never confirms the line; a lead
    (proposed/testing candidate, even with flows) and a rejected/discarded
    candidate never count. A row with no usable timestamp does not confirm
    (it cannot be dated to this run); see the module docstring.
    """
    return bool(_evidence_stamps(key, findings=findings, candidates=candidates, run_start=run_start))


def _created_at(task: Mapping[str, Any]) -> str:
    value = _timestamp(task.get("created_at"))
    return value if value is not None else ""


def _task_produced_candidate_evidence(
    task: Mapping[str, Any], *, candidates: Sequence[Mapping[str, Any]]
) -> bool:
    """Whether *task* closed as a ``candidate`` tied to a live run candidate.

    Lot 2: a specialist may close with ``result == "candidate"`` and a
    ``candidate_id``. That is an explicit link (no timestamp needed): the
    task itself produced evidence for its line. A plain claim (result
    ``candidate`` with no ``candidate_id``, or a candidate of another run or
    already rejected/discarded) is not.
    """
    if str(task.get("result") or "") != "candidate":
        return False
    raw_id = task.get("candidate_id")
    if raw_id is None or str(raw_id).strip() == "":
        return False
    for candidate in candidates:
        if str(candidate.get("id")) != str(raw_id):
            continue
        return not _candidate_discarded(candidate)
    return False


def _task_new_evidence(
    task: Mapping[str, Any],
    key: LineKey,
    *,
    findings: Sequence[Mapping[str, Any]],
    candidates: Sequence[Mapping[str, Any]],
    run_start: str | None = None,
) -> bool:
    """Whether *task* produced new evidence for *key*.

    New evidence must be dated inside the task's own window
    (``created_at <= stamp <= closed_at``): a finding/candidate created
    before the task, or after it closed, is not evidence *of that task*.
    Rows without a usable timestamp never count as new evidence (they are
    said so in the refusal wording and the docs). A task closed with
    ``result == "candidate"`` and a live ``candidate_id`` of the run is
    evidence by explicit link (no timestamp): see
    :func:`_task_produced_candidate_evidence`.
    """
    if _task_produced_candidate_evidence(task, candidates=candidates):
        return True
    start = _timestamp(task.get("created_at"))
    end = _timestamp(task.get("closed_at"))
    if start is None or end is None:
        return False
    return any(_between(stamp, start, end) for stamp in _evidence_stamps(
        key, findings=findings, candidates=candidates, run_start=run_start
    ))


def line_states(
    tasks: Sequence[Mapping[str, Any]],
    *,
    findings: Sequence[Mapping[str, Any]] = (),
    candidates: Sequence[Mapping[str, Any]] = (),
    reopened_lines: Mapping[LineKey, str] | None = None,
) -> dict[LineKey, LineState]:
    """Derive the state of every line of a run from its rows (pure).

    ``tasks`` is every task item of the run (``PwnAgentService.list_tasks``),
    ``findings`` the session's findings (``method``, ``url``, ``confidence``,
    ``triage_verdict``, ``timestamp``/``last_seen``),
    ``candidates`` the run's chain candidates and ``reopened_lines`` the
    line keys already reopened mapped to their ``reopened_at`` timestamp
    (rows of ``hunt_line_reopens``). A reopened line counts only tasks
    created after ``reopened_at``: the reopen gives one fresh 3-task
    allowance. Findings/candidates dated before the run's first task do not
    confirm the line and are not evidence of this run (:func:`_run_start`).
    Nothing is written here.
    """
    reopened_map = dict(reopened_lines or {})
    run_start = _run_start(tasks)
    grouped: dict[LineKey, list[Mapping[str, Any]]] = {}
    for task in tasks:
        if _is_review(task):
            continue  # D5 review rows are never attempts and never use the quota
        key = line_of(task)
        if key is None:
            continue
        grouped.setdefault(key, []).append(task)

    states: dict[LineKey, LineState] = {}
    for key, line_tasks in grouped.items():
        reopened_at = _timestamp(reopened_map.get(key))
        confirmed = line_has_evidence(
            key, findings=findings, candidates=candidates, run_start=run_start
        )
        counting: list[Mapping[str, Any]] = []
        validation = False
        report = False
        for task in line_tasks:
            if reopened_at is not None:
                created = _timestamp(task.get("created_at"))
                if created is not None and created <= reopened_at:
                    continue
            status = str(task.get("status"))
            role = task.get("role")
            if confirmed:
                if status == "done" and role == VALIDATION_ROLE:
                    validation = True
                    continue
                if status == "done" and role == REPORT_ROLE:
                    report = True
                    continue
            else:
                # Unconfirmed line: the FIRST done validation and the FIRST
                # done report are free; a second one is an ordinary attempt.
                # A discarded one never used the slot (it proved nothing).
                if status == "done" and role == VALIDATION_ROLE and not validation:
                    validation = True
                    continue
                if status == "done" and role == REPORT_ROLE and not report:
                    report = True
                    continue
            if status == "done":
                counting.append(task)

        evidenced: list[str] = []
        unproductive = 0
        for task in counting:
            if _task_new_evidence(
                task, key, findings=findings, candidates=candidates, run_start=run_start
            ):
                evidenced.append(str(task.get("id")))
                unproductive = 0
            else:
                unproductive += 1
        last = counting[-1] if counting else None
        exhaustion_stamp = None
        if unproductive >= EXHAUSTED_AFTER and last is not None:
            exhaustion_stamp = _timestamp(last.get("closed_at"))
        states[key] = LineState(
            key=key,
            tasks=tuple(str(task.get("id")) for task in counting),
            unproductive=unproductive,
            evidenced=tuple(evidenced),
            validation=validation,
            report=report,
            reopened=reopened_at is not None,
            exhaustion_stamp=exhaustion_stamp,
            confirmed=confirmed,
        )
    return states


def _short_task(task_id: str) -> str:
    return task_id[:8]


def _sanitize_digest_text(text: str, max_chars: int = _DIGEST_TEXT_CHARS) -> str:
    """Sanitize target-controlled text for the digest: hidden/bidi marks
    become visible ``[U+XXXX]`` markers, then the text is cut."""
    return strip_hidden_chars(text)[:max_chars]


def line_key_text(key: LineKey) -> str:
    """Short text of one line: ``METHOD host route class`` (sanitized, cut)."""
    method, host, route, failure_class = key
    return _sanitize_digest_text(f"{method} {host} {route} {failure_class}")


def line_key_digest(key: LineKey) -> str:
    """Stable, uncut canonical key of one line (for storage, not display).

    A SHA-256 hex digest of the normalized components joined with ``\\x1f``:
    two long routes that collide after the 120-character display cut keep
    distinct keys, and the stored row never carries target-controlled text.
    """
    import hashlib

    method, host, route, failure_class = key
    payload = "\x1f".join((method, host, route, failure_class)).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _attempts_text(state: LineState, limit: int = 3) -> str:
    shown = ", ".join(_short_task(task_id) for task_id in state.tasks[-limit:])
    if len(state.tasks) > limit:
        return f"{shown}, ..."
    return shown


def creation_verdict(
    tasks: Sequence[Mapping[str, Any]],
    *,
    role: str,
    title: str,
    host: str | None,
    hypothesis: str | None,
    request: str | None,
    expected: str | None,
    findings: Sequence[Mapping[str, Any]] = (),
    candidates: Sequence[Mapping[str, Any]] = (),
    reopened_lines: Mapping[LineKey, str] | None = None,
) -> tuple[bool, str | None, LineKey | None]:
    """The ONE decision of the repeat cutoff (D11).

    Returns ``(allowed, refusal, line_key)``:

    * ``line_key`` is ``None`` when the task's line cannot be determined (no
      method or no path-like token in its text, or no class): ``allowed`` is
      then ``True`` and ``refusal`` ``None`` -- never a false positive.
    * A line that is neither exhausted nor confirmed accepts the task.
    * A confirmed line accepts **one** validation task (role
      ``exploit-validator``) and **one** report task (role
      ``pentest-report``); anything further is refused.
    * An exhausted line accepts ONE free validation task (role
      ``exploit-validator``) if the line never used one: validation is the
      only way a specialist's discovery becomes a stored finding. Everything
      else is refused. The caller validates a reopen with
      :func:`reopen_verdict` and passes the accepted reopen in
      ``reopened_lines`` (with its timestamp): the line then counts only
      tasks created after the reopen and accepts the creation when that
      fresh allowance is not exhausted.
    * A human task never reaches this function: only the orchestrator calls
      it (``_create_task``), and human-created tasks go straight to the
      service.
    """
    candidate_task: dict[str, Any] = {
        "title": title,
        "hypothesis": hypothesis,
        "request": request,
        "expected": expected,
        "host": host,
        "role": role,
    }
    key = line_of(candidate_task)
    if key is None:
        return True, None, None
    state = line_states(
        tasks, findings=findings, candidates=candidates, reopened_lines=reopened_lines
    ).get(key)
    if state is None:
        return True, None, key
    if state.confirmed:
        if role == VALIDATION_ROLE and not state.validation:
            return True, None, key
        if role == REPORT_ROLE and not state.report:
            return True, None, key
        return (
            False,
            (
                f"line confirmed ({line_key_text(key)}): it accepts exactly one validation "
                f"task ({VALIDATION_ROLE}) and one report task ({REPORT_ROLE}), and both "
                "were already used or the role is not one of them; tasks "
                f"{', '.join(_short_task(t) for t in state.evidenced[:3])} produced the "
                "evidence. Create a task on a different class or route instead"
            ),
            key,
        )
    if state.exhausted:
        if role == VALIDATION_ROLE and not state.validation:
            return True, None, key
        return (
            False,
            (
                f"line exhausted ({line_key_text(key)}): {state.unproductive} finished tasks "
                f"in a row without new evidence (tasks {_attempts_text(state)}). Create a "
                "task on a different class or route, or reopen the line once by citing "
                "evidence later than the exhaustion in reopen_evidence_task_ids"
            ),
            key,
        )
    return True, None, key


def reopen_verdict(
    state: LineState,
    *,
    citing_task_ids: Sequence[str],
    run_tasks: Sequence[Mapping[str, Any]],
    run_findings: Sequence[Mapping[str, Any]],
    run_candidates: Sequence[Mapping[str, Any]],
) -> tuple[bool, str | None]:
    """Whether the orchestrator may reopen an exhausted line, ONCE (pure).

    D11: "Solo el orquestador la reabre, una vez, citando evidencia posterior
    al cierre." The server checks the **time** and the **run**, never the
    model's text:

    * the line must be exhausted;
    * the line must not have been reopened before (``state.reopened``);
    * every cited id must be a task of THIS run that exists;
    * at least one cited task must have finished AFTER the exhaustion
      (``closed_at`` > ``state.exhaustion_stamp``) and its own line must
      carry evidence (a confirmed finding or a ``confirmed`` candidate,
      :func:`line_has_evidence`).
    """
    if not state.exhausted:
        return False, "the line is not exhausted; it does not need a reopen"
    if state.reopened:
        return False, "the line was already reopened once; D11 allows one reopen per line"
    if not citing_task_ids:
        return False, (
            "a reopen needs reopen_evidence_task_ids: at least one task of this run that "
            "finished after the exhaustion carrying a finding or a candidate"
        )
    if state.exhaustion_stamp is None:
        return False, "the exhaustion has no timestamp to compare evidence against"
    by_id = {str(task.get("id")): task for task in run_tasks if task.get("id") is not None}
    resolved: list[Mapping[str, Any]] = []
    for cited in citing_task_ids:
        task = by_id.get(str(cited))
        if task is None:
            return False, f"reopen cites an unknown task of this run ({str(cited)[:36]})"
        resolved.append(task)
    for task in resolved:
        closed_at = _timestamp(task.get("closed_at"))
        if closed_at is None or closed_at <= state.exhaustion_stamp:
            continue
        if str(task.get("status")) != "done":
            continue
        task_line = line_of(task)
        if task_line is None:
            continue
        if line_has_evidence(task_line, findings=run_findings, candidates=run_candidates):
            return True, None
    return False, (
        "reopen cites no evidence later than the exhaustion: every cited task finished at "
        "or before the exhaustion, or its line carries no confirmed finding or candidate "
        "with evidence"
    )


def digest_section(states: Mapping[LineKey, LineState]) -> dict[str, Any]:
    """The bounded ``lines`` row of the digest (D11).

    Only **closed** lines appear (exhausted or confirmed): the model sees
    what it cannot extend. An open line or an undetermined task says nothing
    here. Each row is sanitized (the line text is target-controlled: a
    finding URL or a task title), cut to ``_DIGEST_TEXT_CHARS``, and bounded
    to :data:`LINE_DIGEST_ROWS` rows; the rest is counted in ``omitted``.
    """
    rows: list[dict[str, Any]] = []
    closed = [state for state in states.values() if state.closed]
    for state in closed[:LINE_DIGEST_ROWS]:
        row: dict[str, Any] = {
            "line": line_key_text(state.key),
            "tasks": [_short_task(t) for t in state.tasks[-3:]],
        }
        if state.confirmed:
            row["state"] = "confirmed"
            row["evidence"] = [_short_task(t) for t in state.evidenced[:3]]
        else:
            row["state"] = "exhausted"
        if state.validation:
            row["validation"] = True
        if state.report:
            row["report"] = True
        if state.reopened:
            row["reopened"] = True
        rows.append(row)
    section: dict[str, Any] = {"closed": rows}
    if len(closed) > LINE_DIGEST_ROWS:
        section["omitted"] = len(closed) - LINE_DIGEST_ROWS
    return section
