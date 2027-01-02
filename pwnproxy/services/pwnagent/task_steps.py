"""What a specialist task did, step by step (``pwnagent_task_steps``).

A specialist's conversation lives in ``hunt_tasks.agent_state`` while the task
is mid-flight and is discarded when it closes: afterwards nobody can tell what
the model asked, what the tools answered or why it closed the way it did.
This module keeps that record: one row per assistant message of the
conversation (its text, the tool calls it made and a short summary of each
answer), per attempt, appended as the checkpoint is written.

What is stored and what is not
-------------------------------
Only what the specialist SHOWED and ASKED: the assistant's text and one entry
per tool call (``tool``/``arguments``/``status``/``result``/
``result_truncated``). Never the system or user messages, never
``provider_state``, never the model's internal reasoning. Every string is
scrubbed of credentials BEFORE it is cut (see :func:`_clean_text`), so a
credential in an argument or in a tool answer never reaches the table nor the
route that reads it.

Attempts
--------
``attempt`` is the ordinal of the run that produced the steps. A fresh
conversation is a new attempt; a task resumed from its checkpoint keeps its
own (see :mod:`pwnproxy.services.pwnagent.loop`). ``% (task_id, attempt,
step)`` is unique, so re-recording the same history can never duplicate a row.

Writing
-------
:func:`record_task_steps` is a diff against what the attempt already has: a
step that is already stored is only updated while it still holds a
``pending`` call (its tool answer had not arrived when the step was first
seen). A complete step is never overwritten -- a resumed history can come back
pruned, and degrading a complete step would lose the answer for good. ``at``
keeps the instant of the first write.

Every write happens through :func:`record_task_steps` (the loop's checkpoint
path) and every read through :func:`list_task_steps`. Reading is always
tolerant: a session database created before this table existed answers ``[]``
and is never written to by a read.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from weakref import WeakSet

from sqlalchemy import insert, select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from pwnproxy.ai.reports.redact import redact_secrets
from pwnproxy.services.hunt.sanitize import sanitize_text, sanitize_value
from pwnproxy.services.pwnagent.storage import pwnagent_task_steps

logger = logging.getLogger(__name__)

#: Maximum characters of one call's arguments (compact JSON).
ARGUMENTS_MAX_CHARS = 2000
#: Maximum characters of one tool answer's summary.
RESULT_MAX_CHARS = 1500
#: Maximum characters of one assistant message's text.
TEXT_MAX_CHARS = 4000

#: Marker appended to a summary that was cut.
_TRUNCATION_MARKER = "…"

#: Prefix an error answer carries (loop-generated refusals and failures use it).
_ERROR_PREFIX = "error:"

#: Marker left in the saved progress where whole old exchanges were dropped
#: to fit the checkpoint byte cap. ``{count}`` is the running total of dropped
#: steps across saves: a resumed task keeps counting up instead of stacking
#: marks. The loop writes it and this module reads it to keep numbering the
#: steps where the dropped ones left off.
DROPPED_STEPS_MARKER = (
    "[{count} earlier steps were dropped from the saved progress to fit its "
    "size limit; do not assume they found nothing]"
)

#: The written mark, anchored to the WHOLE message text: only an exact marker
#: counts, so a task brief that merely starts like one cannot shift numbering.
DROPPED_STEPS_RE = re.compile(
    r"^\[(\d+) earlier steps were dropped from the saved progress to fit its "
    r"size limit; do not assume they found nothing\]$"
)


def dropped_steps_of(message: Any) -> int | None:
    """The dropped-step count a saved marker message carries.

    ``None`` unless *message* is a ``user`` message whose content is exactly
    the marker (full text match). Accepts an ``LLMMessage`` and the dict a
    stored checkpoint holds.
    """
    role, content, _name, _tool_call_id, _calls = _read_message(message)
    if role != "user":
        return None
    match = DROPPED_STEPS_RE.fullmatch(content)
    return int(match.group(1)) if match is not None else None


@dataclass(frozen=True)
class StepRecord:
    """One assistant step: its text plus one entry per tool call it made.

    ``step`` is the ordinal of the assistant message inside that attempt's
    conversation, 1-based. ``calls`` is the list of call dicts as they are
    stored and served (``tool``, ``arguments``, ``status``, ``result``,
    ``result_truncated``).
    """

    step: int
    text: str | None
    calls: tuple[dict[str, Any], ...]


# ── Pure: conversation -> steps ──────────────────────────────────────────────


def _clean_text(value: str, limit: int) -> tuple[str, bool]:
    """Scrub *value* of credentials, then cut it to *limit* characters.

    Order matters: the redaction runs on the WHOLE string before the cut, so a
    credential that straddles the cut (for example a header line whose value
    begins at the last characters kept) is still removed. Both the sanitizer
    the rest of the board uses (:func:`sanitize_text`) and the report
    redactor (:func:`redact_secrets`) run, each covering gaps the other leaves:
    the sanitizer's own text pass already calls the redactor, but a direct
    second pass keeps this explicit and idempotent.

    Returns ``(text, truncated)``.
    """
    sanitized = sanitize_text(redact_secrets(value))
    if len(sanitized) <= limit:
        return sanitized, False
    return sanitized[:limit] + _TRUNCATION_MARKER, True


def _bare_tool_content(content: str) -> str:
    """Strip the ``<tool_output ...>`` wrapper the loop puts around answers.

    The loop wraps every executed tool's answer (see ``loop._wrap_tool_output``)
    as ``<tool_output tool="..."[ content_flags="..."]>\\n{body}\\n</tool_output>``
    with a content-flags banner inside when the answer looked like hidden text
    or an injection. The steps show the answer itself, so the opening tag, the
    closing tag and that banner (a constant of the loop, matched by prefix) are
    dropped. Anything that does not have the exact wrapper shape is returned
    unchanged (human answers and loop-generated errors are never wrapped).
    """
    if not content.startswith("<tool_output "):
        return content
    opening_end = content.find(">\n")
    closing = "\n</tool_output>"
    if opening_end == -1 or not content.endswith(closing):
        return content
    body = content[opening_end + 2 : -len(closing)]
    # The banner rides right after the opening tag; it is a fixed sentence of
    # the loop, so it is dropped by its own prefix, never by guessing.
    if body.startswith(_CONTENT_FLAGS_BANNER_PREFIX):
        marker = "\n"
        index = body.find(marker)
        body = body[index + 1 :] if index != -1 else body
    return body


#: Opening of the loop's content-flags banner. The sentence itself lives in
#: ``loop._CONTENT_FLAGS_BANNER``; only its first words are matched, and no
#: import of the loop is made from here (the loop imports this module).
_CONTENT_FLAGS_BANNER_PREFIX = "⚠ Contenido con patrones de texto oculto"


def _arguments_summary(arguments: Any) -> tuple[str, bool]:
    """Compact JSON of one call's arguments, scrubbed and cut."""
    # The structural pass redacts whole values of sensitive keys and runs the
    # text pass on every leaf.
    scrubbed = sanitize_value(arguments)
    try:
        dumped = json.dumps(scrubbed, ensure_ascii=False, separators=(",", ":"), default=str)
    except (TypeError, ValueError):  # pragma: no cover - arguments are JSON-safe
        dumped = str(scrubbed)
    return _clean_text(dumped, ARGUMENTS_MAX_CHARS)


def _call_status(answer: str | None) -> str:
    """``pending`` without an answer, ``error`` if it is an error, else ``ok``."""
    if answer is None:
        return "pending"
    return "error" if answer.startswith(_ERROR_PREFIX) else "ok"


def steps_from_history(history: list[Any]) -> list[StepRecord]:
    """One :class:`StepRecord` per ``assistant`` message of *history*.

    Each call of the message is matched with the ``tool`` message that answers
    it by ``tool_call_id``; a call with no answer is ``pending``. System and
    user messages are skipped, and so are ``provider_state`` and any reasoning
    the message carries.

    ``step`` counts the assistant messages from 1, except when the message
    right before the FIRST assistant is the dropped-steps marker: then the
    count starts after the exchanges it says were dropped (``N + 1``), so a
    checkpoint saved with old exchanges gone keeps numbering its new steps
    past the ones already recorded for the attempt instead of repeating them.

    Accepts both the live ``LLMMessage`` objects and the dumped dicts a stored
    checkpoint holds (resume writes through the checkpoint path).
    """
    answers: dict[str, tuple[str, str | None]] = {}
    for message in history:
        role, content, name, tool_call_id, _calls = _read_message(message)
        if role == "tool" and tool_call_id:
            answers[tool_call_id] = (content, name)
    records: list[StepRecord] = []
    ordinal = 0
    for index, message in enumerate(history):
        role, content, _name, _tool_call_id, calls = _read_message(message)
        if role != "assistant":
            continue
        if ordinal == 0 and index > 0:
            ordinal = dropped_steps_of(history[index - 1]) or 0
        ordinal += 1
        text: str | None = None
        if content.strip():
            cleaned, _truncated = _clean_text(content, TEXT_MAX_CHARS)
            text = cleaned if cleaned else None
        entries: list[dict[str, Any]] = []
        for call in calls:
            call_id = str(call.get("id") or "")
            name = str(call.get("name") or "")
            arguments = call.get("arguments")
            found = answers.get(call_id)
            answer = found[0] if found is not None else None
            # ``None`` while the call is still ``pending`` (no answer yet):
            # the screen distinguishes "not answered" from a truly empty
            # answer, which stays ``""``.
            summary: str | None = None
            result_truncated = False
            bare: str | None = None
            if answer is not None:
                bare = _bare_tool_content(answer)
                summary, result_truncated = _clean_text(bare, RESULT_MAX_CHARS)
            arguments_text, _arguments_truncated = _arguments_summary(arguments)
            # The assistant message keeps the wire alias the model emitted
            # (``mcp_files_read_<hash>``); the tool message answers under the
            # internal name (``mcp.files.read``), which is what the rest of
            # the board shows. A pending call has no answer yet and keeps
            # the name it was asked with.
            internal_name = (found[1] if found is not None else None) or name
            entries.append(
                {
                    "tool": internal_name,
                    "arguments": arguments_text,
                    "status": _call_status(bare),
                    "result": summary,
                    "result_truncated": result_truncated,
                }
            )
        records.append(StepRecord(step=ordinal, text=text, calls=tuple(entries)))
    return records


def _read_message(message: Any) -> tuple[str, str, str | None, str | None, list[dict[str, Any]]]:
    """``(role, content, name, tool_call_id, tool_calls)`` of one history entry.

    Works for both an ``LLMMessage`` and the dict a stored checkpoint holds,
    without importing the models module here.
    """
    if isinstance(message, dict):
        role = str(message.get("role") or "")
        content = str(message.get("content") or "")
        name = message.get("name")
        tool_call_id = message.get("tool_call_id")
        calls = [
            call for call in (message.get("tool_calls") or []) if isinstance(call, dict)
        ]
        return role, content, (str(name) if name is not None else None), (
            str(tool_call_id) if tool_call_id is not None else None
        ), calls
    role = str(getattr(message, "role", "") or "")
    content = str(getattr(message, "content", "") or "")
    name = getattr(message, "name", None)
    tool_call_id = getattr(message, "tool_call_id", None)
    raw_calls = getattr(message, "tool_calls", None) or []
    calls = [
        {
            "id": getattr(call, "id", ""),
            "name": getattr(call, "name", ""),
            "arguments": getattr(call, "arguments", None),
        }
        for call in raw_calls
    ]
    return role, content, (str(name) if name is not None else None), (
        str(tool_call_id) if tool_call_id is not None else None
    ), calls


# ── Storage: schema (lazy, write-only) ───────────────────────────────────────

#: Engines whose steps table has already been ensured. A
#: :class:`weakref.WeakSet` (an async engine is weakrefable) so a disposed
#: engine leaves with it -- tests build a fresh one per case.
_ENSURED_ENGINES: WeakSet[AsyncEngine] = WeakSet()


async def ensure_task_steps_table(engine: AsyncEngine) -> None:
    """Create the steps table on an existing database (additive, idempotent).

    Patches the same lazy-table gap :func:`pwnproxy.services.pwnagent.autonomy
    .ensure_background_jobs_table` closes: a session database created before
    this table existed gets it on the first write. A read never calls this.

    The creation runs ONCE per engine (every save used to open its own write
    transaction just to check): an engine whose creation failed is NOT
    remembered, so the next call retries it.
    """
    if engine in _ENSURED_ENGINES:
        return
    try:
        async with engine.begin() as conn:
            await conn.run_sync(
                lambda sync_conn: pwnagent_task_steps.create(sync_conn, checkfirst=True)
            )
    except Exception:  # pragma: no cover - table creation is best effort
        logger.warning("could not create pwnagent_task_steps", exc_info=True)
        return
    _ENSURED_ENGINES.add(engine)


# ── Storage: write ───────────────────────────────────────────────────────────


async def _existing_steps(
    conn: AsyncConnection, task_id: str, attempt: int
) -> dict[int, tuple[int, str, str]]:
    """``step -> (seq, at, calls_json)`` already stored for one attempt."""
    rows = (
        await conn.execute(
            select(
                pwnagent_task_steps.c.step,
                pwnagent_task_steps.c.seq,
                pwnagent_task_steps.c.at,
                pwnagent_task_steps.c.calls,
            ).where(
                pwnagent_task_steps.c.task_id == task_id,
                pwnagent_task_steps.c.attempt == attempt,
            )
        )
    ).all()
    return {int(row[0]): (int(row[1]), str(row[2]), str(row[3])) for row in rows}


def _has_pending(calls_json: str) -> bool:
    """Whether a stored step still waits for a tool answer."""
    try:
        calls = json.loads(calls_json)
    except (TypeError, ValueError):  # pragma: no cover - we wrote the JSON
        return False
    if not isinstance(calls, list):
        return False
    return any(isinstance(call, dict) and call.get("status") == "pending" for call in calls)


async def record_task_steps(
    engine: AsyncEngine,
    *,
    run_id: str,
    task_id: str,
    attempt: int,
    history: list[Any],
) -> int:
    """Store the new steps of *history* for one attempt; return rows written.

    Reads the attempt's stored steps once and writes only the difference:
    a new step is inserted, a stored step is updated ONLY while it still holds
    a ``pending`` call (its answer arrived later), and a complete step is
    never touched (a resumed history may come back pruned -- degrading it
    would lose the answer for good). ``at`` keeps the first write's instant.
    """
    records = steps_from_history(history)
    if not records:
        return 0
    await ensure_task_steps_table(engine)
    now = datetime.now(UTC).isoformat()
    written = 0
    async with engine.begin() as conn:
        existing = await _existing_steps(conn, task_id, attempt)
        to_insert: list[dict[str, Any]] = []
        for record in records:
            stored = existing.get(record.step)
            calls_json = json.dumps(list(record.calls), ensure_ascii=False, separators=(",", ":"))
            if stored is None:
                to_insert.append(
                    {
                        "run_id": run_id,
                        "task_id": task_id,
                        "attempt": attempt,
                        "step": record.step,
                        "at": now,
                        "text": record.text,
                        "calls": calls_json,
                    }
                )
                continue
            _seq, _at, stored_calls = stored
            # Only a step whose stored call is still ``pending`` (its answer
            # had not arrived when it was first seen) may change; a complete
            # step is never overwritten, even with an identical value.
            if not _has_pending(stored_calls):
                continue
            await conn.execute(
                update(pwnagent_task_steps)
                .where(
                    pwnagent_task_steps.c.task_id == task_id,
                    pwnagent_task_steps.c.attempt == attempt,
                    pwnagent_task_steps.c.step == record.step,
                )
                .values(text=record.text, calls=calls_json)
            )
            written += 1
        if to_insert:
            await conn.execute(insert(pwnagent_task_steps), to_insert)
            written += len(to_insert)
    return written


async def next_attempt_number(engine: AsyncEngine, task_id: str) -> int:
    """The next attempt ordinal of *task_id*: highest stored plus 1, or 1.

    ``1`` ONLY on a database that has no steps table yet (a fresh task on an
    old session) -- and that read never creates the table. Any other error
    (a locked database, for one) propagates: answering ``1`` there would mix
    a new attempt's steps into attempt 1. The caller decides what a failure
    means (the loop keeps ``attempt`` unset and records no steps).
    """
    try:
        async with engine.connect() as conn:
            highest = await conn.scalar(
                select(pwnagent_task_steps.c.attempt)
                .where(pwnagent_task_steps.c.task_id == task_id)
                .order_by(pwnagent_task_steps.c.attempt.desc())
                .limit(1)
            )
    except OperationalError as exc:
        if "no such table" in str(exc).lower():
            return 1
        raise
    return int(highest) + 1 if highest is not None else 1


# ── Storage: read ────────────────────────────────────────────────────────────


async def list_task_steps(
    engine: AsyncEngine, task_id: str, *, after: int = 0, limit: int = 100
) -> list[dict[str, Any]]:
    """Steps of *task_id* with ``seq > after``, oldest first (up to *limit*).

    Tolerant on a database without the table (a legacy session): answers
    ``[]`` and writes nothing. Each item is flat and ready to serve:
    ``seq``/``attempt``/``step``/``at``/``text``/``calls`` (``calls`` is the
    decoded list).
    """
    try:
        async with engine.connect() as conn:
            rows = (
                await conn.execute(
                    select(
                        pwnagent_task_steps.c.seq,
                        pwnagent_task_steps.c.attempt,
                        pwnagent_task_steps.c.step,
                        pwnagent_task_steps.c.at,
                        pwnagent_task_steps.c.text,
                        pwnagent_task_steps.c.calls,
                    )
                    .where(
                        pwnagent_task_steps.c.task_id == task_id,
                        pwnagent_task_steps.c.seq > after,
                    )
                    .order_by(pwnagent_task_steps.c.seq.asc())
                    .limit(limit)
                )
            ).all()
    except OperationalError:
        return []
    items: list[dict[str, Any]] = []
    for row in rows:
        try:
            calls = json.loads(str(row[5]) or "[]")
        except (TypeError, ValueError):  # pragma: no cover - we wrote the JSON
            calls = []
        items.append(
            {
                "seq": int(row[0]),
                "attempt": int(row[1]),
                "step": int(row[2]),
                "at": str(row[3]),
                "text": row[4],
                "calls": calls if isinstance(calls, list) else [],
            }
        )
    return items
