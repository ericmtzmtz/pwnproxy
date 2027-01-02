"""Person messages waiting for an answer from the orchestrator.

A person writes in a run's chat and the orchestrator's turn runs: applied
actions alone leave the person with no answer. This module decides, over the
run's own chat messages, which messages a person wrote are still waiting for
one, and scrubs the text of a ``reply`` before it is published (no internal
ids ever reach the person).

Pure reads and pure text: no service, no database. The async reader pages the
run's messages through ``list_messages`` (a forward cursor) so a long run --
thousands of ``progress`` lines -- never hides a new person message behind
the first page.

What counts as waiting (contract 1):

- a message with ``author_kind == "human"`` and ``kind == "text"`` (the run's
  own goal is one of them and counts too);
- NOT one whose ``in_reply_to`` points at a ``question`` message (that is
  already an answer to an open question, not a new message);
- NOT one already answered: some ``author_kind == "agent"`` message from
  ``author == "orchestrator"``, ``kind == "text"``, with no ``task_id`` and an
  ``in_reply_to`` at or after its id. One reply to the NEWEST message answers
  every older one too.

Returned oldest first (ascending id), so the last row is the newest one the
digest showed and the one a ``reply`` points at with ``in_reply_to``.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

#: UUID kept out of a reply: the complete, canonical 8-4-4-4-12 form only
#: (a prefix such as the 8-character task id the digest shows is not a UUID
#: and is scrubbed as an id by the prompt, never by this regex).
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)

#: One UUID with its optional wrapping pair and the space before it, as ONE
#: expression: the whole match is replaced by nothing, so the text around a
#: removed id is untouched -- no global pass over empty pairs or spacing, and
#: ``alert()`` in a code sample stays exactly as written. Each pair is its
#: own alternative (so an opening and a closing bracket never mismatch):
#: ``(uuid)``, ``[uuid]``, ``{uuid}``, ``<uuid>``, ``"uuid"`` and ``'uuid'``
#: go whole; a UUID with no pair goes alone. Only spaces and tabs may sit
#: inside a pair or before the id: a newline is never swallowed.
_UUID_WRAPPERS: tuple[tuple[str, str], ...] = (
    ("(", ")"),
    ("[", "]"),
    ("{", "}"),
    ("<", ">"),
    ("\"", "\""),
    ("'", "'"),
)

_UUID_SCRUB_RE = re.compile(
    r"[ \t]*(?:"
    + "|".join(
        re.escape(opening)
        + r"[ \t]*(?:"
        + _UUID_RE.pattern
        + r")[ \t]*"
        + re.escape(closing)
        for opening, closing in _UUID_WRAPPERS
    )
    + r"|(?:"
    + _UUID_RE.pattern
    + r"))"
)

#: Page size of the message walk: the same bounded page the finish check
#: uses, so one call never reads a whole long chat into memory.
_MESSAGE_PAGE = 500

#: Cap on the walk itself, as a runaway guard only: 500 pages of 500 rows is
#: far beyond any run's chat (a run with a million messages already failed
#: elsewhere). When it is reached the rows read so far are returned.
_MAX_MESSAGE_PAGES = 500


def _message_id(message: Any) -> int | None:
    """The message's integer id, or ``None`` when it has none."""
    if not isinstance(message, dict):
        return None
    value = message.get("id")
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _in_reply_to(message: dict[str, Any]) -> int | None:
    """The message's ``in_reply_to`` as an int, or ``None``."""
    value = message.get("in_reply_to")
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _is_orchestrator_reply(message: Any) -> bool:
    """Whether *message* is one of the orchestrator's own chat answers."""
    if not isinstance(message, dict):
        return False
    return (
        message.get("author_kind") == "agent"
        and message.get("author") == "orchestrator"
        and message.get("kind") == "text"
        and message.get("task_id") is None
        and _in_reply_to(message) is not None
    )


def pending_person_messages(messages: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """The person messages still waiting for an answer, oldest first (pure).

    See the module docstring for the exact rule. Order is by ascending id; a
    message without a usable id is skipped (it cannot be pointed at by
    ``in_reply_to`` anyway).

    Args:
        messages: The run's chat messages (the dicts the service publishes).

    Returns:
        The waiting person messages, ascending by id.
    """
    question_ids: set[int] = set()
    for message in messages:
        if not isinstance(message, dict) or message.get("kind") != "question":
            continue
        question_id = _message_id(message)
        if question_id is not None:
            question_ids.add(question_id)
    # Every ``in_reply_to`` of an orchestrator answer: one reply to the newest
    # message answers every older one too, so a message is answered when such
    # a reply carries ``in_reply_to >= message_id``.
    answer_targets: list[int] = []
    for message in messages:
        if not _is_orchestrator_reply(message):
            continue
        target = _in_reply_to(message)
        if target is not None:
            answer_targets.append(target)
    waiting: list[dict[str, Any]] = []
    for message in messages:
        if not isinstance(message, dict):
            continue
        if message.get("author_kind") != "human" or message.get("kind") != "text":
            continue
        message_id = _message_id(message)
        if message_id is None:
            continue
        if _in_reply_to(message) in question_ids:
            continue
        if any(target >= message_id for target in answer_targets):
            continue
        waiting.append(message)
    waiting.sort(key=lambda row: _message_id(row) or 0)
    return waiting


async def read_waiting_person_messages(
    pwnagent: Any, run_id: str, *, page: int = _MESSAGE_PAGE
) -> list[dict[str, Any]]:
    """Every message of *run_id*, paged forward, reduced to the waiting ones.

    ``list_messages`` returns the OLDEST rows from ``after_id``: a single
    call on a long run (thousands of ``progress`` rows) would never reach a
    new person message. This walks the full cursor and then applies the pure
    :func:`pending_person_messages`.

    Args:
        pwnagent: The service (``PwnAgentService``) the read goes through.
        run_id: The hunt run whose chat is read.
        page: Rows asked per call (the service's ``limit``).

    Returns:
        The waiting person messages of the run, ascending by id.
    """
    collected: list[dict[str, Any]] = []
    after_id = 0
    for _ in range(_MAX_MESSAGE_PAGES):
        rows = (
            await pwnagent.list_messages(run_id=run_id, after_id=after_id, limit=page)
        ).item["messages"]
        if not rows:
            break
        collected.extend(rows)
        next_after_id = _message_id(rows[-1]) or 0
        if next_after_id <= after_id:
            break
        after_id = next_after_id
        if len(rows) < page:
            break
    return pending_person_messages(collected)


def scrub_ids(text: str) -> str:
    """Remove every complete UUID from *text*, and only what wraps it.

    A person reading a chat reply never sees an internal id. Only the full
    canonical UUID is matched (``_UUID_RE``), in ONE replacement: the id
    together with its wrapping pair and the space in front of it, so the rest
    of the text is exactly what it was -- parentheses, braces or spacing that
    belong to the text itself (``alert()``, a code block, indentation) are
    never touched. ``strip()`` trims the edges only.
    """
    return _UUID_SCRUB_RE.sub("", text).strip()
