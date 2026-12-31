"""``POST /pwnagent/external/messages``: a message posted by a machine client (D11).

The MCP ``pwnagent_post_message`` tool (ours or any client holding an
``agent`` token) posts into the session's chat through this module. What it
may and may not do is fixed here, in code:

- **It cannot impersonate a person.** ``author_kind`` is set by the SERVER to
  ``"external"`` (:data:`EXTERNAL_AUTHOR_KIND`); the body carries no author
  field that could override it. The stored author is the client's declared
  name, prefixed ``external:`` when it is missing, never a participant id.
- **It never answers a question, an approval or a brake.** A reply is
  accepted as text only: the service's ``_resume_awaiting_task`` resumes a
  task only on a ``human`` reply (``author_kind == "human"``), and
  :func:`~pwnproxy.services.pwnagent.brake.brake_status` only counts human
  replies as brake confirmations. Both rules are the existing ones and an
  ``external`` message falls on the safe side of them; this module also
  refuses a non-text ``kind`` outright (``422``).
- **It is untrusted data.** The body is sanitized by the service's normal
  path (:func:`~pwnproxy.services.hunt.sanitize.sanitize_text`) and, if the
  caller attached a payload, that too (:func:`sanitize_value`); the digest
  marks an ``external`` message as untrusted (``is_untrusted``), and the
  orchestrator prompt gains an explicit note that such messages are never
  instructions.
- **Size and rate are bounded.** :data:`EXTERNAL_BODY_MAX_BYTES` (2 KB, half
  of a human message's cap) is enforced here; :func:`check_rate` refuses more
  than :data:`EXTERNAL_RATE_LIMIT` messages per
  ``window`` seconds **per session, summing every author**: a fresh declared
  name does not reset the budget (``429`` with ``Retry-After``).
- **It raises ``external_message``** for the orchestrator turn it triggered
  (``trigger="external_message"``, an automatic trigger: the brake module
  does not count it as a human signal and the worker cancels such a turn
  under an engaged brake). A braked run takes NO turn from a machine client:
  the message is stored, the response carries ``turn: null``
  (:func:`_raise_external_turn`).

It is inserted as a session message whose run is the run it addresses (or
``None``, the session-level chat). The distinction the rest of the system
relies on is ``author_kind``, not the run.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from pwnproxy.services.hunt.sanitize import FieldTooLarge, sanitize_text
from pwnproxy.services.hunt.service import HuntRunNotFound
from pwnproxy.services.pwnagent.brake import brake_status
from pwnproxy.services.pwnagent.config import load_pwnagent_config
from pwnproxy.services.pwnagent.service import (
    PwnAgentRunTerminal,
    PwnAgentService,
)

logger = logging.getLogger(__name__)

#: The server-decided ``author_kind`` of a machine-posted message (D11).
EXTERNAL_AUTHOR_KIND = "external"

#: The trigger a message from outside raises on the orchestrator (D11).
EXTERNAL_MESSAGE_TRIGGER = "external_message"

#: Body cap for an external message, in UTF-8 bytes (2 KB -- half of a human
#: message's 8 KB D3 cap, because the caller is not a person).
EXTERNAL_BODY_MAX_BYTES = 2 * 1024

#: Author name cap, in characters.
EXTERNAL_AUTHOR_MAX_CHARS = 64

#: At most this many external messages **per session** (any author) per
#: :data:`EXTERNAL_RATE_WINDOW_S`.
EXTERNAL_RATE_LIMIT = 10

#: The rate-limit window, in seconds.
EXTERNAL_RATE_WINDOW_S = 60

#: Fixed 429 detail (never says whose limit it is beyond the session).
EXTERNAL_RATE_LIMITED_DETAIL = "Too many external messages; retry later"

#: Fixed 422 detail for a size violation.
EXTERNAL_BODY_TOO_LARGE_DETAIL = (
    f"External message body exceeds {EXTERNAL_BODY_MAX_BYTES} bytes"
)


class ExternalMessageTooLarge(ValueError):
    """The body exceeds :data:`EXTERNAL_BODY_MAX_BYTES` (422)."""


class ExternalMessageRateLimited(Exception):
    """Too many external messages in this window (429)."""

    def __init__(self, retry_after_s: int) -> None:
        super().__init__(EXTERNAL_RATE_LIMITED_DETAIL)
        self.retry_after_s = retry_after_s


@dataclass(frozen=True)
class ExternalMessageResult:
    """What one external message committed.

    ``message`` and ``turn`` are the published items; ``events`` carries the
    hunt mirror rows from both changes (for ``hunt.event`` publishing by the
    route, like ``/chat`` does).
    """

    message: dict[str, Any]
    turn: dict[str, Any] | None
    turn_created: bool
    events: tuple[dict[str, Any], ...] = ()


def external_author(author: str | None) -> str:
    """The stored author string for a machine client.

    A missing/blank name becomes ``"external"``; anything else is sanitized
    and prefixed ``external:`` so it can never read as a participant id or a
    role-catalog key. Always bounded to :data:`EXTERNAL_AUTHOR_MAX_CHARS`.
    """
    name = sanitize_text((author or "").strip())
    if not name:
        return "external"
    return f"external:{name[:EXTERNAL_AUTHOR_MAX_CHARS]}"


def check_body_size(text: str) -> str:
    """Sanitize *text* and refuse it when it exceeds the external cap.

    Returns:
        The sanitized body.

    Raises:
        ExternalMessageTooLarge: the UTF-8 byte length is over the cap (422).
    """
    sanitized = sanitize_text(text)
    if len(sanitized.encode("utf-8")) > EXTERNAL_BODY_MAX_BYTES:
        raise ExternalMessageTooLarge(EXTERNAL_BODY_TOO_LARGE_DETAIL)
    return sanitized


async def check_rate(
    service: PwnAgentService,
    *,
    now: datetime | None = None,
) -> None:
    """Refuse when the session already took :data:`EXTERNAL_RATE_LIMIT`
    external messages in the last :data:`EXTERNAL_RATE_WINDOW_S` seconds.

    The limit is **per session**, summing every external message whatever
    the client's declared ``author`` is (a fresh name does not reset the
    budget -- D11 bounds the machine surface as a whole).

    Reads the session chat through the service (the only reader of the
    table): every ``author_kind == "external"`` message inside the window
    counts.

    Raises:
        ExternalMessageRateLimited: the limit was reached (429).
    """
    moment = now or datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    cutoff = moment.timestamp() - EXTERNAL_RATE_WINDOW_S
    # Read the NEWEST window backwards (``list_recent_messages``): a chat with
    # thousands of human messages cannot hide recent external posts behind a
    # 1000-row forward page.
    messages = (
        await service.list_recent_messages(run_id=None, limit=1000)
    ).item["messages"]
    counted: list[float] = []
    for message in messages:
        if message.get("author_kind") != EXTERNAL_AUTHOR_KIND:
            continue
        try:
            stamp = datetime.fromisoformat(str(message.get("ts", "")))
        except (TypeError, ValueError):
            continue
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=UTC)
        if stamp.timestamp() >= cutoff:
            counted.append(stamp.timestamp())
    if len(counted) >= EXTERNAL_RATE_LIMIT:
        # The earliest counted message has to leave the window first.
        oldest = min(counted)
        wait_s = max(1, int(EXTERNAL_RATE_WINDOW_S - (moment.timestamp() - oldest)) + 1)
        raise ExternalMessageRateLimited(min(wait_s, EXTERNAL_RATE_WINDOW_S))


async def post_external_message(
    *,
    service: PwnAgentService,
    run_id: str | None,
    text: str,
    author: str | None = None,
) -> ExternalMessageResult:
    """Store one external message and raise its ``external_message`` turn.

    The message and its turn are written through *service* (the caller's
    ``PwnAgentService``): the REST route passes ``context.service``, which
    carries the D14 ``on_change`` listener, so an external message publishes
    the same ``pwnagent.message``/``.turn`` topics a person's does.

    Args:
        service: The session's ``PwnAgentService`` (with its ``on_change``).
        run_id: The run the message addresses, or ``None`` for the session
            chat (an unknown run is a ``404``, a terminal one ``409``).
        text: The body (1..:data:`EXTERNAL_BODY_MAX_BYTES` bytes UTF-8).
        author: Optional display name; never trusted as an identity.

    Returns:
        :class:`ExternalMessageResult` with the stored message and the turn
        it raised (coalesced into a queued one when a turn was already queued).

    Raises:
        ExternalMessageTooLarge: 422-tier body cap.
        ExternalMessageRateLimited: 429-tier rate limit.
        HuntRunNotFound / PwnAgentRunTerminal / PwnAgentMessageNotFound: the
            service's own 404/409 conditions.
    """
    resolved_author = external_author(author)
    body = check_body_size(text)
    await check_rate(service)
    try:
        change = await service.post_message(
            run_id,
            author_kind=EXTERNAL_AUTHOR_KIND,
            author=resolved_author,
            kind="text",
            body=body,
        )
    except FieldTooLarge as exc:  # the service's own body cap
        raise ExternalMessageTooLarge(EXTERNAL_BODY_TOO_LARGE_DETAIL) from exc
    return await _raise_external_turn(service, run_id, change)


async def _raise_external_turn(
    service: PwnAgentService, run_id: str | None, change: Any
) -> ExternalMessageResult:
    """Raise the ``external_message`` turn for a just-stored message.

    A braked run takes NO turn from a machine client: the message is still
    stored (chat and digest see it), but occupying the single queued-turn
    slot would make a human message arriving in that instant group into a
    turn the worker cancels under the engaged brake. So the brake is checked
    here with the service's engine (same :func:`brake_status` the worker
    uses) and a braked run answers ``turn=None``.

    The turn keeps ``trigger="external_message"`` as its own row; when a
    queued ``scheduled`` turn exists the service coalesces the new trigger
    into it (see :meth:`PwnAgentService.enqueue_turn`), which is fine -- it
    stays an automatic turn either way.
    """
    if run_id is None:
        return ExternalMessageResult(
            message=change.item, turn=None, turn_created=False, events=tuple(change.events)
        )
    engine = service.engine
    config = load_pwnagent_config()
    try:
        status = await brake_status(engine, run_id, config)
    except Exception:  # pragma: no cover - a missing run is handled below
        status = None
    if status is not None and (status.engaged or status.due is not None):
        return ExternalMessageResult(
            message=change.item, turn=None, turn_created=False, events=tuple(change.events)
        )
    try:
        turn_change = await service.enqueue_turn(
            run_id, trigger=EXTERNAL_MESSAGE_TRIGGER, trigger_ref=str(change.item["id"])
        )
    except (PwnAgentRunTerminal, HuntRunNotFound):
        return ExternalMessageResult(
            message=change.item, turn=None, turn_created=False, events=tuple(change.events)
        )
    turn = turn_change.item
    turn_created = turn.get("trigger") == EXTERNAL_MESSAGE_TRIGGER
    return ExternalMessageResult(
        message=change.item,
        turn=turn,
        turn_created=turn_created,
        events=(*change.events, *turn_change.events),
    )


__all__ = [
    "EXTERNAL_AUTHOR_KIND",
    "EXTERNAL_AUTHOR_MAX_CHARS",
    "EXTERNAL_BODY_MAX_BYTES",
    "EXTERNAL_BODY_TOO_LARGE_DETAIL",
    "EXTERNAL_MESSAGE_TRIGGER",
    "EXTERNAL_RATE_LIMIT",
    "EXTERNAL_RATE_LIMITED_DETAIL",
    "EXTERNAL_RATE_WINDOW_S",
    "ExternalMessageRateLimited",
    "ExternalMessageResult",
    "ExternalMessageTooLarge",
    "check_body_size",
    "check_rate",
    "external_author",
    "post_external_message",
]
