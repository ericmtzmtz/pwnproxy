"""Outbound notifications (D10, tasks 5.1-5.4).

Alerts for seven pwnagent events -- a pending approval, a question, a brake, an
upheld candidate, a failed turn, a closed run and a new finding -- sent through
Telegram, Discord, Slack or a generic ``https`` webhook. The configuration lives in its own global
database (``notifications.db``, see
:mod:`pwnproxy.services.pwnagent.notification_settings`) and is edited from Settings
with the ``full`` token; nothing here reads ``config.toml`` or the environment.

Security posture, all of it enforced here and not by convention:

* **Secrets never leave.** The Telegram bot token rides in the URL path, so an
  ``httpx`` exception (its message embeds the request URL) or a log line built
  from one would leak it. Every outbound call goes through :func:`_redact_with`,
  which folds the stored secrets to ``[redacted]`` before anything is stored in
  ``last_error``, logged or returned.
* **Hosts are fixed in code.** Discord and Slack are addressed only on their own
  host (the settings validation already refused anything else); the generic
  webhook must be ``https``.
* **No redirects, short timeouts.** The HTTP client is built with
  ``follow_redirects=False`` and a 5 s timeout.
* **Minimum of data.** The default body carries the event's heading and hint, a
  short id and a local link. ``include_details = true`` replaces the hint with the
  sanitized title; evidence, HTTP bodies and headers are never part of a notification. The title is neutralized so
  it cannot mention anyone or hide a link (``@everyone``, ``@channel``, ``<@id>``,
  markdown link syntax, bare URLs).
* **Delivery never touches the run.** Notifications live in a persistent outbox
  (``hunt_notifications`` in the session's ``hunt.db``), one row per event and
  channel, claimed with a conditional ``UPDATE``, retried up to 3 times with a
  wait, and picked up again after a restart. A failure only marks that row.

The clock (``now``), the sleep (``sleep``) and the HTTP transport (``transport``)
are injected so the suite proves every branch with zero real network.
"""

from __future__ import annotations

import asyncio
import html
import logging
import re
import threading
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any, Literal, cast
from urllib.parse import quote

import httpx
from sqlalchemy import Index, Integer, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.sql import text
from sqlalchemy.types import String, Text

from pwnproxy.services.pwnagent.content_guard import strip_hidden_chars
from pwnproxy.services.pwnagent.notification_settings import (
    EVENT_NAMES,
    REDACTED,
    ChannelSettings,
    NotificationSettings,
    secret_redaction_forms,
)

logger = logging.getLogger(__name__)

# ── Vocabulary ───────────────────────────────────────────────────────────────

#: The seven events: the six D10 names plus ``finding_created``, a new finding
#: saved by PwnAgent (the contract's spelling).
NotificationEvent = Literal[
    "approval_pending",
    "question",
    "brake",
    "candidate_upheld",
    "turn_failed",
    "run_closed",
    "finding_created",
]

#: The same seven names as a tuple (re-exported from the settings module).
EVENT_TYPES: tuple[str, ...] = EVENT_NAMES

#: The only events that may carry a title with ``include_details`` (contract 4):
#: the candidate's in ``candidate_upheld``, the task's in ``approval_pending`` and
#: ``question``, and the finding's in ``finding_created``. ``brake``,
#: ``turn_failed`` and ``run_closed`` add nothing.
TITLE_EVENTS: frozenset[str] = frozenset(
    {"approval_pending", "question", "candidate_upheld", "finding_created"}
)

#: The four outbound channels D10 names.
ChannelName = Literal["telegram", "discord", "slack", "webhook"]

#: Outbox row states.
STATUS_PENDING = "pending"
STATUS_SENDING = "sending"
STATUS_SENT = "sent"
STATUS_FAILED = "failed"

#: Telegram's API host is fixed here as well: the token goes in the URL path.
TELEGRAM_API_HOST = "api.telegram.org"

#: HTTP timeouts: a notification must never hold a turn or a worker.
DEFAULT_TIMEOUT_S = 5.0

#: How many attempts one row gets before it is ``failed`` (D10: 3 retries).
MAX_ATTEMPTS = 3

#: Waits between attempts, in seconds. A ``Retry-After`` header overrides the
#: current wait, clamped to [0, MAX_RETRY_AFTER_S].
DEFAULT_BACKOFF_S: tuple[float, ...] = (1.0, 5.0, 30.0)
MAX_RETRY_AFTER_S = 300.0

#: A pending row older than this is expired instead of sent (a switch left off
#: for weeks must not dump everything it accumulated when it is turned back on).
EXPIRE_AFTER_S = 24 * 60 * 60.0

#: The local link base. The Web UI answers on 17172 by default.
DEFAULT_LOCAL_BASE = "http://127.0.0.1:17172"
LOCAL_ENDPOINT = "/pwnagent"

#: Where the Web UI lists findings (the Dashboard carries the Findings table).
#: ``finding_created`` links here; the other events keep :data:`LOCAL_ENDPOINT`.
FINDINGS_ENDPOINT = "/"

#: The endpoint each event links to (built by :func:`event_link` only).
_EVENT_ENDPOINTS: dict[str, str] = {"finding_created": FINDINGS_ENDPOINT}

#: Text cap for the sanitized title.
MAX_TITLE_CHARS = 120

#: Characters a title may not keep: mention sigils, markdown links, raw URLs.
_MENTION_RE = re.compile(r"[@<>`]")
_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://\S+|\bwww\.\S+")
_MD_LINK_RE = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_MD_EMPHASIS_RE = re.compile(r"[*_~|]")
_WHITESPACE_RE = re.compile(r"\s+")

#: Files a title may not reach: hidden/bidi characters (``content_guard``'s
#: ``strip_hidden_chars`` turns each into a visible ``[U+XXXX]`` marker).
_HIDDEN_MARKER_RE = re.compile(r"\[U\+[0-9A-F]{4}\]")


def _redact_with(value: str, secrets: tuple[str, ...]) -> str:
    """Fold *secrets* (and their httpx-normalized forms) to :data:`REDACTED`.

    Uses the same form set as :meth:`NotificationSettings.redact`, so logs,
    exceptions and ``last_error`` all redact the same shapes.
    """
    result = value
    for form in secret_redaction_forms(secrets):
        result = result.replace(form, REDACTED)
    return result


# ── Log redaction ────────────────────────────────────────────────────────────
#
# ``httpx`` logs at INFO ``HTTP Request: POST https://api.telegram.org/bot<TOKEN>/sendMessage``
# and the app runs with the root logger at INFO: the token would land in every log
# sink, and the same for a Slack/Discord webhook URL. Silencing httpx logs would
# blind the rest of the app, so a filter installed on the ``httpx``/``httpcore``
# loggers redacts ONLY what those loggers emit while a notification call is in
# flight. The secrets are registered around the call itself.

#: Secrets of the notification calls currently in flight, refcounted so two
#: concurrent sends (two channels, two sessions) never unregister each other's.
_ACTIVE_SECRETS: dict[str, int] = {}
_ACTIVE_LOCK = threading.Lock()

#: Defensive fallback: a Telegram bot URL path ``/bot<digits>:<secret>/`` in a
#: log line (the ID is digits, the separator is ``:`` or its percent-encoded
#: ``%3A``). Deliberately NOT a bare ``/bot.../``: that would rewrite unrelated
#: paths such as ``/bottle/``.
_BOT_PATH_RE = re.compile(r"/bot\d+(?::|%3[Aa])[^/\s\"']+/")


def _register_secrets(secrets: tuple[str, ...]) -> None:
    with _ACTIVE_LOCK:
        for secret in secrets:
            if secret:
                _ACTIVE_SECRETS[secret] = _ACTIVE_SECRETS.get(secret, 0) + 1


def _unregister_secrets(secrets: tuple[str, ...]) -> None:
    with _ACTIVE_LOCK:
        for secret in secrets:
            if not secret:
                continue
            count = _ACTIVE_SECRETS.get(secret, 0) - 1
            if count <= 0:
                _ACTIVE_SECRETS.pop(secret, None)
            else:
                _ACTIVE_SECRETS[secret] = count


def _redact_log_text(text: str) -> str:
    """Fold every in-flight secret and any ``/bot<token>/`` path to ``[redacted]``."""
    with _ACTIVE_LOCK:
        secrets = tuple(_ACTIVE_SECRETS)
    result = _redact_with(text, secrets)
    return _BOT_PATH_RE.sub("/bot" + REDACTED + "/", result)


class _RedactingFilter(logging.Filter):
    """Redact notification secrets from a ``httpx``/``httpcore`` log record."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001 - a broken record must not break logging
            return True
        redacted = _redact_log_text(message)
        if redacted != message:
            record.msg = redacted
            record.args = None
        return True


_FILTER = _RedactingFilter()
_FILTER_INSTALLED = False


def install_log_redaction() -> None:
    """Install the redaction filter on the ``httpx``/``httpcore`` loggers (idempotent)."""
    global _FILTER_INSTALLED
    if _FILTER_INSTALLED:
        return
    for name in ("httpx", "httpcore"):
        target = logging.getLogger(name)
        if _FILTER not in target.filters:
            target.addFilter(_FILTER)
    _FILTER_INSTALLED = True


@contextmanager
def _redacting_logs(secrets: tuple[str, ...]) -> Iterator[None]:
    """Redact *secrets* from httpx/httpcore logs for the duration of the block."""
    install_log_redaction()
    _register_secrets(secrets)
    try:
        yield
    finally:
        _unregister_secrets(secrets)


# ── Bodies ───────────────────────────────────────────────────────────────────

#: One rendering per event: emoji, heading and the hint shown when there is no
#: title (or ``include_details`` is off). The heading replaces the raw event
#: name, which no longer appears in the message text.
_EVENT_LABELS: dict[str, tuple[str, str, str]] = {
    "approval_pending": ("✋", "Approval needed", "PwnAgent is waiting for you to approve or deny an action."),
    "question": ("❓", "PwnAgent has a question", "Reply in the chat."),
    "brake": ("⛔", "Limit reached", "A spend or turn limit stopped the run."),
    "candidate_upheld": ("🔗", "Candidate upheld by review", "The reviewer upheld a candidate."),
    "turn_failed": ("⚠️", "Turn failed", "A turn ended with an error."),
    "run_closed": ("🏁", "Run closed", "The run has ended."),
    "finding_created": ("🐞", "New finding", "PwnAgent saved a new finding."),
}

#: The labels of the ``POST /test`` probe (never a real event).
_TEST_LABEL: tuple[str, str, str] = (
    "✅",
    "Test notification",
    "This is a test, not a real alert.",
)


def sanitize_title(title: str) -> str:
    """Neutralize *title* so it cannot mention anyone or hide a link (D10).

    Order matters (a smuggled character can rebuild a URL or a mention):

    1. hidden/bidi characters become their visible ``[U+XXXX]`` marker
       (``content_guard.strip_hidden_chars``), so they never rebuild a token;
    2. mention sigils (``@``, ``<``, ``>``, backticks) are removed;
    3. markdown link targets (keeping the visible text) are removed;
    4. bare URLs (``http(s)://``/``ftp://``/``www.``) are removed;
    5. emphasis markers are removed and whitespace collapsed.

    Steps 2-4 repeat until the text stops changing: ``ht`tp://`` loses its
    backtick first (step 2) and only then reads as a URL (step 4), and
    ``w@ww.`` likewise. The result is capped at :data:`MAX_TITLE_CHARS`.
    """
    text = strip_hidden_chars(title).strip()
    for _ in range(8):
        previous = text
        text = _MENTION_RE.sub("", text)
        text = _MD_LINK_RE.sub(r"\1", text)
        text = _URL_RE.sub("", text)
        if text == previous:
            break
    text = _MD_EMPHASIS_RE.sub("", text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    if len(text) > MAX_TITLE_CHARS:
        text = text[: MAX_TITLE_CHARS - 1].rstrip() + "…"
    return text


def short_id(value: str) -> str:
    """A stable short form of an id for the notification body (first 8 chars)."""
    return value[:8]


def event_link(link_base: str, event_type: str) -> str:
    """The local link one event's notification carries (the ONE place it is built).

    Every event links to the PwnAgent page except ``finding_created``, which
    links to the Web UI's findings page.
    """
    endpoint = _EVENT_ENDPOINTS.get(event_type, LOCAL_ENDPOINT)
    return f"{link_base.rstrip('/')}{endpoint}"


@dataclass(frozen=True)
class NotificationBody:
    """The rendered message: one content for every channel."""

    event_type: str
    short_id: str
    link: str
    title: str | None = None
    #: ``True`` for the ``POST /test`` probe: the text says up front it is a test
    #: so nobody mistakes it for a real alert.
    is_test: bool = False

    def label(self) -> tuple[str, str, str]:
        """``(emoji, heading, hint)`` of this body (the probe has its own)."""
        return _TEST_LABEL if self.is_test else _EVENT_LABELS[self.event_type]

    def detail(self, settings: NotificationSettings) -> str:
        """The title when ``include_details`` is on and there is one; else the hint.

        Never both: a title replaces the hint.
        """
        if settings.include_details and self.title:
            return self.title
        return self.label()[2]

    def footer(self) -> str:
        """``PwnAgent · #<short id>``, or ``PwnAgent`` alone for the probe."""
        if self.is_test:
            return "PwnAgent"
        return f"PwnAgent · #{self.short_id}"

    def text(self, settings: NotificationSettings) -> str:
        """The exact plain text of the notification (Discord, Slack, webhook)."""
        emoji, heading, _hint = self.label()
        return "\n".join(
            [
                f"{emoji} {heading}",
                "",
                self.detail(settings),
                "",
                self.footer(),
                self.link,
            ]
        )

    def html_text(self, settings: NotificationSettings) -> str:
        """The Telegram rendering: HTML, every dynamic value escaped."""
        emoji, heading, _hint = self.label()
        return "\n".join(
            [
                f"{emoji} <b>{html.escape(heading)}</b>",
                "",
                f"<blockquote>{html.escape(self.detail(settings))}</blockquote>",
                "",
                f"<i>{html.escape(self.footer())}</i>",
                html.escape(self.link),
            ]
        )


def build_body(
    settings: NotificationSettings,
    *,
    event_type: str,
    event_id: str,
    title: str | None = None,
    link_base: str = DEFAULT_LOCAL_BASE,
) -> NotificationBody:
    """Render one event's notification for *settings* (task 5.4).

    The body carries the event's heading and hint, a short id and a local link;
    the title is only included -- sanitized -- when ``include_details`` is on.
    """
    if event_type not in EVENT_TYPES:
        raise ValueError(f"unknown notification event {event_type!r}")
    link = event_link(link_base, event_type)
    short = short_id(event_id)
    # Only the TITLE_EVENTS can carry a title at all; brake, turn_failed and
    # run_closed add nothing with include_details (contract section 4).
    safe_title = sanitize_title(title) if title and event_type in TITLE_EVENTS else None
    return NotificationBody(event_type=event_type, short_id=short, link=link, title=safe_title)


# ── Transport ────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class SendResult:
    """One send attempt's outcome."""

    ok: bool
    error: str | None = None
    retry_after_s: float | None = None
    status_code: int | None = None


def _retry_after(response: httpx.Response) -> float | None:
    """Seconds from a ``Retry-After`` header (delta or HTTP date), clamped."""
    raw = response.headers.get("retry-after")
    if not raw:
        return None
    raw = raw.strip()
    seconds: float | None = None
    try:
        seconds = float(raw)
    except ValueError:
        try:
            when = parsedate_to_datetime(raw)
        except (TypeError, ValueError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = when.timestamp() - datetime.now(UTC).timestamp()
    if seconds is None:
        return None
    return max(0.0, min(seconds, MAX_RETRY_AFTER_S))


def _request_for(
    channel: ChannelSettings, body: NotificationBody, settings: NotificationSettings
) -> tuple[str, str, dict[str, Any]]:
    """Method, URL and JSON payload for one channel (fixed hosts only)."""
    value = body.text(settings)
    if channel.name == "telegram":
        token = channel.bot_token
        url = f"https://{TELEGRAM_API_HOST}/bot{quote(token, safe=':')}/sendMessage"
        # Same content as the plain text, formatted: no inline buttons (Telegram
        # refuses localhost URLs as button targets).
        payload = {
            "chat_id": channel.chat_id,
            "text": body.html_text(settings),
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        return "POST", url, payload
    if channel.name == "discord":
        # Never let the text ping a role/user/channel: allowed_mentions has none.
        return "POST", channel.webhook_url, {"content": value, "allowed_mentions": {"parse": []}}
    if channel.name == "slack":
        return "POST", channel.webhook_url, {"text": value}
    if channel.name == "webhook":
        return "POST", channel.webhook_url, {"event": body.event_type, "text": value}
    raise ValueError(f"unknown notification channel {channel.name!r}")


def _is_retriable_status(status_code: int) -> bool:
    """Only 429 and 5xx deserve another attempt; 4xx is final (D10)."""
    return status_code == 429 or 500 <= status_code < 600


class Notifier:
    """Send one notification over one injectable transport.

    Args:
        transport: An ``httpx`` transport (``httpx.MockTransport`` in the suite) or
            ``None`` for a real client built with ``follow_redirects=False`` and
            :data:`DEFAULT_TIMEOUT_S`.
        client: A prebuilt ``httpx.AsyncClient``; when given it is used as-is and
            never closed here.
        timeout_s: The HTTP timeout when no client is passed.
        sleep: Injected wait, so retries never sleep in the suite.
    """

    def __init__(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        client: httpx.AsyncClient | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        # The real default is asyncio.sleep: ``None`` must NOT mean "no wait", or
        # production retries would hammer the peer and ignore Retry-After.
        self._sleep: Callable[[float], Awaitable[None]] = sleep or asyncio.sleep
        self._client = client
        self._timeout_s = timeout_s
        self._transport = transport
        self._owns_client = client is None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                transport=self._transport,
                timeout=self._timeout_s,
                follow_redirects=False,
            )
        return self._client

    async def aclose(self) -> None:
        """Close the client this notifier created (a passed client is left alone)."""
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _send_once(
        self,
        channel: ChannelSettings,
        body: NotificationBody,
        settings: NotificationSettings,
    ) -> tuple[SendResult, str]:
        """One HTTP attempt; returns the result and the redacted request URL."""
        method, url, payload = _request_for(channel, body, settings)
        secrets = settings.secret_values()
        try:
            client = await self._get_client()
            # httpx logs the full request URL at INFO: redact during the call.
            with _redacting_logs(secrets):
                response = await client.request(method, url, json=payload)
        except Exception as exc:  # noqa: BLE001 - any transport failure is a failed attempt
            # ``exc`` embeds the URL (and therefore the token) in its message: the
            # redaction runs BEFORE the text reaches the result or the log.
            detail = _redact_with(f"{type(exc).__name__}: {exc}", secrets)
            return SendResult(ok=False, error=detail), _redact_with(url, secrets)
        redacted_url = _redact_with(url, secrets)
        if 200 <= response.status_code < 300:
            return SendResult(ok=True, status_code=response.status_code), redacted_url
        error = _http_error(channel.name, response.status_code)
        return (
            SendResult(
                ok=False,
                error=error,
                retry_after_s=_retry_after(response),
                status_code=response.status_code,
            ),
            redacted_url,
        )

    async def send(
        self,
        channel: ChannelSettings,
        body: NotificationBody,
        settings: NotificationSettings,
        *,
        attempts: int = MAX_ATTEMPTS,
    ) -> tuple[SendResult, int, str]:
        """Send with retries (task 5.3): up to *attempts* tries, waiting between.

        Returns:
            ``(result, attempts_used, redacted_url)``.
        """
        last = SendResult(ok=False, error="no attempt")
        url = ""
        used = 0
        for attempt in range(1, max(1, attempts) + 1):
            used = attempt
            result, url = await self._send_once(channel, body, settings)
            last = result
            if result.ok:
                return result, used, url
            # A definitive answer (a 4xx other than 429) must not be retried.
            if result.status_code is not None and not _is_retriable_status(result.status_code):
                return result, used, url
            if attempt < attempts:
                wait = result.retry_after_s
                if wait is None:
                    index = min(attempt - 1, len(DEFAULT_BACKOFF_S) - 1)
                    wait = DEFAULT_BACKOFF_S[index]
                await self._sleep(wait)
        return last, used, url

    async def send_single(
        self, channel: ChannelSettings, body: NotificationBody, settings: NotificationSettings
    ) -> SendResult:
        """Send once (no retry) -- what ``POST /notifications/test`` answers."""
        result, _used, _url = await self.send(channel, body, settings, attempts=1)
        return result


def _http_error(channel: str, status_code: int) -> str:
    """A readable, secret-free error for a non-2xx answer.

    Telegram's 401/403 means the bot token was refused: the message names that
    without printing the token (the contract's own wording).
    """
    if channel == "telegram" and status_code in (401, 403):
        return "Telegram rejected the bot token"
    if channel == "telegram" and status_code == 404:
        return "Telegram rejected the bot token"
    if channel == "telegram" and status_code == 400:
        return "Telegram rejected the message"
    if channel in ("discord", "slack") and status_code in (401, 403, 404):
        return f"{channel.capitalize()} rejected the webhook"
    return f"HTTP {status_code} from {channel}"


# ── Outbox ───────────────────────────────────────────────────────────────────


class NotificationBase(DeclarativeBase):
    """Dedicated metadata: notifications never share another schema's base."""


class HuntNotificationORM(NotificationBase):
    """One outbox row: one event for one channel (D10, task 5.2).

    The unique index on ``(event_key, channel)`` is what makes the outbox "once
    per event and channel": a second insert for the same pair collides on
    ``IntegrityError`` instead of racing prior work. No column ever holds a
    secret: only ids, the state and an already-redacted error. ``title`` is
    stored already sanitized (never the raw model text, never a URL mention).
    """

    __tablename__ = "hunt_notifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    #: Stable key of the event (``"<event_type>:<id>"``), for the unique pair.
    event_key: Mapped[str] = mapped_column(String(160), default="")
    event_type: Mapped[str] = mapped_column(String(30), default="")
    channel: Mapped[str] = mapped_column(String(20), default="")
    #: Short id only -- never a secret, never a host.
    short_id: Mapped[str] = mapped_column(String(64), default="")
    #: The sanitized title of the three ``TITLE_EVENTS`` (NULL for the rest).
    #: Stored so a notification delivered after a restart does not lose it; it is
    #: still only sent when ``include_details`` is on AT delivery time.
    title: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    status: Mapped[str] = mapped_column(String(12), default=STATUS_PENDING)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[str] = mapped_column(String(40), default="")
    updated_at: Mapped[str] = mapped_column(String(40), default="")
    #: Already redacted: no token or webhook URL may land in the database.
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)

    __table_args__ = (
        Index("uq_hunt_notifications_event_channel", "event_key", "channel", unique=True),
    )


def _rowcount(result: Any) -> int:
    """Rows changed by a DML statement (the session types it as ``Result``)."""
    return int(cast(CursorResult[Any], result).rowcount or 0)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class NotificationStorage:
    """Schema management for ``hunt_notifications`` on the session's ``hunt.db``."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    @property
    def engine(self) -> AsyncEngine:
        """The async engine this repository manages."""
        return self._engine

    async def create_table(self) -> None:
        """Create ``hunt_notifications`` (idempotent) and enable WAL."""
        async with self._engine.begin() as conn:
            await conn.run_sync(
                lambda sync_conn: NotificationBase.metadata.create_all(sync_conn, checkfirst=True)
            )
        try:
            async with self._engine.begin() as conn:
                await conn.execute(text("PRAGMA journal_mode=WAL"))
        except Exception:  # pragma: no cover - platform dependent
            logger.debug("could not enable WAL on hunt db (notifications)", exc_info=True)


class NotificationService:
    """Deliver pending rows from the persistent outbox (task 5.2).

    There is one path for every event: the event's transaction calls
    :func:`enqueue_in_session` to record the outbox rows, and delivery happens
    afterwards, in the background (the worker's periodic sweep, or the startup
    sweep). This class only DELIVERS -- it never enqueues inside an event.

    Args:
        engine: The active session's shared hunt/pwnagent engine.
        settings: The settings read at delivery time (never cached here).
        notifier: Sends one body over one channel (injectable transport).
        link_base: Base of the local link (``http://127.0.0.1:17172`` by default).
    """

    def __init__(
        self,
        engine: AsyncEngine,
        settings: NotificationSettings,
        notifier: Notifier,
        *,
        link_base: str = DEFAULT_LOCAL_BASE,
    ) -> None:
        self._engine = engine
        self._settings = settings
        self._notifier = notifier
        self._link_base = link_base
        self._factory = async_sessionmaker(engine, expire_on_commit=False)
        self._storage = NotificationStorage(engine)

    @property
    def settings(self) -> NotificationSettings:
        """The settings this service works with."""
        return self._settings

    async def deliver(
        self, row_id: int, channel: ChannelSettings, body: NotificationBody
    ) -> dict[str, Any] | None:
        """Claim one row atomically and attempt delivery (task 5.2).

        Returns:
            The row's summary, or ``None`` when the claim was lost to another
            caller (the loser does nothing: exactly one sender per row).
        """
        claim_now = _utc_now_iso()
        async with self._factory() as session:
            result = await session.execute(
                update(HuntNotificationORM)
                .where(
                    HuntNotificationORM.id == row_id,
                    HuntNotificationORM.status == STATUS_PENDING,
                )
                .values(status=STATUS_SENDING, updated_at=claim_now)
            )
            if _rowcount(result) == 0:
                await session.rollback()
                return None
            await session.commit()
        result, attempts_used, _redacted_url = await self._notifier.send(
            channel, body, self._settings
        )
        now = _utc_now_iso()
        async with self._factory() as session:
            row = await session.get(HuntNotificationORM, row_id)
            if row is None:
                return None
            row.attempts = attempts_used
            row.updated_at = now
            if result.ok:
                row.status = STATUS_SENT
                row.last_error = None
            else:
                row.status = STATUS_FAILED
                row.last_error = self._settings.redact(result.error or "send failed")
                logger.warning(
                    "notification %s for channel %s failed after %d attempts: %s",
                    row.event_key,
                    channel.name,
                    attempts_used,
                    row.last_error,
                )
            await session.commit()
            return {
                "id": row_id,
                "event_type": row.event_type,
                "channel": channel.name,
                "status": row.status,
                "attempts": attempts_used,
                "last_error": row.last_error,
            }

    async def _expire_stale(self) -> int:
        """Fail every ``pending`` row older than :data:`EXPIRE_AFTER_S`.

        A switch left off for weeks must not dump everything it accumulated on
        the next delivery; the row stays in the inbox as ``failed`` with reason
        ``expired`` instead.
        """
        cutoff = datetime.now(UTC) - timedelta(seconds=EXPIRE_AFTER_S)
        cutoff_iso = cutoff.isoformat()
        async with self._factory() as session:
            rows = (
                await session.execute(
                    select(HuntNotificationORM).where(
                        HuntNotificationORM.status == STATUS_PENDING,
                        HuntNotificationORM.created_at < cutoff_iso,
                    )
                )
            ).scalars().all()
            now = _utc_now_iso()
            for row in rows:
                row.status = STATUS_FAILED
                row.last_error = "expired"
                row.updated_at = now
            if rows:
                await session.commit()
        return len(rows)

    async def deliver_pending(
        self, *, recover_sending: bool = False, create_table: bool = True
    ) -> list[dict[str, Any]]:
        """Deliver every ``pending`` row currently owed (task 5.2).

        Args:
            recover_sending: Only ``True`` on a startup / session-activation
                sweep: a row left ``sending`` by a DEAD process is rolled back to
                ``pending`` so it goes out once. A periodic sweep passes
                ``False`` -- touching a ``sending`` row here would re-send a
                message that is genuinely in flight in this process.
            create_table: ``False`` for the periodic sweep: the worker's loop
                already created the table once at activation, so a round does no
                ``create_all``/``PRAGMA``.

        Each channel re-reads the settings that are current now; ``include_details``
        decides whether a stored title is sent; a row past :data:`EXPIRE_AFTER_S`
        is failed as ``expired`` instead of sent.
        """
        if create_table:
            await self._storage.create_table()
        if recover_sending:
            async with self._factory() as session:
                stale = await session.execute(
                    update(HuntNotificationORM)
                    .where(HuntNotificationORM.status == STATUS_SENDING)
                    .values(status=STATUS_PENDING, updated_at=_utc_now_iso())
                )
                if _rowcount(stale) > 0:
                    await session.commit()
        if not self._settings.enabled:
            return []
        await self._expire_stale()
        async with self._factory() as session:
            rows = (
                await session.execute(
                    select(HuntNotificationORM)
                    .where(HuntNotificationORM.status == STATUS_PENDING)
                    .order_by(HuntNotificationORM.id.asc())
                )
            ).scalars().all()
        # Channels are delivered in PARALLEL with each other and in SERIES
        # within one channel: a channel that answers 429 with a 300 s
        # Retry-After holds only its own rows, never the other channels'.
        per_channel: dict[str, list[HuntNotificationORM]] = {}
        for row in rows:
            channel = self._settings.channels.get(row.channel)
            if channel is None or not channel.enabled:
                continue
            ready, _reason = channel.ready()
            if not ready:
                continue
            if not self._settings.event_active(row.event_type):
                continue
            per_channel.setdefault(row.channel, []).append(row)

        async def _deliver_channel(
            name: str, channel_rows: list[HuntNotificationORM]
        ) -> list[dict[str, Any]]:
            channel = self._settings.channels[name]
            out: list[dict[str, Any]] = []
            for row in channel_rows:
                body = NotificationBody(
                    event_type=row.event_type,
                    short_id=row.short_id,
                    link=event_link(self._link_base, row.event_type),
                    # Only sent when include_details is on at delivery time: a row
                    # that waited for a restart still honours the current switch.
                    title=row.title if self._settings.include_details else None,
                )
                summary = await self.deliver(int(row.id), channel, body)
                if summary is not None:
                    out.append(summary)
            return out

        async def _run_channel(
            name: str, channel_rows: list[HuntNotificationORM]
        ) -> list[dict[str, Any]]:
            # ONE in-flight delivery per (engine, channel): a round that finds
            # the channel busy skips it instead of queueing behind a channel
            # sleeping on a Retry-After. That is what lets a NEW notice for
            # another channel go out while this one waits (worker turns a
            # round per poll).
            lock = _channel_delivery_lock(self._engine, name)
            if lock.locked():
                return []
            async with lock:
                return await _deliver_channel(name, channel_rows)

        results = await asyncio.gather(
            *(_run_channel(name, channel_rows) for name, channel_rows in per_channel.items()),
            return_exceptions=True,
        )
        summaries: list[dict[str, Any]] = []
        for item in results:
            if isinstance(item, BaseException):
                logger.warning("notification channel delivery failed", exc_info=item)
                continue
            summaries.extend(item)
        return summaries

    async def list_rows(self, limit: int = 50) -> list[dict[str, Any]]:
        """The most recent outbox rows, newest first (never a secret)."""
        await self._storage.create_table()
        async with self._factory() as session:
            rows = (
                await session.execute(
                    select(HuntNotificationORM)
                    .order_by(HuntNotificationORM.id.desc())
                    .limit(limit)
                )
            ).scalars().all()
        return [
            {
                "id": int(row.id),
                "event_type": row.event_type,
                "channel": row.channel,
                "status": row.status,
                "attempts": int(row.attempts),
                "last_error": row.last_error,
                "created_at": row.created_at,
                "updated_at": row.updated_at,
            }
            for row in rows
        ]


async def enqueue_in_session(
    session: Any,
    settings: NotificationSettings,
    *,
    event_type: str,
    event_id: str,
    title: str | None = None,
) -> int:
    """Insert one pending row per sending channel in the CALLER's transaction.

    A hook closing a run is committing the very transaction the notification is
    attached to: sending over the network inside it could stall the close, and
    rolling the close back could not un-send a message. So the event only
    records the outbox rows -- in the SAME transaction, so a rolled-back event
    leaves no notice -- and the worker's sweep delivers them afterwards.

    The insert runs inside a SAVEPOINT with a ``flush``: a duplicate
    ``(event_key, channel)`` (or a missing table) fails HERE and is swallowed,
    never breaking the commit of the event's own transaction.

    ``title`` (only kept for :data:`TITLE_EVENTS`) is stored ALREADY sanitized so
    a delivery after a restart keeps it; it is only sent when ``include_details``
    is on at delivery time.

    Returns:
        How many rows were inserted (a duplicate is skipped, not an error).
    """
    if not settings.event_active(event_type):
        return 0
    channels = settings.sending_channels()
    if not channels:
        return 0
    safe_title = sanitize_title(title) if title and event_type in TITLE_EVENTS else None
    short = short_id(event_id)
    event_key = f"{event_type}:{event_id}"
    added = 0
    for channel in channels:
        try:
            async with session.begin_nested():
                session.add(
                    HuntNotificationORM(
                        event_key=event_key,
                        event_type=event_type,
                        channel=channel.name,
                        short_id=short,
                        title=safe_title,
                        status=STATUS_PENDING,
                        attempts=0,
                        created_at=_utc_now_iso(),
                        updated_at=_utc_now_iso(),
                        last_error=None,
                    )
                )
                await session.flush()
        except IntegrityError:
            continue
        added += 1
    return added


# ── Event entry points (task 5.4) ────────────────────────────────────────────
#
# One function per D10 event. Each takes ids only (never plasma/evidence),
# reads the settings fresh and records the outbox rows in the CALLER's
# transaction (no network). They are what the event's own code calls at the
# moment the fact is confirmed, so a rolled-back transaction leaves no notice.


async def _enqueue_event(
    session: Any,
    *,
    event_type: str,
    event_id: str,
    title: str | None = None,
) -> int:
    """Read the settings fresh and record one event's outbox rows in *session*.

    Best effort: a notification failure is logged and never breaks the event's
    transaction (the fact is already decided).
    """
    from pwnproxy.services.pwnagent.notification_settings import read_settings

    try:
        settings = await read_settings()
        return await enqueue_in_session(
            session, settings, event_type=event_type, event_id=event_id, title=title
        )
    except Exception:  # noqa: BLE001 - a notice must never break the fact
        logger.warning(
            "could not record the %s notification for %s", event_type, event_id, exc_info=True
        )
        return 0


async def notify_approval_pending(
    session: Any, *, run_id: str, approval_id: str, title: str | None = None
) -> int:
    """Pending approval alert (D10): record in the caller's transaction."""
    return await _enqueue_event(
        session,
        event_type="approval_pending",
        event_id=f"{run_id}:{approval_id}",
        title=title,
    )


async def notify_question(
    session: Any, *, run_id: str, message_id: str, title: str | None = None
) -> int:
    """Question awaiting an answer alert (D10)."""
    return await _enqueue_event(
        session,
        event_type="question",
        event_id=f"{run_id}:{message_id}",
        title=title,
    )


async def notify_brake(session: Any, *, run_id: str, question_id: str) -> int:
    """Brake engaged alert (D10): no title, even with ``include_details``."""
    return await _enqueue_event(
        session, event_type="brake", event_id=f"{run_id}:{question_id}"
    )


async def notify_candidate_upheld(
    session: Any, *, run_id: str, candidate_id: str, title: str | None = None
) -> int:
    """Upheld chain candidate alert (D10)."""
    return await _enqueue_event(
        session,
        event_type="candidate_upheld",
        event_id=f"{run_id}:{candidate_id}",
        title=title,
    )


async def notify_turn_failed(session: Any, *, run_id: str, turn_id: str) -> int:
    """Failed turn alert (D10): no title, even with ``include_details``."""
    return await _enqueue_event(
        session, event_type="turn_failed", event_id=f"{run_id}:{turn_id}"
    )


async def notify_run_closed(
    session: Any, *, run_id: str, status: str = ""
) -> int:
    """Run closed alert (D10): no title, even with ``include_details``."""
    return await _enqueue_event(
        session,
        event_type="run_closed",
        event_id=f"{run_id}:{status}" if status else run_id,
    )


async def notify_finding_created(
    session: Any,
    *,
    finding_id: object,
    severity: str,
    host: str,
    technique: str,
) -> int:
    """New finding saved by PwnAgent.

    The title is ``"<Severity> · <host> · <technique>"``; only the host goes out
    (never the full URL, payload or evidence). A leading ``www.`` is dropped
    first because ``sanitize_title`` strips ``www.`` as a bare URL prefix.
    """
    bare_host = host[4:] if host[:4].lower() == "www." else host
    title = f"{severity.capitalize()} · {bare_host} · {technique}"
    return await _enqueue_event(
        session,
        event_type="finding_created",
        event_id=str(finding_id),
        title=title,
    )


async def ensure_notifications_table(engine: AsyncEngine) -> None:
    """Create ``hunt_notifications`` (idempotent) on session activation.

    Without this a fresh session would lose its first notice: the row is
    inserted at the event's transaction, before any delivery has run.
    """
    await NotificationStorage(engine).create_table()


async def prepare_notification_delivery(
    engine: AsyncEngine, *, recover_sending: bool = False
) -> None:
    """The fast pre-delivery step of a startup sweep: table, then recovery.

    Kept separate from the actual sending so the delivery loop can finish
    this in milliseconds and start sending rows in their own rounds: a
    channel sleeping on a 300 s ``Retry-After`` must not hold the startup
    round (and with it every later round). ``recover_sending=True`` returns
    rows left ``sending`` by a dead process to ``pending`` so they go out
    once; the periodic rounds never touch a ``sending`` row (it is in flight
    in this process).
    """
    await NotificationStorage(engine).create_table()
    if recover_sending:
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            stale = await session.execute(
                update(HuntNotificationORM)
                .where(HuntNotificationORM.status == STATUS_SENDING)
                .values(status=STATUS_PENDING, updated_at=_utc_now_iso())
            )
            if _rowcount(stale) > 0:
                await session.commit()


#: One in-flight delivery per (session engine, channel), keyed by id + name.
#: A round that finds the channel busy SKIPS it instead of queueing behind a
#: channel sleeping on a Retry-After, so a NEW notice for another channel is
#: not delayed (connection lote 3/5 seam). Two overlapping sweeps still deliver
#: one row once: the per-channel lock serializes them and the conditional
#: UPDATE in :meth:`NotificationService.deliver` decides the winner.
_CHANNEL_DELIVERY_LOCKS: dict[tuple[int, str], asyncio.Lock] = {}


def _channel_delivery_lock(engine: AsyncEngine, channel: str) -> asyncio.Lock:
    key = (id(engine), channel)
    lock = _CHANNEL_DELIVERY_LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _CHANNEL_DELIVERY_LOCKS[key] = lock
    return lock


async def deliver_pending_notifications(
    engine: AsyncEngine, *, recover_sending: bool = False, create_table: bool = True
) -> list[dict[str, Any]]:
    """Deliver whatever the outbox still owes (periodic sweep / startup sweep).

    Channels are delivered independently: a channel already in flight is
    skipped, never queued behind (one delivery per channel; a slow channel
    with a 300 s Retry-After does not hold the others). The settings are read
    fresh and the HTTP client is built per call and closed here: nothing
    long-lived is kept.

    Args:
        engine: The active session's hunt/pwnagent engine.
        recover_sending: ``True`` ONLY on startup / session activation, so a row
            left ``sending`` by a dead process is retried once. The periodic
            sweep leaves it alone (it is in flight right now).
        create_table: ``False`` for a periodic round (the table already exists).
    """
    from pwnproxy.services.pwnagent.notification_settings import read_settings

    settings = await read_settings()
    notifier = Notifier()
    try:
        service = NotificationService(engine, settings, notifier)
        return await service.deliver_pending(
            recover_sending=recover_sending, create_table=create_table
        )
    finally:
        await notifier.aclose()


__all__ = [
    "DEFAULT_BACKOFF_S",
    "DEFAULT_LOCAL_BASE",
    "EVENT_TYPES",
    "EXPIRE_AFTER_S",
    "LOCAL_ENDPOINT",
    "MAX_ATTEMPTS",
    "MAX_RETRY_AFTER_S",
    "REDACTED",
    "TELEGRAM_API_HOST",
    "TITLE_EVENTS",
    "ChannelSettings",
    "HuntNotificationORM",
    "NotificationBase",
    "NotificationBody",
    "NotificationService",
    "NotificationStorage",
    "Notifier",
    "SendResult",
    "build_body",
    "deliver_pending_notifications",
    "enqueue_in_session",
    "ensure_notifications_table",
    "event_link",
    "notify_approval_pending",
    "notify_brake",
    "notify_candidate_upheld",
    "notify_finding_created",
    "notify_question",
    "notify_run_closed",
    "notify_turn_failed",
    "prepare_notification_delivery",
    "sanitize_title",
    "short_id",
]
