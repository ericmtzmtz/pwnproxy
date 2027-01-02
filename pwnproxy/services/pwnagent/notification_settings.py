"""Notification settings kept in their own global database (D10, task 5.1).

The configuration is **global** -- not per session -- and lives in
``<config_dir>/notifications.db``, a database of its own so no session copy and no
role export can drag the bot token or a webhook URL along with it (D10: "Van en una
base aparte para que ninguna copia de sesión ni exportación de roles los arrastre").
There is no ``[notifications]`` section in ``config.toml`` and no environment
variable: ``contracts/notifications-api.md`` replaces both.

On POSIX the database file (and its ``-wal`` / ``-shm`` sidecars) is restricted to
the current user with the same ``0o600`` rule the API token file uses
(:func:`pwnproxy.shared.api_acl.restrict_to_current_user`).

What this module guarantees, all of it checked by the suite:

* **A secret is never returned.** The read shape carries ``{"set": true|false}``
  for every secret (``bot_token``, the two ``webhook_url`` and ``url``) and the
  plain ``chat_id`` (it is not a secret). :func:`settings_payload` is the only
  thing the API serializes.
* **A partial PATCH is atomic.** Every field is validated before anything is
  written; one invalid field rejects the whole patch.
* **Validation errors never echo the value.** They name the field
  (``bot_token``, ``webhook_url``...) and never print the sent secret.
* **A webhook channel only takes its own service.** ``discord.com`` for Discord
  and ``hooks.slack.com`` for Slack, exact host, ``https``, no userinfo and no
  port. The hostname is compared as an exact lowercased string, so
  ``discord.com.evil.test`` can never match ``discord.com``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import Boolean, Integer, Text, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from pwnproxy.shared.api_acl import POSIX_TOKEN_MODE, restrict_to_current_user
from pwnproxy.shared.config_dir import config_dir as shared_config_dir

logger = logging.getLogger(__name__)

#: The seven events, in the contract's order and spelling.
EVENT_NAMES: tuple[str, ...] = (
    "approval_pending",
    "question",
    "brake",
    "candidate_upheld",
    "turn_failed",
    "run_closed",
    "finding_created",
)

#: The four channels, in the contract's order.
CHANNEL_NAMES: tuple[str, ...] = ("telegram", "discord", "slack", "webhook")

#: The secret field of each channel (the one field ``GET`` never returns).
SECRET_FIELD: dict[str, str] = {
    "telegram": "bot_token",
    "discord": "webhook_url",
    "slack": "webhook_url",
    "webhook": "url",
}

#: Fixed hosts. Discord and Slack webhooks must be on exactly their own host; the
#: generic webhook may target any ``https`` host (never plain ``http``).
DISCORD_API_HOST = "discord.com"
SLACK_API_HOST = "hooks.slack.com"

#: Reasons a channel is not ready; the API reports them verbatim.
REASON_NO_BOT_TOKEN = "Bot token is not set"
REASON_NO_CHAT_ID = "Chat ID is not set"
REASON_NO_WEBHOOK = "Webhook URL is not set"

#: The global database file name (D10).
DB_FILE_NAME = "notifications.db"

#: Marker replacing every configured secret in anything that could leak.
REDACTED = "[redacted]"


def _normalized_secret_forms(secret: str) -> tuple[str, ...]:
    """Every shape *secret* takes inside a URL that httpx may log or raise with.

    ``httpx`` normalizes a URL before logging it or embedding it in an
    exception: the host is lowercased (``https://Discord.com/...`` becomes
    ``https://discord.com/...``) and the path is percent-encoded. Replacing
    only the stored literal would miss the normalized shape. For every URL
    secret the normalized string, its raw path and its decoded path are
    returned as well, so logs, exceptions and ``last_error`` use the same set.

    A secret that is not a URL (the Telegram bot token) has no normalized
    form beyond itself.
    """
    forms: list[str] = []
    if not secret:
        return ()
    try:
        url = httpx.URL(secret)
    except Exception:  # noqa: BLE001 - not a URL: nothing to normalize
        return (secret,)
    raw_path = url.raw_path.decode("ascii", "ignore")
    for form in (str(url), url.raw_path.decode("latin-1", "ignore"), raw_path, url.path):
        if form and form not in forms:
            forms.append(form)
    if secret not in forms:
        forms.append(secret)
    return tuple(forms)


def secret_redaction_forms(secrets: tuple[str, ...]) -> tuple[str, ...]:
    """All literal forms to replace for *secrets*, longest first.

    The single place that decides what counts as a secret's possible shapes;
    both :meth:`NotificationSettings.redact` and the log redaction use it.
    """
    forms: list[str] = []
    for secret in secrets:
        for form in _normalized_secret_forms(secret):
            if form not in forms:
                forms.append(form)
    forms.sort(key=len, reverse=True)
    return tuple(forms)

#: The 422 ``reason`` values the contract lists (section 4).
REASON_INVALID_FORMAT = "invalid_format"
REASON_INSECURE_URL = "insecure_url"
REASON_WRONG_HOST = "wrong_host"
REASON_EMPTY_SECRET = "empty_secret"
#: Not listed by the contract, but the body's other 422s (a plain field error):
#: an unknown key, a wrong type or an unknown channel/event.
REASON_UNKNOWN_FIELD = "unknown_field"
REASON_INVALID_VALUE = "invalid_value"


class NotificationSettingsError(ValueError):
    """A field failed validation (``contracts/notifications-api.md`` section 4).

    Three pieces, exactly the 422 body of ``role-models-api.md``:

    * ``field`` -- the full path of the offending field, e.g.
      ``channels.telegram.bot_token``;
    * ``reason`` -- one of :data:`REASON_INVALID_FORMAT`, :data:`REASON_INSECURE_URL`,
      :data:`REASON_WRONG_HOST`, :data:`REASON_EMPTY_SECRET`, or
      :data:`REASON_UNKNOWN_FIELD`;
    * ``message`` -- displayable text that NEVER repeats the submitted value (that
      value is the secret).

    The exception's own ``str()`` is ``"<field>: <message>"`` so a log line reads
    well without ever reaching for the value.
    """

    def __init__(self, field: str, reason: str, message: str) -> None:
        super().__init__(f"{field}: {message}")
        self.field = field
        self.reason = reason
        self.message = message

    def detail(self) -> dict[str, str]:
        """The ``detail`` object a 422 body carries."""
        return {"reason": self.reason, "field": self.field, "message": self.message}


@dataclass(frozen=True)
class ChannelSettings:
    """One channel's stored values (secrets included; this object never leaves)."""

    name: str
    enabled: bool = False
    #: Telegram bot token; empty when unset.
    bot_token: str = ""
    #: Telegram chat id; ``""`` when unset (the API returns ``None``).
    chat_id: str = ""
    #: Discord/Slack webhook URL or the generic webhook URL; empty when unset.
    webhook_url: str = ""

    def secret(self) -> str:
        """The channel's secret value (``""`` when unset)."""
        if self.name == "telegram":
            return self.bot_token
        return self.webhook_url

    def ready(self) -> tuple[bool, str | None]:
        """Whether the channel has every datum it needs, and the reason when not.

        Independent of ``enabled`` (the contract says so): a channel can be
        ``enabled: true`` and still be ``ready: false`` with its reason.
        """
        if self.name == "telegram":
            if not self.bot_token:
                return False, REASON_NO_BOT_TOKEN
            if not self.chat_id:
                return False, REASON_NO_CHAT_ID
            return True, None
        if not self.webhook_url:
            return False, REASON_NO_WEBHOOK
        return True, None


@dataclass(frozen=True)
class NotificationSettings:
    """The whole stored configuration (one row).

    ``events`` maps each of the six event names to whether it is active; channels
    are always the four entries even before anything is stored.
    """

    enabled: bool = False
    include_details: bool = False
    events: Mapping[str, bool] = field(default_factory=dict)
    channels: Mapping[str, ChannelSettings] = field(default_factory=dict)

    def event_active(self, event: str) -> bool:
        """Whether notifications for *event* are active (default: active)."""
        return self.events.get(event, True)

    def secret_values(self) -> tuple[str, ...]:
        """Every stored secret, longest first, for the redaction pass."""
        values: list[str] = []
        for channel in self.channels.values():
            secret = channel.secret()
            if secret and secret not in values:
                values.append(secret)
        return tuple(sorted(values, key=len, reverse=True))

    def redact(self, value: str) -> str:
        """Fold every stored secret (and its httpx-normalized URL forms) to ``[redacted]``.

        The normalized forms matter because ``httpx`` logs and embeds the URL
        after normalization (host lowercased, path percent-encoded): a literal
        replacement of the stored setting would miss
        ``https://discord.com/...`` when the setting is ``https://Discord.com/...``.
        """
        result = value
        for form in secret_redaction_forms(self.secret_values()):
            result = result.replace(form, REDACTED)
        return result

    def sending_channels(self) -> tuple[ChannelSettings, ...]:
        """Channels that will actually send: global on, channel on and ready."""
        if not self.enabled:
            return ()
        out: list[ChannelSettings] = []
        for name in CHANNEL_NAMES:
            channel = self.channels.get(name)
            if channel is None or not channel.enabled:
                continue
            ready, _reason = channel.ready()
            if ready:
                out.append(channel)
        return tuple(out)


def _default_events() -> dict[str, bool]:
    return {name: True for name in EVENT_NAMES}


def _default_channels() -> dict[str, ChannelSettings]:
    return {name: ChannelSettings(name=name) for name in CHANNEL_NAMES}


def empty_settings() -> NotificationSettings:
    """The all-off configuration: every channel disabled, every event active."""
    return NotificationSettings(
        enabled=False,
        include_details=False,
        events=_default_events(),
        channels=_default_channels(),
    )


def normalize_settings(settings: NotificationSettings) -> NotificationSettings:
    """Fill any missing event/channel entry with its default."""
    events = dict(_default_events())
    events.update({name: bool(settings.events.get(name, True)) for name in EVENT_NAMES})
    channels = dict(_default_channels())
    for name in CHANNEL_NAMES:
        channel = settings.channels.get(name)
        if channel is not None:
            channels[name] = ChannelSettings(
                name=name,
                enabled=bool(channel.enabled),
                bot_token=channel.bot_token,
                chat_id=channel.chat_id,
                webhook_url=channel.webhook_url,
            )
    return NotificationSettings(
        enabled=bool(settings.enabled),
        include_details=bool(settings.include_details),
        events=events,
        channels=channels,
    )


# ── Storage ──────────────────────────────────────────────────────────────────


class SettingsBase(DeclarativeBase):
    """Dedicated metadata: the settings never share another schema's base."""


class NotificationSettingsORM(SettingsBase):
    """The single settings row (``id = 1``).

    Keeping the whole configuration in one row makes the atomic PATCH trivial: a
    single ``UPDATE`` either lands with every field or with none.
    """

    __tablename__ = "notification_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    include_details: Mapped[bool] = mapped_column(Boolean, default=False)
    #: One JSON object with the six event switches (never a secret).
    events_json: Mapped[str] = mapped_column(Text, default="{}")
    telegram_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    telegram_bot_token: Mapped[str] = mapped_column(Text, default="")
    telegram_chat_id: Mapped[str] = mapped_column(Text, default="")
    discord_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    discord_webhook_url: Mapped[str] = mapped_column(Text, default="")
    slack_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    slack_webhook_url: Mapped[str] = mapped_column(Text, default="")
    webhook_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    webhook_url: Mapped[str] = mapped_column(Text, default="")


#: Column DDL for the additive pass, in table-definition order.
_COLUMN_DEFAULTS: tuple[tuple[str, str], ...] = (
    ("enabled", "BOOLEAN NOT NULL DEFAULT 0"),
    ("include_details", "BOOLEAN NOT NULL DEFAULT 0"),
    ("events_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("telegram_enabled", "BOOLEAN NOT NULL DEFAULT 0"),
    ("telegram_bot_token", "TEXT NOT NULL DEFAULT ''"),
    ("telegram_chat_id", "TEXT NOT NULL DEFAULT ''"),
    ("discord_enabled", "BOOLEAN NOT NULL DEFAULT 0"),
    ("discord_webhook_url", "TEXT NOT NULL DEFAULT ''"),
    ("slack_enabled", "BOOLEAN NOT NULL DEFAULT 0"),
    ("slack_webhook_url", "TEXT NOT NULL DEFAULT ''"),
    ("webhook_enabled", "BOOLEAN NOT NULL DEFAULT 0"),
    ("webhook_url", "TEXT NOT NULL DEFAULT ''"),
)

#: The all-off row, inserted only when absent (``INSERT OR IGNORE`` on the
#: ``id = 1`` primary key, so two openers never collide and a stored row is
#: never overwritten).
_INSERT_DEFAULTS = (
    "INSERT OR IGNORE INTO notification_settings "
    "(id, enabled, include_details, events_json, "
    "telegram_enabled, telegram_bot_token, telegram_chat_id, "
    "discord_enabled, discord_webhook_url, "
    "slack_enabled, slack_webhook_url, "
    "webhook_enabled, webhook_url) "
    "VALUES (1, 0, 0, '{}', 0, '', '', 0, '', 0, '', 0, '')"
)

#: SQLite's message for an ``ALTER TABLE ADD COLUMN`` that a concurrent opener
#: already applied. Anything else stays a real error.
_DUPLICATE_COLUMN_ERROR = "duplicate column name"


def notifications_db_path(config_dir: Any | None = None) -> Path:
    """The path of the global ``notifications.db``.

    Args:
        config_dir: Folder to resolve; ``None`` uses :func:`config_dir`, which
            honours ``PWNPROXY_CONFIG_DIR``.
    """
    base = Path(config_dir) if config_dir is not None else shared_config_dir()
    return base / DB_FILE_NAME


def default_notifications_engine(config_dir: Any | None = None) -> AsyncEngine:
    """Build the async engine for the global ``notifications.db``.

    Mirrors :func:`pwnproxy.services.agents.storage.default_agents_engine`: the
    same ``config_dir()``-based global-database pattern, so the settings live
    account-wide next to ``agents.db``, never inside a session folder.

    Returns:
        A fresh :class:`~sqlalchemy.ext.asyncio.AsyncEngine` over
        ``<config_dir>/notifications.db``.
    """
    db_path = notifications_db_path(config_dir)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return create_async_engine(f"sqlite+aiosqlite:///{db_path.absolute().as_posix()}", echo=False)


def restrict_notifications_db(path: Path) -> list[str]:
    """Restrict ``notifications.db`` and its ``-wal``/``-shm`` sidecars to the user.

    Uses the same rule as the API token file (``0600`` on POSIX, a single-ACE
    DACL on Windows). A file that does not exist yet is skipped.

    Returns:
        The names of the files that were restricted.
    """
    restricted: list[str] = []
    for candidate in (
        path,
        path.with_name(path.name + "-wal"),
        path.with_name(path.name + "-shm"),
    ):
        if candidate.exists() and candidate.is_file():
            with contextlib.suppress(OSError):
                if restrict_to_current_user(candidate):
                    restricted.append(candidate.name)
    return restricted


def _row_to_settings(row: NotificationSettingsORM) -> NotificationSettings:
    """Read the one settings row into the domain dataclass."""
    try:
        events_raw = json.loads(row.events_json or "{}")
    except ValueError:
        events_raw = {}
    events = dict(_default_events())
    if isinstance(events_raw, dict):
        for name in EVENT_NAMES:
            if name in events_raw:
                events[name] = bool(events_raw[name])
    channels = {
        "telegram": ChannelSettings(
            name="telegram",
            enabled=bool(row.telegram_enabled),
            bot_token=row.telegram_bot_token or "",
            chat_id=row.telegram_chat_id or "",
        ),
        "discord": ChannelSettings(
            name="discord",
            enabled=bool(row.discord_enabled),
            webhook_url=row.discord_webhook_url or "",
        ),
        "slack": ChannelSettings(
            name="slack",
            enabled=bool(row.slack_enabled),
            webhook_url=row.slack_webhook_url or "",
        ),
        "webhook": ChannelSettings(
            name="webhook",
            enabled=bool(row.webhook_enabled),
            webhook_url=row.webhook_url or "",
        ),
    }
    return NotificationSettings(
        enabled=bool(row.enabled),
        include_details=bool(row.include_details),
        events=events,
        channels=channels,
    )


class NotificationSettingsStore:
    """Load, validate and save the notification settings in ``notifications.db``.

    Args:
        engine: The global ``notifications.db`` engine.
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine
        self._factory = async_sessionmaker(engine, expire_on_commit=False)

    @property
    def engine(self) -> AsyncEngine:
        """The engine this store works with."""
        return self._engine

    async def create_table(self) -> None:
        """Create ``notification_settings`` (idempotent) and the row if absent.

        An older ``notifications.db`` gets any missing column added (additive
        pass, never a drop) and keeps its stored values. Two openers racing on
        the same file are harmless: the default row uses ``INSERT OR IGNORE``
        and a column added by the other opener is skipped.
        """
        async with self._engine.begin() as conn:
            await conn.run_sync(
                lambda sync_conn: SettingsBase.metadata.create_all(sync_conn, checkfirst=True)
            )
            result = await conn.execute(
                text("SELECT name FROM pragma_table_info('notification_settings')")
            )
            existing = {row[0] for row in result.fetchall()}
            for name, ddl in _COLUMN_DEFAULTS:
                if name not in existing:
                    try:
                        await conn.execute(
                            text(f"ALTER TABLE notification_settings ADD COLUMN {name} {ddl}")
                        )
                    except OperationalError as exc:
                        # A concurrent opener got the column in first; only that
                        # exact refusal is harmless, anything else is a real error.
                        if _DUPLICATE_COLUMN_ERROR not in str(exc).lower():
                            raise
            # ``INSERT OR IGNORE`` on the id primary key: two openers racing
            # past this point never collide, and a stored row is never touched.
            await conn.execute(text(_INSERT_DEFAULTS))

    async def load(self) -> NotificationSettings:
        """Load the stored settings, or the all-off defaults when there is no row."""
        async with self._factory() as session:
            row = await session.get(NotificationSettingsORM, 1)
            if row is None:
                return empty_settings()
            return _row_to_settings(row)

    async def save(self, settings: NotificationSettings) -> NotificationSettings:
        """Store *settings* in the one row and return what was stored."""
        normalized = normalize_settings(settings)
        async with self._factory() as session:
            row = await session.get(NotificationSettingsORM, 1)
            if row is None:
                row = NotificationSettingsORM(id=1)
                session.add(row)
            row.enabled = normalized.enabled
            row.include_details = normalized.include_details
            row.events_json = json.dumps(
                {name: normalized.events[name] for name in EVENT_NAMES}, sort_keys=True
            )
            row.telegram_enabled = normalized.channels["telegram"].enabled
            row.telegram_bot_token = normalized.channels["telegram"].bot_token
            row.telegram_chat_id = normalized.channels["telegram"].chat_id
            row.discord_enabled = normalized.channels["discord"].enabled
            row.discord_webhook_url = normalized.channels["discord"].webhook_url
            row.slack_enabled = normalized.channels["slack"].enabled
            row.slack_webhook_url = normalized.channels["slack"].webhook_url
            row.webhook_enabled = normalized.channels["webhook"].enabled
            row.webhook_url = normalized.channels["webhook"].webhook_url
            await session.commit()
        return normalized


# ── Validation ───────────────────────────────────────────────────────────────


def validate_bot_token(value: str, field: str = "channels.telegram.bot_token") -> str:
    """Validate a Telegram bot token, returning it stripped.

    The shape is ``<digits>:<secret>`` where the secret is URL-safe characters
    (letters, digits, ``-`` and ``_``). The error never repeats the value.

    Raises:
        NotificationSettingsError: the token shape is wrong.
    """
    token = value.strip()
    if not token:
        raise NotificationSettingsError(
            field, REASON_EMPTY_SECRET, "Bot token must not be empty"
        )
    bot_id, sep, secret = token.partition(":")
    if (
        not token.isascii()
        or not sep
        or not bot_id.isdigit()
        or not secret
        or len(secret) < 8
        or not all(char.isalnum() or char in "-_" for char in secret)
    ):
        raise NotificationSettingsError(
            field,
            REASON_INVALID_FORMAT,
            "Bot token must look like <id>:<secret>",
        )
    return token


def validate_chat_id(value: str, field: str = "channels.telegram.chat_id") -> str:
    """Validate a Telegram chat id (an integer, optionally negative for groups).

    Raises:
        NotificationSettingsError: the value is not an integer.
    """
    chat = value.strip()
    if not chat:
        raise NotificationSettingsError(
            field, REASON_INVALID_FORMAT, "Chat ID must be a number"
        )
    # ASCII only: ``str.isdigit`` accepts Unicode digits, and ``quote`` would
    # percent-encode them into a URL the redactor could no longer match.
    if not chat.isascii():
        raise NotificationSettingsError(
            field, REASON_INVALID_FORMAT, "Chat ID must be a number"
        )
    digits = chat[1:] if chat[:1] == "-" else chat
    if not digits.isdigit():
        raise NotificationSettingsError(
            field, REASON_INVALID_FORMAT, "Chat ID must be a number"
        )
    return chat


def _no_userinfo_no_port(parts: Any) -> bool:
    """Whether the URL has no userinfo, no explicit port, and a host."""
    try:
        if parts.username is not None or parts.password is not None:
            return False
        if parts.port is not None:
            return False
    except ValueError:
        return False
    return bool(parts.hostname)


def validate_https_url(
    value: str, *, host: str | None, field: str = "channels.webhook.url"
) -> str:
    """Validate a webhook URL: ``https``, optional exact host, no userinfo or port.

    Args:
        value: The submitted URL.
        host: The only host accepted (``None`` for the generic webhook, which may
            target any ``https`` host). Compared as an exact lowercased string, so
            ``discord.com.evil.test`` never matches ``discord.com``.
        field: Full field path carried by the 422 detail.

    Raises:
        NotificationSettingsError: the URL is not acceptable. The message names
            the field but never prints the value (it is the secret).
    """
    url = value.strip()
    if not url:
        raise NotificationSettingsError(
            field, REASON_EMPTY_SECRET, "Webhook URL must not be empty"
        )
    try:
        parts = urlsplit(url)
    except ValueError:
        raise NotificationSettingsError(
            field, REASON_INVALID_FORMAT, "Webhook URL is not a valid URL"
        ) from None
    if parts.scheme.lower() != "https":
        raise NotificationSettingsError(
            field, REASON_INSECURE_URL, "Webhook URL must start with https://"
        )
    if not _no_userinfo_no_port(parts):
        raise NotificationSettingsError(
            field,
            REASON_INVALID_FORMAT,
            "Webhook URL must not include a user, password or port",
        )
    if host is not None and (parts.hostname or "").lower() != host:
        raise NotificationSettingsError(
            field, REASON_WRONG_HOST, f"Webhook URL host must be {host}"
        )
    return url


def validate_channel_secret(
    channel: str, value: str, field: str | None = None
) -> str:
    """Validate the secret field of *channel*, dispatching to its own rule."""
    secret_field = SECRET_FIELD.get(channel)
    if secret_field is None:
        raise NotificationSettingsError(
            "channels", REASON_INVALID_VALUE, f"Unknown channel {channel}"
        )
    name = field or f"channels.{channel}.{secret_field}"
    if channel == "telegram":
        return validate_bot_token(value, field=name)
    if channel == "discord":
        return validate_https_url(value, host=DISCORD_API_HOST, field=name)
    if channel == "slack":
        return validate_https_url(value, host=SLACK_API_HOST, field=name)
    return validate_https_url(value, host=None, field=name)


def _validate_channel_patch(channel: str, patch: Any) -> None:
    """Validate one channel's patch object (absent fields never reach here)."""
    if not isinstance(patch, Mapping):
        raise NotificationSettingsError(
            f"channels.{channel}", REASON_INVALID_VALUE, "Must be an object"
        )
    if "enabled" in patch and not isinstance(patch["enabled"], bool):
        raise NotificationSettingsError(
            f"channels.{channel}.enabled", REASON_INVALID_VALUE, "Must be true or false"
        )
    secret_field = SECRET_FIELD[channel]
    if secret_field in patch:
        value = patch[secret_field]
        if value is not None:
            field_path = f"channels.{channel}.{secret_field}"
            if not isinstance(value, str):
                raise NotificationSettingsError(
                    field_path, REASON_INVALID_VALUE, "Must be a string"
                )
            if value.strip() == "":
                raise NotificationSettingsError(
                    field_path, REASON_EMPTY_SECRET, "Must not be empty"
                )
            validate_channel_secret(channel, value)
    if channel == "telegram" and "chat_id" in patch:
        chat = patch["chat_id"]
        if chat is not None:
            field_path = "channels.telegram.chat_id"
            if not isinstance(chat, str):
                raise NotificationSettingsError(
                    field_path, REASON_INVALID_VALUE, "Must be a string"
                )
            if chat.strip() == "":
                raise NotificationSettingsError(
                    field_path, REASON_INVALID_FORMAT, "Chat ID must be a number"
                )
            validate_chat_id(chat)
    for key in patch:
        if key in ("enabled", secret_field):
            continue
        if channel == "telegram" and key == "chat_id":
            continue
        raise NotificationSettingsError(
            f"channels.{channel}.{key}",
            REASON_UNKNOWN_FIELD,
            "Is not a known field",
        )


def validate_patch(patch: Mapping[str, Any]) -> None:
    """Validate one PATCH body before anything is written.

    The whole body is checked up front so a single bad field rejects the entire
    patch (the contract's atomic rule). Absent fields are not validated; a secret
    given as ``""`` is rejected, ``None`` clears it, a text replaces it.

    Raises:
        NotificationSettingsError: the first invalid field found, carrying the
            full field path, a ``reason`` code and a displayable ``message``.
    """
    for key in patch:
        if key not in ("enabled", "include_details", "events", "channels"):
            raise NotificationSettingsError(key, REASON_UNKNOWN_FIELD, "Is not a known field")
    if "enabled" in patch and not isinstance(patch["enabled"], bool):
        raise NotificationSettingsError(
            "enabled", REASON_INVALID_VALUE, "Must be true or false"
        )
    if "include_details" in patch and not isinstance(patch["include_details"], bool):
        raise NotificationSettingsError(
            "include_details", REASON_INVALID_VALUE, "Must be true or false"
        )
    events = patch.get("events")
    if events is not None:
        if not isinstance(events, Mapping):
            raise NotificationSettingsError(
                "events", REASON_INVALID_VALUE, "Must be an object"
            )
        for name, value in events.items():
            if name not in EVENT_NAMES:
                raise NotificationSettingsError(
                    "events", REASON_INVALID_VALUE, f"Unknown event {name}"
                )
            if not isinstance(value, bool):
                raise NotificationSettingsError(
                    f"events.{name}", REASON_INVALID_VALUE, "Must be true or false"
                )
    channels = patch.get("channels")
    if channels is None:
        return
    if not isinstance(channels, Mapping):
        raise NotificationSettingsError(
            "channels", REASON_INVALID_VALUE, "Must be an object"
        )
    for name, channel_patch in channels.items():
        if name not in CHANNEL_NAMES:
            raise NotificationSettingsError(
                "channels", REASON_INVALID_VALUE, f"Unknown channel {name}"
            )
        _validate_channel_patch(name, channel_patch)


def _with(channel: ChannelSettings, **changes: Any) -> ChannelSettings:
    """A copy of *channel* with *changes* applied."""
    return ChannelSettings(
        name=channel.name,
        enabled=changes.get("enabled", channel.enabled),
        bot_token=changes.get("bot_token", channel.bot_token),
        chat_id=changes.get("chat_id", channel.chat_id),
        webhook_url=changes.get("webhook_url", channel.webhook_url),
    )


def _with_secret(channel: ChannelSettings, value: str) -> ChannelSettings:
    """A copy of *channel* with its secret field set to *value*."""
    if channel.name == "telegram":
        return _with(channel, bot_token=value)
    return _with(channel, webhook_url=value)


def apply_patch(
    current: NotificationSettings, patch: Mapping[str, Any]
) -> NotificationSettings:
    """Return *current* with *patch* applied, after :func:`validate_patch`.

    A field absent from the patch keeps its stored value; a secret set to ``None``
    is cleared; a text replaces it. Nothing here touches the database.
    """
    validate_patch(patch)
    events = dict(current.events)
    channels_by_name: dict[str, ChannelSettings] = dict(current.channels)
    if "events" in patch and isinstance(patch["events"], Mapping):
        for name, value in patch["events"].items():
            events[name] = bool(value)
    if "channels" in patch and isinstance(patch["channels"], Mapping):
        for name, channel_patch in patch["channels"].items():
            if not isinstance(channel_patch, Mapping):
                continue
            existing = channels_by_name.get(name) or ChannelSettings(name=name)
            channel = existing
            if "enabled" in channel_patch:
                channel = _with(channel, enabled=bool(channel_patch["enabled"]))
            secret_field = SECRET_FIELD[name]
            if secret_field in channel_patch:
                raw = channel_patch[secret_field]
                value = "" if raw is None else validate_channel_secret(name, str(raw))
                channel = _with_secret(channel, value)
            if name == "telegram" and "chat_id" in channel_patch:
                raw_chat = channel_patch["chat_id"]
                chat = "" if raw_chat is None else validate_chat_id(str(raw_chat))
                channel = _with(channel, chat_id=chat)
            channels_by_name[name] = channel
    return NotificationSettings(
        enabled=bool(patch.get("enabled", current.enabled)),
        include_details=bool(patch.get("include_details", current.include_details)),
        events=events,
        channels=channels_by_name,
    )


# ── API view ─────────────────────────────────────────────────────────────────


def settings_payload(settings: NotificationSettings) -> dict[str, Any]:
    """The exact shape ``GET``/``PATCH`` answer (contract section 1).

    A secret is only ever ``{"set": true|false}`` -- never its value, never part
    of it. ``chat_id`` is not a secret and is returned as text (``None`` when
    unset). ``ready``/``reason`` do not depend on ``enabled``.
    """
    channels: dict[str, Any] = {}
    for name in CHANNEL_NAMES:
        channel = settings.channels.get(name) or ChannelSettings(name=name)
        ready, reason = channel.ready()
        secret_set = bool(channel.secret())
        if name == "telegram":
            channels[name] = {
                "enabled": channel.enabled,
                "ready": ready,
                "reason": reason,
                "bot_token": {"set": secret_set},
                "chat_id": channel.chat_id or None,
            }
        elif name == "webhook":
            channels[name] = {
                "enabled": channel.enabled,
                "ready": ready,
                "reason": reason,
                "url": {"set": secret_set},
            }
        else:
            channels[name] = {
                "enabled": channel.enabled,
                "ready": ready,
                "reason": reason,
                "webhook_url": {"set": secret_set},
            }
    return {
        "enabled": settings.enabled,
        "include_details": settings.include_details,
        "events": {name: settings.event_active(name) for name in EVENT_NAMES},
        "channels": channels,
    }


# ── Runtime resolution ───────────────────────────────────────────────────────

#: Process-wide cached engine for ``notifications.db`` (closed on shutdown).
_ENGINE: AsyncEngine | None = None
_ENGINE_PATH: str = ""


def get_notifications_engine(config_dir: Any | None = None) -> AsyncEngine:
    """Return the process-wide ``notifications.db`` engine, building it once.

    Keyed by the resolved database path, so a ``PWNPROXY_CONFIG_DIR`` change (a
    test, or a developer pointing at another folder) builds a new engine rather
    than reusing the old one.
    """
    global _ENGINE, _ENGINE_PATH
    path = str(notifications_db_path(config_dir))
    if _ENGINE is not None and path == _ENGINE_PATH:
        return _ENGINE
    _ENGINE = default_notifications_engine(config_dir)
    _ENGINE_PATH = path
    return _ENGINE


async def close_notifications_engine() -> None:
    """Dispose the process-wide ``notifications.db`` engine (app shutdown, D10)."""
    global _ENGINE, _ENGINE_PATH
    engine = _ENGINE
    _ENGINE = None
    _ENGINE_PATH = ""
    if engine is not None:
        await engine.dispose()


async def read_settings() -> NotificationSettings:
    """Load the current settings from ``notifications.db`` (creating the row)."""
    engine = get_notifications_engine()
    store = NotificationSettingsStore(engine)
    await store.create_table()
    return await store.load()


def _save_lock() -> asyncio.Lock:
    """The per-event-loop lock that serializes ``save_patch`` (read-modify-write).

    Two concurrent PATCHes would otherwise both read the old row and the second
    write would silently lose the first one's change. Keyed by the running loop
    so a fresh loop in a test never reuses a lock bound to a dead one.
    """
    loop = asyncio.get_running_loop()
    lock = _SAVE_LOCKS.get(id(loop))
    if lock is None:
        lock = asyncio.Lock()
        _SAVE_LOCKS[id(loop)] = lock
    return lock


#: Per-loop save locks (see :func:`_save_lock`).
_SAVE_LOCKS: dict[int, asyncio.Lock] = {}


async def save_patch(patch: Mapping[str, Any]) -> NotificationSettings:
    """Validate, apply and store a PATCH atomically; return the stored settings.

    Serialized with a lock: read-modify-save under one writer, so two concurrent
    PATCHes touching different fields never lose each other's change.

    Raises:
        NotificationSettingsError: one field is invalid; nothing is written.
    """
    async with _save_lock():
        current = await read_settings()
        updated = apply_patch(current, patch)
        engine = get_notifications_engine()
        saved = await NotificationSettingsStore(engine).save(updated)
        restrict_notifications_db(notifications_db_path())
        return saved


def posix_file_mode(path: Path) -> int | None:
    """The permission bits of *path* (meaningless on Windows)."""
    try:
        return path.stat().st_mode & 0o777
    except OSError:
        return None


__all__ = [
    "CHANNEL_NAMES",
    "DB_FILE_NAME",
    "DISCORD_API_HOST",
    "EVENT_NAMES",
    "POSIX_TOKEN_MODE",
    "REDACTED",
    "REASON_NO_BOT_TOKEN",
    "REASON_NO_CHAT_ID",
    "REASON_NO_WEBHOOK",
    "SECRET_FIELD",
    "SLACK_API_HOST",
    "ChannelSettings",
    "NotificationSettings",
    "NotificationSettingsError",
    "NotificationSettingsORM",
    "NotificationSettingsStore",
    "SettingsBase",
    "apply_patch",
    "close_notifications_engine",
    "default_notifications_engine",
    "empty_settings",
    "get_notifications_engine",
    "normalize_settings",
    "notifications_db_path",
    "read_settings",
    "restrict_notifications_db",
    "save_patch",
    "settings_payload",
    "validate_bot_token",
    "validate_channel_secret",
    "validate_chat_id",
    "validate_https_url",
    "validate_patch",
]
