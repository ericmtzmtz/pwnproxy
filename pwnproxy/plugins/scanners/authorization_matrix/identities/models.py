"""Test-identity model: labels, credential headers, refresh recipe, state.

The anonymous identity is a fixed row of the store: it is never created by the
operator, carries no credential header, has no refresh recipe and cannot expire. It is
both a source ("what was captured without a session") and an attacker ("what does an
unauthenticated visitor see"), which is half of a real authorization audit.

Credential values live only in this object and in the local SQLite store. The
dataclass ``repr`` is redacted on purpose: a traceback or a debug log line must
never print a cookie.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.hosts import host_key, hosts_for, permits

#: Label of the built-in anonymous identity.
ANONYMOUS_LABEL = "anonymous"

#: Most authenticated identities v1 accepts (plus the anonymous one).
MAX_AUTHENTICATED = 4

#: Fewest identities a matrix job needs: the anonymous one plus one authenticated.
MIN_TOTAL = 2

#: Header names accepted as credentials, canonicalised as written here.
CREDENTIAL_HEADERS = ("Cookie", "Authorization")

#: Allowed identity states.
STATES = ("active", "expired")

# Numeric limits. They live here, in the model every channel goes through, and the
# plugin's published schema (``config_schema()``) **mirrors** them so the API and the
# Web cannot disagree. The length of a marker and the number of markers/hosts are the
# two things the schema cannot check inside an ``array``, so the model is the only
# place that does.

#: Longest accepted label (it is the identity's reference in findings and audit).
MAX_LABEL_LENGTH = 64

#: Longest accepted role reminder (it travels to the findings, so it has a cap).
MAX_ROLE_NOTE_LENGTH = 200

#: Longest accepted credential header value (``cookie`` and ``authorization``).
MAX_CREDENTIAL_LENGTH = 8192

#: Longest accepted refresh URL (it must point at one of the identity's hosts).
MAX_REFRESH_URL_LENGTH = 2048

#: Longest accepted refresh extractor (``data.session.token`` and the like).
MAX_REFRESH_EXTRACT_LENGTH = 200

#: Longest accepted seeded marker.
MAX_MARKER_LENGTH = 256

#: Most hosts one identity may declare.
MAX_HOSTS = 16

#: Most seeded markers one identity may carry.
MAX_MARKERS = 16

_CANONICAL_HEADER = {name.lower(): name for name in CREDENTIAL_HEADERS}


@dataclass(frozen=True)
class IdentitySummary:
    """What the API and the plugin may show about an identity: no values at all.

    Attributes:
        label: Operator-facing label.
        role_note: Free-text role reminder (never contains a credential).
        state: ``active`` or ``expired``.
        is_anonymous: Whether this is the built-in identity.
        has_credentials: Whether any credential header is stored.
        has_refresh_recipe: Whether a refresh recipe is stored.
        seeded_marker_count: How many seeded markers the identity carries.
        hosts: Hosts whose traffic may carry this identity's credentials.
    """

    label: str
    role_note: str
    state: str
    is_anonymous: bool
    has_credentials: bool
    has_refresh_recipe: bool
    seeded_marker_count: int
    hosts: tuple[str, ...] = ()

    def render_line(self) -> str:
        """Render one line for the CLI and the logs (never values)."""
        credentials = "yes" if self.has_credentials else "no"
        refresh = "yes" if self.has_refresh_recipe else "no"
        hosts = ", ".join(self.hosts) if self.hosts else "none"
        return (
            f"{self.label}\tstate={self.state}\tcredentials={credentials}\t"
            f"refresh={refresh}\tmarkers={self.seeded_marker_count}\thosts={hosts}\t"
            f"role={self.role_note or '-'}"
        )


@dataclass(frozen=True)
class TestIdentity:
    """One identity of the matrix.

    Attributes:
        label: Unique, operator-chosen label; the only identity field allowed in
            findings and in the report draft.
        role_note: What the role is (``admin``, ``tenant-b user``...).
        credential_headers: ``Cookie`` and/or ``Authorization`` values.
        refresh_recipe: Optional refresh recipe (``method``, ``url``, ``body``,
            ``extract``) used on a 401/403 during replay. Its URL must point at one
            of :attr:`hosts`, so the refresh never carries the credential elsewhere.
        seeded_markers: Unique values that only this identity owns, used to confirm
            a leak instead of guessing from a 200.
        state: ``active`` or ``expired``.
        is_anonymous: Marks the built-in row.
        hosts: Hosts this identity's credentials may be sent to (``host`` or
            ``host:port``, canonicalised). Empty means "no host declared yet": the
            row loads, but the matrix never uses it until it is completed.
    """

    label: str
    role_note: str = ""
    credential_headers: Mapping[str, str] = field(default_factory=dict)
    refresh_recipe: Mapping[str, Any] | None = None
    seeded_markers: tuple[str, ...] = ()
    state: str = "active"
    is_anonymous: bool = False
    hosts: tuple[str, ...] = ()

    #: ``pytest`` collects classes whose name starts with ``Test``; this is a model.
    __test__ = False

    def __post_init__(self) -> None:
        if not self.label.strip():
            raise IdentityConfigurationError(messages_identity.identity_unknown(""))
        if self.state not in STATES:
            raise IdentityConfigurationError(f"Unknown identity state '{self.state}'.")
        canonical: dict[str, str] = {}
        for name, value in dict(self.credential_headers).items():
            key = _CANONICAL_HEADER.get(str(name).lower())
            if key is None:
                raise IdentityConfigurationError(messages_identity.identity_unsupported_header(str(name)))
            canonical[key] = str(value)
        object.__setattr__(self, "credential_headers", canonical)
        object.__setattr__(self, "seeded_markers", tuple(self.seeded_markers))
        declared = hosts_for(self.hosts)
        if declared and self.is_anonymous:
            raise IdentityConfigurationError(messages_identity.identity_anonymous_hosts())
        object.__setattr__(self, "hosts", declared)
        self._check_limits()
        self._check_refresh_host()

    def _check_limits(self) -> None:
        """Refuse a value or a list above the limits the published schema mirrors.

        The schema can only cap a string and the number of items of an array; the length
        of each marker (and the caps themselves, for a write that does not come through
        the API) are enforced here, once, for every channel.

        Raises:
            IdentityConfigurationError: the first value over its limit, naming the field
                and the limit (never the value).
        """
        recipe = dict(self.refresh_recipe or {})
        headers = dict(self.credential_headers)
        for value, field_key, maximum in (
            (self.label, "label", MAX_LABEL_LENGTH),
            (self.role_note, "role_note", MAX_ROLE_NOTE_LENGTH),
            (headers.get("Cookie", ""), "cookie", MAX_CREDENTIAL_LENGTH),
            (headers.get("Authorization", ""), "authorization", MAX_CREDENTIAL_LENGTH),
            (str(recipe.get("url") or ""), "refresh_url", MAX_REFRESH_URL_LENGTH),
            (str(recipe.get("extract") or ""), "refresh_extract", MAX_REFRESH_EXTRACT_LENGTH),
        ):
            self._check_limit(len(value), field_key, maximum)
        for marker in self.seeded_markers:
            self._check_limit(len(str(marker)), "markers", MAX_MARKER_LENGTH)
        self._check_limit(len(self.hosts), "hosts", MAX_HOSTS)
        self._check_limit(len(self.seeded_markers), "markers", MAX_MARKERS)

    def _check_limit(self, size: int, field_key: str, maximum: int) -> None:
        """Raise when ``size`` is above ``maximum`` for ``field_key``."""
        if size > maximum:
            raise IdentityConfigurationError(
                messages_identity.identity_value_too_long(self.label, field_key, maximum)
            )

    def _check_refresh_host(self) -> None:
        """Check the refresh recipe: complete, and never pointing outside the hosts.

        Two rules, in this order. A recipe needs its URL and its extractor together (a
        URL without an extractor refreshes nothing, an extractor without a URL sends
        nowhere), and its URL may only point at a host of this identity.

        Checked twice on purpose: here, when the identity is built or loaded, and
        again in :func:`pwnproxy.plugins.scanners.authorization_matrix.replay.refresh.point_for_recipe`,
        right before a request would be sent. A refresh carries the credential, so it is
        exactly as sensitive as a replay.
        """
        recipe = dict(self.refresh_recipe or {})
        url = str(recipe.get("url") or "").strip()
        extract = str(recipe.get("extract") or "").strip()
        if bool(url) != bool(extract):
            raise IdentityConfigurationError(messages_identity.refresh_recipe_incomplete(self.label))
        if not url or self.is_anonymous:
            return
        key = host_key(url)
        if not self.hosts:
            # A row from before hosts existed: it loads, and simply cannot be used
            # until its hosts are completed. Its recipe is checked then.
            return
        if not permits(self.hosts, key):
            raise IdentityConfigurationError(messages_identity.refresh_host_refused(self.label, key or url))

    def __repr__(self) -> str:
        """Redacted representation: label and state only, never a credential."""
        return f"TestIdentity(label={self.label!r}, state={self.state!r}, is_anonymous={self.is_anonymous})"

    @property
    def has_credentials(self) -> bool:
        """Whether at least one credential header is stored."""
        return bool(self.credential_headers)

    @property
    def has_refresh_recipe(self) -> bool:
        """Whether a refresh recipe is declared."""
        return bool(self.refresh_recipe)

    @property
    def has_hosts(self) -> bool:
        """Whether the identity declares where its credentials may travel."""
        return bool(self.hosts)

    def summary(self) -> IdentitySummary:
        """Return the credential-free summary."""
        return IdentitySummary(
            label=self.label,
            role_note=self.role_note,
            state=self.state,
            is_anonymous=self.is_anonymous,
            has_credentials=self.has_credentials,
            has_refresh_recipe=self.has_refresh_recipe,
            seeded_marker_count=len(self.seeded_markers),
            hosts=self.hosts,
        )


def anonymous_identity() -> TestIdentity:
    """Return the built-in anonymous identity (no credentials, never expires)."""
    return TestIdentity(label=ANONYMOUS_LABEL, role_note="unauthenticated visitor", is_anonymous=True)
