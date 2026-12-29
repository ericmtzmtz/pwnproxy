"""PII classification of an attacker's response (design D9, task 7.1).

This module answers one question about a confirmed leak: *what kind of personal
data did the attacker receive, and how much of each kind?* It is deterministic and
local — patterns plus checksums, no model, no network, no dictionary of names.

Its two hard rules:

* **only masked values leave this module.** A :class:`PiiReport` holds counts per
  class and, for every match, a masked rendering that keeps just enough to
  recognise the type (``a***@client.test``, ``4111 **** 1111``, ``Calle ***``).
  The raw value never reaches a finding, the evidence line, the log or the audit
  log, because nothing here returns it: the masking happens at the same place the
  match is found;
* **a class is a format, never a guess** (:mod:`pwnproxy.shared.scan.impact.pii_patterns`
  documents what v1 covers and what it leaves out). A 16-digit number that fails
  the card checksum is a number, not a card; an identifier is never an address.

Overlaps are resolved by priority — credential material, card, IBAN, national id,
email, phone, address — so one string is counted once: a CURP is not also an RFC,
and a card is not also a phone.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from pwnproxy.shared.scan.impact import pii_patterns as patterns

#: Classes v1 reports, in the order a report lists them.
PII_CLASSES: tuple[str, ...] = (
    "email",
    "phone",
    "national_id",
    "pan",
    "iban",
    "address",
    "credential_material",
)

#: Where the scanned text came from (the cell's attacker response).
SOURCE = "attacker-response"

#: How many masked values per class a finding keeps; the count is always the real one.
MAX_VALUES_PER_CLASS = 20

_MASK = patterns.MASK


@dataclass(frozen=True)
class PiiReport:
    """What one response contained, per class and masked.

    Attributes:
        counts: Number of accepted matches per class (only non-empty classes).
        values: **Distinct** masked renderings per class, capped at
            :data:`MAX_VALUES_PER_CLASS`; ``counts`` is always the real number.
        source: Where the scanned text came from.
    """

    counts: Mapping[str, int] = field(default_factory=dict)
    values: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    source: str = SOURCE

    @property
    def total(self) -> int:
        """Total matches, all classes together."""
        return sum(self.counts.values())

    @property
    def classes(self) -> tuple[str, ...]:
        """Classes with at least one match, in report order."""
        return tuple(name for name in PII_CLASSES if self.counts.get(name))

    def as_dict(self) -> dict[str, Any]:
        """``extra["pro"]["pii"]``: counts, and the masked values behind them."""
        return {
            "total": self.total,
            "source": self.source,
            "classes": {
                name: {"count": self.counts[name], "values": list(self.values.get(name, ()))}
                for name in self.classes
            },
        }


@dataclass(frozen=True)
class _Rule:
    """One pattern, the check that makes a match count, and how to mask it."""

    category: str
    pattern: re.Pattern[str]
    accept: Callable[[str], bool]
    mask: Callable[[str], str]


def _accept(raw: str) -> bool:
    """Keep a match whose pattern is already the whole check (email, hash)."""
    return bool(raw)


def mask_email(raw: str) -> str:
    """``ana.gomez@client.test`` → ``a***@client.test``."""
    local, _, domain = raw.partition("@")
    return f"{local[:1]}{_MASK}@{domain}"


def mask_phone(raw: str) -> str:
    """Keep the last two digits, mask the country code and the subscriber number."""
    digits = patterns.digits_of(raw)
    return f"{_MASK}-{_MASK}-{digits[-2:]}"


def mask_national_id(raw: str) -> str:
    """Keep the first and last two characters (``***-**-6789`` for an SSN)."""
    if "-" in raw:
        return f"{_MASK}-{_MASK}-{patterns.digits_of(raw)[-4:]}"
    return f"{raw[:2]}{_MASK}{raw[-2:]}"


def mask_pan(raw: str) -> str:
    """``4111 1111 1111 1111`` → ``4111 **** 1111`` (the design's rendering)."""
    digits = patterns.digits_of(raw)
    return f"{digits[:4]} **** {digits[-4:]}"


def mask_iban(raw: str) -> str:
    """Keep the country code and check digits, mask the account part."""
    compact = raw.replace(" ", "").upper()
    return f"{compact[:4]} {_MASK} {compact[-4:]}"


def mask_address(raw: str) -> str:
    """Keep the street type — enough to recognise an address — and mask the rest."""
    return f"{patterns.street_type_of(raw).title()} {_MASK}"


#: Credential prefixes kept in the mask: they are what identifies the kind of key.
CREDENTIAL_PREFIXES: tuple[str, ...] = (
    "$argon2",
    "$scrypt$",
    "$pbkdf2",
    "$2a$",
    "$2b$",
    "$2x$",
    "$2y$",
    "$5$",
    "$6$",
    "$1$",
    "pbkdf2_sha256$",
    "pbkdf2_sha1$",
    "sha256$",
    "sha1$",
    "md5$",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "AKIA",
    "github_pat_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "xoxa-",
    "xoxb-",
    "xoxp-",
    "xoxs-",
    "AIza",
)


def mask_credential(raw: str) -> str:
    """Keep the recognisable prefix of a hash or key, mask the secret body."""
    for prefix in CREDENTIAL_PREFIXES:
        if raw.startswith(prefix):
            return f"{prefix}{_MASK}"
    return f"{raw[:3]}{_MASK}"


#: Priority order: the first rule that claims a span owns it.
RULES: tuple[_Rule, ...] = (
    _Rule("credential_material", patterns.CREDENTIAL_MATERIAL, _accept, mask_credential),
    _Rule("pan", patterns.PAN, patterns.is_pan, mask_pan),
    _Rule("iban", patterns.IBAN, patterns.is_iban, mask_iban),
    _Rule("national_id", patterns.CURP, patterns.is_national_id, mask_national_id),
    _Rule("national_id", patterns.RFC, patterns.is_national_id, mask_national_id),
    _Rule("national_id", patterns.SSN, patterns.is_national_id, mask_national_id),
    _Rule("email", patterns.EMAIL, _accept, mask_email),
    _Rule("phone", patterns.PHONE_INTERNATIONAL, patterns.is_phone, mask_phone),
    _Rule("phone", patterns.PHONE_GROUPED, patterns.is_phone, mask_phone),
    _Rule("address", patterns.ADDRESS_EN, patterns.is_address, mask_address),
    _Rule("address", patterns.ADDRESS_ES, patterns.is_address, mask_address),
)


def detect(body: bytes | str | None) -> PiiReport:
    """Classify the personal data in ``body``.

    Args:
        body: Attacker response body (bytes as they arrived, or text). ``None`` and
            an empty body are valid: a leak can be confirmed by a marker in a body
            that carries no personal data at all.

    Returns:
        Counts per class and the masked values behind them; a response without PII
        yields ``total == 0`` and **no** classes (nothing is invented).
    """
    text = _text_of(body)
    if not text:
        return PiiReport()
    counts: dict[str, int] = {}
    values: dict[str, list[str]] = {}
    consumed: list[tuple[int, int]] = []
    for rule in RULES:
        for match in rule.pattern.finditer(text):
            raw = match.group(0)
            if not rule.accept(raw):
                continue
            start, end = match.span()
            if _overlaps(start, end, consumed):
                continue
            consumed.append((start, end))
            counts[rule.category] = counts.get(rule.category, 0) + 1
            kept = values.setdefault(rule.category, [])
            masked = rule.mask(raw)
            if masked not in kept and len(kept) < MAX_VALUES_PER_CLASS:
                kept.append(masked)
    frozen = {name: tuple(items) for name, items in values.items()}
    return PiiReport(counts=counts, values=frozen)


def _text_of(body: bytes | str | None) -> str:
    """Decoded text of ``body``; undecodable bytes are replaced, never dropped."""
    if body is None:
        return ""
    if isinstance(body, bytes):
        return body.decode("utf-8", "replace")
    return str(body)


def _overlaps(start: int, end: int, consumed: list[tuple[int, int]]) -> bool:
    """Whether ``[start, end)`` shares any character with an already claimed span."""
    return any(start < other_end and other_start < end for other_start, other_end in consumed)


def masked_values(body: bytes | str | None) -> tuple[str, ...]:
    """Every masked value of ``body``, whatever its class (for assertions and tests)."""
    report = detect(body)
    return tuple(value for name in report.classes for value in report.values.get(name, ()))
