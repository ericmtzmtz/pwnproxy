"""The patterns behind the PII detector, and what makes a match count (task 7.1).

A class is a **format**, never a guess. That is the rule that keeps the detector
usable on a real response: a bare run of digits is not a phone, a 16-digit number
that fails the card checksum is not a card, and an arbitrary number is never an
``address`` or a ``national_id``. Everything rejected here is rejected by a check
the operator can read and argue with.

Formats covered by v1, and what is deliberately out of it:

``email``
    ``local@domain.tld`` with a dotted, at-least-two-letter TLD. Out: addresses
    without a TLD (``user@host``), quoted local parts and anything needing the RFC
    5322 grammar.
``phone``
    Two shapes only: **international** (``+`` and 8-15 digits, spaces, dots,
    dashes or parentheses allowed) and the **grouped North-American** form
    ``(555) 123-4567`` / ``555-123-4567``. Out: a bare run of 10 digits, which is
    indistinguishable from an identifier.
``national_id``
    Mexico **CURP** (18 characters, official shape) and **RFC** (12-13 characters
    with homoclave), and United States **SSN** in its dashed form with the
    reserved ranges (``000``, ``666``, ``9xx`` area; ``00`` group; ``0000``
    serial) rejected. Out: any other country, passport numbers, and the
    undocumented "looks like an ID" heuristic — a numeric identifier stays an
    identifier.
``pan``
    13-19 digits (single spaces or dashes allowed) that pass **Luhn** *and* carry
    a known card-network prefix (Visa, Mastercard, Amex, Discover, JCB, Diners).
    Out: Luhn-valid numbers with no card prefix.
``iban``
    Two letters, two check digits and an 11-34 character BBAN (spaces allowed)
    whose **mod 97** check equals 1. Out: country-specific BBAN validation.
``address``
    A house number plus a street name plus a street-type word from a closed list
    (``street``/``calle``/``avenue``/``terrace``...), in English or Spanish. Out:
    addresses without a street type and every other language.
``credential_material``
    Password hashes in PHC form (bcrypt, argon2, sha-crypt, scrypt, pbkdf2,
    Django), well-known API key prefixes (Stripe, AWS, GitHub, Slack, Google) and
    JWTs. Out: bare hex digests, which are indistinguishable from object keys.

The module has no state: every function is a pure predicate over a string, which
is what makes the detector reproducible.
"""

from __future__ import annotations

import re

#: What a masked value is replaced with.
MASK = "***"

#: Street types that make a string an address (English and Spanish, lower case).
STREET_TYPES = (
    "street",
    "st",
    "avenue",
    "ave",
    "road",
    "rd",
    "boulevard",
    "blvd",
    "lane",
    "ln",
    "drive",
    "dr",
    "terrace",
    "ter",
    "court",
    "ct",
    "place",
    "pl",
    "parkway",
    "pkwy",
    "way",
    "calle",
    "avenida",
    "av",
    "avda",
    "carretera",
    "privada",
    "cerrada",
    "circuito",
    "andador",
    "calzada",
    "paseo",
)

EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}(?![A-Za-z0-9-])")

#: ``+`` and 8-15 digits: the only unambiguous phone shape in a mixed body.
PHONE_INTERNATIONAL = re.compile(r"(?<![\w+])\+\d{1,3}(?:[ .-]?\(?\d{1,4}\)?){2,6}(?![\w])")

#: ``(555) 123-4567`` and ``555-123-4567``: the separators are what make it a phone.
PHONE_GROUPED = re.compile(r"(?<![\w-])\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?![\w-])")

#: Mexican CURP: initials, birth date, sex, state and the two check characters.
CURP = re.compile(
    r"(?<![A-Z0-9])[A-Z][AEIOUX][A-Z]{2}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[HM]"
    r"(?:AS|BC|BS|CC|CL|CM|CS|CH|DF|DG|GT|GR|HG|JC|MC|MN|MS|NT|NL|OC|PL|QT|QR|SP|SL|SR|TC|TS|TL|VZ|YN|ZS|NE)"
    r"[B-DF-HJ-NP-TV-Z]{3}[0-9A-Z]\d(?![A-Z0-9])"
)

#: Mexican RFC with homoclave. Bounded so a CURP never matches as an RFC too.
RFC = re.compile(
    r"(?<![A-Z0-9])[A-ZÑ&]{3,4}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[A-Z0-9]{3}(?![A-Z0-9])"
)

#: United States SSN in its dashed form, with the reserved ranges excluded.
SSN = re.compile(r"(?<!\d)(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)")

#: A card candidate: 13-19 digits with optional single separators.
PAN = re.compile(r"(?<![\dA-Za-z])(?:\d[ -]?){12,18}\d(?![\dA-Za-z])")

#: An IBAN candidate: country, check digits and grouped BBAN characters.
IBAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?(?![A-Za-z0-9])")

#: English address: house number, street name, street type.
ADDRESS_EN = re.compile(
    r"(?<![\w-])\d{1,5}(?:-\d{1,5})?\s+(?:[A-Za-z][\w'.-]*\s+){1,4}"
    r"(?:street|avenue|ave|road|boulevard|blvd|lane|drive|terrace|court|place|parkway|way)\b\.?",
    re.IGNORECASE,
)

#: Spanish address: street type, street name, house number.
ADDRESS_ES = re.compile(
    r"(?<!\w)(?:calle|avenida|avda|av|boulevard|blvd|carretera|privada|cerrada|circuito|andador|calzada|paseo)"
    r"\.?\s+(?:[A-Za-zÁÉÍÓÚÑáéíóúñ][\wáéíóúñ'.-]*\s+){1,4}(?:n[oúm]?\.?\s*)?\d{1,5}(?![\w])",
    re.IGNORECASE,
)

#: Password hashes and API keys: high-signal prefixes only, never bare hex.
CREDENTIAL_MATERIAL = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9])\$(?:2[abxy]|argon2(?:id|i|d)?|5|6|1|scrypt|pbkdf2[^$]*)\$[^\s\"'<>]{8,}"
    r"|(?<![A-Za-z0-9])(?:sha256|sha1|md5|pbkdf2_sha256|pbkdf2_sha1)\$[^\s\"'<>]{8,}"
    r"|(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}"
    r"|(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}"
    r"|(?<![A-Za-z0-9])xox[abposr]-[A-Za-z0-9-]{10,}"
    r"|(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r")"
)

_STREET_TYPE = re.compile(r"(?<!\w)(?:" + "|".join(STREET_TYPES) + r")(?!\w)", re.IGNORECASE)
_NON_DIGIT = re.compile(r"[^0-9]")


def digits_of(raw: str) -> str:
    """Only the digits of ``raw`` (separators and symbols dropped)."""
    return _NON_DIGIT.sub("", raw)


def is_luhn(digits: str) -> bool:
    """Whether ``digits`` passes the Luhn checksum."""
    if not digits or not digits.isdigit():
        return False
    total = 0
    for index, character in enumerate(reversed(digits)):
        value = int(character)
        if index % 2:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def has_card_prefix(digits: str) -> bool:
    """Whether ``digits`` starts with the prefix of a known card network."""
    if digits.startswith("4"):
        return len(digits) in {13, 16, 19}
    if digits[:2] in {"34", "37"}:
        return len(digits) == 15
    if len(digits) == 16 and (51 <= int(digits[:2]) <= 55 or 2221 <= int(digits[:4]) <= 2720):
        return True
    if digits.startswith("6011") or digits[:2] == "65" or 644 <= int(digits[:3]) <= 649:
        return len(digits) in {16, 19}
    if len(digits) in {16, 17} and 3528 <= int(digits[:4]) <= 3589:
        return True
    return len(digits) == 14 and (300 <= int(digits[:3]) <= 305 or digits[:2] in {"36", "38"})


def is_pan(raw: str) -> bool:
    """Whether ``raw`` is a card number: 13-19 digits, Luhn and a card prefix."""
    digits = digits_of(raw)
    if not 13 <= len(digits) <= 19:
        return False
    return is_luhn(digits) and has_card_prefix(digits)


def is_iban(raw: str) -> bool:
    """Whether ``raw`` is an IBAN: 15-34 characters and the mod 97 check is 1."""
    compact = raw.replace(" ", "").upper()
    if not 15 <= len(compact) <= 34 or not compact[:2].isalpha() or not compact[2:4].isdigit():
        return False
    rearranged = compact[4:] + compact[:4]
    try:
        numeric = "".join(str(int(character, 36)) for character in rearranged)
    except ValueError:
        return False
    return int(numeric) % 97 == 1


def is_phone(raw: str) -> bool:
    """Whether ``raw`` is a phone number in one of the two covered shapes."""
    digits = digits_of(raw)
    if raw.lstrip().startswith("+"):
        return 8 <= len(digits) <= 15
    return len(digits) == 10 and digits[0] in "23456789" and digits[3] in "23456789"


def is_national_id(raw: str) -> bool:
    """Whether ``raw`` matches a covered national identifier format."""
    return bool(CURP.fullmatch(raw) or RFC.fullmatch(raw) or SSN.fullmatch(raw))


def is_address(raw: str) -> bool:
    """Whether ``raw`` is a street address: a street type *and* a house number."""
    return bool(_STREET_TYPE.search(raw)) and any(character.isdigit() for character in raw)


def street_type_of(raw: str) -> str:
    """The street-type word of an address, or ``"address"`` when there is none."""
    match = _STREET_TYPE.search(raw)
    return match.group(0) if match else "address"
