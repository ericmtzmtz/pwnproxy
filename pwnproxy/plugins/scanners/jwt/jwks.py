"""The JWKS search of the confusion technique: pure logic, one injected sender.

Nothing in this module talks to the network: :class:`KeyDiscovery` walks the
**closed route list** (:data:`DISCOVERY_ROUTES`, in order), accepts only responses
whose ``netloc`` is identical to the flow's origin, never follows a redirect (a
``3xx`` is a failed route, not an answer) and discards an openid-configuration
``jwks_uri`` that points anywhere else. Every GET arrives through the ``fetch``
callable the detector injects - which is how the search rides the core's rate limit
and counts in the flow budget without this module owning a single send.

From the first response that carries an RSA key the module derives the two secret
encodings the confusion probe tries: the **PEM SubjectPublicKeyInfo** text and the
raw **DER** bytes. From a JWKS ``n``/``e`` pair the DER is built here by hand
(minimal ASN.1, no crypto dependency); from a PEM body it is simply re-normalised.
Results are memoised **per origin and per plugin load** (:class:`JwksCache`), so the
second flow of an origin never re-fetches.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from pwnproxy.plugins.scanners.jwt.tokens import b64url_decode
from pwnproxy.shared.scan import urls

logger = logging.getLogger(__name__)

#: The closed route list, tried in this order.
DISCOVERY_ROUTES = ("/.well-known/jwks.json", "/jwks.json", "/.well-known/openid-configuration")

#: Origins one load remembers before evicting the oldest (a backstop like ProbeMemory's).
MAX_CACHED_ORIGINS = 128

#: One GET of a discovery URL: ``(status code or None, body text or None)``.
FetchRoutes = Callable[[str], Awaitable[tuple[int | None, str | None]]]

#: The OID of ``rsaEncryption`` inside a SubjectPublicKeyInfo (DER bytes).
_RSA_OID = bytes.fromhex("06092a864886f70d010101")


@dataclass(frozen=True)
class PublicKeyMaterial:
    """One discovered RSA public key and the two secret encodings derived from it.

    Attributes:
        source_url: Where the key came from - the one URL evidence may name.
        forms: Ordered ``(label, secret bytes)`` pairs the confusion probe tries:
            ``("pem", ...)`` the canonical PEM text, ``("der", ...)`` the raw
            SubjectPublicKeyInfo bytes.
    """

    source_url: str
    forms: tuple[tuple[str, bytes], ...]


def origin_base(url: str) -> str | None:
    """The ``scheme://netloc`` origin of ``url``, or ``None`` when unparseable."""
    parsed = urls.parse(url)
    if parsed is None:
        return None
    return f"{parsed.scheme}://{parsed.netloc.decode('ascii', 'replace')}"


def same_netloc(first: str, second: str) -> bool:
    """Whether both URLs travel to the same host:port (netloc identical)."""
    left, right = urls.netloc_of(first), urls.netloc_of(second)
    return bool(left) and left == right


def extract_material(body: str, source_url: str) -> PublicKeyMaterial | None:
    """Pull the first RSA key out of a discovery response body (JWKS JSON or PEM).

    Args:
        body: The response text, whatever route answered.
        source_url: The URL that answered - recorded for the evidence line.

    Returns:
        The :class:`PublicKeyMaterial`, or ``None`` when the body holds no RSA key
        (an HTML error page, an empty JWKS, a non-RSA ``kty``...).
    """
    text = body.strip()
    if text.startswith("-----BEGIN"):
        der = _der_from_pem(text)
        return _material_from_der(der, source_url) if der is not None else None
    try:
        document = json.loads(text)
    except ValueError:
        return None
    if isinstance(document, dict) and isinstance(document.get("keys"), list):
        for key in document["keys"]:
            material = _material_from_jwk(key, source_url)
            if material is not None:
                return material
    return None


def jwks_uri_of(body: str) -> str | None:
    """The ``jwks_uri`` of an openid-configuration body, when it is a string."""
    try:
        document = json.loads(body)
    except ValueError:
        return None
    uri = document.get("jwks_uri") if isinstance(document, dict) else None
    return uri if isinstance(uri, str) and uri else None


class JwksCache:
    """Discovery results per origin, valid for one plugin load.

    Attributes:
        limit: Maximum number of origins remembered before evicting the oldest.
    """

    def __init__(self, limit: int = MAX_CACHED_ORIGINS) -> None:
        """Create an empty cache.

        Raises:
            ValueError: ``limit`` is not a positive integer.
        """
        if int(limit) < 1:
            raise ValueError(f"a JWKS cache needs a positive limit, got {limit!r}")
        self._limit = int(limit)
        self._entries: OrderedDict[str, list[PublicKeyMaterial]] = OrderedDict()

    def get(self, origin: str) -> list[PublicKeyMaterial] | None:
        """Return the materials already found for ``origin`` (``None`` on a miss)."""
        found = self._entries.get(origin)
        if found is not None:
            self._entries.move_to_end(origin)
        return found

    def put(self, origin: str, materials: list[PublicKeyMaterial]) -> None:
        """Remember the outcome of one origin's search - hits **and** misses alike."""
        self._entries[origin] = materials
        self._entries.move_to_end(origin)
        while len(self._entries) > self._limit:
            self._entries.popitem(last=False)


class KeyDiscovery:
    """The closed-list, same-origin search with a per-load cache.

    Attributes:
        cache: The memo shared by every detector of one plugin load.
    """

    def __init__(self, fetch: FetchRoutes, *, cache: JwksCache | None = None) -> None:
        """Create the search over one injected sender.

        Args:
            fetch: Callable turning a full discovery URL into ``(status, body)``;
                the detector supplies it so every GET passes the core's rate limit.
            cache: Memo of past searches; a private, empty one when omitted.
        """
        self._fetch = fetch
        self._cache = cache if cache is not None else JwksCache()

    @property
    def cache(self) -> JwksCache:
        """The memo behind this search (the plugin owns it across the load)."""
        return self._cache

    async def materials(self, origin: str) -> list[PublicKeyMaterial]:
        """The keys published by ``origin``, searching at most once per load."""
        cached = self._cache.get(origin)
        if cached is not None:
            return cached
        found = await self._explore(origin)
        self._cache.put(origin, found)
        return found

    async def _explore(self, origin: str) -> list[PublicKeyMaterial]:
        """Walk the route queue until the first RSA key shows up (or it empties).

        A route fails silently unless it answers with an exact ``2xx`` and a body:
        redirects (``3xx``) are never followed and never parsed. An openid
        configuration contributes one extra candidate - its ``jwks_uri`` - and only
        when that URI stays on the same netloc; a foreign one is dropped on the log.
        """
        queue: list[tuple[str, str]] = [(route, f"{origin}{route}") for route in DISCOVERY_ROUTES]
        while queue:
            route, url = queue.pop(0)
            status, body = await self._fetch(url)
            if status is None or not 200 <= status < 300 or body is None:
                continue
            material = extract_material(body, url)
            if material is not None:
                return [material]
            if route == DISCOVERY_ROUTES[-1]:
                uri = jwks_uri_of(body)
                if uri is not None:
                    if same_netloc(uri, origin):
                        queue.append((uri, uri))
                    else:
                        logger.info("discarding a jwks_uri outside the flow's origin; not requested")
        return []


# --- The key material encodings --------------------------------------------------


def _material_from_jwk(key: Any, source_url: str) -> PublicKeyMaterial | None:
    """One JWKS entry as material, when it is an RSA key with ``n`` and ``e``."""
    if not isinstance(key, dict) or key.get("kty") != "RSA":
        return None
    modulus, exponent = key.get("n"), key.get("e")
    if not isinstance(modulus, str) or not isinstance(exponent, str):
        return None
    n_bytes, e_bytes = b64url_decode(modulus), b64url_decode(exponent)
    if n_bytes is None or e_bytes is None or not n_bytes or not e_bytes:
        return None
    return _material_from_der(_spki(int.from_bytes(n_bytes, "big"), int.from_bytes(e_bytes, "big")), source_url)


def _material_from_der(der: bytes, source_url: str) -> PublicKeyMaterial | None:
    """The two secret encodings of one DER SubjectPublicKeyInfo."""
    pem = _pem_from_der(der)
    if pem is None:
        return None
    return PublicKeyMaterial(source_url=source_url, forms=(("pem", pem), ("der", der)))


def _der_from_pem(pem_text: str) -> bytes | None:
    """The DER inside a PEM ``PUBLIC KEY`` block (whitespace-tolerant)."""
    begin, _, rest = pem_text.partition("-----BEGIN PUBLIC KEY-----")
    body, _, _end = rest.partition("-----END PUBLIC KEY-----")
    del begin
    try:
        return base64.b64decode("".join(body.split()), validate=False)
    except (binascii.Error, ValueError):
        return None


def _pem_from_der(der: bytes) -> bytes | None:
    """The canonical PEM text of one DER block (64-column base64, LF, final LF)."""
    try:
        encoded = base64.b64encode(der).decode("ascii")
    except (binascii.Error, ValueError):  # pragma: no cover - b64encode cannot fail here
        return None
    wrapped = "\n".join(encoded[index : index + 64] for index in range(0, len(encoded), 64))
    return f"-----BEGIN PUBLIC KEY-----\n{wrapped}\n-----END PUBLIC KEY-----\n".encode("ascii")


def _spki(n: int, e: int) -> bytes:
    """Build the DER SubjectPublicKeyInfo of an RSA key from its modulus and exponent."""
    algorithm = _tlv(0x30, _RSA_OID + b"\x05\x00")
    rsa_public_key = _tlv(0x30, _der_integer(n) + _der_integer(e))
    bit_string = _tlv(0x03, b"\x00" + rsa_public_key)
    return _tlv(0x30, algorithm + bit_string)


def _tlv(tag: int, payload: bytes) -> bytes:
    """One ASN.1 TLV with definite short or long form length."""
    length = len(payload)
    if length < 0x80:
        return bytes([tag, length]) + payload
    size = (length.bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + length.to_bytes(size, "big") + payload


def _der_integer(value: int) -> bytes:
    """One DER INTEGER: minimal big-endian bytes, signed-safe leading zero."""
    raw = value.to_bytes(max((value.bit_length() + 7) // 8, 1), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _tlv(0x02, raw)
