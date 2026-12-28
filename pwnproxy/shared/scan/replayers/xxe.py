"""XXE-specific replayer that builds well-formed XML documents.

Stages describe *what entity* they want (general or parameter, pointing at an
external URI, referenced or only declared) with :class:`XxeEntity`; this module
owns *the document*: it validates the source XML safely, inserts the DOCTYPE in
the right prolog position (after the XML declaration, comments and processing
instructions, before the root), puts the entity reference inside an existing
text node of an element (or an empty element / the root when there is none) and
encodes the bytes according to the declared encoding. With
``referenced=False`` the entity is only declared in the DTD subset: a control
document for a vulnerable parser, which never opens an entity nobody uses.

Captured XML is untrusted input: it is parsed with ``xml.parsers.expat`` while
external entities are never resolved and parameter entity parsing is disabled,
so validation and structure discovery cannot read files or fetch URLs.
"""

from __future__ import annotations

import logging
import re
import xml.parsers.expat as expat
from dataclasses import dataclass
from typing import cast

import httpx

from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.replayer import RequestReplayer, _build_httpx_request

logger = logging.getLogger(__name__)

#: Matches an XML declaration that carries an ``encoding="..."`` pseudo-attribute.
_ENCODING_DECL_RE = re.compile(
    r'^\ufeff?\s*<\?xml[^>]*?\bencoding\s*=\s*(["\'])([^"\']+)\1',
    re.IGNORECASE,
)
_WS = b" \t\r\n"
_TAG_WS = b" \t\r\n/>"
_ENTITY_DECL_RE = re.compile(rb"<!ENTITY\s+(?:%\s+)?([^\s>]+)")
_BAD_XML_NAME_RE = re.compile(r"[^A-Za-z0-9_.\-]")


@dataclass(frozen=True)
class XxeEntity:
    """External entity a stage wants declared in the document.

    Attributes:
        name: Preferred entity name (a unique suffix is added when the source
            DOCTYPE already declares it).
        parameter: True for a parameter entity (``<!ENTITY % ...>`` and
            ``%name;`` inside the DTD subset), False for a general entity.
        system_uri: External ``SYSTEM`` identifier.
        referenced: When True the document also references the entity
            (``&name;`` inside a text node or ``%name;`` in the subset), so a
            vulnerable parser tries to load it. When False the entity is only
            declared: the control document for the differential check — echo
            servers repeat the same declaration and token, while a vulnerable
            parser does not open an entity nobody references.
    """

    name: str = "xxe"
    parameter: bool = False
    system_uri: str | None = None
    referenced: bool = True

    @classmethod
    def external(
        cls,
        uri: str,
        *,
        name: str = "xxe",
        parameter: bool = False,
        referenced: bool = True,
    ) -> XxeEntity:
        """Build an external entity pointing at *uri*."""
        return cls(
            name=name,
            parameter=parameter,
            system_uri=uri,
            referenced=referenced,
        )


def _coerce_entity(payload: XxeEntity | str) -> XxeEntity:
    if isinstance(payload, XxeEntity):
        return payload
    # Backwards compatibility: a bare string is treated as an external URI.
    return XxeEntity.external(str(payload))


def _skip_external(*_args) -> int:
    """External entity handler that never loads anything (returns success)."""
    return 1


def _new_safe_parser() -> expat.XMLParserType:
    parser = expat.ParserCreate()
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.ExternalEntityRefHandler = _skip_external
    return parser


def is_well_formed_xml(text: str) -> bool:
    """Return True when *text* is a well-formed XML document.

    Parses safely: external entities are never resolved, parameter entity
    parsing is disabled and expat's default expansion protection applies, so a
    captured document cannot read files or blow up exponentially.
    """
    if not isinstance(text, str) or not text.strip():
        return False
    try:
        _new_safe_parser().Parse(text, True)
        return True
    except expat.ExpatError:
        return False


def looks_like_xml_document(value: str) -> bool:
    """True when *value* looks like an XML document and is well-formed."""
    if not value:
        return False
    stripped = value.strip()
    if not (stripped.startswith("<") and stripped.endswith(">")):
        return False
    return is_well_formed_xml(value)


def encode_xml_document(document: str) -> bytes:
    """Encode *document* in the encoding declared in its XML declaration.

    When the declared encoding is unknown or cannot represent the text, the
    declaration is rewritten to ``UTF-8`` so the bytes sent always agree with
    the declared encoding.
    """
    match = _ENCODING_DECL_RE.search(document)
    if match is None:
        return document.encode("utf-8")
    declared = match.group(2)
    try:
        return document.encode(declared)
    except (LookupError, UnicodeEncodeError):
        start, end = match.span(2)
        fixed = document[:start] + "UTF-8" + document[end:]
        return fixed.encode("utf-8")


def declaration_as_utf8(document: str) -> str:
    """Rewrite the XML declaration encoding to UTF-8 when it declares another.

    Used for parameters transported as text (query, form, cookie, header):
    the HTTP layer encodes those strings as UTF-8, so a declaration saying
    anything else would contradict the bytes on the wire.
    """
    match = _ENCODING_DECL_RE.search(document)
    if match is None:
        return document
    if match.group(2).strip().lower() in ("utf-8", "utf8"):
        return document
    start, end = match.span(2)
    return document[:start] + "UTF-8" + document[end:]


def _escape_text(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _xml_name(key: object) -> str:
    """Sanitize a JSON key into a valid XML element name."""
    name = _BAD_XML_NAME_RE.sub("_", str(key))
    if not name:
        return "_item"
    if not (name[0].isalpha() or name[0] == "_"):
        name = "_" + name
    return name


def _json_scalar(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _json_element(name: str, value: object) -> str:
    if isinstance(value, dict):
        inner = "".join(_json_element(_xml_name(k), v) for k, v in value.items())
        return f"<{name}>{inner}</{name}>"
    if isinstance(value, list):
        inner = "".join(_json_element("item", item) for item in value)
        return f"<{name}>{inner}</{name}>"
    return f"<{name}>{_escape_text(_json_scalar(value))}</{name}>"


def json_to_xml(data: object) -> str:
    """Convert a parsed JSON value to a well-formed XML document.

    Keys that are not valid XML names are sanitized (``_`` + safe chars) and
    text is escaped, so the result is always well-formed.
    """
    if isinstance(data, dict):
        inner = "".join(_json_element(_xml_name(k), v) for k, v in data.items())
        return f"<root>{inner}</root>"
    if isinstance(data, list):
        inner = "".join(_json_element("item", item) for item in data)
        return f"<root>{inner}</root>"
    return f"<root>{_escape_text(_json_scalar(data))}</root>"


def _escape_system_literal(uri: str) -> str:
    return (
        uri.replace("&", "&amp;")
        .replace('"', "&quot;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


@dataclass
class _DoctypeInfo:
    start: int
    end: int
    subset_close: int | None


@dataclass
class _PrologInfo:
    root_start: int
    root_name: bytes
    doctype: _DoctypeInfo | None


def _parse_doctype(raw: bytes, start: int) -> _DoctypeInfo | None:
    """Locate the end of a DOCTYPE declaration starting at *start* (bytes)."""
    i = start + len(b"<!DOCTYPE")
    n = len(raw)
    in_subset = False
    subset_close: int | None = None
    quote: bytes | None = None
    while i < n:
        b = raw[i : i + 1]
        if quote is not None:
            if b == quote:
                quote = None
            i += 1
            continue
        if b in (b'"', b"'"):
            quote = b
            i += 1
            continue
        if raw.startswith(b"<!--", i):
            end = raw.find(b"-->", i + 4)
            if end == -1:
                return None
            i = end + 3
            continue
        if not in_subset and b == b"[":
            in_subset = True
            i += 1
            continue
        if in_subset and b == b"]":
            in_subset = False
            subset_close = i
            i += 1
            continue
        if not in_subset and b == b">":
            return _DoctypeInfo(start=start, end=i + 1, subset_close=subset_close)
        i += 1
    return None


def _scan_prolog(raw: bytes) -> _PrologInfo | None:
    """Return the root position/name and existing DOCTYPE of the prolog."""
    n = len(raw)
    i = 3 if raw.startswith(b"\xef\xbb\xbf") else 0
    doctype: _DoctypeInfo | None = None
    while i < n:
        while i < n and raw[i : i + 1] in _WS:
            i += 1
        if i >= n:
            return None
        if raw.startswith(b"<?", i):
            end = raw.find(b"?>", i + 2)
            if end == -1:
                return None
            i = end + 2
            continue
        if raw.startswith(b"<!--", i):
            end = raw.find(b"-->", i + 4)
            if end == -1:
                return None
            i = end + 3
            continue
        if raw.startswith(b"<!DOCTYPE", i):
            parsed = _parse_doctype(raw, i)
            if parsed is None:
                return None
            doctype = parsed
            i = parsed.end
            continue
        break
    if i >= n or raw[i : i + 1] != b"<":
        return None
    j = i + 1
    while j < n and raw[j : j + 1] in _WS:
        j += 1
    name_start = j
    while j < n and raw[j : j + 1] not in _TAG_WS:
        j += 1
    name = raw[name_start:j]
    if not name:
        return None
    return _PrologInfo(root_start=i, root_name=name, doctype=doctype)


def _find_tag_end(raw: bytes, start: int) -> int:
    """Return the index just after the ``>`` of the tag starting at *start*."""
    i = start + 1
    n = len(raw)
    quote: bytes | None = None
    while i < n:
        b = raw[i : i + 1]
        if quote is not None:
            if b == quote:
                quote = None
        elif b in (b'"', b"'"):
            quote = b
        elif b == b">":
            return i + 1
        i += 1
    return -1


@dataclass
class _DocStructure:
    root_name: str
    root_tag_end: int
    text_insert: int | None
    empty_element: tuple[bool, int, int, str] | None  # (self_closing, start, tag_end, name)


def _analyze_structure(body: str, raw: bytes) -> _DocStructure | None:
    """Walk *body* with expat to find where the entity reference can go."""
    parser = _new_safe_parser()
    stack: list[dict] = []
    text_insert: int | None = None
    first_empty: tuple[bool, int, int, str] | None = None
    root_name: str | None = None
    root_tag_end = -1
    in_cdata = False

    def on_start(name, _attrs):
        nonlocal root_name, root_tag_end
        start = parser.CurrentByteIndex
        tag_end = _find_tag_end(raw, start)
        self_closing = tag_end >= 2 and raw[tag_end - 2 : tag_end - 1] == b"/"
        if stack:
            stack[-1]["has_content"] = True
        stack.append(
            {
                "name": name,
                "start": start,
                "tag_end": tag_end,
                "self_closing": self_closing,
                "has_content": False,
            }
        )
        if root_name is None:
            root_name = name
            root_tag_end = tag_end

    def on_end(_name):
        nonlocal first_empty
        elem = stack.pop()
        if not elem["has_content"] and first_empty is None:
            first_empty = (
                elem["self_closing"],
                elem["start"],
                elem["tag_end"],
                elem["name"],
            )

    def on_char(data):
        nonlocal text_insert
        if stack:
            stack[-1]["has_content"] = True
        if in_cdata:
            return
        if data.strip() and text_insert is None:
            idx = parser.CurrentByteIndex
            if idx >= 0:
                text_insert = idx

    def on_cdata_start():
        nonlocal in_cdata
        in_cdata = True

    def on_cdata_end():
        nonlocal in_cdata
        in_cdata = False

    parser.StartElementHandler = on_start
    parser.EndElementHandler = on_end
    parser.CharacterDataHandler = on_char
    parser.StartCdataSectionHandler = on_cdata_start
    parser.EndCdataSectionHandler = on_cdata_end
    try:
        parser.Parse(body, True)
    except expat.ExpatError:
        return None
    if root_name is None or root_tag_end < 0:
        return None
    return _DocStructure(
        root_name=root_name,
        root_tag_end=root_tag_end,
        text_insert=text_insert,
        empty_element=first_empty,
    )


def _unique_entity_name(base: str, existing_names: set[str]) -> str:
    candidate = base or "xxe"
    index = 1
    while candidate in existing_names:
        candidate = f"{base}_{index}"
        index += 1
    return candidate


class XxeReplayer(RequestReplayer):
    """Replayer that mutates XML bodies and XML-valued parameters for XXE.

    Usage::

        replayer = XxeReplayer()
        stage = XxeErrorBasedStage(replayer)
    """

    @staticmethod
    def _is_whole_xml_body(point: InjectionPoint) -> bool:
        """True when *point* addresses the whole request body as XML."""
        return (
            point.location == "body"
            and point.original_body is not None
            and point.value == point.original_body
        )

    async def replay_entity(
        self,
        point: InjectionPoint,
        entity: XxeEntity,
        timeout: float = 10.0,
        evasion_level: str = "none",
    ) -> httpx.Response | None:
        """Send the request with *entity* declared and referenced for *point*."""
        return await self._send(
            point,
            cast(str, entity),
            timeout=timeout,
            evasion_level=evasion_level,
        )

    def build_entity_request(
        self,
        point: InjectionPoint,
        entity: XxeEntity,
        evasion_level: str = "none",
    ) -> httpx.Request:
        """Build (do not send) the exact request ``replay_entity`` sends."""
        return self._build_request(point, entity, evasion_level)

    def build_document(self, point: InjectionPoint, entity: XxeEntity | str) -> str | None:
        """Return the mutated XML document for *point*, or None when not XML."""
        coerced = _coerce_entity(entity)
        if self._is_whole_xml_body(point):
            return self.mutate_xml_body(point.original_body or "", coerced)
        if not point.value:
            return None
        return self.mutate_xml_body(point.value, coerced)

    def _build_request(
        self,
        point: InjectionPoint,
        payload: XxeEntity | str,
        evasion_level: str = "none",
    ) -> httpx.Request:
        """Build the HTTP request carrying the mutated XML document.

        XML evasion is deliberately not applied: any encoding transform
        (double URL-encode, unicode escapes) would break the XML document and
        the parser would reject it before ever reaching the entity.
        """
        entity = _coerce_entity(payload)
        document = self.build_document(point, entity)
        if document is None:
            raise ValueError(
                "cannot build XML document: source is not well-formed XML"
            )
        if self._is_whole_xml_body(point):
            headers = dict(point.original_headers)
            body = encode_xml_document(document)
            return _build_httpx_request(point.method.upper(), point.url, headers, body)
        # Parameter transport is textual (UTF-8 on the wire): keep the declared
        # encoding in agreement with the bytes actually sent.
        parameter_document = declaration_as_utf8(document)
        return super()._build_request(point, parameter_document, evasion_level="none")

    def mutate_xml_body(self, body: str, entity: XxeEntity | str) -> str | None:
        """Return *body* with *entity* declared (and referenced), or None if not XML.

        The source must be a well-formed XML document (checked with a safe
        parser). The DOCTYPE is inserted after the XML declaration, comments
        and processing instructions and before the root; an existing DOCTYPE
        receives the declaration inside its internal subset (created when
        missing) without duplicating an entity name. When the entity is
        referenced and general, the reference goes inside an existing
        non-whitespace text node, else inside an empty element, else right
        after the root start tag; for a parameter entity the ``%name;``
        reference lives in the DTD subset next to its declaration. With
        ``referenced=False`` only the declaration is added. Everything else in
        the document is left byte-identical.
        """
        coerced = _coerce_entity(entity)
        if coerced.system_uri is None:
            raise ValueError("XxeEntity needs a system_uri")
        if not is_well_formed_xml(body):
            return None
        raw = body.encode("utf-8")
        prolog = _scan_prolog(raw)
        structure = _analyze_structure(body, raw)
        if prolog is None or structure is None:
            return None

        existing_names: set[str] = set()
        if prolog.doctype is not None:
            doctype_bytes = raw[prolog.doctype.start : prolog.doctype.end]
            for match in _ENTITY_DECL_RE.finditer(doctype_bytes):
                existing_names.add(match.group(1).decode("utf-8", "replace"))
        name = _unique_entity_name(coerced.name, existing_names)

        literal = f'SYSTEM "{_escape_system_literal(coerced.system_uri)}"'
        marker = "% " if coerced.parameter else ""
        declaration = f"<!ENTITY {marker}{name} {literal}>"
        reference = f"%{name};" if coerced.parameter else f"&{name};"
        decl_bytes = declaration.encode("utf-8")
        ref_bytes = reference.encode("utf-8") if coerced.referenced else b""

        edits: list[tuple[int, int, bytes]] = []

        # DOCTYPE placement: existing declaration keeps its position; a new one
        # goes after the prolog (declaration/comments/PIs) and before the root.
        if prolog.doctype is not None:
            if prolog.doctype.subset_close is not None:
                insert = b" " + decl_bytes
                if coerced.parameter:
                    insert += ref_bytes
                edits.append((prolog.doctype.subset_close, 0, insert))
            else:
                inner = decl_bytes + (ref_bytes if coerced.parameter else b"")
                edits.append((prolog.doctype.end - 1, 0, b" [" + inner + b"]"))
        else:
            root_name_bytes = prolog.root_name
            inner = decl_bytes + (ref_bytes if coerced.parameter else b"")
            doctype = b"<!DOCTYPE " + root_name_bytes + b" [" + inner + b"]>"
            edits.append((prolog.root_start, 0, doctype))

        if not coerced.parameter and coerced.referenced:
            if structure.text_insert is not None:
                edits.append((structure.text_insert, 0, ref_bytes))
            elif structure.empty_element is not None:
                self_closing, start, tag_end, elem_name = structure.empty_element
                if self_closing:
                    replacement = (
                        b">" + ref_bytes + b"</" + elem_name.encode("utf-8") + b">"
                    )
                    edits.append((tag_end - 2, 2, replacement))
                else:
                    edits.append((tag_end, 0, ref_bytes))
            else:
                edits.append((structure.root_tag_end, 0, ref_bytes))

        mutated = raw
        for offset, delete_len, insert in sorted(
            edits, key=lambda edit: edit[0], reverse=True
        ):
            mutated = mutated[:offset] + insert + mutated[offset + delete_len :]
        try:
            return mutated.decode("utf-8")
        except UnicodeDecodeError:
            return None


__all__ = [
    "XxeEntity",
    "XxeReplayer",
    "declaration_as_utf8",
    "encode_xml_document",
    "is_well_formed_xml",
    "json_to_xml",
    "looks_like_xml_document",
]
