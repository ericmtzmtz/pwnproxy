"""XML mutation contract for the XXE replayer.

Every mutation must produce a well-formed document: DOCTYPE after the XML
declaration / comments / PIs and before the root, the root qualified name
(including prefixes) used in the DOCTYPE, and the entity reference inside an
existing text node (never in attributes, CDATA or comments) or, when there is
none, inside an empty element or the root. Existing DOCTYPEs receive the new
declaration without being broken and without declaring the same entity twice.
A document that is not well-formed XML is never mutated nor sent.
"""

from __future__ import annotations

import asyncio
import uuid

import pytest

from pwnproxy.shared.scan.params import InjectionPoint
from pwnproxy.shared.scan.protocols import XMLMutableReplayer
from pwnproxy.shared.scan.replayers.xxe import (
    XxeEntity,
    XxeReplayer,
    encode_xml_document,
    is_well_formed_xml,
    json_to_xml,
)

from ._xxe_targets import well_formed

ENTITY = XxeEntity.external("file:///nonexistent/probe-token", name="xxe")
URI = "file:///nonexistent/probe-token"
DECL = f'<!ENTITY xxe SYSTEM "{URI}">'


def _mutate(body: str, entity: XxeEntity = ENTITY) -> str:
    replayer = XxeReplayer()
    try:
        mutated = replayer.mutate_xml_body(body, entity)
    finally:
        asyncio.run(replayer.close())
    assert mutated is not None, f"expected a well-formed mutation for {body!r}"
    assert is_well_formed_xml(mutated), mutated
    assert well_formed(mutated), mutated
    return mutated


def test_doctype_goes_after_declaration_and_before_root():
    body = '<?xml version="1.0"?><root><data>foo</data></root>'
    mutated = _mutate(body)
    decl_end = mutated.index("?>") + 2
    doctype_pos = mutated.index("<!DOCTYPE root")
    root_pos = mutated.index("<root>")
    assert decl_end <= doctype_pos < root_pos
    assert "&xxe;" in mutated
    assert mutated.replace(f"<!DOCTYPE root [{DECL}]>", "").replace("&xxe;", "") == body


def test_doctype_goes_after_comments_and_processing_instructions():
    body = '<?xml version="1.0"?><!-- note --><?pi data?><root>x</root>'
    mutated = _mutate(body)
    assert mutated.index("<?pi data?>") < mutated.index("<!DOCTYPE root") < mutated.index("<root>")
    assert mutated.replace(f"<!DOCTYPE root [{DECL}]>", "").replace("&xxe;", "") == body


def test_root_prefix_is_preserved_in_doctype():
    body = '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>hi</soap:Body></soap:Envelope>'
    mutated = _mutate(body)
    assert "<!DOCTYPE soap:Envelope [" in mutated
    assert "&xxe;" in mutated


def test_soap_document_reference_goes_inside_text_node():
    body = (
        "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\">"
        "<soap:Body><getUser><id>7</id></getUser></soap:Body>"
        "</soap:Envelope>"
    )
    mutated = _mutate(body)
    assert "<id>&xxe;7</id>" in mutated


def test_reference_not_in_attributes_cdata_or_comments():
    body = (
        '<root attr="keep"><!-- &not; --><item a="1">hello</item>'
        "<![CDATA[raw <text>]]></root>"
    )
    mutated = _mutate(body)
    assert 'attr="keep"' in mutated
    assert 'a="1"' in mutated
    assert "<!-- &not; -->" in mutated
    assert "<![CDATA[raw <text>]]>" in mutated
    assert "<item a=\"1\">&xxe;hello</item>" in mutated


def test_self_closing_root_gets_entity_inside():
    body = "<root/>"
    mutated = _mutate(body)
    assert mutated.endswith("<root>&xxe;</root>")
    assert mutated.startswith("<!DOCTYPE root [")


def test_attributes_only_root_is_expanded():
    body = '<root a="1"/>'
    mutated = _mutate(body)
    assert mutated.endswith('<root a="1">&xxe;</root>')


def test_cdata_only_document_inserts_in_root_not_cdata():
    body = "<root><![CDATA[hello]]></root>"
    mutated = _mutate(body)
    assert "<root>&xxe;<![CDATA[hello]]></root>" in mutated


def test_empty_child_element_is_preferred_over_root_whitespace():
    body = "<root>\n  <item id=\"1\"/>\n</root>"
    mutated = _mutate(body)
    assert '<item id="1">&xxe;</item>' in mutated


def test_existing_doctype_without_subset_gets_one():
    body = "<!DOCTYPE root><root>x</root>"
    mutated = _mutate(body)
    assert f"<!DOCTYPE root [{DECL}]><root>" in mutated
    assert mutated.count("<!DOCTYPE") == 1
    assert "&xxe;" in mutated


def test_existing_doctype_with_subset_gets_declaration_inside():
    body = '<!DOCTYPE root [<!ENTITY a "b">]><root><x>t</x></root>'
    mutated = _mutate(body)
    assert mutated.count("<!DOCTYPE") == 1
    assert '<!ENTITY a "b">' in mutated
    assert DECL in mutated
    assert mutated.index("<!ENTITY a") < mutated.index("<!ENTITY xxe") < mutated.index("]>")
    assert "&xxe;" in mutated


def test_existing_doctype_with_same_entity_does_not_duplicate_it():
    body = '<!DOCTYPE root [<!ENTITY xxe "already">]><root><x>t</x></root>'
    mutated = _mutate(body)
    assert mutated.count("<!ENTITY xxe ") == 1
    # The new entity got a unique name and the reference matches it
    assert "&xxe_1;" in mutated
    assert '<!ENTITY xxe_1 SYSTEM "' in mutated


def test_parameter_entity_declaration_and_reference_live_in_the_subset():
    entity = XxeEntity.external("http://127.0.0.1:9/token", name="xxe", parameter=True)
    mutated = _mutate("<root><text>hi</text></root>", entity)
    assert '<!ENTITY % xxe SYSTEM "http://127.0.0.1:9/token">' in mutated
    assert "%xxe;" in mutated
    # A parameter entity reference is only legal inside the DTD subset.
    subset = mutated[mutated.index("[") + 1 : mutated.index("]>")]
    assert "%xxe;" in subset
    assert "<root><text>hi</text></root>" in mutated


def test_parameter_entity_on_existing_doctype_without_subset():
    entity = XxeEntity.external("http://127.0.0.1:9/token", name="xxe", parameter=True)
    mutated = _mutate("<!DOCTYPE root><root>t</root>", entity)
    assert '<!ENTITY % xxe SYSTEM' in mutated
    assert "%xxe;" in mutated
    assert mutated.count("<!DOCTYPE") == 1


def test_url_is_escaped_in_declaration():
    uri = 'http://127.0.0.1:9/x?a=1&b="q"'
    entity = XxeEntity.external(uri, name="xxe")
    mutated = _mutate("<root>t</root>", entity)
    assert "&amp;" in mutated
    assert "&quot;" in mutated
    assert 'SYSTEM "http://127.0.0.1:9/x?a=1&amp;b=&quot;q&quot;"' in mutated


def test_unreferenced_entity_is_declared_without_any_reference():
    entity = XxeEntity.external(URI, name="xxe", referenced=False)
    body = "<root><data>foo</data></root>"
    mutated = _mutate(body, entity)
    assert mutated == f"<!DOCTYPE root [{DECL}]>{body}"
    assert "&xxe;" not in mutated


def test_unreferenced_parameter_entity_is_declared_without_reference():
    entity = XxeEntity.external(
        "http://127.0.0.1:9/token", name="xxe", parameter=True, referenced=False
    )
    body = "<root><data>foo</data></root>"
    mutated = _mutate(body, entity)
    assert mutated == (
        '<!DOCTYPE root [<!ENTITY % xxe SYSTEM "http://127.0.0.1:9/token">]>'
        f"{body}"
    )
    assert "%xxe;" not in mutated


def test_xe_replayer_satisfies_the_xml_mutable_protocol():
    replayer = XxeReplayer()
    try:
        assert isinstance(replayer, XMLMutableReplayer)
    finally:
        asyncio.run(replayer.close())


@pytest.mark.parametrize(
    "body",
    [
        "",
        "not xml at all",
        "{'json': true}",
        "<root><unclosed></root>",
        "plain text <root>x</root>",
    ],
)
def test_non_xml_is_not_mutated(body):
    replayer = XxeReplayer()
    try:
        assert replayer.mutate_xml_body(body, ENTITY) is None
    finally:
        asyncio.run(replayer.close())


def test_declared_encoding_matches_sent_bytes():
    body = '<?xml version="1.0" encoding="UTF-16"?><root><x>t</x></root>'
    point = _body_point(body)

    replayer = XxeReplayer()
    try:
        assert replayer.build_document(point, ENTITY) is not None
        request = replayer.build_entity_request(point, ENTITY)
    finally:
        asyncio.run(replayer.close())

    sent = request.content
    assert sent.decode("utf-16").startswith("<?xml")
    assert well_formed(sent.decode("utf-16"))
    assert b"\x00" in sent  # really UTF-16 bytes, not UTF-8


def test_encode_xml_document_writes_declared_encoding():
    doc = '<?xml version="1.0" encoding="ISO-8859-1"?><root>caf\xe9</root>'
    raw = encode_xml_document(doc)
    assert raw.decode("iso-8859-1") == doc


def test_body_with_bad_encoding_falls_back_to_utf8_declaration():
    doc = '<?xml version="1.0" encoding="NO-SUCH-CODEC"?><root>x</root>'
    raw = encode_xml_document(doc)
    assert b'encoding="UTF-8"' in raw
    assert raw.decode("utf-8") == doc.replace("NO-SUCH-CODEC", "UTF-8")


def test_json_conversion_escapes_text_and_sanitizes_names():
    doc = json_to_xml({"1bad key": "a<b&c", "ok": {"n": 1}, "items": [True, None]})
    assert is_well_formed_xml(doc)
    assert well_formed(doc)
    assert "_1bad_key" in doc
    assert "a&lt;b&amp;c" in doc


def _body_point(body: str) -> InjectionPoint:
    return InjectionPoint(
        name="xml_body",
        value=body,
        location="body",
        flow_id=str(uuid.uuid4()),
        method="POST",
        url="http://127.0.0.1:9/xml",
        host="127.0.0.1:9",
        path="/xml",
        original_headers={"Content-Type": "text/xml", "Host": "127.0.0.1:9"},
        original_body=body,
    )
