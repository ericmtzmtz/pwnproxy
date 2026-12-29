"""JSON body injection: exact paths for list indices, dotted keys and root lists.

``_extract_json_keys`` used to name points ``items[0].sku`` or ``user.name``
while ``_inject_json_body`` split the name on dots, missed the key and sent the
unchanged body as if it had been tested. ``InjectionPoint.json_path`` carries
the exact keys and indices; legacy points without it keep the old nested-name
behaviour. A path that does not exist raises ``ValueError`` instead of sending
an unmodified body.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from pwnproxy.shared.models import Flow
from pwnproxy.shared.scan.params import InjectionPoint, extract
from pwnproxy.shared.scan.replayer import RequestReplayer, _inject_json_body

from ._recording_http_server import RecordingHTTPServer


def _flow(body: str) -> Flow:
    return Flow(
        id="f1",
        method="POST",
        url="http://t.local/api",
        request_headers={"Content-Type": "application/json"},
        request_body=body.encode(),
    )


def _body_points(body: str):
    points = extract(_flow(body))
    return [p for p in points if p.location == "body"]


def _point(body: str, name: str, json_path=None) -> InjectionPoint:
    return InjectionPoint(
        name=name,
        value="1",
        location="body",
        flow_id="f1",
        method="POST",
        url="http://127.0.0.1:1/api",
        host="127.0.0.1:1",
        path="/api",
        original_headers={"Content-Type": "application/json"},
        original_body=body,
        json_path=json_path,
    )


async def _send(server: RecordingHTTPServer, point: InjectionPoint, payload: str = "P"):
    replayer = RequestReplayer()
    try:
        resp = await replayer.replay(point, payload, timeout=5.0)
    finally:
        await replayer.close()
    return resp


class TestJsonPathExtraction:
    def test_list_of_objects(self):
        points = _body_points('{"items": [{"sku": "a"}, {"sku": "b"}]}')
        assert [(p.name, p.json_path, p.value) for p in points] == [
            ("items[0].sku", ("items", 0, "sku"), "a"),
            ("items[1].sku", ("items", 1, "sku"), "b"),
        ]

    def test_nested_lists(self):
        points = _body_points('{"a": [[{"b": 1}]]}')
        assert [(p.name, p.json_path, p.value) for p in points] == [
            ("a[0][0].b", ("a", 0, 0, "b"), "1"),
        ]

    def test_key_with_dot_is_one_key(self):
        points = _body_points('{"user.name": "x"}')
        assert [(p.name, p.json_path, p.value) for p in points] == [
            ("user.name", ("user.name",), "x"),
        ]

    def test_nested_key_with_dot_is_distinct_from_dotted_key(self):
        points = _body_points('{"user": {"name": "x"}, "user.name": "y"}')
        assert [(p.name, p.json_path, p.value) for p in points] == [
            ("user.name", ("user", "name"), "x"),
            ("user.name", ("user.name",), "y"),
        ]

    def test_literal_key_that_looks_like_index(self):
        points = _body_points('{"items[0]": "x"}')
        assert [(p.name, p.json_path, p.value) for p in points] == [
            ("items[0]", ("items[0]",), "x"),
        ]

    def test_root_list(self):
        points = _body_points('[{"sku": "a"}]')
        assert [(p.name, p.json_path, p.value) for p in points] == [
            ("[0].sku", (0, "sku"), "a"),
        ]

    def test_scalar_items_in_a_list_do_not_create_points(self):
        # Adding these points would send more requests than before; they stay
        # out of the extraction on purpose.
        assert _body_points('{"tags": ["a", "b"], "nums": [1, 2]}') == []

    def test_json_string_inside_a_value_is_not_traversed(self):
        body = '{"data": "{\\"x\\": 1}", "y": 2}'
        points = _body_points(body)
        assert [(p.name, p.json_path, p.value) for p in points] == [
            ("data", ("data",), '{"x": 1}'),
            ("y", ("y",), "2"),
        ]

    def test_other_locations_have_no_json_path(self):
        flow = Flow(
            id="f1",
            method="POST",
            url="http://t.local/api?q=1",
            request_headers={"Content-Type": "application/json", "Cookie": "s=a"},
            request_body=b'{"y": 2}',
        )
        points = extract(flow)
        assert all(
            p.json_path is None for p in points if p.location != "body"
        )
        assert {p.location for p in points} == {"query", "body", "cookie"}


class TestJsonPathInjection:
    def test_injects_list_of_objects_against_real_server(self):
        async def scenario():
            body = '{"items": [{"sku": "a"}, {"sku": "b"}]}'
            point = _body_points(body)[0]
            async with RecordingHTTPServer() as server:
                server_point = _point(body, point.name, point.json_path)
                server_point.url = f"{server.base_url}/api"
                server_point.host = f"127.0.0.1:{server.port}"
                server_point.path = "/api"
                resp = await _send(server, server_point, "P")
                assert resp is not None
                got = server.requests[0]
                assert json.loads(got.body.decode()) == {
                    "items": [{"sku": "P"}, {"sku": "b"}],
                }

        asyncio.run(scenario())

    def test_injects_key_with_dot_as_literal_key(self):
        async def scenario():
            body = '{"user.name": "x", "user": {"name": "nested"}}'
            point = next(p for p in _body_points(body) if p.json_path == ("user.name",))
            async with RecordingHTTPServer() as server:
                server_point = _point(body, point.name, point.json_path)
                server_point.url = f"{server.base_url}/api"
                resp = await _send(server, server_point, "P")
                assert resp is not None
                got = server.requests[0]
                assert json.loads(got.body.decode()) == {
                    "user.name": "P",
                    "user": {"name": "nested"},
                }

        asyncio.run(scenario())

    def test_injects_literal_index_like_key_without_creating_list(self):
        async def scenario():
            body = '{"items[0]": "x"}'
            point = _body_points(body)[0]
            async with RecordingHTTPServer() as server:
                server_point = _point(body, point.name, point.json_path)
                server_point.url = f"{server.base_url}/api"
                resp = await _send(server, server_point, "P")
                assert resp is not None
                got = server.requests[0]
                assert json.loads(got.body.decode()) == {"items[0]": "P"}

        asyncio.run(scenario())

    def test_injects_root_list(self):
        async def scenario():
            body = '[{"sku": "a"}]'
            point = _body_points(body)[0]
            async with RecordingHTTPServer() as server:
                server_point = _point(body, point.name, point.json_path)
                server_point.url = f"{server.base_url}/api"
                resp = await _send(server, server_point, "P")
                assert resp is not None
                got = server.requests[0]
                assert json.loads(got.body.decode()) == [{"sku": "P"}]

        asyncio.run(scenario())

    def test_legacy_point_without_json_path_handles_simple_and_nested_names(self):
        body = '{"name": "a", "user": {"name": "b"}}'
        assert json.loads(_inject_json_body(body, "name", "P").decode()) == {
            "name": "P",
            "user": {"name": "b"},
        }
        assert json.loads(_inject_json_body(body, "user.name", "P").decode()) == {
            "name": "a",
            "user": {"name": "P"},
        }

    def test_legacy_point_against_real_server(self):
        async def scenario():
            body = '{"user": {"name": "admin"}}'
            point = _point(body, "user.name", None)
            async with RecordingHTTPServer() as server:
                point.url = f"{server.base_url}/api"
                resp = await _send(server, point, "P")
                assert resp is not None
                got = server.requests[0]
                assert json.loads(got.body.decode()) == {"user": {"name": "P"}}

        asyncio.run(scenario())

    def test_injecting_one_key_leaves_embedded_json_string_untouched(self):
        async def scenario():
            body = '{"data": "{\\"x\\": 1}", "y": 2}'
            point = next(p for p in _body_points(body) if p.name == "y")
            async with RecordingHTTPServer() as server:
                server_point = _point(body, point.name, point.json_path)
                server_point.url = f"{server.base_url}/api"
                resp = await _send(server, server_point, "P")
                assert resp is not None
                got = server.requests[0]
                assert json.loads(got.body.decode()) == {
                    "data": '{"x": 1}',
                    "y": "P",
                }

        asyncio.run(scenario())


class TestMissingJsonPath:
    def test_build_request_raises_for_missing_path(self):
        point = _point('{"items": [{"sku": "a"}]}', "items[0].missing", ("items", 0, "missing"))
        replayer = RequestReplayer()
        try:
            with pytest.raises(ValueError, match="JSON path"):
                replayer._build_request(point, "P")
        finally:
            asyncio.run(replayer.close())

    def test_build_payload_request_raises_for_missing_path(self):
        point = _point('{"a": 1}', "missing", ("missing",))
        replayer = RequestReplayer()
        try:
            with pytest.raises(ValueError, match="JSON path"):
                replayer.build_payload_request(point, "P")
        finally:
            asyncio.run(replayer.close())

    @pytest.mark.parametrize(
        "json_path",
        [
            ("missing",),
            ("items", 5),
            ("a", "b"),  # intermediate value is a scalar
        ],
    )
    def test_replay_returns_none_without_sending_when_path_missing(self, json_path):
        async def scenario():
            async with RecordingHTTPServer() as server:
                body = '{"a": 1, "items": [{"sku": "a"}]}'
                point = _point(body, "legacy", json_path)
                point.url = f"{server.base_url}/api"
                replayer = RequestReplayer()
                try:
                    resp = await replayer.replay(point, "P", timeout=5.0)
                    sent = replayer.requests_sent
                finally:
                    await replayer.close()
                assert resp is None
                assert sent == 0  # build failed: nothing was sent or counted
                assert server.requests == []

        asyncio.run(scenario())

    def test_legacy_list_name_without_json_path_is_not_sent_unchanged(self):
        async def scenario():
            async with RecordingHTTPServer() as server:
                body = '{"items": [{"sku": "a"}]}'
                point = _point(body, "items[0].sku", None)
                point.url = f"{server.base_url}/api"
                resp = await _send(server, point, "P")
                assert resp is None
                assert server.requests == []

        asyncio.run(scenario())
