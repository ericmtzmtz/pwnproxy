from unittest.mock import AsyncMock, patch

import pytest


@pytest.mark.asyncio
async def test_engine_send_with_mock():
    from pwnproxy.services.repeater.engine import RepeaterEngine

    engine = RepeaterEngine()

    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.headers = {"Content-Type": "application/json"}
    mock_response.content = b'{"ok": true}'
    mock_response.json = AsyncMock(return_value={"ok": True})

    with patch.object(engine, "_get_client") as mock_get_client:
        mock_client = AsyncMock()
        mock_client.request.return_value = mock_response
        mock_get_client.return_value = mock_client

        parsed = {
            "method": "GET",
            "path": "/api",
            "headers": {"Host": "example.com"},
            "body": "",
        }
        response = await engine.send(parsed)
        assert response.status_code == 200
        assert await response.json() == {"ok": True}
        mock_client.request.assert_called_once()
        assert mock_client.request.call_args.kwargs["url"] == "http://example.com/api"

    await engine.close()


def _mock_engine():
    from pwnproxy.services.repeater.engine import RepeaterEngine

    engine = RepeaterEngine()
    client = AsyncMock()
    response = AsyncMock()
    response.status_code = 200
    client.request.return_value = response
    return engine, client


@pytest.mark.asyncio
async def test_engine_honors_absolute_form_target():
    """A tab formatted as `GET https://host/p` must not fall back to http."""
    engine, client = _mock_engine()
    with patch.object(engine, "_get_client", AsyncMock(return_value=client)):
        await engine.send({
            "method": "GET",
            "path": "https://example.com/en/discovery",
            "headers": {"Host": "example.com"},
            "body": "",
        })
    assert client.request.call_args.kwargs["url"] == "https://example.com/en/discovery"


@pytest.mark.asyncio
async def test_engine_prefers_parsed_url_over_path():
    engine, client = _mock_engine()
    with patch.object(engine, "_get_client", AsyncMock(return_value=client)):
        await engine.send({
            "method": "GET",
            "url": "https://example.com/x",
            "path": "/ignored",
            "headers": {"Host": "example.com"},
            "body": "",
        })
    assert client.request.call_args.kwargs["url"] == "https://example.com/x"


@pytest.mark.asyncio
async def test_engine_sends_a_bytes_body_byte_for_byte():
    """A binary captured body travels as those exact bytes (flow replay)."""
    engine, client = _mock_engine()
    body = b"\x1f\x8b\x08\x00\xff\xfe\x00\x80gzip-ish\x00"
    with patch.object(engine, "_get_client", AsyncMock(return_value=client)):
        await engine.send({
            "method": "POST",
            "path": "/upload",
            "headers": {"Host": "example.com", "Content-Type": "application/gzip"},
            "body": body,
        })
    assert client.request.call_args.kwargs["content"] == body


@pytest.mark.asyncio
async def test_engine_x_forwarded_proto_still_sets_scheme():
    engine, client = _mock_engine()
    with patch.object(engine, "_get_client", AsyncMock(return_value=client)):
        await engine.send({
            "method": "GET",
            "path": "/en/discovery",
            "headers": {"Host": "example.com", "X-Forwarded-Proto": "https"},
            "body": "",
        })
    assert client.request.call_args.kwargs["url"] == "https://example.com/en/discovery"
