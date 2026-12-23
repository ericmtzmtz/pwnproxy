
import httpx


class RepeaterEngine:
    """Replays parsed HTTP requests using httpx."""

    def __init__(self) -> None:
        self._client: httpx.AsyncClient | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(verify=False, timeout=30.0)
        return self._client

    async def send(self, parsed: dict) -> httpx.Response:
        """Send a parsed request and return the response.

        Args:
            parsed: dict with keys method, path, headers, body.
                    The Host header determines the base URL. A ``url`` key,
                    when present, is used verbatim instead (flow replay knows
                    the exact scheme://netloc and must not re-derive it from
                    headers). An absolute-form ``path`` (``https://host/p``)
                    carries the same information as ``url``.
        """
        client = await self._get_client()
        headers = parsed.get("headers", {})
        host = _header(headers, "host") or "localhost"
        path = parsed.get("path", "/")
        url = parsed.get("url")
        if not url and path.lower().startswith(("http://", "https://")):
            url = path
        if not url:
            scheme = _header(headers, "x-forwarded-proto") or "http"
            url = f"{scheme}://{host}{path}"
        method = parsed.get("method", "GET")
        body = parsed.get("body", "")

        response = await client.request(
            method=method,
            url=url,
            headers=headers,
            content=body.encode("utf-8") if body else None,
        )
        return response

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None


def _header(headers: dict, name: str) -> str:
    """Case-insensitive header lookup (HTTP header names are case-insensitive)."""
    for key, val in headers.items():
        if key.lower() == name.lower():
            return val or ""
    return ""
