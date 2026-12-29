from dataclasses import dataclass
from typing import Any


@dataclass
class Flow:
    """Simplified representation of an HTTP flow for internal pwnproxy use."""
    id: str
    method: str
    url: str
    request_headers: dict[str, str]
    request_body: bytes | None = None
    
    status_code: int | None = None
    response_headers: dict[str, str] | None = None
    response_body: bytes | None = None
    
    duration_ms: float | None = None
    error: str | None = None
    tls: bool = False
    request_body_truncated: bool = False
    response_body_truncated: bool = False
    session_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "id": self.id,
            "method": self.method,
            "url": self.url,
            "request_headers": self.request_headers,
            "request_body": self.request_body.decode("utf-8", errors="replace") if self.request_body else None,
            "request_body_truncated": self.request_body_truncated,
            "status_code": self.status_code,
            "response_headers": self.response_headers,
            "response_body": self.response_body.decode("utf-8", errors="replace") if self.response_body else None,
            "response_body_truncated": self.response_body_truncated,
            "duration_ms": self.duration_ms,
            "error": self.error,
            "tls": self.tls,
        }
        if self.session_id is not None:
            d["session_id"] = self.session_id
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Flow":
        return cls(
            id=d.get("id", ""),
            method=d.get("method", "GET"),
            url=d.get("url", ""),
            request_headers=d.get("request_headers", {}),
            request_body=d["request_body"].encode("utf-8") if d.get("request_body") else None,
            request_body_truncated=d.get("request_body_truncated", False),
            status_code=d.get("status_code"),
            response_headers=d.get("response_headers"),
            response_body=d["response_body"].encode("utf-8") if d.get("response_body") else None,
            response_body_truncated=d.get("response_body_truncated", False),
            duration_ms=d.get("duration_ms"),
            error=d.get("error"),
            tls=d.get("tls", False),
            session_id=d.get("session_id"),
        )

    @classmethod
    def from_mitmproxy(cls, mflow) -> "Flow":
        """Convert a mitmproxy flow into a pwnproxy Flow."""
        req = mflow.request
        res = mflow.response
        err = mflow.error
        
        # mitmproxy headers are multi-dict, we simplify to dict for json serialization.
        # Repeated header fields MUST be merged, not overwritten: Chrome sends cookies
        # split across several HTTP/2 `cookie` fields, and responses carry multiple
        # `set-cookie` headers. A plain dict comprehension keeps only the last value
        # and silently drops those credentials from captured history.
        def _merge_headers(headers) -> dict[str, str]:
            merged: dict[str, str] = {}
            for k, v in headers.items(multi=True):
                existing = next((e for e in merged if e.lower() == k.lower()), None)
                if existing is not None:
                    sep = "; " if k.lower() == "cookie" else ", "
                    merged[existing] = merged[existing] + sep + v
                else:
                    merged[k] = v
            return merged

        req_headers = _merge_headers(req.headers) if req else {}
        res_headers = _merge_headers(res.headers) if res else None
        
        duration = None
        if req and req.timestamp_start:
            end_time = mflow.response.timestamp_end if (mflow.response and mflow.response.timestamp_end) else (err.timestamp if err else None)
            if end_time:
                duration = (end_time - req.timestamp_start) * 1000

        raw_req_body = req.content if req else None
        raw_res_body = res.content if res else None
        MAX_BODY = 1_048_576
        req_body = raw_req_body[:MAX_BODY] if raw_req_body and len(raw_req_body) > MAX_BODY else raw_req_body
        res_body = raw_res_body[:MAX_BODY] if raw_res_body and len(raw_res_body) > MAX_BODY else raw_res_body
        req_trunc = bool(raw_req_body and len(raw_req_body) > MAX_BODY)
        res_trunc = bool(raw_res_body and len(raw_res_body) > MAX_BODY)

        return cls(
            id=mflow.id,
            method=req.method if req else "",
            url=req.url if req else "",
            request_headers=req_headers,
            request_body=req_body,
            request_body_truncated=req_trunc,
            status_code=res.status_code if res else None,
            response_headers=res_headers,
            response_body=res_body,
            response_body_truncated=res_trunc,
            duration_ms=duration,
            error=err.msg if err else None,
            tls=req.scheme == "https" if req else False,
        )
