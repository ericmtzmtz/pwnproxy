import logging
import re
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from pwnproxy.services.intruder.generator import (
    WordlistPathError,
    read_wordlist,
    resolve_wordlist_path,
    wordlists_root,
)
from pwnproxy.services.repeater.parser import parse_raw_request, resolve_request_url
from pwnproxy.services.session.target_policy import TARGET_OUT_OF_SCOPE
from pwnproxy.transport.rest.crawler import enforce_single_target_policy
from pwnproxy.transport.rest.scope_gate import SCOPE_GATE_RESPONSES

router = APIRouter(prefix="/api/v1", tags=["intruder"])

logger = logging.getLogger(__name__)

#: One complete ``§marker§`` (same shape the marker parser matches).
_MARKER_RE = re.compile(r"§(.*?)§")

class IntruderRunRequest(BaseModel):
    raw_request: str
    mode: str = "sniper"
    wordlist_path: str
    concurrency: int = 10


class IntruderResultItem(BaseModel):
    request_id: int
    payload: str
    status_code: int
    response_length: int
    timing_ms: float
    response_headers: dict[str, str] = {}
    response_body: str = ""
    error: str | None = None
    # Empty for results persisted before the field existed.
    raw_request: str = ""


class WordlistEntry(BaseModel):
    name: str
    path: str
    size_bytes: int
    line_count: int


class IntruderRunResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    attack_id: str | None = None
    task_id: str | None = None
    status: str | None = None
    total: int = 0


class IntruderPollResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: str | None = None
    total: int | None = None
    completed: int | None = None
    results: list[Any] = Field(default_factory=list)
    error: str | None = None


def enforce_intruder_scope(request: Request, raw_request: str) -> None:
    """Refuse an Intruder launch whose template target violates the scope.

    Shared by ``POST /intruder/run`` and ``POST /tasks`` with
    ``type="intruder"`` so both entries give the same verdict. The template
    URL is resolved with each marker replaced by its base value (the
    captured request the operator started from); the per-payload engine
    gate then judges every rendered URL and ``Host`` again at send time. An
    unparseable template fails closed through the same gate (the empty URL
    matches no include rule, and a closed global gate still reports ``409``).

    The template's ``Host`` header goes through the same
    :func:`~pwnproxy.services.session.host_judgment.judge_host_header` as the
    per-payload gate (a live OOB DNS canary ``Host`` is allowed): an
    absolute-form request line keeps the URL in scope while its ``Host`` may
    name a foreign host.

    Args:
        request: FastAPI request (reads the live session scope).
        raw_request: The marked raw request of the attack.

    Raises:
        HTTPException: ``409``/``422`` with ``TargetBlockedDetail``.
    """
    from pwnproxy.services.session.host_judgment import judge_host_header
    from pwnproxy.services.session.manager import ScopeConfig
    from pwnproxy.transport.rest.crawler import (
        _raise_target_blocked,
        _target_policy_scope,
    )
    from pwnproxy.transport.rest.plugins import _dns_domain

    base_request = _MARKER_RE.sub(r"\1", raw_request)
    host_header: str | None = None
    try:
        parsed = parse_raw_request(base_request)
        url = resolve_request_url(parsed, default_scheme="https")
        headers = parsed.get("headers") or {}
        for key, value in headers.items():
            if key.lower() == "host":
                host_header = str(value)
                break
    except ValueError:
        url = ""
    enforce_single_target_policy(request, url, "intruder")
    if not host_header or not host_header.strip():
        return
    scope: ScopeConfig | None = _target_policy_scope(request)
    if scope is None:
        return  # the URL verdict above already refused an unreadable gate
    reason = judge_host_header(scope, url, host_header, _dns_domain())
    if reason is None:
        return
    blocked: list[str] = []
    if reason == TARGET_OUT_OF_SCOPE:
        from urllib.parse import urlsplit

        split = urlsplit(url)
        blocked = [f"{split.scheme}://{host_header.strip()}{split.path}"]
    _raise_target_blocked(request, "intruder", reason, blocked)


@router.post(
    "/intruder/run", response_model=IntruderRunResponse, responses=SCOPE_GATE_RESPONSES
)
async def intruder_run(request: Request, body: IntruderRunRequest):
    """Start an Intruder attack, after the strict scope gate passes.

    The gate (every token, no exception) runs before the wordlist is read
    and before the task row exists; its refusal is ``409``/``422`` with
    ``TargetBlockedDetail``. Each rendered payload is checked again by the
    engine against the live scope at send time.
    """
    from pwnproxy.services.intruder.parser import parse_markers
    from pwnproxy.transport.rest.tasks import get_task_store
    store = get_task_store(request)
    engine = request.app.state.intruder_engine
    if not engine:
        raise HTTPException(status_code=503, detail="Intruder engine not available")

    template, markers = parse_markers(body.raw_request)
    if not markers:
        raise HTTPException(status_code=400, detail="No §markers§ found in request")

    enforce_intruder_scope(request, body.raw_request)

    try:
        wordlist_path = resolve_wordlist_path(body.wordlist_path)
    except WordlistPathError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not wordlist_path.is_file():
        raise HTTPException(status_code=400, detail=f"Wordlist not found: {body.wordlist_path}")

    wordlist = [w async for w in read_wordlist(str(wordlist_path))]
    if not wordlist:
        raise HTTPException(status_code=400, detail="Empty wordlist")

    session_mgr = getattr(request.app.state, "session_manager", None)
    session_name = session_mgr.active_name if session_mgr else ""

    config = {
        "raw_request": body.raw_request,
        "mode": body.mode,
        "wordlist_path": str(wordlist_path),
        "concurrency": body.concurrency,
    }
    task_id = await store.create("intruder", config, session_name=session_name)

    from pwnproxy.transport.rest.tasks import _launch_task_runner
    coro = _launch_task_runner("intruder", config, task_id, store, request)
    store.track(task_id, coro)

    logger.info("Intruder attack %s started: %d words, mode=%s, wordlist=%s",
                task_id, len(wordlist), body.mode, body.wordlist_path)

    return {"attack_id": task_id, "task_id": task_id, "status": "running", "total": len(wordlist)}


@router.get("/intruder/attack/{attack_id}", response_model=IntruderPollResponse)
async def poll_attack(attack_id: str, request: Request):
    from pwnproxy.transport.rest.tasks import get_task_store
    store = get_task_store(request)
    task = await store.get(attack_id)
    if task is None:
        raise HTTPException(status_code=404, detail=f"Attack '{attack_id}' not found")
    return {
        "status": task["status"],
        "total": task["total"],
        "completed": task["progress"],
        "results": task["result"].get("results", []) if task["result"] else [],
        "error": task["error"],
    }


@router.get("/intruder/wordlists", response_model=list[WordlistEntry])
async def list_wordlists(dir: str = ""):
    root = wordlists_root()
    if dir:
        try:
            base = resolve_wordlist_path(dir, subject="directory")
        except WordlistPathError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    else:
        base = root
    if not base.is_dir():
        return []
    entries: list[WordlistEntry] = []
    for f in sorted(base.iterdir()):
        if f.suffix not in (".txt", ".lst"):
            continue
        resolved = f.resolve()
        if not resolved.is_relative_to(root) or not resolved.is_file():
            continue
        try:
            line_count = sum(1 for _ in resolved.open("r", encoding="utf-8", errors="replace"))
        except Exception:
            line_count = 0
        entries.append(WordlistEntry(
            name=resolved.name, path=str(resolved),
            size_bytes=resolved.stat().st_size, line_count=line_count,
        ))
    return entries
