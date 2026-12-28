import logging
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from pwnproxy.services.intruder.generator import read_wordlist
from pwnproxy.shared.config_dir import config_dir

router = APIRouter(prefix="/api/v1", tags=["intruder"])

logger = logging.getLogger(__name__)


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


@router.post("/intruder/run", response_model=IntruderRunResponse)
async def intruder_run(request: Request, body: IntruderRunRequest):
    from pwnproxy.services.intruder.parser import parse_markers
    from pwnproxy.transport.rest.tasks import get_task_store
    store = get_task_store(request)
    engine = request.app.state.intruder_engine
    if not engine:
        raise HTTPException(status_code=503, detail="Intruder engine not available")

    template, markers = parse_markers(body.raw_request)
    if not markers:
        raise HTTPException(status_code=400, detail="No §markers§ found in request")

    wordlist_path = Path(body.wordlist_path)
    if not wordlist_path.exists():
        raise HTTPException(status_code=400, detail=f"Wordlist not found: {body.wordlist_path}")

    wordlist = [w async for w in read_wordlist(str(wordlist_path))]
    if not wordlist:
        raise HTTPException(status_code=400, detail="Empty wordlist")

    session_mgr = getattr(request.app.state, "session_manager", None)
    session_name = session_mgr.active_name if session_mgr else ""

    config = {
        "raw_request": body.raw_request,
        "mode": body.mode,
        "wordlist_path": body.wordlist_path,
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
    base = Path(dir) if dir else config_dir() / "wordlists"
    if not base.exists() or not base.is_dir():
        return []
    entries: list[WordlistEntry] = []
    for f in sorted(base.iterdir()):
        if f.is_file() and f.suffix in (".txt", ".lst"):
            try:
                line_count = sum(1 for _ in f.open("r", encoding="utf-8", errors="replace"))
            except Exception:
                line_count = 0
            entries.append(WordlistEntry(
                name=f.name, path=str(f.absolute()),
                size_bytes=f.stat().st_size, line_count=line_count,
            ))
    return entries
