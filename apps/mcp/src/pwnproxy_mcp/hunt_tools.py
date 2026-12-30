"""Hunt run-tracking tools: external agent clients' own runs (D1-D12).

Split out of ``server.py`` following the ``flow_tools.py`` pattern:
``get_client``/``_ok`` are injected so this module never imports ``server``,
and the body builders live in ``hunt_builders.py``. NONE of these tools
decides an approval: the decision route needs the ``full`` token this
server's ``agent`` token never has, so a client learns a decision by
POLLING ``list_hunt_approvals``/``list_hunt_events``.
"""

from __future__ import annotations

from typing import Any

from .hunt_builders import (
    build_hunt_approval_body,
    build_hunt_candidate_body,
    build_hunt_candidate_update_body,
    build_hunt_event_body,
    build_hunt_event_list_params,
    build_hunt_run_close_body,
    build_hunt_run_create_body,
    build_hunt_run_list_params,
)


def register_hunt_tools(mcp, *, get_client, _ok) -> None:
    """Register the hunt tools on a FastMCP instance."""
    # -- Hunt run tracking (D1-D12): external agent clients' own runs --------
    # Eleven tools over /api/v1/hunt (``docs/api.md`` "Hunt" section has the
    # full contract). NONE decides an approval: the decision route needs the
    # ``full`` token this server's ``agent`` token never has, so a client
    # learns a decision by POLLING ``list_hunt_approvals``/``list_hunt_events``
    # — the MCP has no socket, so there is no push.

    @mcp.tool()
    async def create_hunt_run(
        model_policy: dict[str, Any] | None = None,
        host_request_budget: int | None = None,
    ) -> str:
        """Open a new hunt run to track an external agent's work on this session.

        A run starts ``status: "running"``. ``model_policy`` is an optional
        free-form object (<= 4 KB) describing the model(s) in use —
        informational only. ``host_request_budget`` is an optional DECLARED
        request ceiling per host (0..1e9) — never measured or enforced by the
        API; read it back with ``get_hunt_budget``.

        Client playbook: create a run, then ``add_hunt_event`` as the agent's
        stages log progress, ``propose_chain_candidate`` /
        ``update_chain_candidate`` for IDOR/BOLA chain building,
        ``request_hunt_approval`` before a sensitive action, and
        ``close_hunt_run`` when done.
        """
        return _ok(
            await get_client().post(
                "/hunt/runs",
                json=build_hunt_run_create_body(
                    model_policy=model_policy, host_request_budget=host_request_budget
                ),
            )
        )

    @mcp.tool()
    async def list_hunt_runs(status: str = "", limit: int = 50, offset: int = 0) -> str:
        """List the active session's hunt runs, newest first.

        ``status`` is a plain equality filter, NOT vocabulary-checked by the
        API: one of ``running``, ``awaiting_approval``, ``completed``,
        ``failed``, ``stopped_on_proof``, ``abandoned`` — any other value just
        answers an empty page, never an error. Empty = every run. Answers
        ``{runs, total}``.
        """
        return _ok(
            await get_client().get(
                "/hunt/runs",
                params=build_hunt_run_list_params(status=status, limit=limit, offset=offset),
            )
        )

    @mcp.tool()
    async def get_hunt_run(run_id: str) -> str:
        """Read one hunt run by id. ``404`` if it is not in the active session."""
        return _ok(await get_client().get(f"/hunt/runs/{run_id}"))

    @mcp.tool()
    async def add_hunt_event(
        run_id: str,
        role: str,
        event_type: str,
        target_host: str = "",
        payload: dict[str, Any] | None = None,
        model_used: str = "",
        request_count: int = 0,
    ) -> str:
        """Append one CLIENT event to a run — a pure log entry, NEVER a state transition.

        ``role``: one of ``orchestrator``, ``discovery``, ``checker``,
        ``scorer``, ``chain_builder``, ``impact``, ``reporter``. ``event_type``:
        one of ``started``, ``progress``, ``budget_spent``,
        ``finding_candidate``, ``discarded``, ``stopped_on_proof``, ``error`` —
        any other value (including a type the server itself reserves, like
        ``run_closed``) answers ``422``. ``payload`` is a free-form object
        <= 8 KB. ``request_count > 0`` REQUIRES ``target_host`` (``422``
        otherwise) — it only feeds the DECLARED budget (``get_hunt_budget``),
        never measured or enforced against real traffic. ``409`` if the run
        is already terminal (``completed``/``failed``/``stopped_on_proof``/
        ``abandoned``).
        """
        return _ok(
            await get_client().post(
                f"/hunt/runs/{run_id}/events",
                json=build_hunt_event_body(
                    role=role,
                    event_type=event_type,
                    target_host=target_host,
                    payload=payload,
                    model_used=model_used,
                    request_count=request_count,
                ),
            )
        )

    @mcp.tool()
    async def list_hunt_events(after_id: int = 0, run_id: str = "", limit: int = 100) -> str:
        """Session-wide event cursor: every hunt event of the active session, ascending by id.

        There is no per-run events route on purpose — following several runs
        at once still only needs this one monotonic cursor. Poll with
        ``after_id=<last id you saw>`` to fetch only the new ones; events are
        NEVER redelivered (the MCP has no socket, so there is no push either).
        This is also how a client learns an approval DECISION: there is no
        tool that decides one (D4 — "quien pide no decide"), so after
        ``request_hunt_approval`` poll this (or ``list_hunt_approvals``) for
        the ``approval_decided`` event / the approval's own ``status``.
        ``run_id`` optionally narrows to one run; ``404`` if it is not in the
        active session.
        """
        return _ok(
            await get_client().get(
                "/hunt/events",
                params=build_hunt_event_list_params(
                    after_id=after_id, run_id=run_id, limit=limit
                ),
            )
        )

    @mcp.tool()
    async def propose_chain_candidate(
        run_id: str,
        shared_key: str,
        write_endpoint: dict[str, str],
        read_endpoint: dict[str, str],
        hypothesis: str,
        evidence_flow_ids: list[int] | None = None,
    ) -> str:
        """Propose an IDOR/BOLA chain-building candidate, ``status: "proposed"``.

        ``write_endpoint``/``read_endpoint`` are each ``{method, host,
        route_template}`` — the two sides of the suspected shared-identifier
        chain (e.g. a write that returns an id, and a read that accepts it).
        ``hypothesis`` explains why they are believed to share
        ``shared_key``. ``evidence_flow_ids`` are pwnproxy's own captured flow
        ids that support it — never validated against anything, pass the ids
        you have. Transition it later with ``update_chain_candidate``. ``409``
        if the run is already terminal.
        """
        return _ok(
            await get_client().post(
                f"/hunt/runs/{run_id}/candidates",
                json=build_hunt_candidate_body(
                    shared_key=shared_key,
                    write_endpoint=write_endpoint,
                    read_endpoint=read_endpoint,
                    hypothesis=hypothesis,
                    evidence_flow_ids=evidence_flow_ids,
                ),
            )
        )

    @mcp.tool()
    async def update_chain_candidate(
        run_id: str, candidate_id: int, status: str, outcome_finding_id: str = ""
    ) -> str:
        """Transition a chain candidate: ``proposed``->``testing``/``rejected``,
        ``testing``->``confirmed``/``rejected``.

        Any other move (``proposed`` straight to ``confirmed``, repeating the
        same status, or leaving ``confirmed``/``rejected``) is ``409``.
        ``outcome_finding_id`` is optional even on ``confirmed`` — the finding
        may live entirely outside pwnproxy. ``404`` if the run or the
        candidate id is unknown; ``409`` if the run is already terminal.
        """
        return _ok(
            await get_client().patch(
                f"/hunt/runs/{run_id}/candidates/{int(candidate_id)}",
                json=build_hunt_candidate_update_body(
                    status=status, outcome_finding_id=outcome_finding_id
                ),
            )
        )

    @mcp.tool()
    async def request_hunt_approval(
        run_id: str, method: str, host: str, route_template: str, reason: str
    ) -> str:
        """Request a human decision before a sensitive action ("quien pide no decide").

        ``method``/``host``/``route_template`` name the endpoint the agent
        wants to act on; ``reason`` explains why. ANY token may request one —
        only DECIDING is restricted to a human with the ``full`` token: there
        is no MCP tool for it, by design (the decision route needs a scope
        this server's ``agent`` token never has). The run moves to ``status:
        "awaiting_approval"`` and stays there until a person decides, in the
        Web UI or the CLI. Poll ``list_hunt_approvals`` or ``list_hunt_events``
        to learn the decision (the MCP has no socket, so there is no push) —
        the run returns to ``running`` either way, approved or rejected.
        ``409`` if the run already has a pending approval or is terminal.
        """
        return _ok(
            await get_client().post(
                f"/hunt/runs/{run_id}/approvals",
                json=build_hunt_approval_body(
                    method=method, host=host, route_template=route_template, reason=reason
                ),
            )
        )

    @mcp.tool()
    async def list_hunt_approvals(run_id: str) -> str:
        """List the approval requests of one run, each with its decision if any.

        This is how a client learns a decision: there is no tool that decides
        one and no socket to push it — poll this (or ``list_hunt_events``)
        after ``request_hunt_approval``. Answers ``{approvals}``; ``404`` if
        the run is not in the active session.
        """
        return _ok(await get_client().get(f"/hunt/runs/{run_id}/approvals"))

    @mcp.tool()
    async def get_hunt_budget(run_id: str) -> str:
        """Declared-NOT-measured per-host request spend of one run.

        Built only from the ``request_count``/``target_host`` your own
        ``add_hunt_event`` calls declared — pwnproxy never measures or
        enforces it against real traffic. ``404`` if the run is not in the
        active session.
        """
        return _ok(await get_client().get(f"/hunt/runs/{run_id}/budget"))

    @mcp.tool()
    async def close_hunt_run(run_id: str, status: str, summary: str = "") -> str:
        """Terminate a run: ``status`` one of ``completed``, ``failed``,
        ``stopped_on_proof``.

        ``summary`` is written here and ONLY here — free text, <= 4 KB.
        Cancels the run's pending approval, if any, in the same transaction.
        ``409`` if the run is already terminal; ``404`` if unknown.
        """
        return _ok(
            await get_client().post(
                f"/hunt/runs/{run_id}/close",
                json=build_hunt_run_close_body(status=status, summary=summary),
            )
        )
