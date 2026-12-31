"""The JSON-RPC dispatch: ``handle_call`` without the tool registrations.

Split out of ``server.py``: ``server.handle_call`` keeps the public name and
injects its ``get_client``/``configure`` (the globals the fixtures patch);
this module only maps names to calls, through the same builders and
``call_*`` helpers the FastMCP tools use.
"""

from __future__ import annotations

from typing import Any

from .cartographer_builders import (
    build_cartographer_map_params,
    build_cartographer_run_body,
    build_cartographer_tree_params,
    build_discard_body,
    build_discard_list_params,
)
from .flow_tools import build_flow_search_params, call_replay_flow, call_search_flows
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
from .intruder_tools import call_intruder_run
from .pwnagent_tools import (
    call_pwnagent_board,
    call_pwnagent_chat,
    call_pwnagent_coverage,
    call_pwnagent_post_message,
    call_pwnagent_state,
)
from .raw_tools import call_raw_send
from .scan_tools import build_scan_params


async def dispatch_call(tool_name: str, arguments: dict, *, get_client, configure) -> Any:
    c = get_client()
    mapping = {
        "configure": lambda: configure(arguments),
        "proxy_status": lambda: c.get("/proxy/status"),
        "proxy_toggle": lambda: c.put("/proxy/toggle"),
        "proxy_start": lambda: c.post("/proxy/start"),
        "proxy_stop": lambda: c.post("/proxy/stop"),
        "proxy_restart": lambda: c.post("/proxy/restart"),
        "list_flows": lambda: c.get("/flows", params=build_flow_search_params(host=arguments.get("host"), path_contains=arguments.get("path_contains"), method=arguments.get("method"), status_code=arguments.get("status_code"), limit=arguments.get("limit", 50), offset=arguments.get("offset", 0))),
        "get_flow": lambda: c.get(f"/flows/{arguments['flow_id']}"),
        "delete_flow": lambda: c.delete(f"/flows/{arguments['flow_id']}"),
        "search_flows": lambda: call_search_flows(c, arguments),
        "replay_flow": lambda: call_replay_flow(c, arguments),
        "raw_send": lambda: call_raw_send(c, arguments),
        "get_active_session": lambda: c.get("/sessions/active"),
        "list_findings": lambda: c.get(f"/findings/{arguments.get('scanner', '')}", params={"severity": arguments.get("severity", ""), "limit": arguments.get("limit", 50), "offset": arguments.get("offset", 0)}) if arguments.get("scanner") else c.get("/findings", params={"severity": arguments.get("severity", ""), "limit": arguments.get("limit", 50), "offset": arguments.get("offset", 0)}),
        "delete_finding": lambda: c.delete(f"/findings/{arguments['scanner']}/{arguments['finding_id']}"),
        "list_sessions": lambda: c.get("/sessions"),
        "create_session": lambda: c.post("/sessions/manage", json={"action": "create", "name": arguments["name"]}),
        "switch_session": lambda: c.post("/sessions/manage", json={"action": "load", "name": arguments["name"]}),
        "get_scope": lambda: c.get("/sessions/scope"),
        "update_scope": lambda: c.put("/sessions/scope", json={"in_scope": arguments.get("in_scope", []), "out_of_scope": arguments.get("out_of_scope", []), "enabled": arguments.get("enabled", True)}),
        "repeater_send": lambda: c.post("/repeater/send", json={"raw_request": arguments["raw_request"], "tab_id": arguments.get("tab_id", 0)}),
        "list_repeater_tabs": lambda: c.get("/repeater/tabs"),
        "intruder_run": lambda: call_intruder_run(c, arguments),
        "get_intruder_results": lambda: c.get(f"/intruder/attack/{arguments['attack_id']}"),
        "list_tasks": lambda: c.get("/tasks", params={"type": arguments["type"]} if arguments.get("type") else {}),
        "get_task": lambda: c.get(f"/tasks/{arguments['task_id']}"),
        "cancel_task": lambda: c.post(f"/tasks/{arguments['task_id']}/cancel"),
        "list_plugins": lambda: c.get("/plugins"),
        "toggle_plugin": lambda: c.post(f"/plugins/{arguments['name']}/toggle"),
        "plugin_schema": lambda: c.get(f"/plugins/{arguments['name']}/schema"),
        "plugin_config_get": lambda: c.get(f"/plugins/{arguments['name']}/settings"),
        "plugin_config_set": lambda: c.patch(f"/plugins/{arguments['name']}/settings", json={"values": arguments.get("values", {})}),
        "plugin_collection_list": lambda: c.get(f"/plugins/{arguments['name']}/collections/{arguments['collection']}"),
        "plugin_collection_create": lambda: c.post(f"/plugins/{arguments['name']}/collections/{arguments['collection']}", json={"values": arguments.get("values", {})}),
        "plugin_collection_update": lambda: c.patch(f"/plugins/{arguments['name']}/collections/{arguments['collection']}/{arguments['item_id']}", json={"values": arguments.get("values", {})}),
        "plugin_collection_delete": lambda: c.delete(f"/plugins/{arguments['name']}/collections/{arguments['collection']}/{arguments['item_id']}"),
        "plugin_action": lambda: c.post(f"/plugins/{arguments['name']}/actions/{arguments['action']}", json={"parameters": arguments.get("parameters", {})}),
        "trigger_scan": lambda: c.post(
            "/scan",
            params=build_scan_params(
                arguments["url"],
                scanners=arguments.get("scanners", ""),
                detection_depth=arguments.get("detection_depth", "fast"),
                evasion_level=arguments.get("evasion_level", "none"),
                method=arguments.get("method", "GET"),
                body=arguments.get("body", ""),
                content_type=arguments.get("content_type", ""),
                cookies=arguments.get("cookies", ""),
                headers=arguments.get("headers"),
            ),
        ),
        "get_scan_results": lambda: c.get(f"/scan/{arguments['scan_id']}"),
        "export_results": lambda: c.get(f"/export/{arguments['scan_id']}", params={"format": arguments.get("format", "json")}),
        # ``extension_dir`` in ``arguments`` is ignored on purpose: the builders
        # never include it (design D6 — the MCP token is ``agent``).
        "run_cartographer": lambda: c.post(
            "/cartographer/run",
            json=build_cartographer_run_body(
                fetch_static_assets=arguments.get("fetch_static_assets", False),
                use_llm=arguments.get("use_llm", False),
                max_llm_slices=arguments.get("max_llm_slices", 40),
                max_static_requests=arguments.get("max_static_requests", 35),
            ),
        ),
        "get_app_map": lambda: c.get(
            "/cartographer/map",
            params=build_cartographer_map_params(
                section=arguments.get("section", "all"),
                risk=arguments.get("risk") or "",
                kind=arguments.get("kind") or "",
                host=arguments.get("host") or "",
                category=arguments.get("category") or "",
                include_hidden=arguments.get("include_hidden"),
                include_discarded=arguments.get("include_discarded"),
                limit=arguments.get("limit", 100),
                offset=arguments.get("offset", 0),
                run_id=arguments.get("run_id") or "",
                tested=arguments.get("tested"),
            ),
        ),
        "get_app_tree": lambda: c.get(
            "/cartographer/tree",
            params=build_cartographer_tree_params(
                node=arguments.get("node") or "",
                category=arguments.get("category") or "",
                include_hidden=arguments.get("include_hidden"),
                include_discarded=arguments.get("include_discarded"),
                risk=arguments.get("risk") or "",
                kind=arguments.get("kind") or "",
                host=arguments.get("host") or "",
                limit=arguments.get("limit", 100),
                offset=arguments.get("offset", 0),
                run_id=arguments.get("run_id") or "",
                tested=arguments.get("tested"),
            ),
        ),
        "propose_discard": lambda: c.post(
            "/cartographer/discards",
            json=build_discard_body(
                node=arguments.get("node") or "",
                reason=arguments.get("reason") or "",
                detail=arguments.get("detail") or "",
            ),
        ),
        "list_discards": lambda: c.get(
            "/cartographer/discards",
            params=build_discard_list_params(
                status=arguments.get("status") or "",
                limit=arguments.get("limit", 50),
                offset=arguments.get("offset", 0),
            ),
        ),
        "withdraw_discard": lambda: c.post(
            f"/cartographer/discards/{int(arguments['discard_id'])}/revoke"
        ),
        # ``request_hunt_approval`` is the last hunt tool that WRITES towards a
        # sensitive-action gate; there is no entry here for the decision route
        # (``POST /hunt/approvals/{id}/decision``) — D4 "quien pide no decide",
        # verified by ``TestHuntToolsNeverDecide`` in ``tests/test_server.py``.
        "create_hunt_run": lambda: c.post(
            "/hunt/runs",
            json=build_hunt_run_create_body(
                model_policy=arguments.get("model_policy"),
                host_request_budget=arguments.get("host_request_budget"),
            ),
        ),
        "list_hunt_runs": lambda: c.get(
            "/hunt/runs",
            params=build_hunt_run_list_params(
                status=arguments.get("status") or "",
                limit=arguments.get("limit", 50),
                offset=arguments.get("offset", 0),
            ),
        ),
        "get_hunt_run": lambda: c.get(f"/hunt/runs/{arguments['run_id']}"),
        "add_hunt_event": lambda: c.post(
            f"/hunt/runs/{arguments['run_id']}/events",
            json=build_hunt_event_body(
                role=arguments["role"],
                event_type=arguments["event_type"],
                target_host=arguments.get("target_host") or "",
                payload=arguments.get("payload"),
                model_used=arguments.get("model_used") or "",
                request_count=arguments.get("request_count", 0),
            ),
        ),
        "list_hunt_events": lambda: c.get(
            "/hunt/events",
            params=build_hunt_event_list_params(
                after_id=arguments.get("after_id", 0),
                run_id=arguments.get("run_id") or "",
                limit=arguments.get("limit", 100),
            ),
        ),
        "propose_chain_candidate": lambda: c.post(
            f"/hunt/runs/{arguments['run_id']}/candidates",
            json=build_hunt_candidate_body(
                shared_key=arguments["shared_key"],
                write_endpoint=arguments["write_endpoint"],
                read_endpoint=arguments["read_endpoint"],
                hypothesis=arguments["hypothesis"],
                evidence_flow_ids=arguments.get("evidence_flow_ids"),
            ),
        ),
        "update_chain_candidate": lambda: c.patch(
            f"/hunt/runs/{arguments['run_id']}/candidates/{int(arguments['candidate_id'])}",
            json=build_hunt_candidate_update_body(
                status=arguments["status"],
                outcome_finding_id=arguments.get("outcome_finding_id") or "",
            ),
        ),
        "request_hunt_approval": lambda: c.post(
            f"/hunt/runs/{arguments['run_id']}/approvals",
            json=build_hunt_approval_body(
                method=arguments["method"],
                host=arguments["host"],
                route_template=arguments["route_template"],
                reason=arguments["reason"],
            ),
        ),
        "list_hunt_approvals": lambda: c.get(f"/hunt/runs/{arguments['run_id']}/approvals"),
        "get_hunt_budget": lambda: c.get(f"/hunt/runs/{arguments['run_id']}/budget"),
        "close_hunt_run": lambda: c.post(
            f"/hunt/runs/{arguments['run_id']}/close",
            json=build_hunt_run_close_body(
                status=arguments["status"], summary=arguments.get("summary") or ""
            ),
        ),
        # PwnAgent (D11): four READ routes (state/chat/board/coverage) and the
        # ONE machine write ``POST /pwnagent/external/messages``. There is NO
        # entry for kick, /chat POST, answers, approvals, stop or board edits:
        # those belong to a person (verified by ``TestPwnAgentTools``).
        "pwnagent_state": lambda: call_pwnagent_state(c, arguments),
        "pwnagent_chat": lambda: call_pwnagent_chat(c, arguments),
        "pwnagent_board": lambda: call_pwnagent_board(c, arguments),
        "pwnagent_coverage": lambda: call_pwnagent_coverage(c, arguments),
        "pwnagent_post_message": lambda: call_pwnagent_post_message(c, arguments),
        "health_check": lambda: c.get("/health"),
    }
    handler = mapping.get(tool_name)
    if handler is None:
        raise ValueError(f"Unknown tool: {tool_name}")
    return await handler()
