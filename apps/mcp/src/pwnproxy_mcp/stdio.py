"""The JSON-RPC stdio fallback (used when the ``mcp`` SDK is absent).

Split out of ``server.py``: ``server._stdio_repl`` keeps the old name and
injects the wired ``get_client``/``handle_call`` and the declarations.
"""

from __future__ import annotations

import asyncio
import json
import sys


def run_stdio_repl(*, get_client, handle_call, tool_definitions, resource_definitions) -> None:
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            method = msg.get("method", "")
            params = msg.get("params", {})

            if method == "initialize":
                response = {
                    "jsonrpc": "2.0",
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}, "resources": {}},
                        "serverInfo": {"name": "pwnproxy", "version": "1.0.0"},
                    },
                    "id": msg.get("id"),
                }
            elif method == "notifications/initialized":
                continue
            elif method == "ping":
                response = {"jsonrpc": "2.0", "result": "pong", "id": msg.get("id")}
            elif method == "list_tools":
                response = {"jsonrpc": "2.0", "result": {"tools": tool_definitions}, "id": msg.get("id")}
            elif method == "list_resources":
                response = {"jsonrpc": "2.0", "result": {"resources": resource_definitions}, "id": msg.get("id")}
            elif method == "call_tool":
                result = loop.run_until_complete(handle_call(params.get("name", ""), params.get("arguments", {})))
                response = {"jsonrpc": "2.0", "result": result, "id": msg.get("id")}
            elif method == "read_resource":
                uri = params.get("uri", "")
                c = get_client()
                if uri.startswith("flows://"):
                    flow_id = uri[len("flows://"):]
                    result = loop.run_until_complete(c.get(f"/flows/{flow_id}"))
                elif uri.startswith("findings://"):
                    parts = uri[len("findings://"):].split("/")
                    if len(parts) == 2:
                        result = loop.run_until_complete(c.get(f"/findings/{parts[0]}/{parts[1]}"))
                    else:
                        result = {"error": f"Invalid findings URI: {uri}"}
                elif uri.startswith("sessions://"):
                    name = uri[len("sessions://"):]
                    sessions = loop.run_until_complete(c.get("/sessions"))
                    if isinstance(sessions, list):
                        result = next((s for s in sessions if s.get("name") == name), {"error": f"Session '{name}' not found"})
                    else:
                        result = sessions
                else:
                    response = {"jsonrpc": "2.0", "error": {"code": -32601, "message": f"Unknown resource: {uri}"}, "id": msg.get("id")}
                    print(json.dumps(response), flush=True)
                    continue
                response = {"jsonrpc": "2.0", "result": result, "id": msg.get("id")}
            else:
                response = {"jsonrpc": "2.0", "error": {"code": -32601, "message": f"Method not found: {method}"}, "id": msg.get("id")}

            print(json.dumps(response), flush=True)
        except Exception as e:
            error_response = {"jsonrpc": "2.0", "error": {"code": -32603, "message": str(e)}, "id": None}
            print(json.dumps(error_response), flush=True)

    loop.close()
