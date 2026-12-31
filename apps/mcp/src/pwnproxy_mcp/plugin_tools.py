"""Plugin tools: the generic plugin-configuration set.

Split out of ``server.py`` following the ``flow_tools.py`` pattern:
``get_client``/``_ok`` are injected so this module never imports ``server``.
Nothing here knows a plugin by name: the shape comes from the plugin's own
schema, and these tools never filter or decide anything."""

from __future__ import annotations


def register_plugin_tools(mcp, *, get_client, _ok) -> None:
    """Register the plugin tools on a FastMCP instance."""
    @mcp.tool()
    async def list_plugins() -> str:
        return _ok(await get_client().get("/plugins"))

    @mcp.tool()
    async def toggle_plugin(name: str) -> str:
        """Flip a plugin's activation (no body: the API inverts the current state).

        There is no ``enabled`` argument on purpose: the route ignores the body
        and inverts what the plugin has, so asking for "enabled=false" used to
        turn a disabled plugin **on**. Read the state from ``list_plugins`` after
        the call.
        """
        return _ok(await get_client().post(f"/plugins/{name}/toggle"))

    # -- Plugin configuration: one generic set of tools for every plugin ------
    # Nothing here knows a plugin by name: the shape comes from the plugin's own
    # schema. These tools never filter or decide; they return the API body and
    # its `detail` as they came. A 403 is a scope answer from the token (the
    # `agent` one cannot write a secret field nor run a `full` action), and
    # secrets are never read or written from here.

    @mcp.tool()
    async def plugin_schema(name: str) -> str:
        """Configuration a plugin declares: settings, collections and actions.

        Empty lists mean the plugin declares no configuration (still a 200). A
        403 means this resource is not covered by your token's scope.
        """
        return _ok(await get_client().get(f"/plugins/{name}/schema"))

    @mcp.tool()
    async def plugin_config_get(name: str) -> str:
        """Read a plugin's settings.

        A secret field comes back as {"set": true|false}, never as a value. A 403
        means this resource is not covered by your token's scope.
        """
        return _ok(await get_client().get(f"/plugins/{name}/settings"))

    @mcp.tool()
    async def plugin_config_set(name: str, values: dict) -> str:
        """Write some settings (partial: only the keys sent are written).

        A 403 means this resource is not covered by your token's scope: writing a
        secret field needs the `full` token (the Web UI or the CLI), so a secret
        cannot be written from here.
        """
        return _ok(await get_client().patch(f"/plugins/{name}/settings", json={"values": values}))

    @mcp.tool()
    async def plugin_collection_list(name: str, collection: str) -> str:
        """Read one of a plugin's collections (its items and its capacity).

        A 403 means this resource is not covered by your token's scope.
        """
        return _ok(await get_client().get(f"/plugins/{name}/collections/{collection}"))

    @mcp.tool()
    async def plugin_collection_create(name: str, collection: str, values: dict) -> str:
        """Create one item in a collection.

        `409` means the collection is full; `422` carries the plugin's own rule
        with its `field` and `message`. A `403` means this resource is not covered
        by your token's scope (a secret field needs the `full` token).
        """
        return _ok(
            await get_client().post(f"/plugins/{name}/collections/{collection}", json={"values": values})
        )

    @mcp.tool()
    async def plugin_collection_update(
        name: str, collection: str, item_id: str, values: dict
    ) -> str:
        """Change some fields of one item (partial: only the keys sent are written).

        A `403` means this resource is not covered by your token's scope (a secret
        field needs the `full` token); `404` means the item is gone.
        """
        return _ok(
            await get_client().patch(
                f"/plugins/{name}/collections/{collection}/{item_id}",
                json={"values": values},
            )
        )

    @mcp.tool()
    async def plugin_collection_delete(name: str, collection: str, item_id: str) -> str:
        """Delete one item of a collection (`404` when it is already gone).

        A 403 means this resource is not covered by your token's scope.
        """
        return _ok(await get_client().delete(f"/plugins/{name}/collections/{collection}/{item_id}"))

    @mcp.tool()
    async def plugin_action(name: str, action: str, parameters: dict) -> str:
        """Run an action a plugin declares.

        A short action answers `{"status": "completed", "result": …}`; a long one
        answers `{"status": "running", "task_id": …}` and its result lands in
        `get_task`. A 403 means this resource is not covered by your token's scope
        (an action that requires `full` cannot be run by the `agent` token), and a
        `409` means the plugin is not loaded.

        The two stateful actions of `authorization-matrix` (`probe_shadow_routes`,
        `probe_ghost_fields`) judge every request they send against the live scope
        (any token) and report `scope_blocked` (counts by reason) and `scope_off`;
        a ghost-field run also reports `unreverted`, the writes that were not
        restored, and `unreverted_scope_blocked`, those the scope left that way.
        """
        return _ok(
            await get_client().post(f"/plugins/{name}/actions/{action}", json={"parameters": parameters})
        )
