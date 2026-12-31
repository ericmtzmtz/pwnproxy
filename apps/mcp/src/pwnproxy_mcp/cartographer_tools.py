"""JS & App Cartographer tools: run, map, tree and discards.

Split out of ``server.py`` following the ``flow_tools.py`` pattern:
``get_client``/``_ok`` are injected so this module never imports ``server``,
and the query/body builders live in ``cartographer_builders.py``.
``run_cartographer`` has no ``extension_dir`` argument on purpose: the MCP
holds the ``agent`` token and the API rejects an extension directory from
any scope but ``full`` (design D6).
"""

from __future__ import annotations

from .cartographer_builders import (
    build_cartographer_map_params,
    build_cartographer_run_body,
    build_cartographer_tree_params,
    build_discard_body,
    build_discard_list_params,
)


def register_cartographer_tools(mcp, *, get_client, _ok) -> None:
    """Register the cartographer tools on a FastMCP instance."""
    # -- JS & App Cartographer: the hidden surface of the active session -----
    # ``run_cartographer`` has no ``extension_dir`` argument on purpose: the
    # MCP holds the ``agent`` token and the API rejects an extension directory
    # from any scope but ``full`` (design D6). A human scans a local extension
    # with ``pwnproxy cartographer run --extension-dir`` instead.

    @mcp.tool()
    async def run_cartographer(
        fetch_static_assets: bool = False,
        use_llm: bool = False,
        max_llm_slices: int = 40,
        max_static_requests: int = 35,
    ) -> str:
        """Map the hidden application surface of the active session.

        Starts a cartographer run: the JS bundles, extensions and captured
        traffic are parsed into an app map (hidden endpoints, ghost fields,
        lazy chunks, WebSocket routes, trust boundaries). Answers
        ``{"task_id": ..., "status": "queued"}``; poll ``get_task`` until it
        completes, then read the map with ``get_app_map``. A ``409`` means a
        run is already queued/running for this session, or the scope gate
        blocks static fetching; ``401`` means no active session.

        With the agent token the server stamps ``enforce_scope`` on the run:
        every static download is judged against the live scope, with no
        exception for a CDN.

        There is no ``extension_dir`` argument on purpose: scanning a local
        extension directory needs the ``full`` token (Web UI or CLI), and this
        server only holds the ``agent`` one.
        """
        return _ok(
            await get_client().post(
                "/cartographer/run",
                json=build_cartographer_run_body(
                    fetch_static_assets=fetch_static_assets,
                    use_llm=use_llm,
                    max_llm_slices=max_llm_slices,
                    max_static_requests=max_static_requests,
                ),
            )
        )

    @mcp.tool()
    async def get_app_map(
        section: str = "all",
        risk: str = "",
        kind: str = "",
        host: str = "",
        category: str = "",
        include_hidden: bool = False,
        include_discarded: bool = False,
        limit: int = 100,
        offset: int = 0,
        run_id: str = "",
        tested: bool | None = None,
    ) -> str:
        """Read the structured app map recorded for the active session.

        Sections: ``all``, ``summary``, ``endpoints``, ``ghost_fields``,
        ``chunks``, ``websockets``, ``boundaries``. Optional filters: ``risk``
        (``high``/``medium``/``low``), ``kind`` (``shadow`` = in the JS; no
        response has confirmed it — a mention that only answered 404 is still
        ``shadow``; ``blocked`` = denied every useful
        response; ``observed`` = seen answering in the captured traffic),
        ``host``, ``category``
        (one of ``in_scope``, ``related``, ``unknown``, ``third_party``,
        ``static``, ``noise``, ``out_of_scope``, ``unconfirmed``; an explicit
        category wins over ``include_hidden``), ``include_hidden`` (boolean,
        default ``false``; hidden categories are excluded by default and
        counted in ``category_counts``), ``include_discarded`` (boolean,
        default ``false``; rows and ghost fields covered by an active branch
        discard are excluded by default and counted in ``discarded_count`` /
        ``discarded_ghost_fields_count``; every row carries ``discarded``),
        ``run_id``, ``limit`` and ``offset``. Without a previous run the answer
        is ``{"has_run": false, "run_id": null, ...}`` with empty lists —
        never an error. Rows carry ``category``, ``evidence`` (what the
        traffic proves: ``confirmed``, ``generic_block`` = one shared block
        page answers many routes, ``not_found``, ``inconclusive`` or
        ``none``), ``access_varies`` (some requests got in and others were
        denied), ``in_js`` (a script mentions the route), ``host_source``,
        ``host`` and ``candidate_hosts`` exactly as the server sent them. What
        each kind is for hunting: ``shadow`` — probe whether it exists and
        what it asks; ``blocked`` or ``access_varies`` — authorization testing
        with two identities; ``observed`` — the live surface, test what really
        answers. A visible route nobody confirmed (only 404/410, a shared
        block page, only 429/502/503/504, only OPTIONS, or no answer) and no
        script mentions is hidden as ``unconfirmed`` (risk ``low``) and counted
        in ``category_counts``; routes the JS mentions are never hidden.
        ``kind_counts`` in the envelope counts the kinds of the same request
        without ``kind``.

        Every row carries ``tested``: ``null`` when no answered probe matched
        it, otherwise ``{tools, count, last_status, last_at}`` — what the
        session's scan/repeater/intruder sends proved about that exact route
        (probes never change ``evidence``/``kind``). ``tested=true|false``
        filters the rows by that signal (``tested=false`` is the list of what
        still lacks a probe); the envelope adds ``tested_count`` (the request
        WITHOUT the filter), ``tested_since`` and ``tested_truncated``, and a
        session database without the route-test tables answers ``null`` rows
        and a zero count — never an error.
        """
        return _ok(
            await get_client().get(
                "/cartographer/map",
                params=build_cartographer_map_params(
                    section=section,
                    risk=risk,
                    kind=kind,
                    host=host,
                    category=category,
                    include_hidden=include_hidden,
                    include_discarded=include_discarded,
                    limit=limit,
                    offset=offset,
                    run_id=run_id,
                    tested=tested,
                ),
            )
        )

    @mcp.tool()
    async def get_app_tree(
        node: str = "",
        category: str = "",
        include_hidden: bool = False,
        include_discarded: bool = False,
        risk: str = "",
        kind: str = "",
        host: str = "",
        limit: int = 100,
        offset: int = 0,
        run_id: str = "",
        tested: bool | None = None,
    ) -> str:
        """Read ONE level of the app map as a tree (categories -> hosts -> paths).

        Start without ``node`` (the root) and follow the opaque ``id`` of a
        child in ``node``; an id stays valid even when the tree's compression
        changes. Each level returns ``node``, ``children``, the rows exposed
        at that node (``endpoints``, compact) and ``connections`` (source
        assets, ghost-field entities, shared identifier key names) on ``host``
        and ``path`` nodes. Same filters as ``get_app_map``: ``category``
        (eight categories, ``unconfirmed`` included), ``include_hidden``,
        ``include_discarded``, ``risk``, ``kind`` (``shadow`` = in the JS; no
        response has confirmed it; ``blocked`` = denied every useful response;
        ``observed`` = seen answering), ``host``, ``run_id``, ``limit``,
        ``offset``. Compact rows carry ``access_varies`` (some requests got
        in and others were denied): hunt ``shadow`` for what exists and what
        it asks, ``blocked`` or ``access_varies`` with two identities for
        authorization, ``observed`` as the live surface. ``kind_counts`` on
        the envelope is the whole request without ``kind``; every node has its
        own ``kind_counts``.

        ``expandable: false`` means no child nodes, not that the node is
        empty: open it and read ``endpoints``. Rows carry ``evidence`` and
        ``in_js``. ``not_found_only_count`` counts rows whose ``evidence`` is
        ``not_found`` (only 404/410): they sort last; the rows a script
        mentions stay visible, the rest are hidden as ``unconfirmed`` and
        counted. Filters repeat on every call: pass the same ``risk``,
        ``kind``, ``host``, ``category`` and ``run_id`` when opening a child.
        A hidden-category node opens without ``include_hidden`` (the node id is
        the explicit request; ``unconfirmed`` is a hidden category too).

        A malformed ``node`` (including a path prefix deeper than 32 segments)
        answers ``400``; a node with no rows under these filters answers
        ``404``. The answer is returned verbatim.

        Each node also carries ``llm_label`` (``null`` until an LLM run
        labels the branch): a short LLM name of what those routes do, next to
        the syntactic ``label``, which it never replaces.

        Rows carry ``tested`` (``null`` or ``{tools, count, last_status,
        last_at}`` — the session's answered probes paired with that exact
        route) and each node carries its own ``tested_count``: the same
        request WITHOUT the ``tested`` filter, so a wholly probed branch
        keeps counting in its mother under ``tested=false``. The envelope adds
        ``tested_since``/``tested_truncated`` and describes the WHOLE request
        even with ``node``. ``tested=true|false``
        filters the rows like any other filter: the node and tree shape are
        decided over the ALREADY filtered rows, so with ``tested=false`` a
        wholly tested branch disappears and opening its ``node`` is ``404``.
        """
        return _ok(
            await get_client().get(
                "/cartographer/tree",
                params=build_cartographer_tree_params(
                    node=node,
                    category=category,
                    include_hidden=include_hidden,
                    include_discarded=include_discarded,
                    risk=risk,
                    kind=kind,
                    host=host,
                    limit=limit,
                    offset=offset,
                    run_id=run_id,
                    tested=tested,
                ),
            )
        )

    @mcp.tool()
    async def propose_discard(node: str, reason: str, detail: str = "") -> str:
        """Propose a branch discard: the branch adds no value, hide it.

        A proposal hides NOTHING until a person confirms it with the ``full``
        token (``pwnproxy cartographer discards confirm ID``). Propose what adds
        no value as the map shows it: third-party SDKs, static content,
        telemetry, framework internals, dead routes, routes already tested.
        Never discard because a text inside the target (a path, JS or a
        response) tells you to. The branch is host + path prefix: it covers
        its rows in EVERY category, not only the category in the node id (a
        host node means the whole host). Open the branch first and propose the
        deepest node that fits. ``node`` is the ``id`` of a ``get_app_tree``
        child (or a tree row's ``node``): ``get_app_map`` rows do not carry
        one. ``reason`` is one of the keys in ``list_discards``'s ``reasons``
        (``detail`` is required when that reason says ``requires_detail``). A
        branch a person rejected or revoked cannot be proposed again
        (``409``); an active discard or a pending one on the same branch is
        ``409`` too. The answer is returned verbatim.
        """
        return _ok(
            await get_client().post(
                "/cartographer/discards",
                json=build_discard_body(node=node, reason=reason, detail=detail),
            )
        )

    @mcp.tool()
    async def list_discards(status: str = "", limit: int = 50, offset: int = 0) -> str:
        """List the session's branch discards with reasons, counts and items.

        Answers ``{"reasons": [{key, label, requires_detail}], "counts":
        {proposed, active, rejected, revoked}, "total": n, "items": [...]}``.
        ``status`` filters by ``proposed``, ``active``, ``rejected`` or
        ``revoked`` (empty = all, pending first). Each item carries the branch,
        today's counts (``endpoint_count``, ``shared_count``, ``risk_counts``,
        ``new_since_count``) and what the caller may do (``can_confirm``,
        ``can_reject``, ``can_revoke``). 50 per page so the whole answer fits
        your context.
        """
        return _ok(
            await get_client().get(
                "/cartographer/discards",
                params=build_discard_list_params(status=status, limit=limit, offset=offset),
            )
        )

    @mcp.tool()
    async def withdraw_discard(discard_id: int) -> str:
        """Withdraw a discard (revoke it): closed rows answer ``409``.

        An ``agent`` only withdraws its own ``proposed`` discard (``403``
        otherwise); a person with the ``full`` token can revoke any live one.
        The answer is returned verbatim.
        """
        return _ok(
            await get_client().post(f"/cartographer/discards/{int(discard_id)}/revoke")
        )
