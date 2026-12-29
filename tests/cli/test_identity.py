"""``pwnproxy identity add|list|remove|add-host|import``: a façade over the plugin contract.

The command is the third client of the ``authorization-matrix`` configuration contract: it
talks to the API with the ``full`` token, never reaches the store, and decides nothing. So
the interesting cases are the CLI's own: the exact request it builds (method, path, body)
for every verb, the repeatable options and how they become one value, the absolute path of
``identity import``, the shape of each line it prints, and the three exit codes (``0``
success — ``list`` included, ready or not —, ``1`` no answer from the API, ``2`` the server
refused the configuration).

The rules of the server (hosts required, one credential header, the fifth identity, the
anonymous row that is not an item) are the plugin's and are tested against the real API in
``tests/api/test_authorization_matrix_config_api.py``; here they only prove that the
server's text is what reaches the terminal, verbatim.

The API is an ``httpx.MockTransport`` behind the real
:func:`pwnproxy.shared.api_client.create_sync_api_client`, so the Bearer token, the base
URL and the request bodies are the ones the CLI really builds.
"""

from __future__ import annotations

import importlib
import inspect
import json

import httpx
import pytest
from typer.testing import CliRunner

from apps.terminal.cli import app
from apps.terminal.cli import identity as cli
from pwnproxy.plugins.scanners.authorization_matrix import messages_identity as messages
from pwnproxy.plugins.scanners.authorization_matrix import messages_import
from pwnproxy.plugins.scanners.authorization_matrix.config import PLUGIN_SCHEMA
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import IdentitySummary
from pwnproxy.shared.api_client import create_sync_api_client
from pwnproxy.shared.api_token import write_token

#: Value of the secret in the tests. If it shows up in an output, a secret leaked.
CANARY = "CANARIO-5b83c1"

#: The ``full`` token the CLI has to send; it goes to a temporary config dir.
FULL_TOKEN = "cli-full-token-8d2f1c"

#: Synthetic hosts of the tests (``.test``, never a real site).
HOST = "app.client.test"
API_HOST = "api.client.test"
REFRESH_URL = f"https://{HOST}/token"

PLUGIN = "authorization-matrix"
BASE = f"/api/v1/plugins/{PLUGIN}"
COLLECTION_PATH = f"{BASE}/collections/identities"
VALIDATE_PATH = f"{BASE}/actions/validate_identities"
IMPORT_PATH = f"{BASE}/actions/identities_import"


class FakeApi:
    """An in-memory API behind ``httpx.MockTransport``.

    Routes are keyed by ``(method, path)``; an unregistered route answers ``599``
    so a wrong URL in the CLI fails the test instead of passing silently.
    """

    def __init__(self) -> None:
        self.replies: dict[tuple[str, str], tuple[int, object]] = {}
        self.seen: list[dict[str, object]] = []

    def handler(self, request):
        body = json.loads(request.content) if request.content else None
        self.seen.append(
            {
                "method": request.method,
                "path": request.url.path,
                "body": body,
                "authorization": request.headers.get("Authorization"),
            }
        )
        status, reply = self.replies.get(
            (request.method, request.url.path),
            (599, {"detail": f"unexpected {request.method} {request.url.path}"}),
        )
        if status == 204:
            return httpx.Response(204, request=request)
        return httpx.Response(status, json=reply, request=request)

    def routes(self) -> list[tuple[str, str, object]]:
        """The requests made, as ``(method, path, body)`` (no token in the way)."""
        return [(r["method"], r["path"], r["body"]) for r in self.seen]


@pytest.fixture
def api(tmp_path, monkeypatch):
    """Serve the CLI from :class:`FakeApi` (the real client, a mock transport).

    The ``full`` token lives in a **temporary** config dir: the CLI reads the
    token from the file, and nothing here may touch ``~/.pwnproxy``.
    """
    monkeypatch.setenv("PWNPROXY_CONFIG_DIR", str(tmp_path))
    write_token("full", FULL_TOKEN)
    fake = FakeApi()

    def transport_client(**kwargs):
        return create_sync_api_client(transport=httpx.MockTransport(fake.handler), **kwargs)

    monkeypatch.setattr(cli, "create_sync_api_client", transport_client)
    return fake


def run(*args: str):
    """Invoke ``pwnproxy identity …`` the way the shell does."""
    return CliRunner().invoke(app, ["identity", *args])


def item(label: str, **fields: object) -> dict[str, object]:
    """One rendered collection item as the API publishes it (no credential value)."""
    values: dict[str, object] = {
        "label": {"value": label},
        "role_note": {"value": ""},
        "hosts": {"value": [HOST]},
        "cookie": {"set": True},
        "authorization": {"set": False},
        "markers": {"value": []},
        "refresh_body": {"set": False},
        "state": {"value": "active"},
    }
    values.update(fields)
    return {"id": label, "values": values}


def collection(*items: dict[str, object], max_items: int = 4) -> dict[str, object]:
    """One collection response as the API publishes it."""
    return {
        "plugin": PLUGIN,
        "collection": "identities",
        "schema_version": 1,
        "max_items": max_items,
        "items": list(items),
    }


def verdict(*, ready: bool, identities: int, authenticated: int, reason: str = "") -> dict[str, object]:
    """A ``validate_identities`` action answer."""
    return {
        "plugin": PLUGIN,
        "action": "validate_identities",
        "status": "completed",
        "result": {
            "ready": ready,
            "identities": identities,
            "authenticated": authenticated,
            "reason": reason,
        },
    }


# --------------------------------------------------------------------------- add


def test_add_sends_every_field_with_its_schema_key_and_prints_the_count_and_hosts(api):
    """``--cookie`` repeats and becomes one header; the hosts printed are the server's."""
    api.replies[("POST", COLLECTION_PATH)] = (
        201,
        item(
            "ana",
            role_note={"value": "tenant-a user"},
            hosts={"value": [HOST]},
            cookie={"set": True},
            authorization={"set": True},
            markers={"value": ["qa+marker-7f3a@example.test"]},
            refresh_method={"value": "POST"},
            refresh_url={"value": REFRESH_URL},
            refresh_body={"set": True},
            refresh_extract={"value": "token"},
        ),
    )
    api.replies[("GET", COLLECTION_PATH)] = (200, collection(item("ana")))

    result = run(
        "add",
        "--label",
        "ana",
        "--role-note",
        "tenant-a user",
        "--host",
        "APP.Client.Test:443",
        "--cookie",
        f"session={CANARY}",
        "--cookie",
        "theme=dark",
        "--authorization",
        "Bearer token-abc",
        "--marker",
        "qa+marker-7f3a@example.test",
        "--refresh-method",
        "POST",
        "--refresh-url",
        REFRESH_URL,
        "--refresh-body",
        "grant_type=refresh_token",
        "--refresh-extract",
        "token",
    )

    assert api.routes() == [
        (
            "POST",
            COLLECTION_PATH,
            {
                "values": {
                    "label": "ana",
                    "role_note": "tenant-a user",
                    "hosts": ["APP.Client.Test:443"],
                    "cookie": f"session={CANARY}; theme=dark",
                    "authorization": "Bearer token-abc",
                    "markers": ["qa+marker-7f3a@example.test"],
                    "refresh_method": "POST",
                    "refresh_url": REFRESH_URL,
                    "refresh_body": "grant_type=refresh_token",
                    "refresh_extract": "token",
                }
            },
        ),
        ("GET", COLLECTION_PATH, None),
    ]
    assert {request["authorization"] for request in api.seen} == {f"Bearer {FULL_TOKEN}"}
    assert (result.exit_code, result.output) == (
        0,
        "Identity 'ana' registered (1 of 4 authenticated identities in use).\n"
        f"Hosts: {HOST} (credentials are sent nowhere else).\n",
    )
    assert CANARY not in result.output


def test_add_sends_an_empty_host_list_instead_of_dropping_the_key(api):
    """No ``--host``: the key travels empty and the plugin's own refusal comes back."""
    api.replies[("POST", COLLECTION_PATH)] = (
        422,
        {"detail": {"field": "identities.hosts", "message": messages.identity_missing_hosts("ana")}},
    )

    result = run("add", "--label", "ana", "--cookie", f"session={CANARY}")

    assert api.routes() == [
        (
            "POST",
            COLLECTION_PATH,
            {"values": {"label": "ana", "role_note": "", "hosts": [], "cookie": f"session={CANARY}"}},
        )
    ]
    assert (result.exit_code, result.output) == (
        2,
        f"identities.hosts: {messages.identity_missing_hosts('ana')}\n",
    )
    assert CANARY not in result.output


def test_add_without_a_credential_header_lets_the_plugin_refuse(api):
    """The CLI does not invent a cookie: it sends what was named and prints the ``422``."""
    api.replies[("POST", COLLECTION_PATH)] = (
        422,
        {
            "detail": {
                "field": "identities.cookie",
                "message": messages.identity_missing_credentials("ana"),
            }
        },
    )

    result = run("add", "--label", "ana", "--host", HOST)

    assert api.routes() == [
        ("POST", COLLECTION_PATH, {"values": {"label": "ana", "role_note": "", "hosts": [HOST]}})
    ]
    assert (result.exit_code, result.output) == (
        2,
        f"identities.cookie: {messages.identity_missing_credentials('ana')}\n",
    )


def test_add_a_fifth_identity_prints_the_server_409_and_exits_2(api):
    """The ceiling is the plugin's: the CLI prints the refusal and asks nothing else."""
    detail = "collection 'identities' is full (max 4 items)"
    api.replies[("POST", COLLECTION_PATH)] = (409, {"detail": detail})

    result = run("add", "--label", "elena", "--host", HOST, "--cookie", f"session={CANARY}")

    assert api.routes() == [
        (
            "POST",
            COLLECTION_PATH,
            {
                "values": {
                    "label": "elena",
                    "role_note": "",
                    "hosts": [HOST],
                    "cookie": f"session={CANARY}",
                }
            },
        )
    ]
    assert (result.exit_code, result.output) == (2, f"{detail}\n")


def test_a_rejected_token_gets_the_shared_explanation_and_exits_2(api):
    """``401`` is the server refusing the client: same code ``2``, the CLI's own wording."""
    api.replies[("POST", COLLECTION_PATH)] = (401, {"detail": "Missing or invalid API token"})

    result = run("add", "--label", "ana", "--host", HOST, "--cookie", f"session={CANARY}")

    assert result.exit_code == 2
    assert "API rejected the token (401)" in result.output
    assert "pwnproxy api token" in result.output
    assert "Traceback" not in result.output


def test_api_down_exits_1_without_a_traceback(monkeypatch):
    """No answer at all: nothing was decided, so the code is ``1`` and not the refusal one."""

    def refuse(request):
        raise httpx.ConnectError("Connection refused", request=request)

    monkeypatch.setattr(
        cli,
        "create_sync_api_client",
        lambda **kwargs: create_sync_api_client(transport=httpx.MockTransport(refuse), **kwargs),
    )

    result = run("add", "--label", "ana", "--host", HOST, "--cookie", f"session={CANARY}")

    assert result.exit_code == 1
    assert "Cannot reach the pwnproxy API" in result.output
    assert "Traceback" not in result.output


# -------------------------------------------------------------------------- list


def test_list_prints_one_line_per_identity_and_the_server_verdict(api):
    """The columns are the model's summary line; the verdict is ``validate_identities``."""
    api.replies[("GET", COLLECTION_PATH)] = (
        200,
        collection(
            item("ana", role_note={"value": "tenant-a user"}, cookie={"set": True, "value": CANARY}),
            item(
                "bia",
                hosts={"value": []},
                cookie={"set": False},
                authorization={"set": True},
                markers={"value": ["m1", "m2"]},
                refresh_url={"value": REFRESH_URL},
                state={"value": "expired"},
            ),
        ),
    )
    api.replies[("POST", VALIDATE_PATH)] = (
        200,
        verdict(ready=True, identities=3, authenticated=2),
    )

    result = run("list")

    assert api.routes() == [
        ("GET", COLLECTION_PATH, None),
        ("POST", VALIDATE_PATH, {"parameters": {}}),
    ]
    assert (result.exit_code, result.output) == (
        0,
        f"ana\tstate=active\tcredentials=yes\trefresh=no\tmarkers=0\thosts={HOST}\trole=tenant-a user\n"
        "bia\tstate=expired\tcredentials=yes\trefresh=yes\tmarkers=2\thosts=none\trole=-\n"
        "ready: 3 identities, 2 authenticated.\n",
    )
    assert CANARY not in result.output


def test_list_without_an_authenticated_identity_is_not_ready_and_still_exits_0(api):
    """``listar nunca falla``: the server's reason is the answer, not a failure."""
    reason = messages.identity_minimum(1)
    api.replies[("GET", COLLECTION_PATH)] = (200, collection())
    api.replies[("POST", VALIDATE_PATH)] = (
        200,
        verdict(ready=False, identities=1, authenticated=0, reason=reason),
    )

    result = run("list")

    assert (result.exit_code, result.output) == (0, f"not ready: {reason}\n")
    assert "No request was sent." in result.output


def test_list_of_a_plugin_that_is_not_loaded_is_not_ready_and_still_exits_0(api):
    """The plugin ships off: its ``409`` is the reason the set cannot be used yet."""
    detail = f"plugin '{PLUGIN}' is not loaded"
    api.replies[("GET", COLLECTION_PATH)] = (200, collection(item("ana")))
    api.replies[("POST", VALIDATE_PATH)] = (409, {"detail": detail})

    result = run("list")

    assert (result.exit_code, result.output) == (
        0,
        f"ana\tstate=active\tcredentials=yes\trefresh=no\tmarkers=0\thosts={HOST}\trole=-\n"
        f"not ready: {detail}\n",
    )


def test_the_listed_line_is_the_one_the_model_renders(api):
    """The columns are ``IdentitySummary.render_line``, rebuilt from the generic JSON.

    A change to the model's line that the CLI does not follow (or the other way round)
    fails here, so ``pwnproxy identity list`` and the plugin's own summary cannot drift.
    """
    api.replies[("GET", COLLECTION_PATH)] = (
        200,
        collection(item("ana", role_note={"value": "tenant-a user"})),
    )
    api.replies[("POST", VALIDATE_PATH)] = (200, verdict(ready=True, identities=2, authenticated=1))

    result = run("list")

    expected = IdentitySummary(
        label="ana",
        role_note="tenant-a user",
        state="active",
        is_anonymous=False,
        has_credentials=True,
        has_refresh_recipe=False,
        seeded_marker_count=0,
        hosts=(HOST,),
    ).render_line()
    assert (result.exit_code, result.output) == (
        0,
        f"{expected}\nready: 2 identities, 1 authenticated.\n",
    )


def test_list_prints_no_credential_even_if_the_server_sent_one(api):
    """The CLI reads the ``set`` flag, never a value, so a leaked value could not be shown."""
    api.replies[("GET", COLLECTION_PATH)] = (
        200,
        collection(
            item(
                "ana",
                cookie={"set": True, "value": CANARY},
                authorization={"set": False, "value": CANARY},
                refresh_body={"set": True, "value": CANARY},
            )
        ),
    )
    api.replies[("POST", VALIDATE_PATH)] = (200, verdict(ready=True, identities=2, authenticated=1))

    result = run("list")

    assert result.exit_code == 0
    assert CANARY not in result.output
    assert "credentials=yes" in result.output
    assert "refresh=no" in result.output


# ------------------------------------------------------------------------ remove


def test_remove_deletes_the_label_as_the_item_id(api):
    """The label is the item id of the collection; a ``204`` prints the confirmation."""
    api.replies[("DELETE", f"{COLLECTION_PATH}/ana")] = (204, None)

    result = run("remove", "ana")

    assert api.routes() == [("DELETE", f"{COLLECTION_PATH}/ana", None)]
    assert (result.exit_code, result.output) == (0, "Identity 'ana' removed.\n")


def test_remove_the_anonymous_identity_prints_the_server_404_and_exits_2(api):
    """It is not an item: the API answers, the CLI does not guess."""
    detail = f"plugin '{PLUGIN}' has no identities 'anonymous'"
    api.replies[("DELETE", f"{COLLECTION_PATH}/anonymous")] = (404, {"detail": detail})

    result = run("remove", "anonymous")

    assert (result.exit_code, result.output) == (2, f"{detail}\n")


# ---------------------------------------------------------------------- add-host


def test_add_host_reads_the_item_fuses_the_hosts_and_patches_the_whole_list(api):
    """Read, fuse, write: the contract has no verb to append to an array."""
    api.replies[("GET", COLLECTION_PATH)] = (200, collection(item("ana", hosts={"value": [HOST]})))
    api.replies[("PATCH", f"{COLLECTION_PATH}/ana")] = (
        200,
        item("ana", hosts={"value": [HOST, API_HOST]}),
    )

    result = run("add-host", "ana", "--host", HOST, "--host", API_HOST)

    assert api.routes() == [
        ("GET", COLLECTION_PATH, None),
        ("PATCH", f"{COLLECTION_PATH}/ana", {"values": {"hosts": [HOST, API_HOST]}}),
    ]
    assert (result.exit_code, result.output) == (
        0,
        f"Identity 'ana' may now be used on: {HOST}, {API_HOST}.\n",
    )


def test_add_host_of_an_unknown_label_is_the_api_404(api):
    """The item is not in the collection: the ``PATCH`` asks and the server says ``404``."""
    detail = f"plugin '{PLUGIN}' has no identities 'nobody'"
    api.replies[("GET", COLLECTION_PATH)] = (200, collection())
    api.replies[("PATCH", f"{COLLECTION_PATH}/nobody")] = (404, {"detail": detail})

    result = run("add-host", "nobody", "--host", HOST)

    assert api.routes() == [
        ("GET", COLLECTION_PATH, None),
        ("PATCH", f"{COLLECTION_PATH}/nobody", {"values": {"hosts": [HOST]}}),
    ]
    assert (result.exit_code, result.output) == (2, f"{detail}\n")


def test_add_host_without_a_host_is_a_usage_error_and_sends_nothing(api):
    """A ``--host`` is the whole point of the verb: Click refuses it with its own ``2``.

    The option name is asserted against the callback signature rather than the
    rich-rendered usage text, which varies by terminal width/ANSI support across
    platforms and CI.
    """
    result = run("add-host", "ana")

    assert (result.exit_code, api.routes()) == (2, [])
    host_param = inspect.signature(cli.identity_add_host).parameters["host"]
    assert "--host" in host_param.default.param_decls


# ------------------------------------------------------------------------ import


def test_import_sends_the_absolute_path_and_prints_the_server_summary(api, tmp_path, monkeypatch):
    """A relative ``--file`` is resolved here: the API may run in another directory."""
    monkeypatch.chdir(tmp_path)
    script = tmp_path / "identities.toml"
    script.write_text(
        '[[identity]]\nlabel = "ana"\nhosts = ["app.client.test"]\n'
        'cookie = "session=${ANA_COOKIE}"\n',
        encoding="utf-8",
    )
    api.replies[("POST", IMPORT_PATH)] = (
        200,
        {
            "plugin": PLUGIN,
            "action": "identities_import",
            "status": "completed",
            "result": {
                "dry_run": False,
                "environment": "prod",
                "identities": [
                    {
                        "label": "ana",
                        "action": "created",
                        "hosts": [HOST],
                        "variables": ["ANA_COOKIE"],
                    },
                    {"label": "bia", "action": "updated", "hosts": [], "variables": []},
                ],
                "variables": ["ANA_COOKIE"],
                "note": messages_import.file_api_process_environment(),
            },
        },
    )

    result = run("import", "--file", "identities.toml")

    assert api.routes() == [
        (
            "POST",
            IMPORT_PATH,
            {"parameters": {"path": str(script.resolve()), "dry_run": False}},
        )
    ]
    assert (result.exit_code, result.output) == (
        0,
        f"ana: created, hosts={HOST}, variables=ANA_COOKIE\n"
        "bia: updated, hosts=none, variables=none\n"
        "environment: prod\n"
        f"{messages_import.file_api_process_environment()}\n"
        f"{script.resolve()}: 2 identit(ies), 1 created, 1 updated.\n",
    )


def test_import_dry_run_sends_the_flag_and_prints_the_header(api, tmp_path):
    path = tmp_path / "identities.toml"
    path.write_text("", encoding="utf-8")
    api.replies[("POST", IMPORT_PATH)] = (
        200,
        {
            "plugin": PLUGIN,
            "action": "identities_import",
            "status": "completed",
            "result": {
                "dry_run": True,
                "environment": None,
                "identities": [
                    {"label": "ana", "action": "created", "hosts": [HOST], "variables": []}
                ],
                "variables": [],
                "note": messages_import.file_api_process_environment(),
            },
        },
    )

    result = run("import", "--file", str(path), "--dry-run")

    assert api.routes() == [
        (
            "POST",
            IMPORT_PATH,
            {"parameters": {"path": str(path.resolve()), "dry_run": True}},
        )
    ]
    assert (result.exit_code, result.output) == (
        0,
        f"{cli.DRY_RUN_HEADER}\n"
        f"ana: created, hosts={HOST}, variables=none\n"
        f"{messages_import.file_api_process_environment()}\n"
        f"{path.resolve()}: 1 identit(ies), 1 created, 0 updated.\n",
    )


def test_import_refusal_shows_the_server_422_and_exits_2(api, tmp_path):
    """A refused file is the plugin's message, verbatim, with the configuration code."""
    path = tmp_path / "identities.toml"
    path.write_text("", encoding="utf-8")
    message = messages_import.file_variable_missing("ana", "cookie", "ANA_COOKIE")
    api.replies[("POST", IMPORT_PATH)] = (
        422,
        {"detail": {"field": "identities", "message": message}},
    )

    result = run("import", "--file", str(path))

    assert (result.exit_code, result.output) == (2, f"identities: {message}\n")


# ------------------------------------------------------------------------ routes


#: What the façade calls, as the routers of the plugin contract declare it. A route that
#: is renamed or moved makes this fail instead of failing at a user's terminal.
CLI_ROUTES = {
    "plugin_config": [
        ("GET", "/api/v1/plugins/{name}/collections/{collection}"),
        ("POST", "/api/v1/plugins/{name}/collections/{collection}"),
        ("PATCH", "/api/v1/plugins/{name}/collections/{collection}/{item_id}"),
        ("DELETE", "/api/v1/plugins/{name}/collections/{collection}/{item_id}"),
        ("POST", "/api/v1/plugins/{name}/actions/{action}"),
    ],
}


def test_every_path_the_cli_calls_exists_in_the_real_router_and_the_plugin_schema():
    missing = []
    for module_name, expected in CLI_ROUTES.items():
        router = importlib.import_module(f"pwnproxy.transport.rest.{module_name}").router
        declared = {(method, route.path) for route in router.routes for method in route.methods}
        missing += [row for row in expected if row not in declared]
    assert missing == []
    assert [spec.name for spec in PLUGIN_SCHEMA.collections] == [cli.COLLECTION]
    assert {cli.VALIDATE_ACTION, cli.IMPORT_ACTION} <= {spec.name for spec in PLUGIN_SCHEMA.actions}
    assert PLUGIN_SCHEMA.plugin == cli.PLUGIN_NAME
