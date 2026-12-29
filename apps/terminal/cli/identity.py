"""``pwnproxy identity`` — the test identities of the authorization matrix, over the API.

The authenticated identities are a collection of the plugin configuration contract
(``/api/v1/plugins/authorization-matrix/collections/identities``), so this module is a
**façade** of five short verbs over the same HTTP routes
:mod:`apps.terminal.cli.plugin_config` calls generically (``pwnproxy plugin config
collection|action``): it repeats none of that machinery and it decides nothing.

Four rules are visible here and must stay visible:

* **the server decides.** Hosts required, one credential header at least, the refresh
  recipe, the four-identity ceiling, the label that cannot change: every rule lives in the
  plugin behind the API. Nothing is checked here before sending, so the CLI, the Web UI and
  the MCP cannot disagree; a refusal is the server's ``detail`` printed verbatim
  (``field: message`` for a validation error) and the command exits ``2``.
* **no credential is ever printed.** A secret arrives as ``{"set": bool}`` and the value is
  not in the response to begin with; what is read here is the ``<key>__set`` flags, so a
  value could not be shown even if the server sent one.
* **listing never fails.** ``identity list`` prints ``not ready: <reason>`` and still exits
  ``0``; the reason is the server's (``validate_identities``, the same gate the matrix runs
  before it sends anything, or the refusal of that action when the plugin is still off).
* **``identity import`` sends an absolute path.** The action reads the file inside the
  *API* process, which may run in another working directory than this shell.

Exit codes: ``0`` success (``list`` included, ready or not); ``1`` when the API cannot be
reached at all or names an invalid base (nothing was decided); ``2`` when the identity
configuration was refused — the API's ``4xx``/``5xx`` ``detail`` is printed on stderr — and
for a usage error of the command (Click's own ``2``). No code of its own for this family:
the CLI speaks 0/1/2 everywhere.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import typer

from apps.terminal.cli.plugin_config import TIMEOUT, _error_text, create_sync_api_client
from pwnproxy.shared.api_client import InvalidApiBaseError

#: Plugin whose collection this façade drives.
PLUGIN_NAME = "authorization-matrix"

#: Name of the collection of authenticated identities.
COLLECTION = "identities"

#: Every route of that plugin, relative to the ``/api/v1`` the client's base URL carries.
BASE_PATH = f"/plugins/{PLUGIN_NAME}"

#: Path of the collection (items are addressed by their label, which is their ``id``).
COLLECTION_PATH = f"{BASE_PATH}/collections/{COLLECTION}"

#: Action that reports whether the stored identities are enough to run a matrix job.
VALIDATE_ACTION = "validate_identities"

#: Action that imports the versioned TOML file (``full`` scope; reads the API's env).
IMPORT_ACTION = "identities_import"

#: Header of a dry run: nothing was written, and that is the point.
DRY_RUN_HEADER = "Dry run: nothing was written."

identity_app = typer.Typer(
    name="identity",
    help="Register test identities for the authorization matrix (anonymous plus up to four).",
    no_args_is_help=True,
)


# --------------------------------------------------------------------- plumbing


class _Refused(Exception):
    """The API answered ``4xx``/``5xx``; :attr:`message` is the server's reason."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def _client() -> httpx.Client:
    """Build the API client (``full`` token). Tests replace this factory.

    The ``full`` token is the one that may write a secret; the MCP, which holds the
    ``agent`` token, deliberately cannot.

    Raises:
        typer.Exit: ``1`` after printing the reason, when the environment names an
            invalid API base or port (no traceback).
    """
    try:
        return create_sync_api_client(timeout=TIMEOUT)
    except InvalidApiBaseError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from None


def _request(client: httpx.Client, method: str, path: str, **kwargs: Any) -> Any:
    """Send one request and return its JSON body (``None`` for a ``204``).

    Raises:
        typer.Exit: ``1`` after printing the reason when there is no answer at all.
        _Refused: The API refused the request; the message is the server's.
    """
    try:
        response = client.request(method, path, **kwargs)
    except httpx.HTTPError as exc:
        address = str(client.base_url).rstrip("/")
        typer.echo(
            f"Cannot reach the pwnproxy API at {address} "
            f"({exc.__class__.__name__}: {exc}) — is it running?",
            err=True,
        )
        raise typer.Exit(1) from None
    if response.status_code >= 400:
        raise _Refused(_error_text(response))
    if response.status_code == 204:
        return None
    return response.json()


def _call(client: httpx.Client, method: str, path: str, **kwargs: Any) -> Any:
    """Send one request; a refusal prints the server's reason and exits ``2``.

    Raises:
        typer.Exit: ``2`` for a refused configuration (the ``detail`` as it came, no
            traceback), ``1`` when the API cannot be reached.
    """
    try:
        return _request(client, method, path, **kwargs)
    except _Refused as refused:
        typer.echo(refused.message, err=True)
        raise typer.Exit(2) from None


def _entry_path(label: str) -> str:
    """Path of one identity, quoted so a label with a space or a slash is one segment."""
    return f"{COLLECTION_PATH}/{quote(label, safe='')}"


# --------------------------------------------------------------------- rendering


def _value(values: dict[str, Any], key: str, default: Any = None) -> Any:
    """Return the ``value`` of one rendered item field (``default`` when absent).

    A secret is rendered as ``{"set": bool}`` and has no ``value``, so this returns the
    default for it: a secret is never read out of the response.
    """
    entry = values.get(key)
    if not isinstance(entry, dict):
        return default
    return entry.get("value", default)


def _is_set(values: dict[str, Any], key: str) -> bool:
    """Whether a secret field of the rendered item reports ``set``."""
    entry = values.get(key)
    return isinstance(entry, dict) and entry.get("set") is True


def _describe_hosts(hosts: list[str]) -> str:
    """Readable list of hosts (``none`` when empty), the way the messages write it."""
    return ", ".join(hosts) or "none"


def _identity_line(values: dict[str, Any]) -> str:
    """Render one identity as the tab-separated line the model's summary renders.

    Rebuilt from the generic ``{"value": …}`` / ``{"set": bool}`` rendering, so it says
    whether a credential or a refresh recipe is stored and never what they hold: the same
    columns as ``IdentitySummary.render_line`` in the plugin.
    """
    credentials = "yes" if _is_set(values, "cookie") or _is_set(values, "authorization") else "no"
    refresh = "yes" if _value(values, "refresh_url") else "no"
    markers = _value(values, "markers") or []
    hosts = _value(values, "hosts") or []
    return (
        f"{_value(values, 'label', '')}\t"
        f"state={_value(values, 'state', '')}\t"
        f"credentials={credentials}\t"
        f"refresh={refresh}\t"
        f"markers={len(markers)}\t"
        f"hosts={_describe_hosts(hosts)}\t"
        f"role={_value(values, 'role_note') or '-'}"
    )


def _readiness(client: httpx.Client) -> str:
    """Return the closing line of ``list``: the server's verdict on the stored identities.

    The ``validate_identities`` action is the same gate the matrix runs before sending a
    request, and it is the only thing that can say whether the set is one a job may use.
    The plugin ships **off**: until it is turned on that action answers ``409``, and the
    truthful closing line is then ``not ready: plugin 'authorization-matrix' is not
    loaded`` — the set is not usable yet, and listing still exits ``0``.
    """
    try:
        answer = _request(
            client, "POST", f"{BASE_PATH}/actions/{VALIDATE_ACTION}", json={"parameters": {}}
        )
    except _Refused as refused:
        return f"not ready: {refused.message}"
    verdict = answer.get("result") if isinstance(answer, dict) else None
    verdict = verdict if isinstance(verdict, dict) else {}
    if not verdict.get("ready"):
        return f"not ready: {verdict.get('reason') or 'the server gave no reason'}"
    return (
        f"ready: {verdict.get('identities')} identities, "
        f"{verdict.get('authenticated')} authenticated."
    )


def _identity_values(
    *,
    label: str,
    role_note: str,
    host: list[str] | None,
    cookie: list[str] | None,
    authorization: str | None,
    marker: list[str] | None,
    refresh_method: str | None,
    refresh_url: str | None,
    refresh_body: str | None,
    refresh_extract: str | None,
) -> dict[str, Any]:
    """Build the flat values of a new identity, in the order the schema declares them.

    ``label``, ``role_note`` and ``hosts`` always travel: an empty ``hosts`` list is the
    plugin's own ``422`` ("declares no host..."), a better message than a missing field.
    Every other key travels only when the command line named it, so a key the operator did
    not mention is not written; no value is defaulted here (the schema owns the defaults).
    """
    values: dict[str, Any] = {
        "label": label,
        "role_note": role_note,
        "hosts": list(host or []),
    }
    joined = "; ".join(part.strip() for part in cookie or [] if part.strip())
    if joined:
        values["cookie"] = joined
    if authorization and authorization.strip():
        values["authorization"] = authorization.strip()
    if marker:
        values["markers"] = list(marker)
    if refresh_method is not None:
        values["refresh_method"] = refresh_method
    if refresh_url is not None:
        values["refresh_url"] = refresh_url
    if refresh_body is not None:
        values["refresh_body"] = refresh_body
    if refresh_extract is not None:
        values["refresh_extract"] = refresh_extract
    return values


def _import_line(item: dict[str, Any]) -> str:
    """One line of the import summary: the label, what happened, its hosts and variables."""
    variables = ", ".join(item.get("variables") or []) or "none"
    hosts = _describe_hosts(item.get("hosts") or [])
    return f"{item.get('label', '')}: {item.get('action', '')}, hosts={hosts}, variables={variables}"


def _report_import(result: dict[str, Any], path: Path) -> None:
    """Print the summary of an import: one line per label, the setting, then the totals.

    The ``note`` line is the server's own warning that the ``${VAR}`` references were
    resolved in the API process, and it is printed as it came: a client that ran in
    another shell or another machine must not be led to believe its own variables were
    used.
    """
    if result.get("dry_run"):
        typer.echo(DRY_RUN_HEADER)
    items = result.get("identities") or []
    for item in items:
        typer.echo(_import_line(item))
    if result.get("environment"):
        typer.echo(f"environment: {result['environment']}")
    if result.get("note"):
        typer.echo(str(result["note"]))
    created = sum(1 for item in items if item.get("action") == "created")
    typer.echo(
        f"{path}: {len(items)} identit(ies), {created} created, {len(items) - created} updated."
    )


# ---------------------------------------------------------------------- commands


@identity_app.command("add")
def identity_add(
    label: str = typer.Option(
        ..., "--label", help="Unique label recorded in findings and audit."
    ),
    role_note: str = typer.Option(
        "", "--role-note", help="What this role is (admin, tenant-b user...)."
    ),
    host: list[str] | None = typer.Option(
        None,
        "--host",
        help=(
            "Host whose traffic may carry this identity's credentials "
            "('host' or 'host:port', no scheme, no wildcard); repeatable."
        ),
    ),
    cookie: list[str] | None = typer.Option(
        None, "--cookie", help="Cookie header value; repeatable, joined with '; '."
    ),
    authorization: str | None = typer.Option(
        None, "--authorization", help="Authorization header value (Bearer ...)."
    ),
    marker: list[str] | None = typer.Option(
        None, "--marker", help="Value only this identity owns; repeatable."
    ),
    refresh_method: str | None = typer.Option(
        None, "--refresh-method", help="Refresh HTTP method (POST, GET, PUT, PATCH)."
    ),
    refresh_url: str | None = typer.Option(
        None, "--refresh-url", help="Refresh endpoint URL (a host this identity declares)."
    ),
    refresh_body: str | None = typer.Option(None, "--refresh-body", help="Refresh request body."),
    refresh_extract: str | None = typer.Option(
        None, "--refresh-extract", help="JSON field holding the new credential."
    ),
) -> None:
    """Register an authenticated test identity of the audited tenant.

    At least one ``--host`` is required: the identity's credentials are only ever sent to
    the hosts it declares. The limits (label, role note, credential length, hosts, markers,
    the refresh recipe), the four-identity ceiling and the "one credential header at
    least" rule are the plugin's and are reported by the API; this command validates
    nothing on its own.
    """
    values = _identity_values(
        label=label,
        role_note=role_note,
        host=host,
        cookie=cookie,
        authorization=authorization,
        marker=marker,
        refresh_method=refresh_method,
        refresh_url=refresh_url,
        refresh_body=refresh_body,
        refresh_extract=refresh_extract,
    )
    client = _client()
    try:
        created = _call(client, "POST", COLLECTION_PATH, json={"values": values})
        collection = _call(client, "GET", COLLECTION_PATH)
    finally:
        client.close()

    typer.echo(
        f"Identity '{created['id']}' registered "
        f"({len(collection['items'])} of {collection['max_items']} authenticated identities in "
        f"use)."
    )
    typer.echo(
        f"Hosts: {_describe_hosts(_value(created['values'], 'hosts') or [])} "
        f"(credentials are sent nowhere else)."
    )


@identity_app.command("list")
def identity_list() -> None:
    """List identities by label, state and hosts; credential values are never shown.

    One tab-separated line per authenticated identity — the anonymous one is built in and
    is not an item of the collection, so it is not listed — and a closing line with the
    server's verdict on whether the set is enough to run a matrix job. Always exits ``0``:
    a set that is not ready is the answer, not a failure.
    """
    client = _client()
    try:
        collection = _call(client, "GET", COLLECTION_PATH)
        for item in collection["items"]:
            typer.echo(_identity_line(item["values"]))
        closing = _readiness(client)
    finally:
        client.close()
    typer.echo(closing)


@identity_app.command("remove")
def identity_remove(
    label: str = typer.Argument(..., help="Label to delete (the anonymous one is not an item)."),
) -> None:
    """Delete an authenticated identity.

    The label is the item id of the collection; the anonymous identity has no item, so
    removing it is the API's ``404``.
    """
    client = _client()
    try:
        _call(client, "DELETE", _entry_path(label))
    finally:
        client.close()
    typer.echo(f"Identity '{label}' removed.")


@identity_app.command("add-host")
def identity_add_host(
    label: str = typer.Argument(..., help="Identity to complete."),
    host: list[str] = typer.Option(
        ...,
        "--host",
        help="Host to allow ('host' or 'host:port', no scheme, no wildcard); repeatable.",
    ),
) -> None:
    """Add hosts to an identity without re-entering its credentials.

    Read, fuse, write: the contract has no "append to an array" verb, so the hosts the
    item already declares are read from the collection and the whole list goes back in a
    partial ``PATCH``. The fuse only keeps a value that is already there from travelling
    again; canonicalising, completing and de-duplicating the list is the server's job.

    A label the collection does not hold is not reported here: the ``PATCH`` carries the
    new hosts and the API answers ``404`` naming it.
    """
    client = _client()
    try:
        collection = _call(client, "GET", COLLECTION_PATH)
        current = next((item for item in collection["items"] if item["id"] == label), None)
        declared = list(_value(current["values"], "hosts") or []) if current else []
        merged = list(dict.fromkeys([*declared, *host]))
        updated = _call(
            client,
            "PATCH",
            _entry_path(label),
            json={"values": {"hosts": merged}},
        )
    finally:
        client.close()
    hosts = _value(updated["values"], "hosts") or []
    typer.echo(f"Identity '{label}' may now be used on: {_describe_hosts(hosts)}.")


@identity_app.command("import")
def identity_import(
    file: Path = typer.Option(
        ...,
        "--file",
        help="TOML file of identities whose credentials are ${VAR} references.",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Report what would change without writing anything.",
    ),
) -> None:
    """Create or complete identities from a versioned TOML file.

    The file is meant to be committed: it declares hosts, markers and the refresh recipe
    and carries **no secret** — every credential is a ``${VAR}`` reference resolved from
    the environment of the **API** process, not of this command, and the printed summary
    says so. The path is resolved to an absolute one first: the API may run in another
    directory, so a relative path would name a different file (or none) there.

    The import is all or nothing, and a label that already exists is completed with the
    fields the file declares (the cookie a pipeline rotates replaces the stored one).
    ``--dry-run`` writes nothing.
    """
    path = file.resolve()
    client = _client()
    try:
        answer = _call(
            client,
            "POST",
            f"{BASE_PATH}/actions/{IMPORT_ACTION}",
            json={"parameters": {"path": str(path), "dry_run": dry_run}},
        )
    finally:
        client.close()
    _report_import(answer.get("result") or {}, path)


__all__ = ["COLLECTION", "PLUGIN_NAME", "identity_app"]
