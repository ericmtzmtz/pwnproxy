"""The versioned identity file of the CI channel.

The ``identity import --file <path>`` CLI command and the ``identities_import`` action run
this **same** function, so a pipeline and a click of the Web UI cannot disagree. The
format is TOML read with :mod:`tomllib` (no new dependency) and it is a *file to
version*: it carries **no secret**, only ``${VAR}`` references resolved from the
environment of the process that imports (the CLI's or the API's).

What this module guarantees, in the order it checks it:

* **the keys are the published ones** (:data:`FILE_FIELDS`): a ``cookee`` is refused by
  name instead of importing the identity without that credential, and ``state`` is
  refused because the product calculates it;
* **a literal in a secret field is a configuration error** that names the identity and
  the field and never the value;
* **an absent variable** names identity, field and variable, with nothing written and
  nothing sent;
* **an existing label is completed, not duplicated.** The expected use is running the
  same file from every pipeline run, so a label already in the store is **updated** with
  the fields the file declares, through the store's own merge
  (:func:`pwnproxy.plugins.scanners.authorization_matrix.identities.store_merge.merged_identity`:
  validated before writing, a non-empty credential revives an expired identity). The
  summary says which labels were created and which were updated;
* **all or nothing**: the whole file is validated and every identity built before the
  first row is touched, and the rows (with ``environment``) are written in one
  transaction by :mod:`pwnproxy.plugins.scanners.authorization_matrix.identities.store_import`;
* **a dry run writes nothing**. It still *reads* the store, because telling a create
  from an update needs the stored labels.

The summary carries labels, hosts, variable **names** and the value of ``environment`` —
never a credential, a body or a marker. ``environment`` is not secret and the spec asks
for its value. Auditing a confirmed write is the configuration service's job (the core's
``_audit`` names the changed fields and never a value); this module writes no audit log
of its own.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pwnproxy.plugins.scanners.authorization_matrix import messages_identity, messages_import
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities import file_document
from pwnproxy.plugins.scanners.authorization_matrix.identities import file_references as references
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import (
    ANONYMOUS_LABEL,
    MAX_AUTHENTICATED,
    TestIdentity,
)
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore
from pwnproxy.plugins.scanners.authorization_matrix.identities.store_import import write_imported
from pwnproxy.plugins.scanners.authorization_matrix.identities.store_writes import (
    CREDENTIAL_FIELDS,
    RECIPE_FIELDS,
    merged_identity,
)

#: Fields of an identity a file may write, in the order the plugin's published schema
#: declares them. The schema mirrors this tuple: add a field in both places together.
FILE_FIELDS: tuple[str, ...] = (
    "label",
    "role_note",
    "hosts",
    "cookie",
    "authorization",
    "markers",
    "refresh_method",
    "refresh_url",
    "refresh_body",
    "refresh_extract",
)

#: Fields the product calculates and a file may not write.
READ_ONLY_FIELDS: tuple[str, ...] = ("state",)

#: Array fields; everything else is text.
LIST_FIELDS = ("hosts", "markers")

#: Fields that admit a credential, and the two of them that are plain headers.
SECRET_FIELDS = ("cookie", "authorization", "refresh_body")
HEADER_FIELDS = ("cookie", "authorization")

#: Fields copied through untouched: everything except the label and the secrets.
PLAIN_FIELDS = tuple(key for key in FILE_FIELDS if key not in (*SECRET_FIELDS, "label"))


@dataclass(frozen=True)
class ImportedIdentity:
    """One identity of the file: what was (or would be) written, in the clear."""

    label: str
    hosts: tuple[str, ...]
    action: str
    variables: tuple[str, ...]


@dataclass(frozen=True)
class ImportSummary:
    """What an import wrote, or would write with ``dry_run``. Never a value."""

    identities: tuple[ImportedIdentity, ...]
    variables: tuple[str, ...]
    environment: str | None
    dry_run: bool
    revived: tuple[str, ...]

    def as_result(self) -> dict[str, Any]:
        """Render the summary as the JSON result of the ``identities_import`` action."""
        return {
            "dry_run": self.dry_run,
            "environment": self.environment,
            "identities": [
                {
                    "label": item.label,
                    "action": item.action,
                    "hosts": list(item.hosts),
                    "variables": list(item.variables),
                }
                for item in self.identities
            ],
            "variables": list(self.variables),
            "note": messages_import.file_api_process_environment(),
        }


@dataclass(frozen=True)
class _Planned:
    """One validated identity of the file, with what the summary needs to report."""

    identity: TestIdentity
    exists: bool
    variables: tuple[str, ...]
    revived: bool


def import_identities(store: IdentityStore, path: Path, *, dry_run: bool = False) -> ImportSummary:
    """Create or complete the identities of ``path``, all or nothing.

    Args:
        store: Open identity store (the plugin's live one, or the one of this call).
        path: TOML file to import; its ``${VAR}`` references are read from the
            environment of **this** process.
        dry_run: Validate and report without writing anything.

    Returns:
        The summary of what was written, or would be.

    Raises:
        IdentityConfigurationError: the file cannot be read, a key is unknown or
            read-only, a secret is a literal, a variable is absent, an identity breaks a
            rule of the model or of the store, or the file would leave more than four
            authenticated identities. Nothing is written in any of those cases.
    """
    document = file_document.document(path)
    environment = file_document.environment(document)
    stored = {identity.label: identity for identity in store.list() if not identity.is_anonymous}
    planned: list[_Planned] = []
    seen: set[str] = set()
    for position, row in enumerate(file_document.rows(document), start=1):
        planned.append(_planned(position, row, stored, seen))
    _refuse_overflow(planned, stored)
    summary = _summary(planned, environment, dry_run)
    if dry_run:
        return summary
    write_imported(store, [(item.identity, item.exists) for item in planned], environment)
    return summary


def _summary(planned: Sequence[_Planned], environment: str | None, dry_run: bool) -> ImportSummary:
    """Summarise the plan: labels, hosts, variable names, environment and revivals."""
    return ImportSummary(
        identities=tuple(
            ImportedIdentity(
                label=item.identity.label,
                hosts=item.identity.hosts,
                action="updated" if item.exists else "created",
                variables=item.variables,
            )
            for item in planned
        ),
        variables=tuple(dict.fromkeys(name for item in planned for name in item.variables)),
        environment=environment,
        dry_run=dry_run,
        revived=tuple(item.identity.label for item in planned if item.revived),
    )


def _planned(
    position: int, row: Mapping[str, Any], stored: Mapping[str, TestIdentity], seen: set[str]
) -> _Planned:
    """Validate one entry of the file and build the identity it would write."""
    label = _label(position, row)
    if label in seen:
        raise IdentityConfigurationError(messages_import.file_duplicate_label(label))
    seen.add(label)
    _check_keys(label, row)
    _check_types(label, row)
    values, variables = _resolved(label, row)
    current = stored.get(label)
    identity = merged_identity(current, values) if current is not None else _created(label, values)
    revived = current is not None and current.state == "expired" and identity.state == "active"
    return _Planned(identity=identity, exists=current is not None, variables=variables, revived=revived)


def _created(label: str, values: Mapping[str, Any]) -> TestIdentity:
    """Build the identity a new label creates, with the rules of the store's ``add``."""
    identity = TestIdentity(
        label=label,
        role_note=str(values.get("role_note") or ""),
        credential_headers={
            header: values[key] for key, header in CREDENTIAL_FIELDS.items() if values.get(key)
        },
        refresh_recipe=_recipe(values),
        seeded_markers=tuple(values.get("markers") or ()),
        hosts=tuple(values.get("hosts") or ()),
    )
    if not identity.has_credentials:
        raise IdentityConfigurationError(messages_identity.identity_missing_credentials(label))
    if not identity.has_hosts:
        raise IdentityConfigurationError(messages_identity.identity_missing_hosts(label))
    return identity


def _recipe(values: Mapping[str, Any]) -> dict[str, Any] | None:
    """The refresh recipe of an entry, or ``None`` when it has neither URL nor extractor."""
    recipe = {slot: str(values[key]).strip() for key, slot in RECIPE_FIELDS.items() if values.get(key)}
    return recipe if recipe.get("url") or recipe.get("extract") else None


def _resolved(label: str, row: Mapping[str, Any]) -> tuple[dict[str, Any], tuple[str, ...]]:
    """The values of one entry, with its secret fields resolved from the environment."""
    values = {key: row[key] for key in PLAIN_FIELDS if key in row}
    used: list[str] = []
    for field in HEADER_FIELDS:
        if field in row:
            values[field], names = references.header(label, field, row[field])
            used.extend(names)
    if "refresh_body" in row:
        values["refresh_body"], names = references.body(label, row["refresh_body"])
        used.extend(names)
    return values, tuple(dict.fromkeys(used))


def _refuse_overflow(planned: Sequence[_Planned], stored: Mapping[str, TestIdentity]) -> None:
    """Refuse a file that would leave more than four authenticated identities (v1)."""
    labels = {item.identity.label for item in planned}
    kept = sum(1 for label in stored if label not in labels)
    for position, item in enumerate(planned, start=1):
        if kept + position > MAX_AUTHENTICATED:
            raise IdentityConfigurationError(
                messages_identity.identity_maximum(item.identity.label, MAX_AUTHENTICATED)
            )


def _label(position: int, row: Mapping[str, Any]) -> str:
    """The label of one entry: required, text, and never the reserved one."""
    label = row.get("label")
    if not isinstance(label, str) or not label.strip():
        raise IdentityConfigurationError(messages_import.file_label_missing(position))
    if label == ANONYMOUS_LABEL:
        raise IdentityConfigurationError(messages_identity.identity_anonymous_reserved())
    return label


def _check_keys(label: str, row: Mapping[str, Any]) -> None:
    """Refuse by name a key the plugin does not publish, or a read-only field."""
    for key in sorted(row):
        if key in FILE_FIELDS:
            continue
        if key in READ_ONLY_FIELDS:
            raise IdentityConfigurationError(messages_import.file_key_read_only(label, key))
        raise IdentityConfigurationError(messages_import.file_key_unknown(label, key, FILE_FIELDS))


def _check_types(label: str, row: Mapping[str, Any]) -> None:
    """Refuse a value of the wrong TOML type before the model reads it."""
    for key in FILE_FIELDS:
        if key not in row:
            continue
        value = row[key]
        if key in LIST_FIELDS:
            if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
                raise IdentityConfigurationError(messages_import.file_value_not_a_list(label, key))
        elif not isinstance(value, str):
            raise IdentityConfigurationError(messages_import.file_value_not_a_string(label, key))
