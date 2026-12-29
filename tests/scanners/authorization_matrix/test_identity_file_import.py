"""The versioned identity file of the CI channel.

One rule per test, each with its negative: a literal credential, an absent variable, an
unknown key, an identity that breaks a rule of the model, a file that would grow the
store past four authenticated identities, and a dry run. Every test opens its own store
in ``tmp_path`` and every credential comes from ``monkeypatch.setenv``, because that is
the only place a value may live.

Two invariants are checked in more than one test on purpose: **nothing is written** when
the file is refused (labels, credentials and settings are compared), and **no canary
reaches a channel** (the summary, the log) while the store does hold it, so a search
over an empty surface cannot prove anything.
"""

from __future__ import annotations

import json
import logging

import pytest

from pwnproxy.plugins.scanners.authorization_matrix import (
    ENVIRONMENTS,
    messages_identity,
    messages_import,
)
from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.file_import import (
    FILE_FIELDS,
    import_identities,
)
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore

HOST = "app.client.test"
SECOND_HOST = "api.client.test"
MARKER = "qa+marker-7f3a@example.test"
SECOND_MARKER = "qa+marker-2b1c@example.test"
ANA_COOKIE = "ana-SECRET-CANARY-COOKIE"
ANA_REFRESH = "ana-SECRET-CANARY-REFRESH"
BIA_TOKEN = "bia-SECRET-CANARY-TOKEN"
CANARIES = (ANA_COOKIE, ANA_REFRESH, BIA_TOKEN)
ENVIRONMENT_VARIABLES = {"ANA_COOKIE": ANA_COOKIE, "ANA_REFRESH": ANA_REFRESH, "BIA_TOKEN": BIA_TOKEN}

FULL_FILE = """
environment = "staging"

[[identity]]
label = "ana"
role_note = "tenant-a user"
hosts = ["app.client.test"]
cookie = "session=${ANA_COOKIE}"
markers = ["qa+marker-7f3a@example.test"]
refresh_method = "POST"
refresh_url = "https://app.client.test/token"
refresh_body = "grant_type=refresh_token&refresh_token=${ANA_REFRESH}"
refresh_extract = "access_token"

[[identity]]
label = "bia"
hosts = ["app.client.test", "api.client.test"]
authorization = "Bearer ${BIA_TOKEN}"
markers = ["qa+marker-2b1c@example.test"]
"""

ANA_FILE = """
[[identity]]
label = "ana"
hosts = ["app.client.test"]
cookie = "session=${ANA_COOKIE}"
"""

#: An entry with no credential yet: the test appends the line under test.
ANA_HEAD = """
[[identity]]
label = "ana"
hosts = ["app.client.test"]
"""


def write(tmp_path, text: str, name: str = "identities.toml"):
    """Write a file to import and return its path."""
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def export(monkeypatch, **overrides: str) -> None:
    """Set the variables the file references (each test names only the ones it needs)."""
    for name, value in {**ENVIRONMENT_VARIABLES, **overrides}.items():
        monkeypatch.setenv(name, value)


def store_of(tmp_path) -> IdentityStore:
    """The store of one test."""
    return IdentityStore(tmp_path / "identities.db")


def stored(tmp_path) -> dict[str, TestIdentity]:
    """Every identity of the store, by label."""
    store = store_of(tmp_path)
    try:
        return {identity.label: identity for identity in store.list()}
    finally:
        store.close()


def settings_of(tmp_path) -> dict[str, str]:
    """The settings stored in ``identities.db``."""
    store = store_of(tmp_path)
    try:
        return store.read_settings()
    finally:
        store.close()


def store_with(tmp_path, *identities: TestIdentity) -> None:
    """Seed the store directly, so the test starts from a known state without an import."""
    store = store_of(tmp_path)
    try:
        for identity in identities:
            store.add(identity)
    finally:
        store.close()


def run(tmp_path, path, *, dry_run: bool = False):
    """Run the import the way the action does, on this test's store."""
    store = store_of(tmp_path)
    try:
        return import_identities(store, path, dry_run=dry_run)
    finally:
        store.close()


def plan_of(summary) -> list[tuple]:
    """What the summary says per identity: label, action, hosts and variable names."""
    return [(item.label, item.action, item.hosts, item.variables) for item in summary.identities]


def test_a_versioned_file_creates_two_identities(tmp_path, monkeypatch):
    export(monkeypatch)
    path = write(tmp_path, FULL_FILE)

    summary = run(tmp_path, path)

    identities = stored(tmp_path)
    ana = identities.get("ana")
    bia = identities.get("bia")
    assert ana is not None
    assert bia is not None
    assert (
        sorted(identities),
        ana.hosts,
        dict(ana.credential_headers),
        dict(ana.refresh_recipe or {}),
        ana.seeded_markers,
        bia.hosts,
        dict(bia.credential_headers),
        bia.seeded_markers,
        settings_of(tmp_path),
        (
            plan_of(summary),
            summary.variables,
            summary.environment,
            summary.dry_run,
            summary.revived,
        ),
        [canary for canary in CANARIES if canary in json.dumps(summary.as_result())],
    ) == (
        ["ana", "anonymous", "bia"],
        (HOST,),
        {"Cookie": f"session={ANA_COOKIE}"},
        {
            "method": "POST",
            "url": f"https://{HOST}/token",
            "body": f"grant_type=refresh_token&refresh_token={ANA_REFRESH}",
            "extract": "access_token",
        },
        (MARKER,),
        (HOST, SECOND_HOST),
        {"Authorization": f"Bearer {BIA_TOKEN}"},
        (SECOND_MARKER,),
        {"environment": "staging"},
        (
            [
                ("ana", "created", (HOST,), ("ANA_COOKIE", "ANA_REFRESH")),
                ("bia", "created", (HOST, SECOND_HOST), ("BIA_TOKEN",)),
            ],
            ("ANA_COOKIE", "ANA_REFRESH", "BIA_TOKEN"),
            "staging",
            False,
            (),
        ),
        [],
    )


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (
            'cookie = "session=LITERAL-SECRET-COOKIE"',
            messages_import.file_header_not_a_reference("ana", "cookie"),
        ),
        (
            'authorization = "Bearer LITERAL-SECRET-TOKEN"',
            messages_import.file_header_not_a_reference("ana", "authorization"),
        ),
        (
            'refresh_body = "grant_type=password&password=LITERAL-SECRET"',
            messages_import.file_body_without_reference("ana"),
        ),
    ],
)
def test_a_literal_in_a_secret_field_is_refused_and_nothing_is_written(
    tmp_path, monkeypatch, line, expected
):
    export(monkeypatch)
    path = write(tmp_path, ANA_HEAD + line + "\n")

    with pytest.raises(IdentityConfigurationError) as error:
        run(tmp_path, path)

    assert (
        str(error.value),
        sorted(stored(tmp_path)),
        "LITERAL-SECRET" in str(error.value),
    ) == (expected, ["anonymous"], False)


def test_a_missing_variable_names_identity_field_and_variable(tmp_path, monkeypatch):
    export(monkeypatch)
    monkeypatch.delenv("ANA_COOKIE", raising=False)
    path = write(tmp_path, ANA_FILE)

    with pytest.raises(IdentityConfigurationError) as error:
        run(tmp_path, path)

    assert (
        str(error.value),
        sorted(stored(tmp_path)),
        settings_of(tmp_path),
    ) == (
        messages_import.file_variable_missing("ana", "cookie", "ANA_COOKIE"),
        ["anonymous"],
        {},
    )


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        (
            'label = "bia"\nhosts = []\ncookie = "session=${ANA_COOKIE}"',
            messages_identity.identity_missing_hosts("bia"),
        ),
        (
            'label = "anonymous"\nhosts = ["app.client.test"]\ncookie = "session=${ANA_COOKIE}"',
            messages_identity.identity_anonymous_reserved(),
        ),
        (
            'label = "bia"\nhosts = ["app.client.test"]\ncookie = "session=${ANA_COOKIE}"\n'
            'refresh_url = "https://other.client.test/token"\nrefresh_extract = "token"',
            messages_identity.refresh_host_refused("bia", "other.client.test"),
        ),
    ],
)
def test_one_invalid_identity_writes_none_of_them(tmp_path, monkeypatch, entry, expected):
    export(monkeypatch)
    path = write(tmp_path, ANA_FILE + "\n[[identity]]\n" + entry + "\n")

    with pytest.raises(IdentityConfigurationError) as error:
        run(tmp_path, path)

    assert (str(error.value), sorted(stored(tmp_path)), settings_of(tmp_path)) == (
        expected,
        ["anonymous"],
        {},
    )


def test_an_unknown_key_is_named_instead_of_importing_the_identity(tmp_path, monkeypatch):
    export(monkeypatch)
    path = write(tmp_path, ANA_FILE + 'cookee = "session=${ANA_COOKIE}"\n')

    with pytest.raises(IdentityConfigurationError) as error:
        run(tmp_path, path)

    expected = messages_import.file_key_unknown("ana", "cookee", FILE_FIELDS)
    assert (
        str(error.value),
        "cookee" in str(error.value),
        sorted(stored(tmp_path)),
    ) == (expected, True, ["anonymous"])


def test_a_file_that_is_not_a_document_is_refused_before_touching_the_store(tmp_path, monkeypatch):
    export(monkeypatch)
    broken = write(tmp_path, '[[identity]\nlabel = "ana"\n', "broken.toml")
    top_key = write(tmp_path, 'identities = ["ana"]\n', "top-key.toml")
    not_an_array = write(tmp_path, 'identity = "ana"\n', "not-an-array.toml")
    environment = write(tmp_path, 'environment = "production"\n', "environment.toml")
    read_only = write(tmp_path, ANA_FILE + 'state = "expired"\n', "read-only.toml")
    wrong_type = write(
        tmp_path,
        ANA_FILE.replace('hosts = ["app.client.test"]', 'hosts = "app.client.test"'),
        "hosts.toml",
    )
    cases = {
        "missing": tmp_path / "nobody.toml",
        "broken": broken,
        "top-key": top_key,
        "not-an-array": not_an_array,
        "environment": environment,
        "read-only": read_only,
        "wrong-type": wrong_type,
    }

    refused = {}
    for name, path in cases.items():
        with pytest.raises(IdentityConfigurationError) as error:
            run(tmp_path, path)
        refused[name] = str(error.value)

    assert (refused, sorted(stored(tmp_path))) == (
        {
            "missing": messages_import.file_unreadable(str(tmp_path / "nobody.toml")),
            "broken": messages_import.file_unreadable(str(broken)),
            "top-key": messages_import.file_top_key_unknown("identities", ("identity", "environment")),
            "not-an-array": messages_import.file_identities_not_an_array("identity"),
            "environment": messages_import.file_environment_unknown("production", ENVIRONMENTS),
            "read-only": messages_import.file_key_read_only("ana", "state"),
            "wrong-type": messages_import.file_value_not_a_list("ana", "hosts"),
        },
        ["anonymous"],
    )


def test_a_dry_run_writes_nothing(tmp_path, monkeypatch):
    export(monkeypatch)
    store_with(tmp_path, TestIdentity(label="bia", credential_headers={"Cookie": "session=old"}, hosts=(HOST,)))
    path = write(tmp_path, FULL_FILE)

    summary = run(tmp_path, path, dry_run=True)

    identities = stored(tmp_path)
    assert (
        sorted(identities),
        dict(identities["bia"].credential_headers),
        settings_of(tmp_path),
        (
            plan_of(summary),
            summary.variables,
            summary.environment,
            summary.dry_run,
        ),
        [canary for canary in CANARIES if canary in json.dumps(summary.as_result())],
    ) == (
        ["anonymous", "bia"],
        {"Cookie": "session=old"},
        {},
        (
            [
                ("ana", "created", (HOST,), ("ANA_COOKIE", "ANA_REFRESH")),
                ("bia", "updated", (HOST, SECOND_HOST), ("BIA_TOKEN",)),
            ],
            ("ANA_COOKIE", "ANA_REFRESH", "BIA_TOKEN"),
            "staging",
            True,
        ),
        [],
    )


def test_an_existing_label_is_completed_instead_of_duplicated(tmp_path, monkeypatch):
    export(monkeypatch)
    path = write(tmp_path, ANA_FILE)
    run(tmp_path, path)
    monkeypatch.setenv("ANA_COOKIE", "rotated-SECRET-CANARY-COOKIE")
    summary = run(tmp_path, path)

    identities = stored(tmp_path)
    assert (
        sorted(identities),
        dict(identities["ana"].credential_headers),
        (plan_of(summary), summary.revived),
    ) == (
        ["ana", "anonymous"],
        {"Cookie": "session=rotated-SECRET-CANARY-COOKIE"},
        ([("ana", "updated", (HOST,), ("ANA_COOKIE",))], ()),
    )


def test_a_file_cannot_grow_the_store_past_four_authenticated_identities(tmp_path, monkeypatch):
    export(monkeypatch)
    store_with(
        tmp_path,
        *(
            TestIdentity(label=label, credential_headers={"Cookie": f"session={label}"}, hosts=(HOST,))
            for label in ("bia", "caro", "dora")
        ),
    )
    fits = write(tmp_path, ANA_FILE, "fits.toml")
    overflow = write(
        tmp_path,
        ANA_FILE + '\n[[identity]]\nlabel = "eve"\nhosts = ["app.client.test"]\ncookie = "session=${BIA_TOKEN}"\n',
        "overflow.toml",
    )

    accepted = run(tmp_path, fits)
    after_accepted = sorted(stored(tmp_path))
    with pytest.raises(IdentityConfigurationError) as error:
        run(tmp_path, overflow)

    assert (
        plan_of(accepted),
        after_accepted,
        str(error.value),
        sorted(stored(tmp_path)),
    ) == (
        [("ana", "created", (HOST,), ("ANA_COOKIE",))],
        ["ana", "anonymous", "bia", "caro", "dora"],
        messages_identity.identity_maximum("eve", 4),
        ["ana", "anonymous", "bia", "caro", "dora"],
    )


def test_a_new_credential_revives_an_expired_identity_and_the_summary_says_so(tmp_path, monkeypatch):
    export(monkeypatch)
    store_with(tmp_path, TestIdentity(label="ana", credential_headers={"Cookie": "session=old"}, hosts=(HOST,)))
    seeded = store_of(tmp_path)
    try:
        seeded.mark_expired("ana")
    finally:
        seeded.close()
    path = write(tmp_path, ANA_FILE)

    summary = run(tmp_path, path)

    identities = stored(tmp_path)
    assert (
        identities["ana"].state,
        dict(identities["ana"].credential_headers),
        summary.revived,
        plan_of(summary),
    ) == (
        "active",
        {"Cookie": f"session={ANA_COOKIE}"},
        ("ana",),
        [("ana", "updated", (HOST,), ("ANA_COOKIE",))],
    )


def test_no_resolved_value_reaches_the_summary_or_the_log(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    export(monkeypatch)
    path = write(tmp_path, FULL_FILE)

    summary = run(tmp_path, path)

    stored_values = " ".join(
        [value for identity in stored(tmp_path).values() for value in identity.credential_headers.values()]
        + [str((identity.refresh_recipe or {}).get("body", "")) for identity in stored(tmp_path).values()]
    )
    rendered = json.dumps(summary.as_result())
    assert (
        [canary for canary in CANARIES if canary in stored_values],
        [canary for canary in CANARIES if canary in rendered],
        [canary for canary in CANARIES if canary in caplog.text],
    ) == (list(CANARIES), [], [])
