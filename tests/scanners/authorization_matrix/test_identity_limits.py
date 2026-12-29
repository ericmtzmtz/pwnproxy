"""Numeric limits and recipe completeness of one identity.

The numbers live in ``identities/models.py`` and are enforced in
``TestIdentity.__post_init__``, the object every channel builds before writing, so the
API and the CI file refuse the same value with the same message. The plugin's published
schema mirrors the same constants.

The response the tests pin is the **contract**: each limit, inclusive, with the exact
message; nothing of the value reaches the message.
"""

from __future__ import annotations

import pytest

from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import (
    MAX_CREDENTIAL_LENGTH,
    MAX_HOSTS,
    MAX_LABEL_LENGTH,
    MAX_MARKER_LENGTH,
    MAX_MARKERS,
    MAX_REFRESH_EXTRACT_LENGTH,
    MAX_REFRESH_URL_LENGTH,
    MAX_ROLE_NOTE_LENGTH,
    TestIdentity,
    anonymous_identity,
)

HOST = "app.client.test"
URL = f"https://{HOST}/token"


def too_long(label: str, field: str, maximum: int) -> str:
    """The refusal the plugin gives when a value or a list is above its limit."""
    return (
        f"The {field} of identity '{label}' is too long: at most {maximum} characters, or "
        f"entries for a list, are accepted. Shorten it with 'pwnproxy identity add' or "
        f"from the plugin's configuration. No request was sent."
    )


def incomplete(label: str) -> str:
    """The refusal the plugin gives for a recipe with only one of its two halves."""
    return (
        f"The refresh recipe of identity '{label}' is incomplete: it needs refresh_url and "
        f"refresh_extract together, or neither of them. A recipe with only one of the two "
        f"would refresh nothing. No request was sent."
    )


def identity(**overrides) -> TestIdentity:
    """A minimal valid identity, with the fields the case wants to break."""
    values: dict = {
        "label": "ana",
        "role_note": "tenant-a user",
        "credential_headers": {"Cookie": "session=7d1c9a"},
        "refresh_recipe": {"method": "POST", "url": URL, "extract": "token"},
        "seeded_markers": ("qa+marker-7f3a@example.test",),
        "hosts": (HOST,),
    }
    values.update(overrides)
    return TestIdentity(**values)


def test_a_valid_identity_is_accepted_and_nothing_is_rewritten():
    created = identity()

    assert created.refresh_recipe is not None
    assert (
        created.label,
        created.role_note,
        dict(created.credential_headers),
        dict(created.refresh_recipe),
        created.seeded_markers,
        created.hosts,
        created.state,
    ) == (
        "ana",
        "tenant-a user",
        {"Cookie": "session=7d1c9a"},
        {"method": "POST", "url": URL, "extract": "token"},
        ("qa+marker-7f3a@example.test",),
        (HOST,),
        "active",
    )


def test_the_anonymous_identity_still_builds_with_the_limits_in_place():
    anonymous = anonymous_identity()

    assert (anonymous.label, anonymous.hosts, anonymous.is_anonymous) == ("anonymous", (), True)


def test_every_limit_is_inclusive_at_its_maximum():
    label = "a" * MAX_LABEL_LENGTH
    role_note = "r" * MAX_ROLE_NOTE_LENGTH
    cookie = "c" * MAX_CREDENTIAL_LENGTH
    authorization = "b" * MAX_CREDENTIAL_LENGTH
    url = f"https://{HOST}/" + "u" * (MAX_REFRESH_URL_LENGTH - len(f"https://{HOST}/"))
    extract = "t" * MAX_REFRESH_EXTRACT_LENGTH
    markers = tuple(f"{index:02d}" + "m" * (MAX_MARKER_LENGTH - 2) for index in range(MAX_MARKERS))
    hosts = (HOST, *(f"h{index}.test" for index in range(MAX_HOSTS - 1)))

    created = identity(
        label=label,
        role_note=role_note,
        credential_headers={"Cookie": cookie, "Authorization": authorization},
        refresh_recipe={"method": "POST", "url": url, "extract": extract},
        seeded_markers=markers,
        hosts=hosts,
    )

    assert created.refresh_recipe is not None
    assert (
        len(created.label),
        len(created.role_note),
        len(created.credential_headers["Cookie"]),
        len(created.credential_headers["Authorization"]),
        len(created.refresh_recipe["url"]),
        len(created.refresh_recipe["extract"]),
        len(created.seeded_markers),
        max(len(marker) for marker in created.seeded_markers),
        len(created.hosts),
    ) == (
        MAX_LABEL_LENGTH,
        MAX_ROLE_NOTE_LENGTH,
        MAX_CREDENTIAL_LENGTH,
        MAX_CREDENTIAL_LENGTH,
        MAX_REFRESH_URL_LENGTH,
        MAX_REFRESH_EXTRACT_LENGTH,
        MAX_MARKERS,
        MAX_MARKER_LENGTH,
        MAX_HOSTS,
    )


TOO_LONG_CASES = [
    ("label", {"label": "a" * (MAX_LABEL_LENGTH + 1)}, "label", MAX_LABEL_LENGTH),
    ("role_note", {"role_note": "r" * (MAX_ROLE_NOTE_LENGTH + 1)}, "role_note", MAX_ROLE_NOTE_LENGTH),
    (
        "cookie",
        {"credential_headers": {"Cookie": "c" * (MAX_CREDENTIAL_LENGTH + 1)}},
        "cookie",
        MAX_CREDENTIAL_LENGTH,
    ),
    (
        "authorization",
        {"credential_headers": {"Authorization": "b" * (MAX_CREDENTIAL_LENGTH + 1)}},
        "authorization",
        MAX_CREDENTIAL_LENGTH,
    ),
    (
        "refresh_url",
        {"refresh_recipe": {"url": f"https://{HOST}/" + "u" * MAX_REFRESH_URL_LENGTH, "extract": "t"}},
        "refresh_url",
        MAX_REFRESH_URL_LENGTH,
    ),
    (
        "refresh_extract",
        {"refresh_recipe": {"url": URL, "extract": "t" * (MAX_REFRESH_EXTRACT_LENGTH + 1)}},
        "refresh_extract",
        MAX_REFRESH_EXTRACT_LENGTH,
    ),
    (
        "marker_length",
        {"seeded_markers": ("m" * (MAX_MARKER_LENGTH + 1),)},
        "markers",
        MAX_MARKER_LENGTH,
    ),
    (
        "marker_count",
        {"seeded_markers": tuple(f"m{index}" for index in range(MAX_MARKERS + 1))},
        "markers",
        MAX_MARKERS,
    ),
    (
        "host_count",
        {"hosts": tuple(f"h{index}.test" for index in range(MAX_HOSTS + 1))},
        "hosts",
        MAX_HOSTS,
    ),
]


@pytest.mark.parametrize(
    ("overrides", "field", "maximum"),
    [case[1:] for case in TOO_LONG_CASES],
    ids=[case[0] for case in TOO_LONG_CASES],
)
def test_each_limit_refuses_one_above_it_with_its_message(overrides, field, maximum):
    label = overrides.get("label", "ana")

    with pytest.raises(IdentityConfigurationError) as error:
        identity(**overrides)

    assert str(error.value) == too_long(label, field, maximum)


def test_a_refused_credential_never_appears_in_the_message():
    secret = "SECRET-THAT-MUST-NOT-LEAK"

    with pytest.raises(IdentityConfigurationError) as error:
        identity(credential_headers={"Cookie": secret + "c" * MAX_CREDENTIAL_LENGTH})

    assert (str(error.value), secret in str(error.value)) == (
        too_long("ana", "cookie", MAX_CREDENTIAL_LENGTH),
        False,
    )


@pytest.mark.parametrize(
    "recipe",
    [
        {"url": URL},
        {"extract": "token"},
        {"method": "POST", "url": URL},
        {"method": "POST", "extract": "token"},
    ],
)
def test_a_half_recipe_is_refused(recipe):
    with pytest.raises(IdentityConfigurationError) as error:
        identity(refresh_recipe=recipe)

    assert str(error.value) == incomplete("ana")


def test_an_incomplete_recipe_is_refused_before_the_host_rule():
    # The URL is foreign *and* the extractor is missing: the plugin says the recipe is
    # incomplete first, because a half recipe is not a recipe at all.
    with pytest.raises(IdentityConfigurationError) as error:
        identity(refresh_recipe={"url": "https://other.test/token"})

    assert str(error.value) == incomplete("ana")


def test_no_recipe_at_all_is_the_normal_case():
    created = identity(refresh_recipe=None)

    assert (created.has_refresh_recipe, created.refresh_recipe) == (False, None)
