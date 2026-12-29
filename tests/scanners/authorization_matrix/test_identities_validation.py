"""Job-level identity rules: two identities minimum, four authenticated maximum."""

from __future__ import annotations

import pytest

from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity, anonymous_identity
from pwnproxy.plugins.scanners.authorization_matrix.identities.validation import (
    authenticated_identities,
    validate_identities_for_job,
)


def _authenticated(*labels: str) -> list[TestIdentity]:
    return [
        TestIdentity(label=label, role_note="tenant-a user", credential_headers={"Cookie": f"session={label}"})
        for label in labels
    ]


def test_the_anonymous_identity_plus_one_authenticated_is_enough():
    identities = [anonymous_identity(), *_authenticated("ana")]

    validate_identities_for_job(identities)

    assert [item.label for item in authenticated_identities(identities)] == ["ana"]


def test_the_anonymous_identity_alone_is_a_configuration_error():
    with pytest.raises(IdentityConfigurationError) as error:
        validate_identities_for_job([anonymous_identity()])

    assert str(error.value) == (
        "The matrix needs at least 2 identities: the built-in anonymous identity plus at "
        "least one authenticated identity of the same tenant (found 1). "
        "Register one with 'pwnproxy identity add'. No request was sent."
    )


def test_five_identities_are_accepted_and_six_are_not():
    five = [anonymous_identity(), *_authenticated("ana", "bruno", "carla", "diego")]
    six = [anonymous_identity(), *_authenticated("ana", "bruno", "carla", "diego", "elena")]

    validate_identities_for_job(five)
    with pytest.raises(IdentityConfigurationError) as error:
        validate_identities_for_job(six)

    assert "at most 4 authenticated identities" in str(error.value)


def test_duplicate_labels_are_a_configuration_error():
    duplicated = [anonymous_identity(), *_authenticated("ana", "ana")]

    with pytest.raises(IdentityConfigurationError) as error:
        validate_identities_for_job(duplicated)

    assert str(error.value) == "An identity labelled 'ana' already exists; remove it first or pick another label."
