"""The refresh recipe: read a new credential out of the refresh response.

The recipe is four fields — ``method``, ``url``, ``body``, ``extract`` — and the value
it extracts replaces the identity's credential. Because the recipe does not name a
header, the rule has to be deterministic and documented: a bare token keeps the scheme
of the previous ``Authorization`` (``Bearer`` by default), and a bare value goes into
the first cookie.
"""

from __future__ import annotations

import pytest

from pwnproxy.plugins.scanners.authorization_matrix.errors import IdentityConfigurationError
from pwnproxy.plugins.scanners.authorization_matrix.identities.models import TestIdentity
from pwnproxy.plugins.scanners.authorization_matrix.replay.refresh import (
    apply_refreshed,
    extract_value,
    point_for_recipe,
    refresh_headers,
)

BIA = TestIdentity(
    label="bia",
    role_note="tenant-b user",
    credential_headers={"Authorization": "Bearer stale-token", "Cookie": "session=stale"},
    hosts=("lab.test",),
    refresh_recipe={"method": "post", "url": "https://lab.test/token", "body": '{"user":"bia"}', "extract": "data.token"},
)


def test_the_recipe_path_reaches_nested_fields_and_list_indexes():
    body = '{"data": {"token": "fresh", "list": [{"value": "v0"}, {"value": "v1"}]}, "ok": true}'

    assert [
        extract_value(body, "data.token"),
        extract_value(body, "data.list.1.value"),
        extract_value(body, "data.missing"),
        extract_value(body, "data.list.9.value"),
        extract_value(body, "ok"),
        extract_value("not json", "data.token"),
    ] == ["fresh", "v1", None, None, None, None]


def test_the_refresh_request_is_the_recipe_with_the_identity_credentials():
    point = point_for_recipe(BIA)

    assert point is not None
    assert (
        point.method,
        point.url,
        point.host,
        point.path,
        point.original_body,
        point.original_headers,
        point_for_recipe(TestIdentity(label="ana", credential_headers={"Cookie": "a=1"})),
    ) == (
        "POST",
        "https://lab.test/token",
        "lab.test",
        "/token",
        '{"user":"bia"}',
        {"Authorization": "Bearer stale-token", "Cookie": "session=stale", "Content-Type": "application/json"},
        None,
    )


def test_a_bare_token_keeps_the_scheme_of_the_previous_value():
    refreshed = apply_refreshed(BIA, "fresh-token")

    assert (refreshed.label, refreshed.credential_headers, refreshed.has_refresh_recipe, refreshed.hosts) == (
        "bia",
        {"Authorization": "Bearer fresh-token", "Cookie": "session=stale"},
        True,
        ("lab.test",),
    )


def test_a_value_that_already_carries_a_scheme_is_used_verbatim():
    assert apply_refreshed(BIA, "Basic dXNlcjpwYXNz").credential_headers["Authorization"] == "Basic dXNlcjpwYXNz"


def test_a_bare_value_goes_into_the_first_cookie():
    cookie_only = TestIdentity(
        label="caro",
        credential_headers={"Cookie": "session=stale; theme=dark"},
        hosts=("lab.test",),
        refresh_recipe={"url": "https://lab.test/token", "extract": "token"},
    )

    assert apply_refreshed(cookie_only, "fresh-value").credential_headers == {"Cookie": "session=fresh-value; theme=dark"}
    assert apply_refreshed(cookie_only, "session=whole-header").credential_headers == {"Cookie": "session=whole-header"}


def test_the_form_body_gets_a_form_content_type():
    form = TestIdentity(
        label="dee",
        credential_headers={"Cookie": "a=1"},
        hosts=("lab.test",),
        refresh_recipe={"url": "https://lab.test/token", "extract": "t", "body": "grant=refresh"},
    )

    assert refresh_headers(form, "grant=refresh") == {
        "Cookie": "a=1",
        "Content-Type": "application/x-www-form-urlencoded",
    }


def test_a_refresh_recipe_may_only_point_at_a_host_of_its_own_identity():
    """Refused twice: when the identity is built, and again before the request.

    The second check is what covers a row that predates the host rule (it loads with
    no hosts, so nothing can be refreshed for it) and any future path that edits hosts
    without rebuilding the identity.
    """
    with pytest.raises(IdentityConfigurationError) as error:
        TestIdentity(
            label="bia",
            credential_headers={"Cookie": "session=bia"},
            hosts=("app.client.test",),
            refresh_recipe={"url": "https://other.test/token", "extract": "token"},
        )
    legacy = TestIdentity(
        label="bia",
        credential_headers={"Cookie": "session=bia"},
        refresh_recipe={"url": "https://other.test/token", "extract": "token"},
    )

    assert (str(error.value), point_for_recipe(legacy), point_for_recipe(BIA) is not None) == (
        "The refresh recipe of identity 'bia' points at 'other.test', which the identity does not "
        "declare. A refresh carries the credential, so it may only go to a host of the identity: add "
        "it with 'pwnproxy identity add-host bia --host other.test'. No request was sent.",
        None,
        True,
    )
