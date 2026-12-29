"""Schema of the two stateful actions: scopes, names and parameter shape.

The scope of each action follows what it sends, never what it is called
(design D4/D23): ``probe_shadow_routes`` only sends safe methods, so an ``agent``
token may run it; ``probe_ghost_fields`` mutates, so only a ``full`` token may.
This is the one place a regression here (an agent token gaining write access)
would hide, so the scopes are asserted explicitly and by name, not just counted.
"""

from __future__ import annotations

from pwnproxy.plugins.scanners.authorization_matrix import messages_stateful
from pwnproxy.plugins.scanners.authorization_matrix.config_stateful import (
    MAX_FIELDS,
    MAX_ROUTES,
    PROBE_GHOST_FIELDS,
    PROBE_SHADOW_ROUTES,
    RISK_CHOICES,
    STATEFUL_ACTIONS,
)


class TestStatefulActions:
    def test_there_are_exactly_two_stateful_actions_in_schema_order(self):
        assert STATEFUL_ACTIONS == (PROBE_SHADOW_ROUTES, PROBE_GHOST_FIELDS)

    def test_shadow_routes_is_named_and_scoped_for_an_agent_token(self):
        assert PROBE_SHADOW_ROUTES.name == "probe_shadow_routes"
        assert PROBE_SHADOW_ROUTES.requires_scope == "agent"
        assert PROBE_SHADOW_ROUTES.long_running is True

    def test_ghost_fields_is_named_and_scoped_for_a_full_token_only(self):
        # Mutates with POST/PUT/PATCH: sending credentials somewhere is not an
        # agent's call (design D23). A regression here is a privilege escalation.
        assert PROBE_GHOST_FIELDS.name == "probe_ghost_fields"
        assert PROBE_GHOST_FIELDS.requires_scope == "full"
        assert PROBE_GHOST_FIELDS.long_running is True

    def test_shadow_routes_parameters_match_the_field_keys_and_defaults(self):
        fields = {spec.key: spec for spec in PROBE_SHADOW_ROUTES.parameters}

        assert set(fields) == {"host", "risk", "max_routes", "dry_run"}
        assert fields["host"].default == ""
        assert fields["risk"].choices == RISK_CHOICES
        assert fields["risk"].default == "all"
        assert fields["max_routes"].minimum == 1
        assert fields["max_routes"].maximum == MAX_ROUTES
        assert fields["max_routes"].default == 25
        assert fields["dry_run"].default is False

    def test_ghost_fields_parameters_match_the_field_keys_and_defaults(self):
        fields = {spec.key: spec for spec in PROBE_GHOST_FIELDS.parameters}

        assert set(fields) == {"host", "field_key", "max_fields", "dry_run"}
        assert fields["max_fields"].minimum == 1
        assert fields["max_fields"].maximum == MAX_FIELDS
        assert fields["max_fields"].default == 10
        # Writes by default off: this action mutates, so planning is the default.
        assert fields["dry_run"].default is True

    def test_no_parameter_of_either_action_is_a_secret(self):
        for action in STATEFUL_ACTIONS:
            assert all(not spec.secret for spec in action.parameters)


class TestStatefulMessages:
    def test_session_required_names_no_host_or_credential(self):
        text = messages_stateful.stateful_session_required()

        assert "session" in text.lower()
        assert "No request was sent." in text

    def test_shadow_route_evidence_carries_labels_and_status_only(self):
        text = messages_stateful.shadow_route_evidence(
            host="app.client.test", path="/api/admin/users", method="GET", status=200, label="anonymous"
        )

        assert "app.client.test" in text
        assert "/api/admin/users" in text
        assert "GET" in text
        assert "200" in text
        assert "anonymous" in text

    def test_ghost_field_evidence_carries_the_field_name_and_status_only(self):
        text = messages_stateful.ghost_field_evidence(
            host="app.client.test", path="/api/orders/8812", field_key="isPro", method="PATCH", status=200
        )

        assert "isPro" in text
        assert "app.client.test" in text
        assert "/api/orders/8812" in text
        assert "PATCH" in text
        assert "200" in text
