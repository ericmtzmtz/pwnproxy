"""The two stateful exploitation actions: shadow routes and ghost fields.

Both run through the ``TaskStore`` (``long_running``) because both replay: one reads
the active session's cartographer map through the core's ``SessionReader`` and probes
endpoints the session never sent (shadow routes), the other writes a benign value
into a mapped ghost field and reads it back (mass assignment / BOPLA persistence).

The scopes follow what each action sends, never what it is called:

* ``probe_shadow_routes`` only sends **safe** methods (GET/HEAD/OPTIONS) to hosts at
  least one authenticated identity declares → an ``agent`` token may run it;
* ``probe_ghost_fields`` mutates with POST/PUT/PATCH (that is the whole point of a
  mass-assignment probe) → only a ``full`` token may run it (design D23: sending
  credentials somewhere is not an agent's call).

No parameter is ever a ``secret``: the ``TaskStore`` persists the parameters of a
long action, so a secret there would be a secret at rest outside the plugin's store
(the core refuses it; see ``ActionSpec``).
"""

from __future__ import annotations

from pwnproxy.plugins.core.config_schema import ActionSpec, FieldSpec

#: The risk levels the shadow-route probe accepts (``all`` disables the filter).
RISK_CHOICES = ("all", "high", "medium")

#: Largest number of routes / fields one probe may cover (the schema caps and the
#: modules clamp to the same constants).
MAX_ROUTES = 100
MAX_FIELDS = 25

#: Action: BFLA over endpoints the cartographer mapped but the session never sent.
PROBE_SHADOW_ROUTES = ActionSpec(
    name="probe_shadow_routes", requires_scope="agent", long_running=True,
    parameters=(
        FieldSpec(
            key="host", type="string", default="",
            help="Restrict the probe to one host (e.g. 'app.client.test'); empty probes every mapped host.",
        ),
        FieldSpec(
            key="risk", type="enum", choices=RISK_CHOICES, default="all",
            help="Only probe shadow routes the map rates at this risk; 'all' probes every risk.",
        ),
        FieldSpec(
            key="max_routes", type="integer", minimum=1, maximum=MAX_ROUTES, default=25,
            help="Largest number of shadow routes to probe in this run.",
        ),
        FieldSpec(
            key="dry_run", type="boolean", default=False,
            help="Plan the probe and return the counts without sending a single request.",
        ),
    ),
    help=(
        "Probe the endpoints the cartographer mapped as shadow (never requested in "
        "the session) with the identities of the matrix, safe methods only, and "
        "report the ones that answer without the gates the map marks."
    ),
)

#: Action: mass assignment / BOPLA persistence over the mapped ghost fields.
PROBE_GHOST_FIELDS = ActionSpec(
    name="probe_ghost_fields", requires_scope="full", long_running=True,
    parameters=(
        FieldSpec(
            key="host", type="string", default="",
            help="Restrict the probe to the ghost fields of one host; empty probes every mapped host.",
        ),
        FieldSpec(
            key="field_key", type="string", default="",
            help="Probe only this field name; empty probes every mapped ghost field.",
        ),
        FieldSpec(
            key="max_fields", type="integer", minimum=1, maximum=MAX_FIELDS, default=10,
            help="Largest number of ghost fields to probe in this run.",
        ),
        FieldSpec(
            key="dry_run", type="boolean", default=True,
            help="Plan the probe and return the counts without sending a single request. "
                 "On by default: this action writes.",
        ),
    ),
    help=(
        "Write a benign value into each mapped ghost field through the captured "
        "write request and read it back: a finding only when the value persists, "
        "so a 200 that ignores the field proves nothing."
    ),
)

#: The stateful actions, in the order the schema publishes them.
STATEFUL_ACTIONS: tuple[ActionSpec, ...] = (PROBE_SHADOW_ROUTES, PROBE_GHOST_FIELDS)
