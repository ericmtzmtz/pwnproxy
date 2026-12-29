"""A built-in's published defaults satisfy its own schema.

The Settings UI offers the defaults as the starting values of a write, and the
write path validates against the very schema the defaults come from - so if a
default ever violated its own declaration (a choice outside ``choices``, a
number outside ``minimum``/``maximum``, an array longer than ``max_items``),
the product would refuse the operator's own factory settings. This guard runs
the check over every built-in the catalog discovers, so adding a scanner with
a bad default fails here instead of in a user's screen.
"""

from __future__ import annotations

from pwnproxy.plugins.core.catalog import SOURCE_BUILTIN, discover_plugins
from pwnproxy.plugins.core.config_schema import validate_schema, validate_values


def _defaults(schema) -> dict:
    """The factory settings of ``schema`` as the write path would receive them.

    A ``read_only`` setting is published but has no write: the core refuses any
    value for it (``SchemaViolation(key, "read-only field")``), so its default
    is not one of the values a write of the factory settings carries.
    """
    return {spec.key: spec.default for spec in schema.settings if not spec.read_only}


def test_every_builtin_default_passes_its_own_schema():
    records = [
        record
        for record in discover_plugins()
        if record.source == SOURCE_BUILTIN and record.factory is not None
    ]
    # Never vacuous: the guard must see the tree's built-ins, not an empty catalog.
    assert {"cors", "hpp", "header-pollution", "jwt"} <= {record.name for record in records}
    publishing = {
        record.name
        for record in records
        if callable(getattr(record.factory(), "config_schema", None))
    }
    assert {"cors", "hpp", "header-pollution", "jwt"} <= publishing

    for record in records:
        plugin = record.factory()
        # Only the plugins that publish settings declare the schema; the rest
        # have nothing for the guard to check.
        config_schema = getattr(plugin, "config_schema", None)
        if not callable(config_schema):
            continue
        schema = config_schema()
        validate_schema(schema)
        # partial=False: every declared setting must be present and valid, which
        # is exactly what a full write of the factory settings has to be.
        validate_values(schema.settings, _defaults(schema), partial=False)
