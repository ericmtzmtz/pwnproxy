"""The ``cors`` scanner: misconfigured CORS, as a differential observation.

Constants shared by the plugin and its modules live in this package module so neither
has to import the other (the plugin imports the detector, never the reverse).
"""

from __future__ import annotations

#: Plugin name the core catalog publishes (``GET /api/v1/plugins``).
PLUGIN_NAME = "cors"

#: Techniques this scanner can emit, one per detection technique.
TECHNIQUES = (
    "cors-origin-reflected",
    "cors-null-origin",
    "cors-trusted-suffix",
    "cors-untrusted-domain",
)

#: Capability the catalog advertises.
CAPABILITIES = ("cors-misconfiguration",)
