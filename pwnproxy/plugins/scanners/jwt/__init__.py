"""The ``jwt`` scanner: forged-token acceptance, as a differential observation.

Constants shared by the plugin and its modules live in this package module so neither
has to import the other (the plugin imports the detector, never the reverse).
"""

from __future__ import annotations

#: Plugin name the core catalog publishes (``GET /api/v1/plugins``).
PLUGIN_NAME = "jwt"

#: Techniques this scanner can emit, one per detection technique.
TECHNIQUES = (
    "jwt-unsigned",
    "jwt-signature-not-verified",
    "jwt-weak-hmac-secret",
    "jwt-algorithm-confusion",
)

#: Capability the catalog advertises.
CAPABILITIES = ("json-web-token",)
