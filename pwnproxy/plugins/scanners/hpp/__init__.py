"""The ``hpp`` scanner: parameter pollution by differential replay.

Constants shared by the plugin and its detector live in this package module so neither
has to import the other (the plugin imports the detector, never the reverse).
"""

from __future__ import annotations

#: Plugin name the core catalog publishes (``GET /api/v1/plugins``).
PLUGIN_NAME = "hpp"

#: Technique written into every finding this scanner emits.
TECHNIQUE = "parameter-pollution"

#: Capability the catalog advertises.
CAPABILITIES = ("http-parameter-pollution",)

#: Techniques the catalog advertises: the differential observation itself.
TECHNIQUES = (TECHNIQUE,)
