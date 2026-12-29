"""The ``header-pollution`` scanner: header pollution and cache poisoning.

Constants shared by the plugin and its detector live in this package module so neither
has to import the other (the plugin imports the detector, never the reverse). The rest
of the package:

* ``detector`` - the rounds: duplicated candidate headers and the identical-replay
  cache step;
* the observation of a header round is the HPP one, shared on purpose: one comparison
  rule (status, body hash, marker reflected in the body or in a response header);
* ``cache`` - the cache signal: ``Age``/``X-Cache``/``Via`` plus the body hash;
* ``finding`` and ``messages_header`` - the two ``Finding`` s and the words they carry.
"""

from __future__ import annotations

#: Plugin name the core catalog publishes (``GET /api/v1/plugins``).
PLUGIN_NAME = "header-pollution"

#: Techniques this scanner emits (both are listed on the plugin).
TECHNIQUES = ("header-pollution", "web-cache-poisoning")

#: Capabilities the catalog advertises.
CAPABILITIES = ("http-header-pollution", "web-cache-poisoning")

#: Headers tested by default when the operator configures none.
DEFAULT_POLLUTE_HEADERS = (
    "Host",
    "X-Forwarded-Host",
    "X-Forwarded-For",
    "X-Forwarded-Proto",
    "X-Original-URL",
)
