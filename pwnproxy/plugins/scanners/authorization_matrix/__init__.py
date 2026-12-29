"""The ``authorization-matrix`` scanner: identities, replay and the matrix itself.

The plugin is a built-in scanner, **disabled by default**. Constants shared by the
plugin and its modules live in this package module so neither has to import the other
(the plugin imports the modules, never the reverse).
"""

from __future__ import annotations

from pwnproxy.shared.scan.impact.severity import ENVIRONMENT_CAPS

#: Deployment environments of the audited target. The impact scorer caps the severity
#: per environment (``shared/scan/impact/severity.py``), so the two cannot disagree.
ENVIRONMENTS: tuple[str, ...] = tuple(ENVIRONMENT_CAPS)
