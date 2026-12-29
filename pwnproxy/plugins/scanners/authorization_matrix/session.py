"""Local state ``on_load`` builds and ``on_unload`` must close.

Two pieces, both local:

* :class:`MatrixSettings`: the configuration in force for this plugin instance - read
  from ``PluginContext.config`` inside ``on_load``, never from globals. Only
  ``environment`` matters here: it is the environment factor of the impact scorer
  (``pwnproxy.shared.scan.impact``), and anything unknown falls back to ``unknown``
  so the scorer never invents production;
* :class:`MatrixSession`: the settings plus the open identity store
  (:class:`~pwnproxy.plugins.scanners.authorization_matrix.identities.store.IdentityStore`).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from pwnproxy.plugins.scanners.authorization_matrix import ENVIRONMENTS
from pwnproxy.plugins.scanners.authorization_matrix.identities.store import IdentityStore

#: Environment used when the core hands no valid one.
DEFAULT_ENVIRONMENT = "unknown"


@dataclass(frozen=True)
class MatrixSettings:
    """Resolved configuration of one plugin instance.

    Attributes:
        environment: Deployment environment of the audited target; always one of
            :data:`pwnproxy.plugins.scanners.authorization_matrix.ENVIRONMENTS`.
    """

    environment: str = DEFAULT_ENVIRONMENT

    @classmethod
    def from_plugin_config(cls, config: Mapping[str, Any] | None) -> MatrixSettings:
        """Build the settings from the core's ``PluginContext.config``.

        Args:
            config: The dict the loader passed to the plugin; may be ``None`` or
                empty.

        Returns:
            Settings with an environment that is always one of :data:`ENVIRONMENTS`.
        """
        values = dict(config or {})
        environment = str(values.get("environment") or DEFAULT_ENVIRONMENT).lower()
        if environment not in ENVIRONMENTS:
            environment = DEFAULT_ENVIRONMENT
        return cls(environment=environment)


@dataclass
class MatrixSession:
    """Everything ``on_load`` built and ``on_unload`` must close.

    Attributes:
        settings: Configuration in force for this plugin instance.
        identities: Local identity store (the anonymous row is already seeded).
    """

    settings: MatrixSettings
    identities: IdentityStore

    def close(self) -> None:
        """Release the identity store."""
        self.identities.close()
