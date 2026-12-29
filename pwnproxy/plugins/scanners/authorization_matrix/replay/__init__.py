"""Replay machinery of the matrix.

Two pieces, both built on the core's public replayer:

* :class:`~pwnproxy.plugins.scanners.authorization_matrix.replay.identity_replayer.IdentityReplayer`
  — the ``_build_request`` hook, where only ``Cookie``/``Authorization`` change;
* :func:`~pwnproxy.plugins.scanners.authorization_matrix.replay.refresh.refresh_identity`
  — the per-identity refresh attempt on a ``401``/``403``.

No HTTP client is created here: the connection, the rate limit and the timeouts belong
to the core's ``RequestReplayer``.
"""

from __future__ import annotations

from pwnproxy.plugins.scanners.authorization_matrix.replay.identity_replayer import (
    IdentityReplayer,
    point_for_flow,
    with_credentials,
    without_credentials,
)
from pwnproxy.plugins.scanners.authorization_matrix.replay.refresh import (
    apply_refreshed,
    extract_value,
    refresh_identity,
)

__all__ = [
    "IdentityReplayer",
    "apply_refreshed",
    "extract_value",
    "point_for_flow",
    "refresh_identity",
    "with_credentials",
    "without_credentials",
]
