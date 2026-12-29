"""How a pollution scanner runs each detection depth it accepts.

The depth names come from :mod:`pwnproxy.shared.scan.stage` (the core's
``DetectionDepth`` vocabulary); this module adds the two rules the scanners share
and nothing else:

* ``deep`` runs as ``standard`` - no scanner here has a behaviour deeper than
  ``standard``, so a stored or requested ``deep`` is normalised at run time. The
  value the user wrote is what gets stored and read back (the setting's help says
  so); normalising happens where the run is built, not in the store;
* ``hunt`` runs as ``standard`` with the hunt ceiling
  (:data:`HUNT_MAX_REQUESTS_PER_FLOW`): every ``standard`` round and no practical
  request budget. Only a manual scan may ask for it - the core marks those with
  ``manual_scan: True`` in ``PluginContext.config`` (only ``scan_config`` sets
  that key) and nothing else ever does.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pwnproxy.shared.scan.stage import AUTO_SCAN_DEPTHS, HUNT_DEPTH, MANUAL_SCAN_DEPTHS

#: The depths the core defines and the schema publishes as the ``depth`` enum.
#: ``hunt`` is **not** here on purpose: the persistent configuration of a
#: scanner never offers it.
DEPTHS: tuple[str, ...] = AUTO_SCAN_DEPTHS

#: The depth a scanner runs at when nothing is configured - and the behaviour
#: both ``deep`` and ``hunt`` normalise to.
DEFAULT_DEPTH = "standard"

#: The core's maximum depth; runs as :data:`DEFAULT_DEPTH`.
DEEP_DEPTH = "deep"

#: Replays a hunt flow may spend. The published ceilings bound the *configured*
#: setting; a manual hunt scan is not configured, it is asked for, so its ceiling
#: is this constant instead - high enough that the probe memory and the target's
#: own answers end the scan, not the budget.
HUNT_MAX_REQUESTS_PER_FLOW = 100_000


def runs_as(depth: str) -> str:
    """Return the depth the scanner actually runs: ``deep``/``hunt`` as ``standard``.

    Args:
        depth: One of :data:`DEPTHS` (or ``hunt`` on a manual scan).

    Returns:
        ``fast`` and ``standard`` unchanged; everything else as ``standard``.
    """
    if depth in (DEEP_DEPTH, HUNT_DEPTH):
        return DEFAULT_DEPTH
    return depth


def validate_depth(raw: Any, *, allow_hunt: bool = False) -> str:
    """Validate one ``depth`` value and return it, stripped and lower-cased.

    Args:
        raw: The value as it arrived - ``PluginContext.config`` from the core's
            scan configuration, a stored settings file or a channel write.
        allow_hunt: Whether this value may be :data:`~pwnproxy.shared.scan.stage.HUNT_DEPTH`.
            Only the load path of a **manual** scan sets it; a stored file, a channel
            write and an auto-scan config keep :data:`DEPTHS`.

    Returns:
        The depth, membership-checked but **not** normalised: running ``deep`` as
        ``standard`` is :func:`runs_as`'s job, at run time.

    Raises:
        ValueError: The value is not one of :data:`DEPTHS` (or
            :data:`~pwnproxy.shared.scan.stage.MANUAL_SCAN_DEPTHS` when ``allow_hunt``).
            The message names the setting and never a credential.
    """
    depth = str(raw).strip().lower()
    allowed = MANUAL_SCAN_DEPTHS if allow_hunt else DEPTHS
    if depth not in allowed:
        raise ValueError(f"invalid depth '{depth}' - expected one of {', '.join(allowed)}")
    return depth


def is_manual_scan(config: Mapping[str, Any] | None) -> bool:
    """Whether ``config`` is the core's manual one-shot scan configuration.

    The core's ``scan_config`` is the only path that sets ``manual_scan`` (to
    ``True``); the live proxy's auto-scan and every stored file lack the key. This
    is the single switch that makes ``hunt`` acceptable.
    """
    return bool(config) and config.get("manual_scan") is True
