"""The run configuration of the pollution scanners: what one detector run obeys.

One immutable value object plus its published constants, shared by ``hpp`` and
``header-pollution`` because both run the same rounds under the same budgets. Reading
and writing the settings themselves lives in
:mod:`pwnproxy.plugins.core.settings_store`; this module only turns the values in
force into a validated configuration for the next flow.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from pwnproxy.shared.scan.run_depth import (
    DEFAULT_DEPTH,
    HUNT_DEPTH,
    HUNT_MAX_REQUESTS_PER_FLOW,
    validate_depth,
)

#: Replays allowed per flow by default, controls and confirmation rounds included.
DEFAULT_MAX_REQUESTS_PER_FLOW = 10

#: Hard ceiling of ``max_requests_per_flow`` (the schema publishes 1..20).
MAX_REQUESTS_CEILING = 20


@dataclass(frozen=True)
class PollutionConfig:
    """How one scanner run behaves.

    Attributes:
        depth: ``standard`` (confirm every differential with a second round and run
            the cache step), ``fast`` (one observation per target, no cache step) or
            ``deep``, which the scanner runs as ``standard`` (nothing here goes
            deeper; the value is stored and read back as written).
        max_requests_per_flow: Replays allowed for one flow, every round counted.
        pollute_headers: Headers a duplicated-header probe may target. Only
            ``header-pollution`` uses it; ``hpp`` never reads it.
    """

    depth: str = DEFAULT_DEPTH
    max_requests_per_flow: int = DEFAULT_MAX_REQUESTS_PER_FLOW
    pollute_headers: tuple[str, ...] = ()

    @classmethod
    def from_plugin_config(
        cls, config: Mapping[str, Any] | None, *, allow_hunt: bool = False
    ) -> PollutionConfig:
        """Read the run configuration out of the settings in force.

        Args:
            config: The resolved settings (stored > context > defaults); ``None`` or
                empty means "every default".
            allow_hunt: Whether ``depth`` may be ``hunt``; only a manual scan's load
                path passes it, and only then.

        Returns:
            A validated configuration; ``hunt`` runs as ``standard`` with the hunt
            ceiling, ``deep`` stays ``deep`` (the detector runs it as ``standard``).

        Raises:
            ValueError: ``depth`` is outside the allowed depths, or
                ``max_requests_per_flow`` is not an integer inside ``1..20``, or
                ``pollute_headers`` is not a list of names. The message names the
                setting, never a credential.
        """
        values = dict(config or {})
        depth = validate_depth(values.get("depth", DEFAULT_DEPTH), allow_hunt=allow_hunt)
        if depth == HUNT_DEPTH:
            return cls(
                depth=DEFAULT_DEPTH,
                max_requests_per_flow=HUNT_MAX_REQUESTS_PER_FLOW,
                pollute_headers=_pollute_headers(values.get("pollute_headers")),
            )
        return cls(
            depth=depth,
            max_requests_per_flow=_limit(values.get("max_requests_per_flow", DEFAULT_MAX_REQUESTS_PER_FLOW)),
            pollute_headers=_pollute_headers(values.get("pollute_headers")),
        )


def _limit(raw: Any) -> int:
    """Coerce ``max_requests_per_flow`` to an integer inside the allowed range."""
    try:
        limit = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid max_requests_per_flow '{raw}' - expected an integer") from exc
    if not 1 <= limit <= MAX_REQUESTS_CEILING:
        raise ValueError(
            f"invalid max_requests_per_flow '{limit}' - expected 1..{MAX_REQUESTS_CEILING}"
        )
    return limit


def _pollute_headers(raw: Any) -> tuple[str, ...]:
    """Validate ``pollute_headers``: a list of names, deduplicated, order kept.

    ``None`` means "the plugin's default list". Which names are allowed is a rule of
    each plugin (only ``header-pollution`` has the setting); this check only guards
    the shape, so the plugin's own hook rejects what its list does not allow.
    """
    if raw is None:
        return ()
    if isinstance(raw, str) or not isinstance(raw, (list, tuple)):
        raise ValueError(
            "invalid pollute_headers - expected a list of header names, got "
            f"'{type(raw).__name__}'"
        )
    names: list[str] = []
    for entry in raw:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError(
                "invalid pollute_headers - expected a list of header names, got "
                f"'{type(entry).__name__}'"
            )
        if entry not in names:
            names.append(entry)
    return tuple(names)
