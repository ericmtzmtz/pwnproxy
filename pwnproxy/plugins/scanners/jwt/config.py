"""The run configuration of the JWT scanner: what one detector run obeys.

One immutable value object plus its published constants. Reading and writing the
settings themselves lives in :mod:`pwnproxy.plugins.core.settings_store`; this
module only turns the values in force into a validated configuration for the next
flow. The numbers here are the schema's numbers (the plugin publishes them as its
``FieldSpec`` list), so the schema and the validator cannot disagree.

``deep`` stays ``deep`` in the configuration: no technique of this scanner is
deeper than ``standard``, and the run-time behaviour is what normalises it (the
detector only asks whether the depth is ``fast``). ``hunt`` is accepted only on a
manual scan's load path and runs as ``standard`` with the hunt ceiling.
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

#: Replays allowed per flow by default: three controls per slot plus the probes.
DEFAULT_MAX_REQUESTS_PER_FLOW = 16

#: Hard ceiling of ``max_requests_per_flow`` (the schema publishes 1..40).
MAX_REQUESTS_CEILING = 40


@dataclass(frozen=True)
class JwtConfig:
    """How one JWT scan behaves.

    Attributes:
        depth: ``standard`` (every technique), ``fast`` (no confusion search) or
            ``deep``, which runs as ``standard`` (nothing here goes deeper).
        max_requests_per_flow: Replays allowed for one flow, controls included.
        weak_secret_check: Evaluate the embedded weak-secret list before any replay.
        discover_public_key: Allow the same-origin JWKS search of the confusion
            technique.
    """

    depth: str = DEFAULT_DEPTH
    max_requests_per_flow: int = DEFAULT_MAX_REQUESTS_PER_FLOW
    weak_secret_check: bool = True
    discover_public_key: bool = True

    @classmethod
    def from_plugin_config(
        cls, config: Mapping[str, Any] | None, *, allow_hunt: bool = False
    ) -> JwtConfig:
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
            ValueError: ``depth`` is outside the allowed depths,
                ``max_requests_per_flow`` is not an integer inside ``1..40``, or a
                boolean setting is not a real ``bool``. The message names the
                setting, never a credential.
        """
        values = dict(config or {})
        depth = validate_depth(values.get("depth", DEFAULT_DEPTH), allow_hunt=allow_hunt)
        if depth == HUNT_DEPTH:
            return cls(
                depth=DEFAULT_DEPTH,
                max_requests_per_flow=HUNT_MAX_REQUESTS_PER_FLOW,
                weak_secret_check=_boolean(values.get("weak_secret_check", True), "weak_secret_check"),
                discover_public_key=_boolean(values.get("discover_public_key", True), "discover_public_key"),
            )
        return cls(
            depth=depth,
            max_requests_per_flow=_limit(values.get("max_requests_per_flow", DEFAULT_MAX_REQUESTS_PER_FLOW)),
            weak_secret_check=_boolean(values.get("weak_secret_check", True), "weak_secret_check"),
            discover_public_key=_boolean(values.get("discover_public_key", True), "discover_public_key"),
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


def _boolean(raw: Any, key: str) -> bool:
    """Validate a boolean setting: only a real ``bool`` is accepted."""
    if isinstance(raw, bool):
        return raw
    raise ValueError(f"invalid {key} '{raw}' - expected true or false")
