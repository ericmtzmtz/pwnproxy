"""The run configuration of the CORS scanner: the five settings and their numbers.

Five settings: ``depth``, ``max_requests_per_flow``, ``check_null_origin``,
``check_trusted_suffix`` and ``check_untrusted_domain``. The numbers here are the
constants of **this** module and the plugin publishes them as its ``FieldSpec``
list, so the schema and the validator cannot disagree.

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
    DEPTHS,  # noqa: F401  (re-exported: the schema and the tests read DEPTHS from here)
    HUNT_DEPTH,
    HUNT_MAX_REQUESTS_PER_FLOW,
    validate_depth,
)

#: Hard ceiling of ``max_requests_per_flow`` (the schema publishes 1..20).
MAX_REQUESTS_CEILING = 20

#: Default replays per flow: the worst case is 13, the default is 14.
DEFAULT_MAX_REQUESTS_PER_FLOW = 14

#: Keys the scanner understands, in the order the schema publishes them.
SETTINGS_KEYS = (
    "depth",
    "max_requests_per_flow",
    "check_null_origin",
    "check_trusted_suffix",
    "check_untrusted_domain",
)


@dataclass(frozen=True)
class CorsConfig:
    """How one CORS scan behaves.

    Attributes:
        depth: ``standard`` (repeat every accepted technique), ``fast`` (no repeat)
            or ``deep``, which runs as ``standard`` (no technique here is deeper).
        max_requests_per_flow: Replays allowed for one flow, controls included.
        check_null_origin: Test ``Origin: null``.
        check_trusted_suffix: Test a canary subdomain of the target.
        check_untrusted_domain: Test third-party domain shapes.
    """

    depth: str = DEFAULT_DEPTH
    max_requests_per_flow: int = DEFAULT_MAX_REQUESTS_PER_FLOW
    check_null_origin: bool = True
    check_trusted_suffix: bool = True
    check_untrusted_domain: bool = True

    @classmethod
    def from_plugin_config(cls, config: Mapping[str, Any] | None, *, allow_hunt: bool = False) -> CorsConfig:
        """Read the run configuration out of the settings in force.

        Args:
            config: The resolved settings (stored > context > defaults); ``None``
                or empty means "every default".
            allow_hunt: Whether ``depth`` may be the manual-only ``hunt``; only a
                manual scan's load path passes it.

        Returns:
            A validated configuration. A ``hunt`` depth normalises to ``standard``
            (every technique and its repeat) and lifts the ceiling to
            :data:`~pwnproxy.shared.scan.run_depth.HUNT_MAX_REQUESTS_PER_FLOW`.

        Raises:
            ValueError: A value is invalid; the message names the setting.
        """
        values = dict(config or {})
        depth = validate_depth(values.get("depth", DEFAULT_DEPTH), allow_hunt=allow_hunt)
        if depth == HUNT_DEPTH:
            return cls(
                depth=DEFAULT_DEPTH,
                max_requests_per_flow=HUNT_MAX_REQUESTS_PER_FLOW,
                check_null_origin=_boolean(values.get("check_null_origin", True), "check_null_origin"),
                check_trusted_suffix=_boolean(values.get("check_trusted_suffix", True), "check_trusted_suffix"),
                check_untrusted_domain=_boolean(
                    values.get("check_untrusted_domain", True), "check_untrusted_domain"
                ),
            )
        return cls(
            depth=depth,
            max_requests_per_flow=_limit(
                values.get("max_requests_per_flow", DEFAULT_MAX_REQUESTS_PER_FLOW)
            ),
            check_null_origin=_boolean(values.get("check_null_origin", True), "check_null_origin"),
            check_trusted_suffix=_boolean(values.get("check_trusted_suffix", True), "check_trusted_suffix"),
            check_untrusted_domain=_boolean(
                values.get("check_untrusted_domain", True), "check_untrusted_domain"
            ),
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
