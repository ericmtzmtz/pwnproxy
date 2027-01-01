"""Validation of the ``llm`` object (contract §0/§3): shape, conflicts, capabilities.

Shared by the role write routes (``POST /api/v1/agents``, ``PUT /api/v1/agents/{key}``)
and the PwnAgent defaults route (``PUT /api/v1/ai/agent-defaults``).

Every rejection the contract lists comes back as a ``422`` whose ``detail`` is
``{"reason", "field", "message"}`` (the route raises it through a
``RequestValidationError`` so the prevalidation order -- shape ``422`` before the
scope ``403`` -- stays the same as the surrounding routes). Reasons:

- ``incomplete_model``: only one of ``provider`` and ``model``.
- ``unsupported_value``: an ``effort``/``thinking`` chosen on the role that the
  model declares it does not admit (``support: "no"`` or outside ``values`` with
  ``yes``). ``unknown`` never rejects.
- ``conflicting_reasoning``: ``thinking: "off"`` with an ``effort`` other than
  ``none``, or ``thinking: "on"`` with ``effort: "none"``, both chosen in the
  same object.
- ``conflicting_fields``: ``llm`` and the old ``model`` field in the same body
  (roles only; the defaults route has no legacy field).
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "LlmWrite",
    "LlmViolation",
    "check_capabilities",
    "check_conflicting_fields",
    "check_reasoning_conflict",
    "validate_llm_write",
]

#: Allowed ``provider`` values (contract §0); also the three catalog providers.
_PROVIDERS: tuple[str, ...] = ("openai", "anthropic", "ollama")
_EFFORTS: tuple[str, ...] = ("none", "minimal", "low", "medium", "high", "xhigh")
_THINKING: tuple[str, ...] = ("on", "off")
_LLM_FIELDS: tuple[str, ...] = ("provider", "model", "effort", "thinking")


class LlmViolation(Exception):
    """One contract rejection: ``{"reason", "field", "message"}`` (contract §3)."""

    def __init__(self, reason: str, field: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.field = field
        self.message = message

    def detail(self) -> dict[str, str]:
        return {"reason": self.reason, "field": self.field, "message": self.message}


class LlmWrite:
    """A validated, fully-specified ``llm`` object (all four fields present).

    Constructed by :func:`validate_llm_write` only; every value is either a
    valid enum member / non-empty string, or ``None`` (= default).
    """

    def __init__(
        self,
        *,
        provider: str | None,
        model: str | None,
        effort: str | None,
        thinking: str | None,
    ) -> None:
        self.provider = provider
        self.model = model
        self.effort = effort
        self.thinking = thinking

    def as_dict(self) -> dict[str, str | None]:
        return {
            "provider": self.provider,
            "model": self.model,
            "effort": self.effort,
            "thinking": self.thinking,
        }


def _bad_value(field: str, message: str) -> LlmViolation:
    """Malformed-value rejection, which is FastAPI's normal 422 (list detail)."""
    # These are shape errors, not contract reasons: the caller raises a
    # RequestValidationError with a single list-form error. We signal them by
    # raising a plain ValueError caught by the pydantic model validator.
    raise ValueError(message)


def validate_llm_write(raw: dict[str, Any] | None, *, allow_legacy_model: bool) -> LlmWrite:
    """Validate an ``llm`` body per contract §0/§3.

    ``raw`` must be a dict with exactly the four fields (extra fields are
    rejected by the pydantic model, not here). All four must be present;
    missing one is ``ValueError`` -> FastAPI's normal 422 (list detail), as the
    contract's malformed-body rule says.

    Raises:
        ValueError: shape error (missing field, wrong type, unknown enum value)
            -- the route's body model already catches most of these; kept for
            direct callers.
        LlmViolation: one of the contract's ``{reason, field, message}`` 422s.
    """
    if not isinstance(raw, dict):
        raise ValueError("llm must be an object")
    for name in _LLM_FIELDS:
        if name not in raw:
            raise ValueError(f"llm.{name} is required (send null for the default)")
    provider = raw.get("provider")
    model = raw.get("model")
    effort = raw.get("effort")
    thinking = raw.get("thinking")

    # Shape: types / enum membership.
    if provider is not None and provider not in _PROVIDERS:
        raise ValueError(f"llm.provider must be one of {', '.join(_PROVIDERS)} or null")
    if model is not None and (not isinstance(model, str) or not model.strip()):
        raise ValueError("llm.model must be a non-empty string or null")
    if effort is not None and effort not in _EFFORTS:
        raise ValueError(f"llm.effort must be one of {', '.join(_EFFORTS)} or null")
    if thinking is not None and thinking not in _THINKING:
        raise ValueError("llm.thinking must be 'on', 'off' or null")

    # `provider` and `model` go together (both set or both null).
    if (provider is None) != (model is None):
        raise LlmViolation(
            "incomplete_model",
            "model" if model is None else "provider",
            "Provider and model go together: set both or leave both in Default",
        )

    # thinking + effort conflict inside the same object.
    conflict = check_reasoning_conflict(effort, thinking)
    if conflict is not None:
        raise conflict

    return LlmWrite(provider=provider, model=model, effort=effort, thinking=thinking)


def check_reasoning_conflict(effort: str | None, thinking: str | None) -> LlmViolation | None:
    """``conflicting_reasoning`` (contract §3), symmetric in choices only.

    Only validates what the SAME object chose (both non-null): an inherited
    effort does not conflict with a role-chosen thinking.
    """
    if thinking == "off" and effort is not None and effort != "none":
        return LlmViolation(
            "conflicting_reasoning",
            "effort",
            "Thinking is off, so effort must be 'none' or Default",
        )
    if thinking == "on" and effort == "none":
        return LlmViolation(
            "conflicting_reasoning",
            "effort",
            "Thinking is on, so effort cannot be 'none'",
        )
    return None


def check_conflicting_fields(*, has_llm: bool, has_legacy_model: bool) -> LlmViolation | None:
    """``conflicting_fields``: ``llm`` and the old ``model`` in the same body."""
    if has_llm and has_legacy_model:
        return LlmViolation(
            "conflicting_fields",
            "llm",
            "Send either llm or the old model field, not both",
        )
    return None


def check_capabilities(
    write: LlmWrite,
    *,
    catalog: Any,
    settings: Any,
) -> LlmViolation | None:
    """``unsupported_value`` (contract §3): role-chosen effort/thinking vs model.

    Only **role-chosen** values are rejected; inherited ones never are (they
    are reported in ``model_route.ignored`` instead). ``unknown`` never blocks.
    A provider without a configured state still checks against the manual
    capabilities (``unknown`` -> never rejects).
    """
    if write.provider is None or write.model is None or catalog is None:
        return None
    try:
        caps = catalog.model_capabilities(write.provider, write.model, settings=settings)
    except KeyError:
        return None
    if not isinstance(caps, dict):
        return None
    if write.effort is not None:
        eff = caps.get("effort") or {}
        support = eff.get("support", "unknown")
        values = tuple(eff.get("values") or ())
        if support == "no" or (support == "yes" and write.effort not in values):
            return LlmViolation(
                "unsupported_value",
                "effort",
                f"This model does not support effort '{write.effort}'",
            )
    if write.thinking is not None:
        thk = caps.get("thinking") or {}
        support = thk.get("support", "unknown")
        values = tuple(thk.get("values") or ())
        if support == "no" or (support == "yes" and write.thinking not in values):
            return LlmViolation(
                "unsupported_value",
                "thinking",
                f"This model does not support thinking '{write.thinking}'",
            )
    return None
