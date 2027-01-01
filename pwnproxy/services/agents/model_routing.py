"""Model routing for PwnAgent roles: `[ai]` config, D1 table, `model_route`, `agent-defaults`.

This module implements `design.md` D1/D2 and `contracts/role-models-api.md` §3-5:

- **D1 routing table** (`route_legacy_pin` / `resolve_route`): a role pin of the
  legacy form ``provider/model[#effort]`` is translated into
  ``(provider, model, effort)``. The first segment decides the native provider;
  when that provider is not configured but the OpenAI-compatible service has
  ``model_ids = "prefixed"``, the full id goes to ``openai``; an unknown prefix
  (``deepseek/...``) goes to ``openai`` using the service's own ``model_ids``
  format; anything else is not usable and says why.
- **The `llm` object** (contract §0): what a role or the agent defaults store:
  ``{provider, model, effort, thinking}`` with ``null`` = default.
- **`model_route`** (contract §3): what a role will really use after
  inheritance (role -> agent default -> ``[ai]`` config) and capability
  filtering (with the values that would be silently ignored reported in
  ``ignored``).
- **`agent-defaults`** (contract §4): the PwnAgent-wide defaults stored in
  ``agents.db`` (never in ``config.toml``; the UI never writes the file holding
  the keys). Only PwnAgent reads them: Cartographer, triage and reports keep
  reading ``[ai]`` directly.

No network: everything here reads the configuration object and the model
catalog cache (``ModelCatalog.model_capabilities`` / ``cached_models`` are sync
and offline).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pwnproxy.ai.llm.config import REASONING_EFFORTS, LLMSettings, load_llm_config
from pwnproxy.ai.llm.providers import official_base_url, resolve_chain
from pwnproxy.ai.llm.providers.reasoning import effort_values_for, thinking_values_for
from pwnproxy.services.agents.storage import AgentsStorage

__all__ = [
    "AGENT_DEFAULTS_KEY",
    "AgentDefaults",
    "LlmConfig",
    "ModelRoute",
    "ProviderConfigured",
    "RouteResult",
    "agent_defaults_from_storage",
    "build_model_route",
    "configured_providers",
    "default_llm",
    "effective_from_ai_config",
    "normalize_llm",
    "route_legacy_pin",
    "usable_provider",
]

#: Storage key of the PwnAgent-wide model defaults inside ``agents.db``.
AGENT_DEFAULTS_KEY = "agent-defaults"

#: The three providers a role/llm object can name (contract §0).
NATIVE_PROVIDERS: tuple[str, ...] = ("openai", "anthropic", "ollama")


# ---------------------------------------------------------------------------
# The `llm` object (contract §0)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LlmConfig:
    """One ``llm`` object (contract §0): all four fields, ``None`` = default."""

    provider: str | None = None
    model: str | None = None
    effort: str | None = None
    thinking: str | None = None

    def as_dict(self) -> dict[str, str | None]:
        return {
            "provider": self.provider,
            "model": self.model,
            "effort": self.effort,
            "thinking": self.thinking,
        }

    def is_empty(self) -> bool:
        """True when every field is ``null`` (fully inheriting)."""
        return (
            self.provider is None
            and self.model is None
            and self.effort is None
            and self.thinking is None
        )


def default_llm() -> LlmConfig:
    """The all-null ``llm`` object: every field inherits."""
    return LlmConfig()


def normalize_llm(data: dict[str, Any] | None) -> LlmConfig:
    """Build an :class:`LlmConfig` from a stored/request dict, leniently.

    Known fields only; missing or non-string values become ``None``. This is
    the *storage* reader, not the validating writer: request validation lives
    in the REST layer (contract §3 rejections).
    """
    raw = data if isinstance(data, dict) else {}

    def _val(key: str) -> str | None:
        value = raw.get(key)
        return value if isinstance(value, str) and value != "" else None

    return LlmConfig(
        provider=_val("provider"),
        model=_val("model"),
        effort=_val("effort"),
        thinking=_val("thinking"),
    )


# ---------------------------------------------------------------------------
# Which providers are configured (D1 / catalog §1 rules)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProviderConfigured:
    """Whether one provider counts as configured per ``design.md`` D1."""

    name: str
    configured: bool
    reason: str | None


def _ollama_named(settings: LLMSettings, *, ollama_section: bool) -> bool:
    """D1: ollama counts as configured only when ``[ai]`` names it."""
    if settings.provider == "ollama":
        return True
    if "ollama" in (settings.fallback_chain or []):
        return True
    return ollama_section


def configured_providers(
    settings: LLMSettings, *, ollama_section: bool | None = None
) -> dict[str, ProviderConfigured]:
    """``{provider: ProviderConfigured}`` for the three providers.

    Same rules as ``describe_providers`` (catalog §1): openai/anthropic by
    ``api_key``; ollama only when ``[ai]`` names it (its default ``base_url``
    alone does not count). *ollama_section* can be passed as ``True``/``False``
    to avoid re-reading the TOML file (tests); ``None`` reads it when needed.
    """
    if ollama_section is None:
        from pwnproxy.ai.llm.model_catalog import ollama_section_present

        ollama_section = ollama_section_present()
    out: dict[str, ProviderConfigured] = {}
    for name in NATIVE_PROVIDERS:
        section = getattr(settings, name)
        if name == "ollama":
            ok = _ollama_named(settings, ollama_section=ollama_section)
            out[name] = ProviderConfigured(
                name, ok, None if ok else "Not named in [ai]"
            )
        else:
            ok = bool(getattr(section, "api_key", None))
            out[name] = ProviderConfigured(
                name, ok, None if ok else "No API key configured"
            )
    return out


def _openai_model_ids(settings: LLMSettings) -> str:
    """``[ai.openai] model_ids`` of *settings*, defaulted by host (D1)."""
    value = getattr(settings.openai, "model_ids", None)
    if value:
        return str(value)
    from pwnproxy.ai.llm.config import default_model_ids

    return default_model_ids(settings.openai.base_url)


# ---------------------------------------------------------------------------
# D1: routing a legacy pin `provider/model[#effort]`
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RouteResult:
    """Outcome of translating one legacy pin (D1 table)."""

    provider: str | None
    model: str | None
    effort: str | None
    usable: bool
    reason: str | None


def _split_pin(pin: str) -> tuple[str, str, str | None]:
    """``provider/model[#effort]`` -> ``(prefix, rest, effort)``.

    Never raises: a pin that does not carry a ``/`` yields an empty provider
    prefix so the caller answers ``usable: False`` with a reason.
    """
    base = pin
    effort: str | None = None
    if "#" in pin:
        base, _, suffix = pin.rpartition("#")
        effort = suffix.strip().lower() or None
    prefix, sep, rest = base.partition("/")
    if not sep:
        return "", base, effort
    return prefix.strip(), rest, effort


def route_legacy_pin(
    pin: str,
    settings: LLMSettings,
    *,
    ollama_section: bool | None = None,
) -> RouteResult:
    """Translate a legacy ``provider/model[#effort]`` pin per the D1 table.

    Rows (``design.md`` D1), first match wins:

    ==============================================  ==============  =====================
    First segment                                   Condition       Provider / model sent
    ==============================================  ==============  =====================
    ``openai``, ``anthropic``, ``ollama``          configured      native / the rest
    ``anthropic``, ``ollama``                      native off and  openai / full id
                                                    ``model_ids``
                                                    == ``prefixed``
    ``openai``                                     ``prefixed`` id  openai / full id
                                                    and rest has no
                                                    ``/``
    another (``deepseek/...``)                     openai has own  openai / full if
                                                    ``base_url``    prefixed, else the
                                                    rest
    anything                                        nothing         not usable, reason
    ==============================================  ==============  =====================
    """
    prefix, rest, effort = _split_pin(pin)
    if not prefix or not rest:
        return RouteResult(
            None,
            None,
            effort,
            False,
            "Unrecognized model format; expected 'provider/model'",
        )
    # A suffix that is not a known effort level cannot be translated: the pin
    # is untranslatable (provider/model null, reason names the bad value).
    if effort is not None and effort not in REASONING_EFFORTS:
        return RouteResult(
            None,
            None,
            None,
            False,
            f"Unknown effort '{effort}'; expected one of: {', '.join(REASONING_EFFORTS)}",
        )
    configured = configured_providers(settings, ollama_section=ollama_section)
    model_ids = _openai_model_ids(settings)
    full_id = f"{prefix}/{rest}"

    def _answer(provider: str, model: str) -> RouteResult:
        """Translated pin; usable iff *provider* is configured (contract §5)."""
        state = configured.get(provider)
        ok = bool(state.configured) if state else False
        if ok:
            return RouteResult(provider, model, effort, True, None)
        reason = state.reason if state else f"Unknown provider '{provider}'"
        return RouteResult(provider, model, effort, False, f"{provider}: {reason}")

    # Row 3 (checked before row 1 for the ambiguous ``openai`` prefix): with
    # prefixed ids and a rest without '/' the intent is "vendor-less id on
    # OpenRouter", so the FULL id travels; forcing an OpenRouter model while
    # another native provider is configured is written `openai/<vendor>/<x>`
    # (row 1's rest, which carries a '/'). D1's example:
    # "Para forzar OpenRouter teniendo también llave de Anthropic se escribe
    # openai/anthropic/claude-x".
    if prefix == "openai" and model_ids == "prefixed" and "/" not in rest:
        return _answer("openai", full_id)

    # Row 1: a native prefix whose provider IS configured -> the native one,
    # rest without prefix.
    if prefix in NATIVE_PROVIDERS and configured[prefix].configured:
        return _answer(prefix, rest)

    # Row 2: anthropic/ollama prefix, native off, openai prefixed -> openai full id.
    if prefix in ("anthropic", "ollama") and model_ids == "prefixed":
        return _answer("openai", full_id)

    # Row 4: any other (non-native) prefix -> openai when it has its own base_url.
    if prefix not in NATIVE_PROVIDERS and settings.openai.base_url:
        return _answer("openai", full_id if model_ids == "prefixed" else rest)

    # Row 5: no row applies. A native prefix whose provider is not configured
    # still keeps its translation for the UI (contract §5: the pin is not lost,
    # `usable` is false with the provider's reason); an unknown prefix with no
    # own base_url cannot be translated at all -> provider None.
    if prefix in NATIVE_PROVIDERS:
        return _answer(prefix, rest)
    return RouteResult(
        None,
        None,
        effort,
        False,
        f"Unknown provider '{prefix}'" if prefix else "No configured provider accepts this model",
    )


# ---------------------------------------------------------------------------
# `[ai]` defaults -> the `effective` object (contract §4)
# ---------------------------------------------------------------------------


def effective_from_ai_config(
    settings: LLMSettings, *, ollama_section: bool | None = None
) -> tuple[LlmConfig, dict[str, str], ProviderConfigured | None]:
    """The ``effective`` llm and ``sources`` a role with everything Default gets.

    Resolution: the ``[ai]`` config:
    - ``provider``: the first provider of :func:`resolve_chain` (what the chain
      would pick today), or ``None`` when nothing is configured.
    - ``model``: that provider's configured model (``None`` when none).
    - ``effort``: the provider's configured ``reasoning_effort`` (may be
      ``None`` = provider default).
    - ``thinking``: always ``None`` (the config has no thinking setting).
    """
    if ollama_section is None:
        from pwnproxy.ai.llm.model_catalog import ollama_section_present

        ollama_section = ollama_section_present()
    configured = configured_providers(settings, ollama_section=ollama_section)
    chain = resolve_chain(settings)
    provider = chain[0] if chain else None
    usable = configured.get(provider) if provider else None
    # ``resolve_chain`` may list a provider that is not configured (ollama is
    # always in the automatic chain). Such a provider only counts if configured;
    # otherwise it's the "not usable" reason the role shows.
    if provider is not None and not configured[provider].configured:
        usable = configured[provider]
    if provider is None:
        return (
            LlmConfig(),
            {"model": "none", "effort": "none", "thinking": "none"},
            None,
        )
    section = getattr(settings, provider)
    model = getattr(section, "model", None) or None
    effort = getattr(section, "reasoning_effort", None) or None
    return (
        LlmConfig(provider=provider, model=model, effort=effort, thinking=None),
        {
            "model": "ai_config",
            "effort": "ai_config" if effort is not None else "none",
            "thinking": "none",
        },
        usable,
    )


def usable_provider(
    settings: LLMSettings, provider: str, *, ollama_section: bool | None = None
) -> ProviderConfigured:
    """Configured state of one provider, with its reason when not."""
    return configured_providers(settings, ollama_section=ollama_section)[provider]


# ---------------------------------------------------------------------------
# `model_route` (contract §3)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ModelRoute:
    """``model_route`` object as published in ``GET /agents`` / ``GET /agents/{key}``."""

    provider: str | None
    model: str | None
    effort: str | None
    thinking: str | None
    model_source: str
    effort_source: str
    thinking_source: str
    usable: bool
    reason: str | None
    listed: bool | None
    ignored: tuple[dict[str, str], ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "effort": self.effort,
            "thinking": self.thinking,
            "sources": {
                "model": self.model_source,
                "effort": self.effort_source,
                "thinking": self.thinking_source,
            },
            "usable": self.usable,
            "reason": self.reason,
            "listed": self.listed,
            "ignored": [dict(item) for item in self.ignored],
        }


@dataclass(frozen=True)
class AgentDefaults:
    """The PwnAgent-wide defaults (contract §4) read from ``agents.db``."""

    llm: LlmConfig
    effective: LlmConfig
    sources: dict[str, str]
    usable: bool
    reason: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "llm": self.llm.as_dict(),
            "effective": self.effective.as_dict(),
            "sources": dict(self.sources),
            "usable": self.usable,
            "reason": self.reason,
        }


def _capability_ignored(
    field: str, value: str, *, caps_values: tuple[str, ...], support: str
) -> dict[str, str] | None:
    """``ignored`` entry when *value* cannot be sent for this model, else ``None``.

    A value is ignored when the model's capability says ``no``, or the value
    is outside the ``values`` list -- also for ``unknown`` support: there the
    ``values`` are the provider/service capability table (what the request
    builder can really express), so a value outside it would be dropped on the
    wire. ``no``/``yes`` outside ``values`` blame the model ("Not supported by
    this model"); ``unknown`` outside the provider table blames the provider
    ("Not supported by this provider").
    """
    if support == "no":
        return {"field": field, "value": value, "reason": "Not supported by this model"}
    if value in caps_values:
        return None
    if support == "yes":
        return {"field": field, "value": value, "reason": "Not supported by this model"}
    return {"field": field, "value": value, "reason": "Not supported by this provider"}


def _contradiction_ignored(
    effort: str | None,
    thinking: str | None,
    effort_source: str,
    thinking_source: str,
    *,
    effort_from_legacy: bool = False,
) -> dict[str, str] | None:
    """The inherited value that contradicts the OTHER reasoning value, or ``None``.

    Contradictory means ``thinking: "off"`` with an effort other than
    ``"none"``, or ``thinking: "on"`` with ``"none"``. The role's own value
    always wins (its explicit ``llm.thinking`` first, then its own effort --
    ``llm.effort`` or a legacy pin's ``#effort`` suffix); the inherited value
    is dropped and reported. A role that chooses both contradictory values in
    its own ``llm`` is a ``422 conflicting_reasoning`` (contract §3), never
    reached here. Two inherited values that contradict each other come from
    DIFFERENT levels, and the higher level wins (the agent default over
    ``[ai]``). ``effort_source == thinking_source`` means no level splits the
    pair, so nothing is dropped -- unless the effort is a legacy pin's suffix
    (role level), which the role's explicit ``llm.thinking`` still beats.
    """
    if effort is None or thinking is None:
        return None
    contradictory = (thinking == "off" and effort != "none") or (
        thinking == "on" and effort == "none"
    )
    if not contradictory:
        return None
    if effort_source == thinking_source and not (
        effort_from_legacy and thinking_source == "role"
    ):
        return None
    if thinking_source == "role":
        # The role's own thinking (its explicit llm.thinking) wins; an
        # inherited or legacy-pin effort is dropped.
        return {
            "field": "effort",
            "value": effort,
            "reason": f"Ignored because thinking is {thinking}",
        }
    if effort_source == "role":
        # The role's own effort (llm.effort) wins; the inherited thinking is
        # dropped.
        return {
            "field": "thinking",
            "value": thinking,
            "reason": f"Ignored because effort is {effort}",
        }
    if thinking_source == "agent_default" and effort_source == "ai_config":
        # Both inherited and contradictory: the agent default wins.
        return {
            "field": "effort",
            "value": effort,
            "reason": "Ignored because the agent default sets thinking",
        }
    if effort_source == "agent_default" and thinking_source == "ai_config":
        return {
            "field": "thinking",
            "value": thinking,
            "reason": "Ignored because the agent default sets effort",
        }
    return None


def _ai_section_effort(settings: LLMSettings, provider: str | None) -> str | None:
    """``[ai.<provider>].reasoning_effort`` of the FINAL provider, on the wire.

    Contract §0: ``null`` is the only way to say "use the default", and the
    last inheritance level is ``[ai]``. The provider's configured
    ``reasoning_effort`` is sent by the **OpenAI-compatible** provider only:
    the Anthropic and Ollama providers ignore that setting on the legacy path
    (``request.effort`` is what they read; see
    ``tests/ai/test_provider_pin_thinking.py``), so nothing is claimed for
    them here -- ``model_route`` publishes what really goes on the wire.

    Returns ``None`` for a provider that is not one of the three, or has no
    ``reasoning_effort`` set.
    """
    if provider not in NATIVE_PROVIDERS:
        return None
    if provider != "openai":
        return None
    section = getattr(settings, provider, None)
    return getattr(section, "reasoning_effort", None) or None


def build_model_route(
    *,
    llm: LlmConfig,
    legacy_pin: str | None,
    defaults: LlmConfig,
    settings: LLMSettings,
    catalog: Any,
    ollama_section: bool | None = None,
) -> ModelRoute:
    """Compute ``model_route`` (contract §3) for one role.

    Inheritance, field by field: ``role`` -> ``agent_default`` -> ``ai_config``.
    ``sources`` names the winner (``role``, ``agent_default``, ``ai_config`` or
    ``none``). A legacy pin (an unmigrated ``agents.model`` text) is translated
    by :func:`route_legacy_pin`; when the role also has an explicit ``llm``
    model pin, that wins.

    ``catalog`` is a :class:`~pwnproxy.ai.llm.model_catalog.ModelCatalog` (or
    ``None``): its sync ``model_capabilities``/``cached_models`` decide
    ``listed`` and the ``ignored`` list. ``None`` catalog -> capabilities unknown,
    everything sent.
    """
    configured = configured_providers(settings, ollama_section=ollama_section)
    ai_effective, ai_sources, ai_provider_state = effective_from_ai_config(
        settings, ollama_section=ollama_section
    )

    # ---- model + provider -------------------------------------------------
    # The role's own provider/model pin: explicit llm first, else its legacy pin.
    role_model_pin: tuple[str | None, str | None] | None = None
    legacy_route: RouteResult | None = None
    legacy_text: str | None = None
    model_source: str = "none"
    role_has_llm_pin = llm.provider is not None or llm.model is not None
    if role_has_llm_pin:
        role_model_pin = (llm.provider, llm.model)
        model_source = "role"
    elif legacy_pin:
        # Legacy pin text: translate with the D1 table. A translated pin keeps
        # provider/model for display even when that provider is not configured
        # (`usable: false` with the provider's reason); only an untranslatable
        # one (no D1 row) leaves provider/model None (§5).
        legacy_route = route_legacy_pin(legacy_pin, settings, ollama_section=ollama_section)
        model_source = "role"
        if legacy_route.provider is not None:
            role_model_pin = (legacy_route.provider, legacy_route.model)
        else:
            legacy_text = legacy_pin

    # If no usable role model pin, fall back to the agent default then [ai].
    # A provider without a model still counts (the provider's own configured
    # model is used downstream); this is the "Default (provider default)" case.
    if role_model_pin is None and legacy_text is None:
        if defaults.provider is not None or defaults.model is not None:
            role_model_pin = (defaults.provider, defaults.model)
            model_source = "agent_default"
        elif ai_effective.provider is not None or ai_effective.model is not None:
            role_model_pin = (ai_effective.provider, ai_effective.model)
            model_source = "ai_config"
        else:
            role_model_pin = (None, None)
            model_source = "none"

    provider, model = role_model_pin if role_model_pin else (None, None)

    # ---- effort + thinking (inherited separately) -------------------------
    # Per field: role -> agent_default -> [ai]. `[ai]` contributes the
    # reasoning_effort of the section of the FINAL provider (the one that will
    # be called), and only when the provider really sends it: Anthropic and
    # Ollama ignore that legacy setting, so nothing is claimed for them.
    legacy_effort = legacy_route.effort if legacy_route is not None else None
    if llm.effort is not None:
        effort, effort_source = llm.effort, "role"
    elif legacy_effort is not None:
        effort, effort_source = legacy_effort, "role"
    elif defaults.effort is not None:
        effort, effort_source = defaults.effort, "agent_default"
    else:
        ai_effort = _ai_section_effort(settings, provider)
        if ai_effort is not None:
            effort, effort_source = ai_effort, "ai_config"
        else:
            effort, effort_source = None, "none"

    if llm.thinking is not None:
        thinking, thinking_source = llm.thinking, "role"
    elif defaults.thinking is not None:
        thinking, thinking_source = defaults.thinking, "agent_default"
    else:
        thinking, thinking_source = None, "none"

    contradiction = _contradiction_ignored(
        effort,
        thinking,
        effort_source,
        thinking_source,
        effort_from_legacy=legacy_effort is not None and llm.effort is None,
    )
    if contradiction is not None:
        if contradiction["field"] == "effort":
            effort, effort_source = None, "none"
        else:
            thinking, thinking_source = None, "none"

    # Usability: the legacy pin that did not translate is never usable (no
    # silent fallback, §5). `effort`/`thinking` above still inherit what the
    # role or the PwnAgent defaults set (chain-only sources excluded).
    if legacy_text is not None:
        return ModelRoute(
            provider=None,
            model=None,
            effort=effort,
            thinking=thinking,
            model_source="role",
            effort_source=effort_source,
            thinking_source=thinking_source,
            usable=False,
            reason=(
                legacy_route.reason
                if legacy_route is not None and legacy_route.reason
                else "This model pin cannot be translated; pick another model"
            ),
            listed=None,
            ignored=(),
        )

    # If nothing pinned anywhere, the chain decides (sources 'none'): the
    # request goes out unpinned and the `[ai]` chain (or whatever the tests'
    # in-memory provider is) answers. `model_route` still publishes `usable:
    # False` with a reason when no provider is configured at all, because the
    # UI must show why nothing would be sent.
    if provider is None:
        chain = resolve_chain(settings)
        head = chain[0] if chain else None
        head_state = configured.get(head) if head is not None else None
        head_configured = bool(head_state.configured) if head_state is not None else False
        return ModelRoute(
            provider=None,
            model=None,
            effort=effort,
            thinking=thinking,
            model_source="none",
            effort_source=effort_source,
            thinking_source=thinking_source,
            usable=head_configured,
            reason=None if head_configured else "No model configured",
            listed=None,
            ignored=(),
        )

    # Provider configured?
    prov_state = configured.get(provider)
    prov_usable = prov_state.configured if prov_state else False
    prov_reason = None if prov_usable else (prov_state.reason if prov_state else f"Unknown provider '{provider}'")

    # ---- listed + ignored (offline capability cache) ----------------------
    # A value the provider cannot express is NOT sent and NOT published: the
    # route nulls it (source `none`) and reports the dropped value in
    # `ignored` only. This applies to any source (role chosen or inherited).
    # With no catalog, the provider/service capability table (`reasoning.py`,
    # the same table the request builder reads) decides what can really be
    # sent; the capability support is `unknown` there.
    listed = _listed(catalog, provider, model, settings)
    ignored: list[dict[str, str]] = []
    if contradiction is not None:
        ignored.append(contradiction)
    caps: dict[str, dict[str, Any]] | None = None
    if catalog is not None and model is not None:
        try:
            caps = catalog.model_capabilities(provider, model, settings=settings)
        except KeyError:
            caps = None
    if caps is None:
        base_url = official_base_url(settings, provider)
        caps = {
            "effort": {
                "support": "unknown",
                "values": list(effort_values_for(provider, base_url)),
            },
            "thinking": {
                "support": "unknown",
                "values": list(thinking_values_for(provider, base_url)),
            },
        }
    eff = caps.get("effort", {"support": "unknown", "values": []})
    thk = caps.get("thinking", {"support": "unknown", "values": []})
    if effort is not None:
        entry = _capability_ignored(
            "effort", effort, caps_values=tuple(eff.get("values", [])), support=eff.get("support", "unknown")
        )
        if entry is not None:
            ignored.append(entry)
            effort, effort_source = None, "none"
    if thinking is not None:
        entry = _capability_ignored(
            "thinking", thinking, caps_values=tuple(thk.get("values", [])), support=thk.get("support", "unknown")
        )
        if entry is not None:
            ignored.append(entry)
            thinking, thinking_source = None, "none"

    usable = prov_usable
    reason = prov_reason
    if not usable:
        return ModelRoute(
            provider=provider,
            model=model,
            effort=effort,
            thinking=thinking,
            model_source=model_source,
            effort_source=effort_source,
            thinking_source=thinking_source,
            usable=False,
            reason=reason or "The provider is not configured",
            listed=listed,
            ignored=tuple(ignored),
        )
    return ModelRoute(
        provider=provider,
        model=model,
        effort=effort,
        thinking=thinking,
        model_source=model_source,
        effort_source=effort_source,
        thinking_source=thinking_source,
        usable=True,
        reason=None,
        listed=listed,
        ignored=tuple(ignored),
    )


def _listed(catalog: Any, provider: str, model: str | None, settings: LLMSettings) -> bool | None:
    """``listed`` per contract §3: cached fetch or ``None`` when no list."""
    if catalog is None or model is None:
        return None
    try:
        cached = catalog.cached_models(provider, settings=settings)
    except KeyError:
        return None
    if cached is None:
        return None
    return any(entry.get("id") == model for entry in cached)


async def agent_defaults_from_storage(
    storage: AgentsStorage,
    settings: LLMSettings | None = None,
    *,
    catalog: Any = None,
    ollama_section: bool | None = None,
) -> AgentDefaults:
    """Read the PwnAgent defaults (contract §4) from ``agents.db`` + ``[ai]``.

    ``effective`` is computed with :func:`build_model_route` over an all-null
    role ``llm`` and the stored defaults (with the same ``catalog``), so it is
    exactly the ``model_route`` of a role with everything on Default: the
    capability filtering (``effort``/``thinking`` the provider cannot express)
    and the ``usable``/``reason`` answer are the same.
    """
    settings = settings if settings is not None else load_llm_config()
    stored = await storage.get_agent_llm_defaults()
    llm = normalize_llm(stored)
    route = build_model_route(
        llm=default_llm(),
        legacy_pin=None,
        defaults=llm,
        settings=settings,
        catalog=catalog,
        ollama_section=ollama_section,
    )
    return AgentDefaults(
        llm=llm,
        effective=LlmConfig(
            provider=route.provider,
            model=route.model,
            effort=route.effort,
            thinking=route.thinking,
        ),
        sources={
            "model": route.model_source,
            "effort": route.effort_source,
            "thinking": route.thinking_source,
        },
        usable=route.usable,
        reason=route.reason,
    )
