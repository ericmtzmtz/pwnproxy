"""Model catalog: which providers are configured and what models each one lists.

Backs ``GET /api/v1/ai/providers`` and ``GET /api/v1/ai/providers/{provider}/models``
(``openspec/changes/pwnagent-framework-gaps/contracts/role-models-api.md`` §1-2).

Three providers are published, always in this order: ``openai`` (the one
OpenAI-compatible service configured in ``[ai.openai]``), ``anthropic`` and
``ollama``. A provider counts as configured when ``[ai]`` says so:

- ``openai`` / ``anthropic``: an ``api_key`` is set (``[ai.<name>].api_key`` or
  the environment variables ``load_llm_config`` already reads).
- ``ollama``: only when ``[ai]`` names it — in ``provider``, in
  ``fallback_chain`` or through its own ``[ai.ollama]`` section. Its default
  ``base_url`` alone does not make it configured (``design.md`` D1).

The catalog never returns or logs an API key, a full URL or a provider's error
body: ``service`` is the host (plus port when not the default) of the
configured ``base_url``; the model list is fetched by this module directly (no
``Provider`` instance, no shared error excerpt), its status code and our own
reason map to the contract's ``error.reason`` values.

Model list probing (all with ``follow_redirects=False``):

- ``openai``: ``{base_url}/models`` with ``Authorization: Bearer <key>``. The
  service behind the host decides which per-model capabilities can be read:
  OpenRouter publishes ``supported_parameters`` and a ``reasoning`` object
  (``supported_efforts``, ``mandatory``…); Wafer publishes a ``wafer`` object
  (``display_name``, ``capabilities.reasoning``,
  ``capabilities.reasoning_effort.efforts``); anything else has no per-model
  capability data (DeepSeek, OpenAI, a generic compatible service).
- ``anthropic``: ``GET {base_url}/v1/models`` with ``x-api-key`` and
  ``anthropic-version``, following the ``has_more``/``last_id`` cursor across
  pages (bounded; a cursor is sent as a query parameter, never concatenated).
  Each entry may carry ``capabilities.effort`` and ``capabilities.thinking``
  (the Models API documents both) — used when present.
- ``ollama``: ``GET {base_url}/api/tags``; each entry ``{name, ...}``. It
  publishes no per-model capability.

Capability values are never invented: whatever a provider's own model list
does not say stays ``unknown``, and the ``values`` list is what
:mod:`pwnproxy.ai.llm.providers.reasoning` says the provider/service can
really send (the SAME table the request builder reads — point 6).

Caching: 10 minutes per provider AND per configuration (``base_url`` + an opaque
generation number for the key — never the key or a digest of it), so changing the
config drops the old entry on the next read. A
failed attempt is also remembered for 10 s, so a down provider is not hit on
every request; ``refresh=true`` bypasses the TTL with a minimum of 10 s
between real fetches. Concurrent requests for the same configuration share ONE
in-flight fetch.

A provider failure is not an HTTP error: the answer keeps ``200``, reports the
last known list (``stale: true``) or ``models: []`` and the ``error`` object.
The only ``404`` is a provider id not in the published three.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx

from pwnproxy.ai.llm.config import LLMSettings, load_llm_config
from pwnproxy.ai.llm.providers import official_base_url, provider_default_base_url
from pwnproxy.ai.llm.providers.reasoning import (
    ServiceCapabilities,
    anthropic_capabilities,
    ollama_capabilities,
    openai_capabilities,
    openai_service,
)

logger = logging.getLogger(__name__)

#: The three published providers, in the contract's fixed order.
PROVIDER_ORDER: tuple[str, ...] = ("openai", "anthropic", "ollama")

#: Display labels of the contract (§1). Provider-neutral; never a service name.
PROVIDER_LABELS: dict[str, str] = {
    "openai": "OpenAI-compatible",
    "anthropic": "Anthropic",
    "ollama": "Ollama",
}

#: How long a fetched model list stays fresh (contract §2: "Caché de 10 minutos").
CACHE_TTL_S = 600.0
#: Minimum seconds between two real fetches for the same provider (refresh=true).
REFRESH_MIN_INTERVAL_S = 10.0
#: How many (provider, api_key) identities the process remembers an opaque
#: generation number for. The key itself never enters a cache key.
KEY_GENERATIONS_MAX = 16
#: Whole-request deadline for one model-list fetch (all pages together).
FETCH_TIMEOUT_S = 10.0
#: Safety caps: an enormous response must not blow memory or the list.
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_MODELS = 5000
#: Bounded pagination for Anthropic's ``/v1/models``.
MAX_PAGES = 20
#: Model ids/names longer than this are dropped (ids) or truncated (names).
MAX_ID_LEN = 256
MAX_NAME_LEN = 256

#: Contract §2 ``error.reason`` values.
ERROR_NOT_CONFIGURED = "not_configured"
ERROR_UNAUTHORIZED = "unauthorized"
ERROR_UNREACHABLE = "unreachable"
ERROR_UNSUPPORTED = "unsupported"
ERROR_INVALID_RESPONSE = "invalid_response"

#: Fixed, human-readable messages per reason (never a provider body).
ERROR_MESSAGES: dict[str, str] = {
    ERROR_NOT_CONFIGURED: "The provider is not configured",
    ERROR_UNAUTHORIZED: "The provider rejected the credentials",
    ERROR_UNREACHABLE: "The provider did not answer the model list request",
    ERROR_UNSUPPORTED: "The service does not publish a model list",
    ERROR_INVALID_RESPONSE: "The provider answered with an unreadable model list",
}

#: Reason for the per-provider "not configured" case (contract §1).
NOT_CONFIGURED_REASON_OPENAI = "No API key configured"
NOT_CONFIGURED_REASON_ANTHROPIC = "No API key configured"
NOT_CONFIGURED_REASON_OLLAMA = "Not named in [ai]"

#: Message used when refresh=true hits the 10 s minimum (the previous list is
#: returned unchanged: ``stale: false`` and ``error: null``, point 11).
REFRESH_LIMITED_MESSAGE = "Refresh rate limited; showing the last list"

#: Request ``thinking`` values the project understands.
THINKING_VALUES: list[str] = ["off", "on"]


def _capability(support: Literal["yes", "no", "unknown"], values: list[str]) -> dict[str, Any]:
    """One ``{support, values}`` capability block (contract §2)."""
    return {"support": support, "values": list(values)}


def _unknown_capability(values: list[str]) -> dict[str, Any]:
    return _capability("unknown", values)


def _no_capability() -> dict[str, Any]:
    return _capability("no", [])


def _yes_capability(values: list[str]) -> dict[str, Any]:
    return _capability("yes", list(values))


# ---------------------------------------------------------------------------
# Per-service capability knowledge (the one table: reasoning.py)
# ---------------------------------------------------------------------------


def _capabilities_for(provider: str, base_url: str | None) -> ServiceCapabilities:
    """The SAME table the request builder uses (point 6)."""
    if provider == "anthropic":
        return anthropic_capabilities()
    if provider == "ollama":
        return ollama_capabilities()
    return openai_capabilities(openai_service(base_url))


def _values(provider: str, base_url: str | None) -> tuple[list[str], list[str]]:
    caps = _capabilities_for(provider, base_url)
    return list(caps.effort), list(caps.thinking)


def manual_capabilities(
    provider: str, base_url: str | None
) -> dict[str, dict[str, Any]]:
    """The ``manual_capabilities`` block for one provider/service.

    Comes in EVERY response (contract §2): both capabilities ``unknown`` with
    the values that provider/service can really send for an unlisted model
    (point 7). Anthropic has no ``on`` (its payload carries temperature 0.2),
    a generic OpenAI-compatible service has no thinking at all, Ollama has no
    effort level — the list is whatever the shared capability table says.
    """
    effort, thinking = _values(provider, base_url)
    return {
        "effort": _unknown_capability(effort),
        "thinking": _unknown_capability(thinking),
    }


@dataclass(frozen=True)
class ProviderDescriptor:
    """One ``GET /api/v1/ai/providers`` entry (contract §1)."""

    id: str
    label: str
    service: str
    configured: bool
    reason: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "service": self.service,
            "configured": self.configured,
            "reason": self.reason,
        }


def service_host(base_url: str | None, *, fallback: str) -> str:
    """``host[:port]`` of *base_url*, never the full URL nor credentials.

    ``http://user:pass@openrouter.ai:8443/api/v1`` -> ``openrouter.ai:8443``;
    the default port of the scheme is omitted (``api.anthropic.com``). A value
    with no parseable host falls back to the provider's official host — the
    answer is always a host, never the raw string (which could carry creds).
    """
    raw = (base_url or "").strip()
    if raw:
        parts: Any = None
        try:
            parts = urlsplit(raw if "://" in raw else f"http://{raw}")
            host = parts.hostname or ""
            port = parts.port
        except ValueError:
            host, port = "", None
        # A host must look like one (no whitespace); anything else — a
        # free-form string that may hold a key — falls back to the official
        # host rather than echoing the raw value in ``service``.
        if host and " " not in host and "\t" not in host and parts is not None:
            if port is None or (parts.scheme == "https" and port == 443) or (
                parts.scheme == "http" and port == 80
            ):
                return host
            return f"{host}:{port}"
    try:
        parts = urlsplit(fallback)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return ""
    if port is None:
        return host
    return f"{host}:{port}"


def _ollama_named_in_ai(settings: LLMSettings, *, ollama_section_present: bool) -> bool:
    """Whether ``[ai]`` names ollama (``design.md`` D1): provider, chain or section."""
    if settings.provider == "ollama":
        return True
    if "ollama" in (settings.fallback_chain or []):
        return True
    return ollama_section_present


def ollama_section_present(config_dir=None) -> bool:
    """True when the TOML actually has an ``[ai.ollama]`` section.

    ``load_llm_config`` always builds an ollama ``ProviderSettings`` with its
    defaults, so the only way to know whether the user wrote the section is
    to read the file again — a cheap, local read, no network.
    """
    try:
        from pwnproxy.shared.config_dir import CONFIG_FILE_NAME
        from pwnproxy.shared.config_dir import config_dir as shared_config_dir

        base = config_dir or shared_config_dir()
        path = base / CONFIG_FILE_NAME
        if not path.exists():
            return False
        import tomllib

        data = tomllib.loads(path.read_text(encoding="utf-8")).get("ai", {})
        return isinstance(data.get("ollama"), dict)
    except Exception:
        return False


def describe_providers(
    settings: LLMSettings | None = None, *, ollama_section: bool | None = None
) -> list[dict[str, Any]]:
    """The ``providers`` list of ``GET /api/v1/ai/providers`` (contract §1).

    Always the three, in the fixed order; ``configured`` and ``reason`` follow
    the rules in the module docstring. No network: only config values.
    """
    settings = settings if settings is not None else load_llm_config()
    if ollama_section is None:
        ollama_section = ollama_section_present()
    entries: list[ProviderDescriptor] = []
    for name in PROVIDER_ORDER:
        base_url = official_base_url(settings, name)
        service = service_host(base_url, fallback=provider_default_base_url(name))
        section = getattr(settings, name)
        if name in ("openai", "anthropic"):
            configured = bool(getattr(section, "api_key", None))
            reason = None if configured else NOT_CONFIGURED_REASON_OPENAI
        else:
            configured = _ollama_named_in_ai(settings, ollama_section_present=ollama_section)
            reason = None if configured else NOT_CONFIGURED_REASON_OLLAMA
        entries.append(
            ProviderDescriptor(
                id=name,
                label=PROVIDER_LABELS[name],
                service=service,
                configured=configured,
                reason=reason,
            )
        )
    return [entry.as_dict() for entry in entries]


# ---------------------------------------------------------------------------
# Cache entries
# ---------------------------------------------------------------------------


@dataclass
class _CacheEntry:
    models: list[dict[str, Any]]
    fetched_at: str | None
    fetched_monotonic: float
    last_attempt_monotonic: float
    error: dict[str, str] | None = None
    #: True when this entry is a remembered failure with no prior success.
    failed_only: bool = False


def _has_control_chars(value: str) -> bool:
    """True when *value* holds any ASCII control character (or DEL)."""
    return any(ch < " " or ch == "\x7f" for ch in value)


def _clean_model_id(raw: Any) -> str | None:
    """A model id from an untrusted list: non-empty, no control chars, <=256."""
    if not isinstance(raw, str):
        return None
    stripped = raw.strip()
    if not stripped or len(stripped) > MAX_ID_LEN or _has_control_chars(stripped):
        return None
    return stripped


def _clean_name(raw: Any, *, fallback: str) -> str:
    """A display name: control chars removed, trimmed to 256, id as fallback."""
    if isinstance(raw, str):
        cleaned = "".join(ch for ch in raw if ch >= " " and ch != "\x7f").strip()
        if cleaned:
            return cleaned[:MAX_NAME_LEN]
    fallback_clean = "".join(ch for ch in fallback if ch >= " " and ch != "\x7f").strip()
    return (fallback_clean or fallback)[:MAX_NAME_LEN]


# ---------------------------------------------------------------------------
# Provider-specific entry parsing
# ---------------------------------------------------------------------------


def _openai_entry_capabilities(
    entry: dict[str, Any], service: str
) -> tuple[dict[str, Any], dict[str, Any], str | None]:
    """Return ``(effort_block, thinking_block, display_name)`` for an entry.

    What the service's own catalog says wins; anything missing or malformed
    (untrusted types) stays ``unknown`` with the shared ``values`` list —
    never an exception, never a guess from the model name.
    """
    caps = openai_capabilities(service)  # type: ignore[arg-type]
    effort_values = list(caps.effort)
    thinking_values = list(caps.thinking)
    effort = _unknown_capability(effort_values)
    thinking = _unknown_capability(thinking_values)
    name: str | None = entry.get("name") if isinstance(entry.get("name"), str) else None

    if service == "openrouter":
        effort, thinking = _openrouter_capabilities(entry, caps)
    elif service == "wafer":
        wafer = entry.get("wafer")
        if isinstance(wafer, dict):
            if isinstance(wafer.get("display_name"), str):
                name = wafer["display_name"]
            effort, thinking = _wafer_capabilities(wafer, caps)
    elif service == "anthropic":  # pragma: no cover - anthropic uses its own fetch
        pass
    return effort, thinking, name


def _openrouter_capabilities(
    entry: dict[str, Any], caps: ServiceCapabilities
) -> tuple[dict[str, Any], dict[str, Any]]:
    """OpenRouter: ``supported_parameters`` + the per-model ``reasoning`` object.

    - ``thinking`` maps to OpenRouter's ``reasoning.enabled`` switch, so
      ``supported_parameters`` containing ``reasoning`` means ``yes``
      (``["off","on"]``); a published list without it means ``no`` with
      ``values: []``; a missing list stays ``unknown``. ``include_reasoning``
      alone does NOT prove a thinking or effort knob (point 8).
    - ``effort``: OpenRouter's models API publishes a ``reasoning`` object per
      model — ``supported_efforts`` (a list, highest first; ``null`` = every
      gateway effort accepted; omitted = the model does not expose effort
      selection) and ``mandatory`` (when true the model cannot be disabled, so
      ``none`` is not offered). When that list is published (or ``null``) it
      decides ``yes``; when the object is absent and ``supported_parameters``
      names ``reasoning``, effort keeps the six levels (the reasoning map
      still accepts ``effort``).
    """
    effort_values = list(caps.effort)
    thinking_values = list(caps.thinking)
    effort = _unknown_capability(effort_values)
    thinking = _unknown_capability(thinking_values)

    supported = entry.get("supported_parameters")
    has_reasoning_param: bool | None = None
    if isinstance(supported, list):
        names = {p for p in supported if isinstance(p, str)}
        has_reasoning_param = "reasoning" in names
        if has_reasoning_param:
            thinking = _yes_capability(thinking_values)
            effort = _yes_capability(effort_values)
        else:
            thinking = _no_capability()
            effort = _no_capability()

    reasoning = entry.get("reasoning")
    if isinstance(reasoning, dict) and "supported_efforts" in reasoning:
        mandatory = reasoning.get("mandatory") is True
        efforts = reasoning.get("supported_efforts")
        if efforts is None:
            # ``null``: no allowlist — every gateway effort is accepted.
            ordered = [e for e in effort_values if not (mandatory and e == "none")]
            effort = _yes_capability(ordered)
        elif isinstance(efforts, list):
            listed = {e for e in efforts if isinstance(e, str)}
            ordered = [e for e in effort_values if e in listed]
            if mandatory:
                ordered = [e for e in ordered if e != "none"]
            effort = _yes_capability(ordered)
        else:
            effort = _unknown_capability(effort_values)
        # A model that publishes ``supported_efforts`` (even ``null``) does
        # expose reasoning selection: ``yes`` is known without the
        # ``supported_parameters`` list.
        if has_reasoning_param is None:
            thinking = _yes_capability(thinking_values)
    return effort, thinking


def _wafer_capabilities(
    wafer: dict[str, Any], caps: ServiceCapabilities
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Wafer: ``capabilities.reasoning`` (bool) + ``reasoning_effort.efforts``.

    - ``reasoning`` false -> both ``no`` with ``[]``.
    - ``reasoning`` true -> effort ``yes`` with the intersection of
      ``efforts`` and the five contract levels the project maps (in contract
      order; ``max``/``xlow`` are not contract levels and are dropped, never
      mapped to another tier), thinking ``yes`` with ``on`` always and ``off``
      only when ``efforts`` contains ``none``.
    - Anything missing or of an unexpected type stays ``unknown`` without
      raising (the entry comes from the wire and is untrusted).
    """
    effort_values = list(caps.effort)
    thinking_values = list(caps.thinking)
    reasoning = wafer.get("capabilities")
    if not isinstance(reasoning, dict):
        return _unknown_capability(effort_values), _unknown_capability(thinking_values)
    flag = reasoning.get("reasoning")
    if not isinstance(flag, bool):
        return _unknown_capability(effort_values), _unknown_capability(thinking_values)
    if flag is False:
        return _no_capability(), _no_capability()

    efforts_raw = reasoning.get("reasoning_effort")
    listed: set[str] = set()
    if isinstance(efforts_raw, dict):
        raw_efforts = efforts_raw.get("efforts")
        if isinstance(raw_efforts, list):
            listed = {e for e in raw_efforts if isinstance(e, str)}

    contract_efforts = [e for e in effort_values if e in listed] if listed else []
    effort = (
        _yes_capability(contract_efforts) if listed else _unknown_capability(effort_values)
    )

    # ``reasoning: true`` means the model reasons (and the ``thinking`` switch
    # is an equivalent field): ``on`` is always offered, ``off`` only when the
    # model's ``efforts`` list ``none`` (the documented way to turn it off).
    on_value = "on" in thinking_values
    off_value = "off" in thinking_values and "none" in listed
    thinking_offered: list[str] = []
    if off_value:
        thinking_offered.append("off")
    if on_value:
        thinking_offered.append("on")
    thinking = (
        _capability("yes", thinking_offered)
        if on_value and thinking_offered
        else _unknown_capability(thinking_values)
    )
    return effort, thinking


def _anthropic_capabilities(entry: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """``/v1/models`` ``capabilities`` object (effort + thinking) when present."""
    caps = anthropic_capabilities()
    effort_values = list(caps.effort)
    thinking_values = list(caps.thinking)
    effort = _unknown_capability(effort_values)
    thinking = _unknown_capability(thinking_values)

    capabilities = entry.get("capabilities")
    if not isinstance(capabilities, dict):
        return effort, thinking

    effort_cap = capabilities.get("effort")
    if isinstance(effort_cap, dict):
        supported = effort_cap.get("supported")
        if supported is False:
            effort = _no_capability()
        elif supported is True:
            levels: list[str] = []
            for level in effort_values:
                level_cap = effort_cap.get(level)
                if isinstance(level_cap, dict) and level_cap.get("supported") is True:
                    levels.append(level)
            effort = _yes_capability(levels) if levels else _unknown_capability(effort_values)

    thinking_cap = capabilities.get("thinking")
    if isinstance(thinking_cap, dict):
        supported = thinking_cap.get("supported")
        if supported is False:
            thinking = _no_capability()
        elif supported is True:
            # Only values this provider can really send are offered (the same
            # table the request builder reads). Anthropic carries
            # temperature 0.2, so ``on`` is never offered: even a model whose
            # ``capabilities.thinking.types.disabled`` is false still gets
            # ``yes`` with the ``off`` value it can accept — or ``no`` when
            # ``disabled`` is explicitly false and nothing else can be sent.
            types = thinking_cap.get("types")
            if isinstance(types, dict):
                disabled = types.get("disabled")
                disabled_ok = isinstance(disabled, dict) and disabled.get("supported") is True
                if disabled_ok:
                    thinking = _yes_capability(list(thinking_values))
                elif isinstance(disabled, dict) and disabled.get("supported") is False:
                    # The model refuses the only switch we can send (with
                    # temperature 0.2 we cannot send ``on``): no usable value.
                    thinking = _no_capability()
                else:
                    thinking = _unknown_capability(thinking_values)
            else:
                thinking = _unknown_capability(thinking_values)
    return effort, thinking


# ---------------------------------------------------------------------------
# The catalog
# ---------------------------------------------------------------------------


@dataclass
class ModelCatalog:
    """Fetches, caches and shapes model lists for the three providers.

    One instance lives for the process (see :data:`_default_catalog`); tests
    build their own with a mock ``transport``. The cache is keyed by provider
    AND by a fingerprint of its configuration, so a config change (new
    ``base_url``, new key) drops the old entry on the next read. The key
    enters the fingerprint only as an opaque per-instance generation number:
    neither the key nor any digest of it is ever part of the cache key.
    """

    transport: httpx.AsyncBaseTransport | None = None
    _cache: dict[str, _CacheEntry] = field(default_factory=dict)
    _inflight: dict[str, asyncio.Task[Any]] = field(default_factory=dict)
    _now: Any = None  # injectable clock for tests (callable -> float)
    # The key is never placed in the cache key (nor a digest of it): a
    # process-private, bounded LRU maps each (provider, key) seen to an opaque
    # generation number. repr=False so it never shows up in a repr.
    _key_state: dict[tuple[str, str], int] = field(default_factory=dict, repr=False)
    _key_generation: int = field(default=0, repr=False)

    # -- clock ---------------------------------------------------------------
    def _clock(self) -> float:
        import time

        if self._now is not None:
            return float(self._now())
        return time.monotonic()

    # -- config fingerprint --------------------------------------------------
    def _key_generation_for(self, provider: str, raw_key: str) -> int:
        """Opaque generation for *raw_key* under *provider*.

        A key never seen before gets a new increasing number; a key already
        remembered keeps its number, so a read with the previous key does not
        evict the entry stored for the current one. The mapping is bounded to
        ``KEY_GENERATIONS_MAX`` entries (least recently used evicted; an
        evicted key that comes back simply gets a new number, which costs at
        most one refetch).
        """
        ident = (provider, raw_key)
        generation = self._key_state.pop(ident, None)
        if generation is None:
            self._key_generation += 1
            generation = self._key_generation
        while len(self._key_state) >= KEY_GENERATIONS_MAX:
            self._key_state.pop(next(iter(self._key_state)))
        self._key_state[ident] = generation
        return generation

    def _fingerprint(self, provider: str, settings: LLMSettings) -> str:
        section = getattr(settings, provider)
        raw_key = str(getattr(section, "api_key", None) or "")
        payload = json.dumps(
            {
                "base_url": getattr(section, "base_url", None) or "",
                "key_generation": self._key_generation_for(provider, raw_key),
            },
            sort_keys=True,
        )
        return f"{provider}:{payload}"

    # -- public API ----------------------------------------------------------
    async def list_models(
        self,
        provider: str,
        *,
        refresh: bool = False,
        settings: LLMSettings | None = None,
        ollama_section: bool | None = None,
    ) -> dict[str, Any]:
        """``GET /api/v1/ai/providers/{provider}/models`` body (contract §2).

        Raises:
            KeyError: when *provider* is not one of the three (the router
                turns it into ``404``).
        """
        if provider not in PROVIDER_ORDER:
            raise KeyError(provider)
        settings = settings if settings is not None else load_llm_config()
        if ollama_section is None:
            ollama_section = ollama_section_present()
        descriptor = self._describe_one(provider, settings, ollama_section)
        if not descriptor.configured:
            return {
                "provider": provider,
                "models": [],
                "fetched_at": None,
                "stale": False,
                "error": {
                    "reason": ERROR_NOT_CONFIGURED,
                    "message": ERROR_MESSAGES[ERROR_NOT_CONFIGURED],
                },
                "manual_capabilities": manual_capabilities(
                    provider, official_base_url(settings, provider)
                ),
            }
        return await self._list_configured(provider, settings, refresh=refresh)

    def cached_models(
        self, provider: str, settings: LLMSettings | None = None
    ) -> list[dict[str, Any]] | None:
        """Last list in cache for *provider* under the CURRENT config, or ``None``.

        Strictly read-only and offline: returns the cached list for the
        provider's current fingerprint even after the 10-minute TTL passed
        (the contract's "last known list"), and ``None`` when there is none
        or the last attempt failed with no prior success.
        """
        if provider not in PROVIDER_ORDER:
            raise KeyError(provider)
        settings = settings if settings is not None else load_llm_config()
        entry = self._cache.get(self._fingerprint(provider, settings))
        if entry is None or entry.failed_only:
            return None
        return [dict(model) for model in entry.models]

    def model_capabilities(
        self,
        provider: str,
        model: str,
        *,
        settings: LLMSettings | None = None,
    ) -> dict[str, dict[str, Any]]:
        """``{effort, thinking}`` for *model* under *provider* (offline, sync).

        If *model* is in the cached list its capability blocks are returned;
        otherwise the provider/service's manual capabilities (unknown, with
        the values that can really be sent). Never fetches: the cache only.
        """
        if provider not in PROVIDER_ORDER:
            raise KeyError(provider)
        settings = settings if settings is not None else load_llm_config()
        cached = self.cached_models(provider, settings)
        if cached is not None:
            for entry in cached:
                if entry.get("id") == model:
                    return {
                        "effort": dict(entry["effort"]),
                        "thinking": dict(entry["thinking"]),
                    }
        return manual_capabilities(provider, official_base_url(settings, provider))

    def _describe_one(
        self, provider: str, settings: LLMSettings, ollama_section: bool
    ) -> ProviderDescriptor:
        entries = describe_providers(settings, ollama_section=ollama_section)
        for entry in entries:
            if entry["id"] == provider:
                return ProviderDescriptor(**entry)
        raise KeyError(provider)

    async def _list_configured(
        self, provider: str, settings: LLMSettings, *, refresh: bool
    ) -> dict[str, Any]:
        fingerprint = self._fingerprint(provider, settings)
        cache_key = fingerprint
        now = self._clock()
        entry = self._cache.get(cache_key)
        if entry is not None:
            since_attempt = now - entry.last_attempt_monotonic
            if not refresh and since_attempt < CACHE_TTL_S:
                # Fresh cache (10 min), whether the last attempt succeeded
                # (stale:false, error:null) or failed with a prior list
                # (stale:true with the real error). A failed-only entry is
                # replayed for 10 s, then a retry is allowed (point 11).
                if entry.failed_only and since_attempt >= REFRESH_MIN_INTERVAL_S:
                    pass
                else:
                    return self._answer(
                        provider,
                        settings,
                        entry.models,
                        entry.fetched_at,
                        stale=entry.error is not None and not entry.failed_only,
                        error=entry.error,
                    )
            if refresh:
                if entry.failed_only and since_attempt < REFRESH_MIN_INTERVAL_S:
                    # Still inside the 10 s minimum after a failed first read:
                    # return the same result with its real error (point 11).
                    return self._answer(
                        provider, settings, [], None, stale=False, error=entry.error
                    )
                if (
                    not entry.failed_only
                    and entry.error is None
                    and since_attempt < REFRESH_MIN_INTERVAL_S
                ):
                    # Refresh=true has a minimum of 10 s between real fetches.
                    # After a SUCCESS the list is returned AS-IS: stale:false
                    # and error:null (a success is not made to look stale).
                    return self._answer(
                        provider,
                        settings,
                        entry.models,
                        entry.fetched_at,
                        stale=False,
                        error=None,
                    )
                if (
                    not entry.failed_only
                    and entry.error is not None
                    and since_attempt < REFRESH_MIN_INTERVAL_S
                ):
                    # The last attempt was a FAILED refresh that kept a prior
                    # list: replay that list, but marked stale with the real
                    # error (bug A, 31-dic-2026).
                    return self._answer(
                        provider,
                        settings,
                        entry.models,
                        entry.fetched_at,
                        stale=True,
                        error=entry.error,
                    )
        # One in-flight fetch per provider AND configuration (point 10): a
        # config change during a read must not hand back the old config's list.
        task = self._inflight.get(cache_key)
        if task is None or task.done():
            task = asyncio.get_running_loop().create_task(
                self._fetch_and_store(provider, settings, cache_key)
            )
            self._inflight[cache_key] = task
        try:
            result = await asyncio.shield(task)
        finally:
            if task.done() and self._inflight.get(cache_key) is task:
                self._inflight.pop(cache_key, None)
        return result

    def _answer(
        self,
        provider: str,
        settings: LLMSettings,
        models: list[dict[str, Any]],
        fetched_at: str | None,
        *,
        stale: bool,
        error: dict[str, str] | None,
    ) -> dict[str, Any]:
        return {
            "provider": provider,
            "models": models,
            "fetched_at": fetched_at,
            "stale": stale,
            "error": error,
            "manual_capabilities": manual_capabilities(
                provider, official_base_url(settings, provider)
            ),
        }

    async def _fetch_and_store(
        self, provider: str, settings: LLMSettings, cache_key: str
    ) -> dict[str, Any]:
        models, error = await self._fetch_models(provider, settings)
        now = self._clock()
        previous = self._cache.get(cache_key)
        if error is None:
            fetched_at = datetime.now(UTC).isoformat()
            entry = _CacheEntry(
                models=models,
                fetched_at=fetched_at,
                fetched_monotonic=now,
                last_attempt_monotonic=now,
                error=None,
                failed_only=False,
            )
            # One cached configuration per provider (point 10): storing a new
            # list drops every other configuration's entry for this provider.
            stale_keys = [
                key
                for key in self._cache
                if key != cache_key and key.startswith(f"{provider}:")
            ]
            for key in stale_keys:
                self._cache.pop(key, None)
            self._cache[cache_key] = entry
            return self._answer(provider, settings, models, fetched_at, stale=False, error=None)
        # Failure: remember the attempt for 10 s (point 11) so a down provider
        # is not queried on every request; keep the last known list if any.
        if previous is not None and not previous.failed_only:
            previous.last_attempt_monotonic = now
            previous.error = error
            return self._answer(
                provider, settings, previous.models, previous.fetched_at, stale=True, error=error
            )
        self._cache[cache_key] = _CacheEntry(
            models=[],
            fetched_at=None,
            fetched_monotonic=now,
            last_attempt_monotonic=now,
            error=error,
            failed_only=True,
        )
        return self._answer(provider, settings, [], None, stale=False, error=error)

    async def _fetch_models(
        self, provider: str, settings: LLMSettings
    ) -> tuple[list[dict[str, Any]], dict[str, str] | None]:
        """Fetch and parse the provider's list: ``(models, error)``, never raises."""
        try:
            async with httpx.AsyncClient(
                transport=self.transport, follow_redirects=False
            ) as http:
                async with asyncio.timeout(FETCH_TIMEOUT_S):
                    if provider == "anthropic":
                        return await self._fetch_anthropic(http, settings)
                    if provider == "ollama":
                        return await self._fetch_ollama(http, settings)
                    return await self._fetch_openai(http, settings)
        except httpx.TimeoutException:
            return [], self._error(ERROR_UNREACHABLE)
        except TimeoutError:
            return [], self._error(ERROR_UNREACHABLE)
        except httpx.InvalidURL:
            return [], self._error(ERROR_UNREACHABLE)
        except httpx.HTTPError:
            return [], self._error(ERROR_UNREACHABLE)
        except RecursionError:
            return [], self._error(ERROR_INVALID_RESPONSE)
        except ValueError:
            return [], self._error(ERROR_INVALID_RESPONSE)

    @staticmethod
    def _error(reason: str, message: str | None = None) -> dict[str, str]:
        return {"reason": reason, "message": message or ERROR_MESSAGES.get(reason, "")}

    async def _get_json(
        self,
        http: httpx.AsyncClient,
        url: str,
        headers: dict[str, str],
        *,
        params: dict[str, str] | None = None,
    ) -> tuple[Any | None, dict[str, str] | None]:
        """One GET with a bounded, streamed read (point 12) and strict status map.

        - Only ``200`` is a success (point 13). 401/403 -> ``unauthorized``,
          404/405/501 -> ``unsupported``, any other non-200 (3xx, 429, 5xx,
          other 4xx) -> ``unreachable``.
        - The body is read in chunks and abandoned as soon as it exceeds
          ``MAX_RESPONSE_BYTES`` (never fully buffered first).
        - ``params`` carries untrusted query data (``after_id``), encoded by
          httpx instead of concatenated into the URL.
        """
        try:
            async with http.stream(
                "GET", url, headers=headers, params=params, timeout=FETCH_TIMEOUT_S
            ) as response:
                status = response.status_code
                if status != 200:
                    if status in (401, 403):
                        return None, self._error(ERROR_UNAUTHORIZED)
                    if status in (404, 405, 501):
                        return None, self._error(ERROR_UNSUPPORTED)
                    if 300 <= status < 400:
                        # A redirect is not a model list; with
                        # follow_redirects=False it can only mean the endpoint
                        # is not the API we expect (point 13).
                        return None, self._error(ERROR_INVALID_RESPONSE)
                    if status == 429 or status >= 500:
                        return None, self._error(ERROR_UNREACHABLE)
                    return None, self._error(ERROR_UNREACHABLE)
                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes():
                    total += len(chunk)
                    if total > MAX_RESPONSE_BYTES:
                        return None, self._error(ERROR_INVALID_RESPONSE)
                    chunks.append(chunk)
                raw = b"".join(chunks)
        except (TimeoutError, httpx.TimeoutException):
            return None, self._error(ERROR_UNREACHABLE)
        except httpx.InvalidURL:
            return None, self._error(ERROR_UNREACHABLE)
        except httpx.HTTPError:
            return None, self._error(ERROR_UNREACHABLE)
        try:
            return json.loads(raw), None
        except (ValueError, UnicodeDecodeError, RecursionError):
            return None, self._error(ERROR_INVALID_RESPONSE)

    # -- provider-specific fetches ------------------------------------------
    async def _fetch_openai(
        self, http: httpx.AsyncClient, settings: LLMSettings
    ) -> tuple[list[dict[str, Any]], dict[str, str] | None]:
        base_url = official_base_url(settings, "openai")
        api_key = settings.openai.api_key or ""
        headers = {"Authorization": f"Bearer {api_key}"}
        data, error = await self._get_json(http, f"{base_url}/models", headers)
        if error is not None:
            return [], error
        entries = data.get("data") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            return [], self._error(ERROR_INVALID_RESPONSE)
        service = openai_service(base_url)
        models: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            model_id = _clean_model_id(entry.get("id"))
            if model_id is None or model_id in seen_ids:
                continue
            seen_ids.add(model_id)
            effort, thinking, display_name = _openai_entry_capabilities(entry, service)
            models.append(
                {
                    "id": model_id,
                    "name": _clean_name(display_name, fallback=model_id),
                    "effort": effort,
                    "thinking": thinking,
                }
            )
            if len(models) >= MAX_MODELS:
                break
        if not models and entries:
            # Entries existed but none was readable: the list was unreadable
            # (an empty ``data`` array is a legitimate empty list, point 16).
            return [], self._error(ERROR_INVALID_RESPONSE)
        models.sort(key=lambda m: m["id"])
        return models, None

    async def _fetch_anthropic(
        self, http: httpx.AsyncClient, settings: LLMSettings
    ) -> tuple[list[dict[str, Any]], dict[str, str] | None]:
        base_url = official_base_url(settings, "anthropic")
        api_key = settings.anthropic.api_key or ""
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        }
        url = f"{base_url}/v1/models"
        params: dict[str, str] | None = {"limit": "1000"}
        models: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        seen_cursors: set[str] = set()
        complete = False
        for _page in range(MAX_PAGES):
            data, error = await self._get_json(http, url, headers, params=params)
            if error is not None:
                # Any page failing (including a later one) is a failure: a
                # partial list is never returned as if it were complete (point 14).
                return [], error
            if not isinstance(data, dict):
                return [], self._error(ERROR_INVALID_RESPONSE)
            entries = data.get("data")
            if not isinstance(entries, list):
                return [], self._error(ERROR_INVALID_RESPONSE)
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                model_id = _clean_model_id(entry.get("id"))
                if model_id is None or model_id in seen_ids:
                    continue
                seen_ids.add(model_id)
                effort, thinking = _anthropic_capabilities(entry)
                models.append(
                    {
                        "id": model_id,
                        "name": _clean_name(entry.get("display_name"), fallback=model_id),
                        "effort": effort,
                        "thinking": thinking,
                    }
                )
                if len(models) >= MAX_MODELS:
                    break
            if len(models) >= MAX_MODELS:
                complete = False
                break
            has_more = data.get("has_more")
            last_id = data.get("last_id")
            if has_more is not True:
                complete = True
                break
            if not isinstance(last_id, str) or not last_id or last_id in seen_cursors:
                # A repeated/empty cursor is not a complete list (point 14).
                return [], self._error(ERROR_INVALID_RESPONSE)
            seen_cursors.add(last_id)
            params = {"limit": "1000", "after_id": last_id}
        if not complete:
            # MAX_PAGES reached with more pages still advertised.
            return [], self._error(ERROR_INVALID_RESPONSE)
        models.sort(key=lambda m: m["id"])
        return models, None

    async def _fetch_ollama(
        self, http: httpx.AsyncClient, settings: LLMSettings
    ) -> tuple[list[dict[str, Any]], dict[str, str] | None]:
        base_url = official_base_url(settings, "ollama")
        data, error = await self._get_json(http, f"{base_url}/api/tags", {})
        if error is not None:
            return [], error
        entries = data.get("models") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            return [], self._error(ERROR_INVALID_RESPONSE)
        caps = ollama_capabilities()
        effort_values = list(caps.effort)
        thinking_values = list(caps.thinking)
        models: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            raw_id = entry.get("name") if entry.get("name") else entry.get("model")
            model_id = _clean_model_id(raw_id)
            if model_id is None or model_id in seen_ids:
                continue
            seen_ids.add(model_id)
            models.append(
                {
                    "id": model_id,
                    "name": model_id,
                    "effort": _unknown_capability(effort_values),
                    "thinking": _unknown_capability(thinking_values),
                }
            )
            if len(models) >= MAX_MODELS:
                break
        if not models and entries:
            return [], self._error(ERROR_INVALID_RESPONSE)
        models.sort(key=lambda m: m["id"])
        return models, None


#: Process-wide catalog used by the router (tests build their own).
_default_catalog: ModelCatalog | None = None


def default_catalog() -> ModelCatalog:
    """Return the process-wide :class:`ModelCatalog` (lazily built)."""
    global _default_catalog
    if _default_catalog is None:
        _default_catalog = ModelCatalog()
    return _default_catalog


def reset_default_catalog() -> None:
    """Drop the process-wide catalog and its cache (tests only)."""
    global _default_catalog
    _default_catalog = None


__all__ = [
    "CACHE_TTL_S",
    "ERROR_MESSAGES",
    "ERROR_NOT_CONFIGURED",
    "ERROR_UNAUTHORIZED",
    "ERROR_UNREACHABLE",
    "ERROR_UNSUPPORTED",
    "ERROR_INVALID_RESPONSE",
    "FETCH_TIMEOUT_S",
    "MAX_ID_LEN",
    "MAX_MODELS",
    "MAX_NAME_LEN",
    "MAX_PAGES",
    "MAX_RESPONSE_BYTES",
    "PROVIDER_LABELS",
    "PROVIDER_ORDER",
    "REFRESH_LIMITED_MESSAGE",
    "REFRESH_MIN_INTERVAL_S",
    "THINKING_VALUES",
    "ModelCatalog",
    "ProviderDescriptor",
    "default_catalog",
    "describe_providers",
    "manual_capabilities",
    "ollama_section_present",
    "reset_default_catalog",
    "service_host",
]