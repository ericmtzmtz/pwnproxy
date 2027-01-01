"""Provider registry + factory with fallback chain resolution."""
import httpx

from pwnproxy.ai.llm.config import LLMSettings, ProviderSettings, load_llm_config
from pwnproxy.ai.llm.pricing import PriceSource, default_price_source
from pwnproxy.ai.llm.providers.anthropic import AnthropicProvider
from pwnproxy.ai.llm.providers.base import Provider
from pwnproxy.ai.llm.providers.ollama import OllamaProvider
from pwnproxy.ai.llm.providers.openai import OpenAIProvider
from pwnproxy.ai.llm.usage import UsageLedger

PROVIDER_CLASSES: dict[str, type[Provider]] = {
    OllamaProvider.name: OllamaProvider,
    OpenAIProvider.name: OpenAIProvider,
    AnthropicProvider.name: AnthropicProvider,
}


def provider_default_base_url(name: str) -> str:
    """Default ``base_url`` of a provider (taken from its own class)."""
    return PROVIDER_CLASSES[name]().default_base_url


def official_base_url(settings: LLMSettings, name: str) -> str:
    """The base URL actually used for *name*: configured or the official default.

    Used to derive the published ``service`` host and the model-list probe
    URL without building a provider that could reject a bad config.
    """
    section = getattr(settings, name, None)
    base_url = getattr(section, "base_url", None) if isinstance(section, ProviderSettings) else None
    return (base_url or provider_default_base_url(name)).rstrip("/")


__all__ = [
    "PROVIDER_CLASSES",
    "Provider",
    "build_providers",
    "create_client_from_config",
    "official_base_url",
    "provider_default_base_url",
    "resolve_chain",
]


def build_providers(
    settings: LLMSettings, *, price_source: PriceSource | None = None
) -> dict[str, Provider]:
    """Build one provider per known backend from *settings*.

    Only the OpenAI-compatible provider reads published prices, so only it
    receives the price source; it defaults to the process-wide cache so every
    consumer (chat, cartographer, pinned roles) shares one cache. Passing
    ``price_source=None`` keeps the default; tests that need an isolated or
    clock-driven cache pass their own here.
    """
    source = price_source if price_source is not None else default_price_source()
    providers: dict[str, Provider] = {}
    for name, cls in PROVIDER_CLASSES.items():
        section = getattr(settings, name)
        kwargs: dict = {
            "model": section.model,
            "api_key": section.api_key,
            "base_url": section.base_url,
            "timeout_s": settings.timeout_s,
            "reasoning_effort": section.reasoning_effort,
            "input_price_per_mtok": section.input_price_per_mtok,
            "output_price_per_mtok": section.output_price_per_mtok,
            "cached_input_price_per_mtok": section.cached_input_price_per_mtok,
        }
        if cls is OpenAIProvider:
            kwargs["price_source"] = source
        provider = cls(**kwargs)
        # ``model_ids`` is the openai provider's own setting (D1): only it
        # knows about prefixed vs bare ids. Attach it as an attribute rather
        # than changing every Provider.__init__ signature.
        if name == "openai":
            provider.model_ids = section.model_ids
        providers[name] = provider
    return providers


def resolve_chain(settings: LLMSettings) -> list[str]:
    """Explicit fallback_chain wins; else [provider] + cloud-with-keys; else local-first auto."""
    available: list[str] = ["ollama"]
    if settings.openai.api_key:
        available.append("openai")
    if settings.anthropic.api_key:
        available.append("anthropic")

    if settings.fallback_chain:
        chain = [p for p in settings.fallback_chain if p in PROVIDER_CLASSES]
        return chain or available[:1]
    if settings.provider:
        rest = [p for p in available if p != settings.provider]
        return [settings.provider] + rest if settings.provider in available else ([settings.provider] if settings.provider in PROVIDER_CLASSES else [])
    return available


def create_client_from_config(
    settings: LLMSettings | None = None,
    ledger: UsageLedger | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
):
    from pwnproxy.ai.llm.client import UnifiedLLMClient

    settings = settings or load_llm_config()
    settings.validate_providers()
    providers = build_providers(settings)
    chain = resolve_chain(settings)
    return UnifiedLLMClient(
        providers=providers,
        chain=chain,
        ledger=ledger,
        circuit_threshold=settings.circuit_threshold,
        cooldown_s=settings.cooldown_s,
        transport=transport,
    )

