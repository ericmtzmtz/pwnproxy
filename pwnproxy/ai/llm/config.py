"""LLM settings: [ai] section in ~/.pwnproxy/config.toml + PWNPROXY_AI_* env overrides."""
import os
import tomllib
from pathlib import Path

from pydantic import BaseModel, Field, model_validator

from pwnproxy.ai.llm.errors import LLMConfigError
from pwnproxy.shared.config_dir import CONFIG_FILE_NAME
from pwnproxy.shared.config_dir import config_dir as shared_config_dir

KNOWN_PROVIDERS = ("ollama", "openai", "anthropic")

#: Valid reasoning-effort levels (OpenCode style), accepted lowercased or not.
REASONING_EFFORTS = ("none", "minimal", "low", "medium", "high", "xhigh")


def parse_reasoning_effort(raw: str) -> str:
    """Normalize one effort value to lowercase; raise LLMConfigError listing valid values."""
    value = str(raw).strip()
    if value.lower() not in REASONING_EFFORTS:
        raise LLMConfigError(
            f"Invalid reasoning effort '{value}'; expected one of: {', '.join(REASONING_EFFORTS)}"
        )
    return value.lower()


def split_model_effort(model: str) -> tuple[str, str | None]:
    """Split ``base#effort`` into (clean model, normalized effort or None).

    ``base`` must be non-empty and must not carry another ``#``; the suffix is
    validated against REASONING_EFFORTS.
    """
    if "#" not in model:
        return model, None
    base, _, suffix = model.rpartition("#")
    if not base:
        raise LLMConfigError(f"Invalid model '{model}': missing model name before '#'")
    if "#" in base:
        raise LLMConfigError(f"Invalid model '{model}': only one '#' effort suffix is allowed")
    return base, parse_reasoning_effort(suffix)


def resolve_model_and_effort(
    model: str | None, reasoning_effort: str | None
) -> tuple[str | None, str | None]:
    """Merge a model string with an explicit effort into (clean model, effort).

    The model may carry an OpenCode-style ``#effort`` suffix; an explicit
    ``reasoning_effort`` is validated and lowercased. Both forms may agree
    (case-insensitive); a contradiction raises LLMConfigError.
    """
    clean_model, suffix_effort = split_model_effort(model) if model else (model, None)
    if reasoning_effort is None:
        return clean_model, suffix_effort
    explicit = parse_reasoning_effort(reasoning_effort)
    if suffix_effort is not None and suffix_effort != explicit:
        raise LLMConfigError(
            f"Conflicting reasoning effort for model '{clean_model}': "
            f"model suffix '#{suffix_effort}' vs reasoning_effort '{explicit}'"
        )
    return clean_model, explicit


def model_with_effort(model: str, reasoning_effort: str | None) -> str:
    """Cache-key form of a model id: ``base#effort`` when effort is set, else ``base``.

    Changing the effort therefore changes the key, invalidating per-model
    caches (e.g. the cartographer's semantic slice cache). A model that already
    carries a ``#`` suffix is returned unchanged.
    """
    if reasoning_effort and "#" not in model:
        return f"{model}#{reasoning_effort}"
    return model


class ProviderSettings(BaseModel):
    model: str | None = None
    api_key: str | None = None
    base_url: str | None = None
    reasoning_effort: str | None = None

    @model_validator(mode="after")
    def _normalize_reasoning_effort(self) -> "ProviderSettings":
        """Split a ``#effort`` model suffix into ``reasoning_effort`` and validate both."""
        self.model, self.reasoning_effort = resolve_model_and_effort(
            self.model, self.reasoning_effort
        )
        return self


class LLMSettings(BaseModel):
    provider: str | None = None
    fallback_chain: list[str] = Field(default_factory=list)
    timeout_s: float = 30.0
    circuit_threshold: int = 3
    cooldown_s: float = 60.0
    ollama: ProviderSettings = Field(default_factory=lambda: ProviderSettings(model="llama3.2", base_url="http://127.0.0.1:11434"))
    openai: ProviderSettings = Field(default_factory=lambda: ProviderSettings(model="gpt-4o-mini"))
    anthropic: ProviderSettings = Field(default_factory=lambda: ProviderSettings(model="claude-3-5-haiku-latest"))

    def validate_providers(self) -> None:
        for name in ([self.provider] if self.provider else []) + self.fallback_chain:
            if name not in KNOWN_PROVIDERS:
                raise LLMConfigError(f"unknown LLM provider '{name}' (known: {', '.join(KNOWN_PROVIDERS)})")


def load_llm_config(config_dir: Path | None = None) -> LLMSettings:
    config_dir = config_dir or shared_config_dir()
    config_path = config_dir / CONFIG_FILE_NAME
    data: dict = {}
    if config_path.exists():
        try:
            data = tomllib.loads(config_path.read_text(encoding="utf-8")).get("ai", {})
        except Exception:
            data = {}

    env = os.environ
    def _key(name: str) -> str | None:
        return env.get(name) or None

    settings = LLMSettings(
        provider=env.get("PWNPROXY_AI_PROVIDER") or data.get("provider"),
        fallback_chain=_chain(env.get("PWNPROXY_AI_FALLBACK_CHAIN") or data.get("fallback_chain")),
        timeout_s=float(env.get("PWNPROXY_AI_TIMEOUT_S") or data.get("timeout_s") or 30.0),
        circuit_threshold=int(env.get("PWNPROXY_AI_CIRCUIT_THRESHOLD") or data.get("circuit_threshold") or 3),
        cooldown_s=float(env.get("PWNPROXY_AI_COOLDOWN_S") or data.get("cooldown_s") or 60.0),
        ollama=ProviderSettings(
            model=(env.get("PWNPROXY_AI_OLLAMA_MODEL") or _section(data, "ollama").get("model") or "llama3.2"),
            base_url=(env.get("PWNPROXY_AI_OLLAMA_BASE_URL") or _section(data, "ollama").get("base_url") or "http://127.0.0.1:11434"),
            api_key=None,
            reasoning_effort=_section(data, "ollama").get("reasoning_effort"),
        ),
        openai=ProviderSettings(
            model=(_section(data, "openai").get("model") or "gpt-4o-mini"),
            api_key=(env.get("PWNPROXY_AI_OPENAI_API_KEY") or env.get("OPENAI_API_KEY") or _section(data, "openai").get("api_key")),
            base_url=(_section(data, "openai").get("base_url")),
            reasoning_effort=_section(data, "openai").get("reasoning_effort"),
        ),
        anthropic=ProviderSettings(
            model=(_section(data, "anthropic").get("model") or "claude-3-5-haiku-latest"),
            api_key=(env.get("PWNPROXY_AI_ANTHROPIC_API_KEY") or env.get("ANTHROPIC_API_KEY") or _section(data, "anthropic").get("api_key")),
            base_url=(_section(data, "anthropic").get("base_url")),
            reasoning_effort=_section(data, "anthropic").get("reasoning_effort"),
        ),
    )
    settings.validate_providers()
    return settings


def _section(data: dict, name: str) -> dict:
    section = data.get(name)
    return section if isinstance(section, dict) else {}


def _chain(raw) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    return [x.strip() for x in str(raw).split(",") if x.strip()]
