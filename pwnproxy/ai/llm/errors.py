"""Typed errors for the LLM layer."""


class LLMError(Exception):
    """Base class for all LLM layer errors."""


class LLMTimeout(LLMError):
    """A provider exceeded the configured timeout."""

    def __init__(self, provider: str, message: str = ""):
        self.provider = provider
        super().__init__(message or f"provider '{provider}' timed out")


class LLMUnavailable(LLMError):
    """A provider failed (connection, 5xx, bad payload) or none is configured."""

    def __init__(self, provider: str, message: str = ""):
        self.provider = provider
        super().__init__(message or f"provider '{provider}' unavailable")


class LLMRateLimited(LLMError):
    """A provider returned HTTP 429 (rate limit) — transient, retryable."""

    def __init__(self, provider: str, message: str = "", retry_after_s: float = 0.0):
        self.provider = provider
        self.retry_after_s = retry_after_s
        super().__init__(message or f"provider '{provider}' rate limited")


class LLMSchemaError(LLMError):
    """Structured output could not be validated against the requested schema."""

    def __init__(self, message: str, raw_text: str = ""):
        self.raw_text = raw_text
        super().__init__(message)


class LLMOutputTruncated(LLMError):
    """The provider stopped AT the output-token cap (``finish_reason=length``).

    A capped answer can never grow into valid JSON, so schema-retrying it
    burns tokens for nothing: consumers should SKIP the unit of work, not
    retry it (e.g. the cartographer negative-caches the slice).
    """

    def __init__(self, provider: str = "", message: str = ""):
        self.provider = provider
        super().__init__(message or f"provider '{provider}' hit the output token cap")


class LLMConfigError(LLMError):
    """Invalid or missing configuration (unknown provider, bad settings)."""
