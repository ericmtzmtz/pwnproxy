"""Optional LLM semantic pass over cartographer slices (design decision D9).

The deterministic pipeline (lexer -> slicer -> traffic diff) never calls a
provider. This module adds the opt-in enrichment on top: the top-scored slices
are annotated by an LLM client, the annotations are cached per
``(slice_sha1, prompt_version, model_id)`` so a slice is never paid for twice,
and every application to the map is strictly **additive** — gates and sink
tags are merged, notes are appended, and ``risk`` only ever moves up. A
provider failure degrades the run (``llm_status="degraded"`` with a readable
note); it never fails the run and never removes a deterministic finding.

An answer that terminated at the OUTPUT CAP (``finish_reason=length``) is an
explicit per-slice **skip**, not a degradation and never a schema retry: the
slice is negative-cached (see :mod:`...cartographer.enhancement_cache`) so
future runs stop paying for it, and the count lands in the run summary note.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, Field, ValidationError

from pwnproxy.ai.llm.client import LLMClient, extract_json
from pwnproxy.ai.llm.config import model_with_effort
from pwnproxy.ai.llm.errors import LLMError, LLMOutputTruncated
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, response_hit_cap
from pwnproxy.ai.llm.providers import create_client_from_config
from pwnproxy.services.cartographer.enhancement_cache import (
    is_len_skip_payload,
    len_skip_payload,
)
from pwnproxy.services.cartographer.js_slicer import SliceRecord
from pwnproxy.services.cartographer.schemas import (
    LLM_PROMPT_VERSION,
    BoundaryEntry,
    EndpointEntry,
    LLMStatus,
)
from pwnproxy.services.cartographer.storage import CartographerStorage

logger = logging.getLogger(__name__)

#: Hard bounds for the per-run slice budget (contract: default 40, max 200).
_MIN_LLMM_SLICES = 1
_MAX_LLMM_SLICES = 200

#: Maximum slice characters handed to the provider (token-budget guard).
_MAX_SLICE_CHARS = 6000

#: Sink tags the annotation schema is allowed to propose (D8: fixed vocabulary).
_VALID_SINK_TAGS = frozenset(
    {"ssrf_webhook_candidate", "token_mint", "admin_mutation", "file_export"}
)

#: Monotonic risk order — annotations may only raise the level, never lower it.
_RISK_ORDER = {"low": 0, "medium": 1, "high": 2}

_SYSTEM_PROMPT = (
    "You are a security code analyst for a web application mapping tool. You "
    "receive one slice of JavaScript source code: a balanced window around API "
    "routes, fetch calls, privilege guards or trust boundaries. Report ONLY "
    "what the slice itself shows.\n"
    "- inferred_gates: role names, permission checks or feature flags that "
    'gate the code (e.g. "admin", \'requireRole("staff")\', "featureFlag:x").\n'
    "- sink_tags: high-value sink categories present in the slice, chosen "
    "ONLY from: ssrf_webhook_candidate, token_mint, admin_mutation, "
    "file_export. Use an empty list when none applies.\n"
    "- contract_note: one concise sentence describing a hidden contract or "
    "boundary risk the slice reveals (empty string when there is none).\n"
    "- risk_upgrade: 'high' only when the slice shows an unguarded privileged "
    "action, 'medium' for a guarded-but-sensitive action, otherwise 'none'.\n"
    "Never quote secret values (tokens, keys, emails, cookies) in your "
    "answer; refer to them generically. Respond with JSON only."
)

# ── Secret redaction (D8, applied before anything leaves the process) ────────

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_QUOTED_RE = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'|`[^`]*`')


def _scrub_secrets(segment: str) -> str:
    """Redact JWT / Bearer / email literals inside one quoted JS string."""
    segment = _JWT_RE.sub("[REDACTED_JWT]", segment)
    segment = _BEARER_RE.sub("Bearer [REDACTED]", segment)
    segment = _EMAIL_RE.sub("[REDACTED_EMAIL]", segment)
    return segment


def redact_slice_text(text: str) -> str:
    """Redact secret-shaped literals embedded in quoted strings of one slice.

    JS bundles embed tokens/emails inside string literals; D8 requires they
    never reach the provider even when they are embedded in code.
    """
    return _QUOTED_RE.sub(lambda match: _scrub_secrets(match.group(0)), text)


# ── Annotation contract ───────────────────────────────────────────────────────


class SliceSemanticAnnotation(BaseModel):
    """Flat JSON annotation the LLM must return for one slice.

    Field names are flat on purpose: ``_schema_lines`` in the LLM client
    renders nested models as dotted keys, and every backend in the fallback
    chain works best with a flat object.
    """

    inferred_gates: list[str] = Field(
        default_factory=list,
        description="Role names, permissions, or feature flags gating this code",
    )
    sink_tags: list[str] = Field(
        default_factory=list,
        description=(
            "High-value sink tags such as ssrf_webhook_candidate, token_mint, "
            "admin_mutation, file_export"
        ),
    )
    contract_note: str = Field(
        default="",
        description="Concise 1-sentence security note about hidden contract or boundary risk",
    )
    risk_upgrade: Literal["none", "medium", "high"] = Field(
        default="none",
        description=(
            "Optional upward risk adjustment when code shows unguarded "
            "privileged action"
        ),
    )


@dataclass
class SemanticPassResult:
    """Outcome of one optional LLM semantic pass."""

    llm_status: LLMStatus
    llm_note: str = ""
    slices_considered: int = 0
    slices_from_cache: int = 0
    slices_queried: int = 0
    #: Slices explicitly skipped because the provider died at the output cap
    #: (negative-cached under the same key family; never schema-retried).
    slices_len_skipped: int = 0


# ── Helpers ───────────────────────────────────────────────────────────────────

_TOKEN_RE = re.compile(r"[A-Za-z0-9_$/{}.*+-]{4,}")


def _token_set(text: str) -> set[str]:
    return {token.lower() for token in _TOKEN_RE.findall(text)}


def _resolve_model_id(llm_client: LLMClient | None, model_id: str) -> str:
    """Deterministic cache key: explicit id, client's model, FIRST-CHAIN
    provider's model, or ``"default"`` — resolved BEFORE any cache lookup so
    the first and second run use the exact same ``(slice, prompt, model)`` key.

    The chain's first provider wins over the registry's insertion order: the
    registry dict is ordered by class definition (ollama first), but the chain
    is what actually answers. Keying by the wrong provider's model also leaks
    through ``_build_request`` (``request.model`` is sent verbatim to every
    provider in the chain): OpenRouter answered HTTP 400 to ``model=llama3.2``.

    A provider's ``reasoning_effort`` becomes part of the key (``base#effort``)
    so switching effort levels invalidates the semantic cache automatically;
    with no effort configured the key stays the bare model id.
    """
    if model_id:
        return model_id
    explicit = getattr(llm_client, "model", "")
    if isinstance(explicit, str) and explicit:
        return model_with_effort(explicit, getattr(llm_client, "reasoning_effort", None))
    providers = getattr(llm_client, "_providers", None)
    if isinstance(providers, dict) and providers:
        chain = getattr(llm_client, "_chain", None)
        first = None
        if isinstance(chain, list) and chain:
            first = providers.get(chain[0])
        if first is None:
            first = next(iter(providers.values()), None)
        provider_model = getattr(first, "model", "")
        if isinstance(provider_model, str) and provider_model:
            return model_with_effort(provider_model, getattr(first, "reasoning_effort", None))
    return "default"


def _entry_matches(slice_record: SliceRecord, source_asset: str, snippet: str) -> bool:
    """Same source asset AND overlapping snippet (substring or shared tokens)."""
    if source_asset != slice_record.source_asset:
        return False
    if not snippet:
        return False
    text = slice_record.text or ""
    if snippet in text or text in snippet:
        return True
    return bool(_token_set(snippet) & _token_set(text))


def _apply_annotation(
    annotation: SliceSemanticAnnotation,
    slice_record: SliceRecord,
    endpoints: Sequence[EndpointEntry],
    boundaries: Sequence[BoundaryEntry],
) -> None:
    """Merge one annotation into every matching entry — additive only."""
    gates = [gate.strip() for gate in annotation.inferred_gates if gate.strip()]
    sink_tags = [tag for tag in annotation.sink_tags if tag in _VALID_SINK_TAGS]
    note = annotation.contract_note.strip()
    upgrade = _RISK_ORDER.get(annotation.risk_upgrade, 0)

    for entry in endpoints:
        if not _entry_matches(slice_record, entry.source_asset, entry.slice_snippet):
            continue
        for gate in gates:
            if gate not in entry.required_gates:
                entry.required_gates.append(gate)
        for tag in sink_tags:
            if tag not in entry.sink_tags:
                entry.sink_tags.append(tag)
        if note and note not in entry.semantic_notes:
            entry.semantic_notes = f"{entry.semantic_notes}\n{note}".strip()
        if upgrade > _RISK_ORDER.get(entry.risk, 0):
            entry.risk = annotation.risk_upgrade

    for entry in boundaries:
        if not _entry_matches(slice_record, entry.source_asset, entry.slice_snippet):
            continue
        if note and note not in entry.semantic_notes:
            entry.semantic_notes = f"{entry.semantic_notes}\n{note}".strip()
        if upgrade > _RISK_ORDER.get(entry.risk, 0):
            entry.risk = annotation.risk_upgrade


def _build_request(slice_record: SliceRecord, model_id: str) -> LLMRequest:
    text = redact_slice_text(slice_record.text)[:_MAX_SLICE_CHARS]
    return LLMRequest(
        messages=[
            LLMMessage(role="system", content=_SYSTEM_PROMPT),
            LLMMessage(
                role="user",
                content=(
                    f"Source asset: {slice_record.source_asset or '(unknown)'}\n"
                    f"Slice score: {slice_record.score}\n"
                    "Slice (secret-shaped literals redacted):\n"
                    f"```js\n{text}\n```"
                ),
            ),
        ],
        model=model_id if model_id != "default" else None,
        json_mode=True,
    )


#: Fragments that mark an HTTP 400 as "this model does not support JSON mode"
#: (OpenRouter rejects ``response_format={"type": "json_object"}`` on models
#: without JSON-mode support). Detected from the provider error text.
_JSON_MODE_REJECT_RE = re.compile(r"response_format|json_object|json_mode", re.IGNORECASE)

#: Reasoning models wrap answers in ``<think>`` blocks before the payload.
_THINK_BLOCK_RE = re.compile(r"<think>.*?</think\s*>", re.DOTALL | re.IGNORECASE)


def _is_json_mode_rejection(exc: LLMError) -> bool:
    """True when *exc* is a provider refusing ``json_mode`` (not an outage)."""
    return bool(_JSON_MODE_REJECT_RE.search(str(exc)))


def _annotation_from_text(text: str) -> SliceSemanticAnnotation:
    """Parse one annotation out of a free-form LLM answer.

    The fallback path asks for plain text (no ``response_format``), so the
    answer may carry ``<think>`` reasoning and markdown fences; ``extract_json``
    strips the fences and keeps the outermost ``{...}`` payload.
    """
    cleaned = _THINK_BLOCK_RE.sub(" ", text)
    return SliceSemanticAnnotation.model_validate_json(extract_json(cleaned))


# ── Public API ────────────────────────────────────────────────────────────────


async def enrich_with_llm(
    slices: Sequence[SliceRecord],
    *,
    endpoints: list[EndpointEntry],
    boundaries: list[BoundaryEntry],
    storage: CartographerStorage,
    use_llm: bool = False,
    max_llm_slices: int = 40,
    llm_client: LLMClient | None = None,
    model_id: str = "",
    allow_config_fallback: bool = True,
    is_cancelled: Callable[[], bool] | None = None,
) -> SemanticPassResult:
    """Annotate the top slices of one run, optionally via an LLM provider.

    The pass is strictly additive on top of the deterministic map (Paso A):
    a provider outage, an empty queue or a schema mismatch returns
    ``llm_status="degraded"`` with a readable note and leaves every endpoint
    and boundary intact.
    """
    if not use_llm:
        # Contract: never touch the client or the config factory when off.
        return SemanticPassResult(llm_status="skipped")

    max_llm_slices = max(_MIN_LLMM_SLICES, min(int(max_llm_slices), _MAX_LLMM_SLICES))

    client = llm_client
    if client is None:
        if not allow_config_fallback:
            return SemanticPassResult(
                llm_status="degraded",
                llm_note="No LLM client configured; semantic pass skipped, deterministic map kept intact.",
            )
        try:
            client = create_client_from_config()
        except LLMError as exc:
            return SemanticPassResult(
                llm_status="degraded",
                llm_note=f"LLM provider not configured: {exc}",
            )
        except Exception as exc:  # malformed config file, broken provider registry
            logger.debug("cartographer LLM config fallback failed", exc_info=True)
            return SemanticPassResult(
                llm_status="degraded",
                llm_note=f"LLM provider unavailable: {exc}",
            )
        if client is None:
            return SemanticPassResult(
                llm_status="degraded",
                llm_note="No LLM provider is configured; deterministic map kept intact.",
            )

    if not slices:
        return SemanticPassResult(llm_status="ok")

    effective_model_id = _resolve_model_id(client, model_id)

    ordered = sorted(slices, key=lambda s: (-s.score, s.slice_sha1))
    selected = ordered[:max_llm_slices]
    result = SemanticPassResult(llm_status="ok", slices_considered=len(selected))

    degraded_note = ""
    for slice_record in selected:
        if is_cancelled is not None and is_cancelled():
            raise asyncio.CancelledError()

        cached = await storage.get_cached_slice_annotation(
            slice_record.slice_sha1, effective_model_id, LLM_PROMPT_VERSION
        )
        if cached is not None:
            if is_len_skip_payload(cached):
                # Negative cache: this slice+model already died at the output
                # cap — never burn tokens on it again in this key generation.
                result.slices_len_skipped += 1
                continue
            try:
                annotation = SliceSemanticAnnotation.model_validate(cached)
            except ValidationError:
                logger.debug("corrupt cached annotation for %s; re-querying", slice_record.slice_sha1)
            else:
                result.slices_from_cache += 1
                _apply_annotation(annotation, slice_record, endpoints, boundaries)
                continue

        try:
            request = _build_request(slice_record, effective_model_id)
            try:
                annotation, _resp = await client.generate_structured(
                    request, SliceSemanticAnnotation
                )
            except LLMError as exc:
                # Some OpenRouter models reject ``json_mode`` with an HTTP
                # 400. Retry once with plain text and parse the JSON out of
                # the answer — the annotation contract is a flat JSON object,
                # so the provider can still honour it without response_format.
                if not _is_json_mode_rejection(exc):
                    raise
                fallback = await client.generate(
                    request.model_copy(update={"json_mode": False})
                )
                if response_hit_cap(fallback, request.max_tokens):
                    # The plain-text fallback died at the cap too: same skip.
                    raise LLMOutputTruncated(
                        message=(
                            f"fallback output hit the token cap "
                            f"({fallback.output_tokens}/{request.max_tokens} tokens)"
                        )
                    ) from exc
                try:
                    annotation = _annotation_from_text(fallback.text)
                except ValidationError as parse_exc:
                    raise LLMError(
                        f"json_mode fallback answer was not valid annotation JSON: {parse_exc}"
                    ) from parse_exc
        except LLMOutputTruncated as exc:
            # Explicit skip, NOT a degradation: the cap (not the schema or an
            # outage) is the ceiling. Record the negative cache under the same
            # ``(slice, prompt, model#effort)`` key family and move to the next
            # slice; previous annotations stay untouched (read-side monotonicity).
            logger.debug("slice %s skipped: %s", slice_record.slice_sha1, exc)
            await storage.put_cached_slice_annotation(
                slice_record.slice_sha1,
                effective_model_id,
                len_skip_payload(),
                LLM_PROMPT_VERSION,
            )
            result.slices_len_skipped += 1
            continue
        except LLMError as exc:
            # Degrade gracefully: stop calling the provider, keep Paso A and
            # everything already enriched, and report in plain words.
            result.llm_status = "degraded"
            if result.slices_queried or result.slices_from_cache:
                degraded_note = f"LLM provider failed after partial enrichment: {exc}"
            else:
                degraded_note = f"LLM provider failed: {exc}"
            break

        await storage.put_cached_slice_annotation(
            slice_record.slice_sha1,
            effective_model_id,
            annotation.model_dump(),
            LLM_PROMPT_VERSION,
        )
        result.slices_queried += 1
        _apply_annotation(annotation, slice_record, endpoints, boundaries)

    if result.llm_status == "degraded":
        # The note lands in the run summary row: cap it so a provider error
        # carrying a huge body cannot bloat the database. The FIRST reason is
        # the one that matters; the tail is dropped.
        result.llm_note = degraded_note[:240]
    elif result.slices_len_skipped:
        # Honest state for cap-skipped slices: they are NOT a degradation (the
        # deterministic map and every previous annotation are intact), but the
        # run must not claim full enrichment either.
        result.llm_note = (
            f"{result.slices_len_skipped} slice(s) skipped: provider hit the output "
            f"cap; earlier annotations were kept."
        )[:240]
    return result
