"""Per-host LLM labels for cartographer tree branches.

A separate batch from the slice annotations: for each host, the canonical
``path_prefix`` of EVERY level of its path trie (the host node itself is
``""``) that has no cached label yet is sent to the provider in manifests of
at most ``MAX_PATHS_PER_LABEL_REQUEST`` prefixes, and the short human labels
come back through the same structured-output contract (including the
JSON-mode rejection fallback) as the semantic pass. Results land in
``cartographer_node_labels`` keyed by ``(host, path_prefix, prompt_version,
model_id)`` — deliberately without ``category``, which can change between
runs while a branch's meaning does not.

Spend and failures: a host that has no label cache is skipped entirely; only
branches the user did not discard are sent, hosts the user declared in scope
are labeled before related hosts and third parties, and a per-run cap of
``MAX_LABEL_REQUESTS_PER_RUN`` provider calls bounds the spend across all
hosts (whatever does not fit is deferred to the next run). A failing host
(client error, output cap, invalid answer) is skipped — it never aborts the
run or the other hosts; its prefixes stay unlabeled and are retried next run,
so the cache only grows. ``MAX_CONSECUTIVE_CLIENT_ERRORS`` consecutive client
failures end the pass instead of paying one timeout per host. The pass runs
AFTER ``save_run`` (see ``service.py``), so no failure here can risk the
persisted run itself.
"""

from __future__ import annotations

import json
import logging
import re
import unicodedata
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from pydantic import BaseModel, Field, ValidationError

from pwnproxy.ai.llm.client import LLMClient, extract_json
from pwnproxy.ai.llm.errors import LLMError, LLMOutputTruncated, LLMSchemaError
from pwnproxy.ai.llm.models import LLMMessage, LLMRequest, response_hit_cap
from pwnproxy.ai.llm.providers import create_client_from_config
from pwnproxy.services.cartographer.merge_sections import category_rank
from pwnproxy.services.cartographer.schemas import (
    NODE_LABEL_PROMPT_VERSION,
    EndpointEntry,
    LLMStatus,
    NodeLabel,
)
from pwnproxy.services.cartographer.semantic import redact_slice_text, resolve_model_id
from pwnproxy.services.cartographer.storage import CartographerStorage
from pwnproxy.services.cartographer.tree import canonical_segments, prefix_from_segments

logger = logging.getLogger(__name__)

#: Path prefixes per provider call (one host's manifest chunk).
MAX_PATHS_PER_LABEL_REQUEST = 60

#: Provider calls per run, across every host (overflow deferred to next run).
MAX_LABEL_REQUESTS_PER_RUN = 40

#: Client failures in a row that end the pass: a downed provider must not
#: cost one timeout per host up to the per-run request cap. An invalid answer
#: is host-specific and does not count.
MAX_CONSECUTIVE_CLIENT_ERRORS = 3

#: Stored labels are short names that the map and MCP paint next to the
#: syntactic label; anything longer is clipped, not trusted.
_MAX_LABEL_CHARS = 60

_SYSTEM_PROMPT = (
    "You label route groups of one web application host for a security "
    "mapping tool. You receive the host and a JSON list of canonical path "
    'prefixes ("" is the host itself; "{id}" marks a variable segment). For '
    "EACH prefix return one short human label (2-6 words, lowercase, one "
    "line, at most 60 characters, no trailing punctuation) naming what the "
    'routes under that prefix do, e.g. "user account management", "payments", '
    '"admin panel". A label describes the GROUP of routes under its prefix. '
    "Never invent or drop prefixes: answer with exactly the given path_prefix "
    "values. Respond with JSON only."
)

# Same provider-quirk detection as the slice-annotation pass (semantic.py):
# some models reject ``response_format={"type": "json_object"}`` with an HTTP
# 400, and reasoning models wrap answers in ``<think>`` blocks before the
# payload.
_JSON_MODE_REJECT_RE = re.compile(r"response_format|json_object|json_mode", re.IGNORECASE)
_THINK_BLOCK_RE = re.compile(r"<think>.*?</think\s*>", re.DOTALL | re.IGNORECASE)


class NodeLabelItem(BaseModel):
    """One ``{path_prefix, label}`` entry of a labeling answer."""

    path_prefix: str = Field(description="Canonical path prefix, exactly as given")
    label: str = Field(description="Short human name of what those routes do")


class NodeLabelBatch(BaseModel):
    """Structured answer of one labeling call: one item per requested prefix."""

    labels: list[NodeLabelItem] = Field(default_factory=list)


@dataclass
class NodeLabelPassResult:
    """Outcome of one per-host labeling pass (best-effort, post-save)."""

    llm_status: LLMStatus
    llm_note: str = ""
    hosts_considered: int = 0
    hosts_labeled: int = 0
    hosts_failed: int = 0
    requests_made: int = 0
    labels_stored: int = 0


class InvalidLabelAnswer(Exception):
    """The provider answered, but not with a usable label batch.

    Host-specific (bad schema, capped answer, missing items): the host is
    skipped like any other failure, but it does not count as a provider
    outage and breaks a run of client-error strikes.
    """


def _is_json_mode_rejection(exc: LLMError) -> bool:
    """True when *exc* is a provider refusing ``json_mode`` (not an outage)."""
    return bool(_JSON_MODE_REJECT_RE.search(str(exc)))


def clean_label(raw: str) -> str:
    """One-line, control-free, short label as stored (60 characters at most).

    Provider output is untrusted: it read routes controlled by the target and
    is painted in the map and returned over MCP. Control characters (C0/C1,
    format/bidi overrides included) become spaces, any whitespace run
    collapses to one space, and the result is clipped to ``_MAX_LABEL_CHARS``.
    """
    printable = "".join(
        " " if unicodedata.category(ch).startswith("C") else ch for ch in raw
    )
    return " ".join(printable.split())[:_MAX_LABEL_CHARS].strip()


def _batch_from_text(text: str) -> NodeLabelBatch:
    """Parse one batch out of a free-form LLM answer (``<think>`` stripped)."""
    cleaned = _THINK_BLOCK_RE.sub(" ", text)
    return NodeLabelBatch.model_validate_json(extract_json(cleaned))


def _host_prefixes(endpoints: Sequence[EndpointEntry]) -> dict[str, set[str]]:
    """Canonical ``path_prefix`` of every trie level of every host.

    The set holds ``""`` (the host node, painted by ``_category_children``)
    plus the prefix of every canonical segment depth of every row. Tree
    compression only merges these prefixes and single-row pruning only hides
    them, so every node the tree can paint is in the set — byte for byte the
    key ``tree.py`` looks up when reading.
    """
    by_host: dict[str, set[str]] = defaultdict(set)
    for entry in endpoints:
        prefixes = by_host[entry.host]
        prefixes.add("")
        segments = canonical_segments(entry.path_template or "")
        for depth in range(1, len(segments) + 1):
            prefixes.add(prefix_from_segments(segments[:depth]))
    return by_host


def _host_order(
    endpoints: Sequence[EndpointEntry], prefixes_by_host: Mapping[str, set[str]]
) -> list[str]:
    """Hosts in labeling order: user scope first, related next, others last.

    The per-run call cap can leave hosts unlabeled until the next run, so the
    budget goes to the hosts the user cares about: each host takes the best
    (lowest) category rank of its rows and ties break by host name.
    """
    best_rank: dict[str, int] = {}
    for entry in endpoints:
        host = entry.host
        rank = category_rank(entry.category)
        if host not in best_rank or rank < best_rank[host]:
            best_rank[host] = rank
    return sorted(
        prefixes_by_host,
        key=lambda host: (best_rank.get(host, category_rank("unknown")), host),
    )


def _redacted_prefix(prefix: str) -> str:
    """*prefix* as the provider sees it after secret redaction."""
    scrubbed = redact_slice_text(json.dumps(prefix))
    if len(scrubbed) >= 2 and scrubbed.startswith('"') and scrubbed.endswith('"'):
        return json.loads(scrubbed)
    return scrubbed


def _build_label_request(host: str, prefixes: Sequence[str], model_id: str) -> LLMRequest:
    """One manifest request: the prefixes as JSON, redacted like a slice."""
    manifest = json.dumps([{"path_prefix": prefix} for prefix in prefixes])
    return LLMRequest(
        messages=[
            LLMMessage(role="system", content=_SYSTEM_PROMPT),
            LLMMessage(
                role="user",
                content=f"Host: {host}\nPath prefixes:\n{redact_slice_text(manifest)}",
            ),
        ],
        model=model_id if model_id != "default" else None,
        json_mode=True,
    )


def _labels_from_batch(batch: NodeLabelBatch, chunk: Sequence[str]) -> list[NodeLabel]:
    """Keep only answers for requested prefixes, keyed by the ORIGINAL prefix.

    The provider saw the redacted manifest, so it may echo a redacted prefix
    back; entries are matched against both spellings and always stored under
    the original (the cache key ``tree.py`` uses). Unknown, duplicated and
    empty answers are dropped — never stored under an invented key.
    """
    items = getattr(batch, "labels", None)
    if items is None:
        raise InvalidLabelAnswer("provider returned a label batch without a labels field")
    originals = set(chunk)
    redacted_map: dict[str, str] = {}
    for prefix in chunk:
        redacted_map.setdefault(_redacted_prefix(prefix), prefix)
    accepted: list[NodeLabel] = []
    seen: set[str] = set()
    for item in items:
        original = (
            item.path_prefix
            if item.path_prefix in originals
            else redacted_map.get(item.path_prefix)
        )
        if original is None or original in seen:
            continue
        label = clean_label(item.label)
        if not label:
            continue
        seen.add(original)
        accepted.append(NodeLabel(path_prefix=original, label=label))
    return accepted


async def _label_batch(
    client: LLMClient, host: str, chunk: Sequence[str], model_id: str
) -> list[NodeLabel]:
    """Label one manifest chunk.

    Raises ``InvalidLabelAnswer`` when the provider answered with an unusable
    payload (host-specific), and ``LLMError`` when the provider itself failed
    (client error).
    """
    request = _build_label_request(host, chunk, model_id)
    try:
        batch, _resp = await client.generate_structured(request, NodeLabelBatch)
    except ValidationError as exc:
        raise InvalidLabelAnswer(f"label answer did not match the schema: {exc}") from exc
    except (LLMSchemaError, LLMOutputTruncated) as exc:
        raise InvalidLabelAnswer(str(exc)) from exc
    except LLMError as exc:
        # Same JSON-mode fallback as the slice-annotation pass: retry once as
        # plain text and parse the JSON out of the answer.
        if not _is_json_mode_rejection(exc):
            raise
        fallback = await client.generate(request.model_copy(update={"json_mode": False}))
        if response_hit_cap(fallback, request.max_tokens):
            raise InvalidLabelAnswer(
                f"fallback output hit the token cap "
                f"({fallback.output_tokens}/{request.max_tokens} tokens)"
            ) from exc
        try:
            batch = _batch_from_text(fallback.text)
        except ValidationError as parse_exc:
            raise InvalidLabelAnswer(
                f"json_mode fallback answer was not valid label JSON: {parse_exc}"
            ) from parse_exc
    return _labels_from_batch(batch, chunk)


async def label_nodes_with_llm(
    endpoints: Sequence[EndpointEntry],
    *,
    storage: CartographerStorage,
    use_llm: bool = False,
    llm_client: LLMClient | None = None,
    model_id: str = "",
    allow_config_fallback: bool = True,
    is_cancelled: Callable[[], bool] | None = None,
    is_discarded: Callable[[EndpointEntry], bool] | None = None,
) -> NodeLabelPassResult:
    """Label every unlabeled branch of every host, best-effort (post-save).

    Branches covered by a confirmed discard are never sent. Hosts whose
    prefixes are all cached cost zero provider calls. A host that fails is
    skipped whole (labels already collected for it in earlier chunks are still
    stored) and retried next run; ``MAX_CONSECUTIVE_CLIENT_ERRORS`` client
    errors in a row end the pass, while an invalid answer only skips its host.
    Cancellation stops the pass gracefully — the run is already persisted when
    this is called, so labels collected so far are kept and nothing raises.
    """
    if not use_llm:
        # Contract: never touch the client or the config factory when off.
        return NodeLabelPassResult(llm_status="skipped")

    client = llm_client
    if client is None:
        if not allow_config_fallback:
            return NodeLabelPassResult(
                llm_status="degraded",
                llm_note=(
                    "No LLM client configured; node-label pass skipped, "
                    "tree labels unchanged."
                ),
            )
        try:
            client = create_client_from_config()
        except LLMError as exc:
            return NodeLabelPassResult(
                llm_status="degraded",
                llm_note=f"LLM provider not configured: {exc}",
            )
        except Exception as exc:  # malformed config file, broken provider registry
            logger.debug("cartographer LLM config fallback failed", exc_info=True)
            return NodeLabelPassResult(
                llm_status="degraded",
                llm_note=f"LLM provider unavailable: {exc}",
            )
        if client is None:
            return NodeLabelPassResult(
                llm_status="degraded",
                llm_note="No LLM provider is configured; node-label pass skipped.",
            )

    targets = [
        entry for entry in endpoints if is_discarded is None or not is_discarded(entry)
    ]
    prefixes_by_host = _host_prefixes(targets)
    if not prefixes_by_host:
        return NodeLabelPassResult(llm_status="ok")

    effective_model_id = resolve_model_id(client, model_id)
    result = NodeLabelPassResult(llm_status="ok", hosts_considered=len(prefixes_by_host))
    cancelled = False
    provider_failed = False
    consecutive_client_errors = 0
    for host in _host_order(targets, prefixes_by_host):
        if result.requests_made >= MAX_LABEL_REQUESTS_PER_RUN:
            break  # the rest is deferred to the next run
        cached = await storage.get_cached_node_labels(
            host, effective_model_id, NODE_LABEL_PROMPT_VERSION
        )
        pending = sorted(prefixes_by_host[host] - cached.keys())
        if not pending:
            continue  # host with nothing to label: zero provider calls
        host_labels: list[NodeLabel] = []
        for start in range(0, len(pending), MAX_PATHS_PER_LABEL_REQUEST):
            if result.requests_made >= MAX_LABEL_REQUESTS_PER_RUN:
                break
            if is_cancelled is not None and is_cancelled():
                cancelled = True
                break
            chunk = pending[start : start + MAX_PATHS_PER_LABEL_REQUEST]
            result.requests_made += 1
            try:
                host_labels.extend(await _label_batch(client, host, chunk, effective_model_id))
                consecutive_client_errors = 0
            except InvalidLabelAnswer as exc:
                # Host-specific bad answer: skip the host, keep going, and do
                # not count it as a provider outage.
                result.hosts_failed += 1
                consecutive_client_errors = 0
                logger.debug("node-label answer invalid for host %s: %s", host, exc)
                break
            except LLMError as exc:
                # Provider/client failure: skip this host, but stop the pass
                # once the provider has failed repeatedly in a row.
                result.hosts_failed += 1
                consecutive_client_errors += 1
                logger.debug("node-label batch failed for host %s: %s", host, exc)
                if consecutive_client_errors >= MAX_CONSECUTIVE_CLIENT_ERRORS:
                    provider_failed = True
                break
        if host_labels:
            await storage.put_node_labels(
                host, effective_model_id, host_labels, NODE_LABEL_PROMPT_VERSION
            )
            result.labels_stored += len(host_labels)
            result.hosts_labeled += 1
        if provider_failed or cancelled:
            break

    if provider_failed:
        result.llm_status = "degraded"
        result.llm_note = (
            f"LLM provider failed {MAX_CONSECUTIVE_CLIENT_ERRORS} times in a row; "
            f"node-label pass stopped after {result.requests_made} request(s); "
            f"remaining hosts are deferred to the next run."
        )[:240]
    elif result.hosts_failed:
        result.llm_status = "degraded"
        result.llm_note = (
            f"{result.hosts_failed} host(s) could not be labeled; their prefixes "
            f"are deferred to the next run."
        )[:240]
    elif cancelled:
        result.llm_note = (
            "node-label pass stopped early (run cancelled while labeling); "
            "labels stored so far were kept."
        )[:240]
    return result
