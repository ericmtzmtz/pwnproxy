"""Saved progress holds only what cannot be rebuilt (autonomy design D2).

The task checkpoint (``hunt_tasks.agent_state``) used to carry the whole system
message: the role prompt, its skills and the scope block. That made a role edit
or a scope change invisible to a resumed task, and it stored text the role
version already describes. This module owns the two rules that fix it:

- **On save** (:func:`strip_built_prefix`): the first ``system`` message of the
  serialized history is replaced by the placeholder marker, so the prompt, the
  skills and the scope block never land in the database.
- **On read** (:func:`system_message`): the system message is rebuilt from the
  current build -- the role prompt and skills from the task's fixed
  ``role_version`` snapshot (or the live role when the snapshot is missing) plus
  the live scope block. A checkpoint written in the old format still holds the
  old prompt and skills: the fresh build is used in their place, so the old
  prompt is neither duplicated nor sent next to the new one.

This module is pure text handling; the loop owns the history and the reads.
"""

from __future__ import annotations

from pwnproxy.ai.llm.models import LLMMessage

__all__ = [
    "PROGRESS_PREFIX_MARKER",
    "strip_built_prefix",
    "system_message",
]

#: Placeholder that replaces the whole built system message in a checkpoint.
PROGRESS_PREFIX_MARKER = "<<<PWNPROXY-PROGRESS-PREFIX>>>"


def strip_built_prefix(history: list[dict]) -> None:
    """Replace the system message with the placeholder marker.

    Works in place on the raw serialized history (dicts), so the caller can
    apply it right before hashing and saving. The prompt, the skills and the
    scope block are all rebuilt on resume (the scope from the live provider),
    so none of them lands in the database. A history with no system message is
    left untouched.
    """
    if not history or not isinstance(history[0], dict) or history[0].get("role") != "system":
        return
    history[0]["content"] = PROGRESS_PREFIX_MARKER


def system_message(fresh_system: str) -> LLMMessage:
    """The system message a resumed task runs with: the fresh build only.

    The stored system message (the placeholder, a delimited block, or an
    old-format prompt + skills + scope block) is discarded in favour of the
    fresh build from the role version and the live scope: nothing of the old
    prompt or skills survives, so the old prompt can never be sent next to the
    new one nor duplicated.
    """
    return LLMMessage(role="system", content=fresh_system)
