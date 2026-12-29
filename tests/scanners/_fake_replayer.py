"""An in-memory replayer: records every transform and answers from a script.

Same pattern as the core's crawler tests (``FakeFetcher``): the fake replaces the
**network**, never the code under test. The payload really is parsed as JSON and the
point really is the one the detector built, so a wrong transform or a wrong point fails
here instead of hiding behind a mock of the detector.

A test writes the target it needs as a small callable:

.. code-block:: python

    target = LastValueWins()
    detector = HppDetector(FakeReplayer(target), config=PollutionConfig())

The targets a scanner needs live here too: ``LastValueWins``/``IgnoresDuplicates`` for a
duplicated *parameter*, ``ReflectsSecondValue`` for a duplicated *header*, and
``ScriptedTarget`` for the cache step - a scripted list of answers, which is what a cache
in front of the target looks like and which fails if the detector sends more than it
scripted.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from pwnproxy.shared.scan.params import InjectionPoint


@dataclass(frozen=True)
class Sent:
    """One replay as the detector sent it.

    Attributes:
        point: The injection point the detector built.
        payload: The transform, already parsed from its JSON form.
        plan: The plan the scanner left on the replayer before this replay (the JWT
            detector carries its forge plan here; ``None`` for the pollution
            scanners, which describe everything in the payload).
    """

    point: InjectionPoint
    payload: dict[str, Any]
    plan: Any = None

    @property
    def kind(self) -> str:
        """Transform kind, as the payload spells it (``duplicate-param``, ...)."""
        return str(self.payload.get("kind", ""))

    @property
    def name(self) -> str:
        """Parameter or header the transform duplicated."""
        return str(self.payload.get("name", ""))

    @property
    def first(self) -> str:
        """Value of the first pair sent."""
        return str(self.payload.get("first", ""))

    @property
    def second(self) -> str:
        """Value of the second pair sent (the marker in a probe round)."""
        return str(self.payload.get("second", ""))


def response(status: int = 200, body: str = "", headers: dict[str, str] | None = None) -> httpx.Response:
    """Build the response a scripted target answers with."""
    return httpx.Response(status_code=status, content=body.encode("utf-8"), headers=headers or {})


#: A scripted target: given what was sent, answer with a response (or nothing at all).
Responder = Callable[[Sent], "httpx.Response | None"]


class FakeReplayer:
    """The ``replay`` half of ``RequestReplayer``, in memory.

    Attributes:
        responder: What the target answers for each transform.
        calls: Every transform sent, in order.

    It also keeps the emitter's counter contract (``take_requests_sent`` and
    friends): the plugin's glass-box recording reads those, never the detector's
    own tally, so the fake counts what it sends exactly like the real client does.
    """

    def __init__(self, responder: Responder) -> None:
        self.responder = responder
        self.calls: list[Sent] = []
        self.last_plan: Any = None
        self._sent = 0
        self._answered = 0
        self._failed = 0

    def forge(self, plan: Any) -> None:
        """Record the plan a JWT scanner leaves before its next replay."""
        self.last_plan = plan

    async def replay(
        self,
        point: InjectionPoint,
        payload: str,
        timeout: float = 5.0,
        evasion_level: str = "none",
    ) -> httpx.Response | None:
        """Record the transform and return the scripted answer."""
        del timeout, evasion_level  # the fake has no clock and no evasion
        sent = Sent(point=point, payload=json.loads(payload), plan=self.last_plan)
        self.calls.append(sent)
        self._sent += 1
        answer = self.responder(sent)
        if answer is None:
            self._failed += 1
        else:
            self._answered += 1
        return answer

    async def close(self) -> None:
        """Mirror ``RequestReplayer.close``; the fake owns no client."""
        return None

    def take_requests_sent(self) -> int:
        """Requests sent since the last read, then reset (the core's contract)."""
        taken, self._sent = self._sent, 0
        return taken

    def take_requests_failed(self) -> int:
        """Requests that got no response since the last read, then reset."""
        taken, self._failed = self._failed, 0
        return taken

    def take_last_failure_type(self) -> str | None:
        """The fake never fails a send for a reason; nothing to report."""
        return None

    def take_requests_answered(self) -> int | None:
        """Requests that got a response since the last read, then reset."""
        taken, self._answered = self._answered, 0
        return taken


class LastValueWins:
    """A target that answers with the **last** value it received for the parameter."""

    def __init__(self, status: int = 200) -> None:
        self.status = status

    def __call__(self, sent: Sent) -> httpx.Response:
        return response(self.status, f"<input name='{sent.name}' value='{sent.second}'>")


class IgnoresDuplicates:
    """A target whose answer does not depend on the repeated parameter."""

    def __call__(self, sent: Sent) -> httpx.Response:
        del sent
        return response(200, "<html>the same page</html>")


class UnstableLastValueWins:
    """Last value wins, but the page changes on every request (a nonce)."""

    def __init__(self) -> None:
        self.requests = 0

    def __call__(self, sent: Sent) -> httpx.Response:
        self.requests += 1
        return response(200, f"<input value='{sent.second}' nonce='{self.requests}'>")


class SilentTarget:
    """A target that never answers (the core returns ``None`` on a failed send)."""

    def __call__(self, sent: Sent) -> None:
        del sent
        return None


class ReflectsSecondValue:
    """A target that echoes the **second** value it received: last value wins, visibly.

    With ``in_response_header`` the echo comes back in ``X-Echo`` instead of the body,
    which is the other reflection shape a duplicated header can show.
    """

    def __init__(self, in_response_header: bool = False) -> None:
        self.in_response_header = in_response_header

    def __call__(self, sent: Sent) -> httpx.Response:
        if self.in_response_header:
            return response(200, "", {"x-echo": sent.second})
        return response(200, f"<input value='{sent.second}'>")


class UnstableReflection:
    """Last value wins, but the page changes on every request (a nonce)."""

    def __init__(self) -> None:
        self.requests = 0

    def __call__(self, sent: Sent) -> httpx.Response:
        self.requests += 1
        return response(200, f"<input value='{sent.second}' nonce='{self.requests}'>")


class ScriptedTarget:
    """A target that answers from a fixed script, one answer per request.

    The script is what a cache in front of the target would look like: each entry is
    ``(status, body, headers)``. Running past the end raises, so a test that expects the
    detector to stop early fails loudly instead of reusing the last answer.
    """

    def __init__(self, answers: list[tuple[int, str, dict[str, str]]]) -> None:
        self.answers = list(answers)
        self.requests = 0

    def __call__(self, sent: Sent) -> httpx.Response:
        del sent
        if self.requests >= len(self.answers):
            raise AssertionError(
                f"the target received request {self.requests + 1} with only "
                f"{len(self.answers)} scripted"
            )
        status, body, headers = self.answers[self.requests]
        self.requests += 1
        return response(status, body, headers)
