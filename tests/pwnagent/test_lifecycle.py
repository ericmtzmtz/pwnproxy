"""The seven lifecycle events of pwnagent (task 3.1, design D8).

The registry is in-process and deliberately small: subscribe, unsubscribe,
emit, and the ``pre_tool`` consult that folds hook verdicts into the strictest
one. Expected values come from the module's published contract (docstring of
``lifecycle``): the other six events are observers that never change a verdict
and whose failures never stop the caller; ``pre_tool`` hooks are consulted and
fold ``deny`` > ``ask`` > ``allow``; a hook that raises or returns something
other than a decision counts as ``deny``.
"""

from __future__ import annotations

import pytest

from pwnproxy.services.pwnagent import lifecycle

pytestmark = pytest.mark.asyncio


@pytest.fixture(autouse=True)
def _fresh_registry():
    lifecycle.reset()
    yield
    lifecycle.reset()


class TestRegistry:
    async def test_subscribe_and_emit_each_of_the_seven_events(self) -> None:
        seen: list[tuple[str, str]] = []

        names = [
            lifecycle.RUN_STARTED,
            lifecycle.MESSAGE_RECEIVED,
            lifecycle.TASK_CREATED,
            lifecycle.PRE_TOOL,
            lifecycle.POST_TOOL,
            lifecycle.TASK_FINISHED,
            lifecycle.TURN_FINISHED,
        ]
        assert names == [
            "run_started",
            "message_received",
            "task_created",
            "pre_tool",
            "post_tool",
            "task_finished",
            "turn_finished",
        ]

        def on_event(event: lifecycle.LifecycleEvent) -> None:
            seen.append((event.name, event.data["run_id"]))  # type: ignore[arg-type]

        for name in names:
            lifecycle.subscribe("recorder", name, on_event)

        for name in names:
            await lifecycle.emit(name, {"run_id": "run-1", "tool": "repeater_send"})

        assert seen == [(name, "run-1") for name in names]

    async def test_emit_delivers_empty_data_when_none_given(self) -> None:
        captured: list[lifecycle.LifecycleEvent] = []

        async def on_finished(event: lifecycle.LifecycleEvent) -> None:
            captured.append(event)

        lifecycle.subscribe("finish-watcher", lifecycle.TASK_FINISHED, on_finished)
        await lifecycle.emit(lifecycle.TASK_FINISHED, {})

        assert len(captured) == 1
        assert captured[0].name == "task_finished"
        assert dict(captured[0].data) == {}

    async def test_subscribing_the_same_observer_name_replaces_the_previous_one(self) -> None:
        calls: list[str] = []

        def first(event: lifecycle.LifecycleEvent) -> None:
            calls.append("first")

        def second(event: lifecycle.LifecycleEvent) -> None:
            calls.append("second")

        lifecycle.subscribe("metrics", lifecycle.POST_TOOL, first)
        lifecycle.subscribe("metrics", lifecycle.POST_TOOL, second)
        await lifecycle.emit(lifecycle.POST_TOOL, {"ok": True})

        assert calls == ["second"]

    async def test_unsubscribe_removes_only_that_observer(self) -> None:
        calls: list[str] = []

        def one(event: lifecycle.LifecycleEvent) -> None:
            calls.append("one")

        def two(event: lifecycle.LifecycleEvent) -> None:
            calls.append("two")

        lifecycle.subscribe("one", lifecycle.POST_TOOL, one)
        lifecycle.subscribe("two", lifecycle.POST_TOOL, two)
        lifecycle.unsubscribe("one", lifecycle.POST_TOOL)
        await lifecycle.emit(lifecycle.POST_TOOL, {})

        assert calls == ["two"]

    async def test_unsubscribe_all_removes_the_observer_from_every_event(self) -> None:
        calls: list[str] = []

        def watcher(event: lifecycle.LifecycleEvent) -> None:
            calls.append(event.name)

        lifecycle.subscribe("watcher", lifecycle.POST_TOOL, watcher)
        lifecycle.subscribe("watcher", lifecycle.TASK_FINISHED, watcher)
        lifecycle.unsubscribe_all("watcher")

        await lifecycle.emit(lifecycle.POST_TOOL, {})
        await lifecycle.emit(lifecycle.TASK_FINISHED, {})

        assert calls == []

    async def test_subscribe_rejects_unknown_event_and_non_callable(self) -> None:
        with pytest.raises(ValueError, match="unknown lifecycle event"):
            lifecycle.subscribe("x", "not_an_event", lambda e: None)
        with pytest.raises(ValueError, match="must be callable"):
            lifecycle.subscribe("x", lifecycle.POST_TOOL, "nope")  # type: ignore[arg-type]

    async def test_subscribed_lists_observer_names_per_event(self) -> None:
        lifecycle.subscribe("b", lifecycle.POST_TOOL, lambda e: None)
        lifecycle.subscribe("a", lifecycle.POST_TOOL, lambda e: None)
        lifecycle.subscribe("h", lifecycle.PRE_TOOL, lambda e: "allow")

        assert lifecycle.subscribed() == {
            lifecycle.POST_TOOL: ("b", "a"),
            lifecycle.PRE_TOOL: ("h",),
        }


class TestObserversNeverBlock:
    async def test_a_sync_observer_runs_and_a_failing_one_is_logged_not_raised(
        self, caplog
    ) -> None:
        calls: list[str] = []

        def broken(event: lifecycle.LifecycleEvent) -> None:
            raise RuntimeError("observer exploded")

        def still_runs(event: lifecycle.LifecycleEvent) -> None:
            calls.append("after-broken")

        lifecycle.subscribe("broken", lifecycle.RUN_STARTED, broken)
        lifecycle.subscribe("ok", lifecycle.RUN_STARTED, still_runs)

        with caplog.at_level("ERROR"):
            await lifecycle.emit(lifecycle.RUN_STARTED, {"run_id": "r"})

        # The broken observer did not stop the healthy one nor the caller.
        assert calls == ["after-broken"]
        assert any("run_started" in record.getMessage() for record in caplog.records)

    async def test_unknown_event_name_reaches_nobody_and_does_not_raise(self) -> None:
        calls: list[str] = []

        lifecycle.subscribe("ok", lifecycle.POST_TOOL, lambda e: calls.append(e.name))
        await lifecycle.emit("nope", {})

        assert calls == []

    async def test_observer_receives_a_frozen_mapping(self) -> None:
        seen: list[lifecycle.LifecycleEvent] = []

        lifecycle.subscribe("freeze", lifecycle.POST_TOOL, seen.append)
        payload = {"task_id": "t-1", "ok": True}
        await lifecycle.emit(lifecycle.POST_TOOL, payload)
        payload["ok"] = False  # mutating the caller's dict afterwards

        assert dict(seen[0].data) == {"task_id": "t-1", "ok": True}
        with pytest.raises(TypeError):
            seen[0].data["ok"] = False  # type: ignore[index]


class TestPreToolConsult:
    async def test_no_hooks_means_allow(self) -> None:
        assert await lifecycle.consult_pre_tool({"tool": "x"}) == ("allow", None)

    async def test_strictest_verdict_wins_regardless_of_registration_order(self) -> None:
        lifecycle.subscribe("first", lifecycle.PRE_TOOL, lambda e: "deny")
        lifecycle.subscribe("second", lifecycle.PRE_TOOL, lambda e: "allow")

        verdict, source = await lifecycle.consult_pre_tool({"tool": "x"})
        assert (verdict, source) == ("deny", "first")

        lifecycle.reset()
        lifecycle.subscribe("first", lifecycle.PRE_TOOL, lambda e: "allow")
        lifecycle.subscribe("second", lifecycle.PRE_TOOL, lambda e: "ask")

        verdict, source = await lifecycle.consult_pre_tool({"tool": "x"})
        assert (verdict, source) == ("ask", "second")

    async def test_async_hooks_are_awaited(self) -> None:
        async def denies(event: lifecycle.LifecycleEvent) -> str:
            return "deny"

        lifecycle.subscribe("async-denier", lifecycle.PRE_TOOL, denies)
        assert await lifecycle.consult_pre_tool({"tool": "x"}) == ("deny", "async-denier")

    async def test_a_raising_hook_counts_as_deny_with_its_name(self) -> None:
        def explodes(event: lifecycle.LifecycleEvent) -> str:
            raise RuntimeError("hook down")

        lifecycle.subscribe("flaky", lifecycle.PRE_TOOL, explodes)

        assert await lifecycle.consult_pre_tool({"tool": "x"}) == ("deny", "flaky:raised")

    async def test_garbage_return_value_counts_as_deny(self) -> None:
        lifecycle.subscribe("garbage", lifecycle.PRE_TOOL, lambda e: "maybe")

        assert await lifecycle.consult_pre_tool({"tool": "x"}) == ("deny", "garbage:invalid")

    async def test_non_string_return_value_counts_as_deny(self) -> None:
        lifecycle.subscribe("number", lifecycle.PRE_TOOL, lambda e: 42)

        assert await lifecycle.consult_pre_tool({"tool": "x"}) == ("deny", "number:invalid")

    async def test_observer_errors_do_not_stop_the_consult(self) -> None:
        lifecycle.subscribe("good", lifecycle.PRE_TOOL, lambda e: "ask")
        lifecycle.subscribe("bad", lifecycle.PRE_TOOL, lambda e: 42)

        # "bad" is invalid -> deny, and the consult still returns instead of raising.
        verdict, source = await lifecycle.consult_pre_tool({"tool": "x"})
        assert (verdict, source) == ("deny", "bad:invalid")
