"""Unit tests for :mod:`pwnproxy.services.hunt.hooks` in isolation (D12, task 1.6).

Pure registry + consultation semantics, with fake sync/async callables and no
database. The integration-level behavior — a veto actually blocking the lazy
sweep, ``on_close``/``on_abandon`` running inside the real write transaction,
and a raised hook reverting the operation — is covered in
``tests/hunt/test_service.py`` (task 1.7), which needs the real service and
storage.

Every test unregisters its own hook names in a ``finally`` block: the
registry is process-global module state (:data:`pwnproxy.services.hunt.hooks._REGISTRY`),
so a test that leaked a registration would silently contaminate the next one.
"""

from __future__ import annotations

import pytest

from pwnproxy.services.hunt import hooks


@pytest.fixture(autouse=True)
def _clean_registry():
    """Every test starts and ends with an empty registry."""
    assert hooks.registered_names() == ()
    yield
    for name in hooks.registered_names():
        hooks.unregister_run_hooks(name)


class TestRegistry:
    def test_register_then_registered_names_contains_it(self):
        hooks.register_run_hooks("pwnagent")
        assert hooks.registered_names() == ("pwnagent",)

    def test_registering_twice_under_the_same_name_replaces_not_duplicates(self):
        calls: list[str] = []
        hooks.register_run_hooks("pwnagent", can_abandon=lambda run_id: True)
        hooks.register_run_hooks("pwnagent", can_abandon=lambda run_id: calls.append(run_id) or False)
        assert hooks.registered_names() == ("pwnagent",)

    def test_unregister_removes_it(self):
        hooks.register_run_hooks("pwnagent")
        hooks.unregister_run_hooks("pwnagent")
        assert hooks.registered_names() == ()

    def test_unregister_unknown_name_is_a_no_op(self):
        hooks.unregister_run_hooks("never-registered")  # must not raise
        assert hooks.registered_names() == ()

    def test_two_consumers_both_registered(self):
        hooks.register_run_hooks("pwnagent")
        hooks.register_run_hooks("other-consumer")
        assert set(hooks.registered_names()) == {"pwnagent", "other-consumer"}


class TestConsultCanAbandon:
    @pytest.mark.asyncio
    async def test_no_hooks_registered_allows_abandonment(self):
        assert await hooks.consult_can_abandon("run-1") is True

    @pytest.mark.asyncio
    async def test_sync_hook_returning_true_allows(self):
        hooks.register_run_hooks("pwnagent", can_abandon=lambda run_id: True)
        assert await hooks.consult_can_abandon("run-1") is True

    @pytest.mark.asyncio
    async def test_sync_hook_returning_false_vetoes(self):
        hooks.register_run_hooks("pwnagent", can_abandon=lambda run_id: False)
        assert await hooks.consult_can_abandon("run-1") is False

    @pytest.mark.asyncio
    async def test_async_hook_returning_false_vetoes(self):
        async def _veto(run_id: str) -> bool:
            return False

        hooks.register_run_hooks("pwnagent", can_abandon=_veto)
        assert await hooks.consult_can_abandon("run-1") is False

    @pytest.mark.asyncio
    async def test_exception_in_can_abandon_counts_as_a_veto(self):
        def _broken(run_id: str) -> bool:
            raise RuntimeError("boom")

        hooks.register_run_hooks("pwnagent", can_abandon=_broken)
        assert await hooks.consult_can_abandon("run-1") is False

    @pytest.mark.asyncio
    async def test_every_hook_is_consulted_even_after_one_vetoes(self):
        """No short-circuit: every registered consumer is asked regardless of
        an earlier veto (D12: 'se consultan todos')."""
        seen: list[str] = []

        def _vetoing(run_id: str) -> bool:
            seen.append("first")
            return False

        def _allowing(run_id: str) -> bool:
            seen.append("second")
            return True

        hooks.register_run_hooks("first-consumer", can_abandon=_vetoing)
        hooks.register_run_hooks("second-consumer", can_abandon=_allowing)
        result = await hooks.consult_can_abandon("run-1")
        assert (result, sorted(seen)) == (False, ["first", "second"])

    @pytest.mark.asyncio
    async def test_all_true_allows(self):
        hooks.register_run_hooks("first-consumer", can_abandon=lambda run_id: True)
        hooks.register_run_hooks("second-consumer", can_abandon=lambda run_id: True)
        assert await hooks.consult_can_abandon("run-1") is True

    @pytest.mark.asyncio
    async def test_hook_with_no_can_abandon_registered_is_skipped(self):
        """A consumer that only registered on_close/on_abandon never vetoes."""
        hooks.register_run_hooks("pwnagent", on_close=lambda conn, run_id, status: None)
        assert await hooks.consult_can_abandon("run-1") is True

    @pytest.mark.asyncio
    async def test_receives_the_run_id(self):
        received: list[str] = []
        hooks.register_run_hooks("pwnagent", can_abandon=lambda run_id: received.append(run_id) or True)
        await hooks.consult_can_abandon("run-42")
        assert received == ["run-42"]


class TestRunOnClose:
    @pytest.mark.asyncio
    async def test_no_hooks_registered_is_a_no_op(self):
        await hooks.run_on_close(object(), "run-1", "completed")  # must not raise

    @pytest.mark.asyncio
    async def test_sync_hook_is_called_with_conn_run_id_and_status(self):
        calls: list[tuple] = []
        hooks.register_run_hooks(
            "pwnagent", on_close=lambda conn, run_id, status: calls.append((conn, run_id, status))
        )
        sentinel_conn = object()
        await hooks.run_on_close(sentinel_conn, "run-1", "completed")
        assert calls == [(sentinel_conn, "run-1", "completed")]

    @pytest.mark.asyncio
    async def test_async_hook_is_awaited(self):
        calls: list[tuple] = []

        async def _on_close(conn, run_id, status) -> None:
            calls.append((run_id, status))

        hooks.register_run_hooks("pwnagent", on_close=_on_close)
        await hooks.run_on_close(object(), "run-1", "failed")
        assert calls == [("run-1", "failed")]

    @pytest.mark.asyncio
    async def test_every_registered_hook_runs(self):
        calls: list[str] = []
        hooks.register_run_hooks("first-consumer", on_close=lambda c, r, s: calls.append("first"))
        hooks.register_run_hooks("second-consumer", on_close=lambda c, r, s: calls.append("second"))
        await hooks.run_on_close(object(), "run-1", "completed")
        assert sorted(calls) == ["first", "second"]

    @pytest.mark.asyncio
    async def test_a_raised_exception_propagates_to_the_caller(self):
        """D12: 'si lanza, el cierre se revierte' — the caller's transaction
        rollback depends on this exception reaching it unchanged."""

        def _broken(conn, run_id, status) -> None:
            raise RuntimeError("on_close exploded")

        hooks.register_run_hooks("pwnagent", on_close=_broken)
        with pytest.raises(RuntimeError, match="on_close exploded"):
            await hooks.run_on_close(object(), "run-1", "completed")

    @pytest.mark.asyncio
    async def test_hook_with_no_on_close_registered_is_skipped(self):
        hooks.register_run_hooks("pwnagent", can_abandon=lambda run_id: True)
        await hooks.run_on_close(object(), "run-1", "completed")  # must not raise


class TestRunOnAbandon:
    @pytest.mark.asyncio
    async def test_no_hooks_registered_is_a_no_op(self):
        await hooks.run_on_abandon(object(), "run-1")  # must not raise

    @pytest.mark.asyncio
    async def test_sync_hook_is_called_with_conn_and_run_id(self):
        calls: list[tuple] = []
        hooks.register_run_hooks("pwnagent", on_abandon=lambda conn, run_id: calls.append((conn, run_id)))
        sentinel_conn = object()
        await hooks.run_on_abandon(sentinel_conn, "run-1")
        assert calls == [(sentinel_conn, "run-1")]

    @pytest.mark.asyncio
    async def test_async_hook_is_awaited(self):
        calls: list[str] = []

        async def _on_abandon(conn, run_id) -> None:
            calls.append(run_id)

        hooks.register_run_hooks("pwnagent", on_abandon=_on_abandon)
        await hooks.run_on_abandon(object(), "run-1")
        assert calls == ["run-1"]

    @pytest.mark.asyncio
    async def test_a_raised_exception_propagates_to_the_caller(self):
        """D12: 'si lanza, el abandono se revierte y se reintenta'."""

        def _broken(conn, run_id) -> None:
            raise RuntimeError("on_abandon exploded")

        hooks.register_run_hooks("pwnagent", on_abandon=_broken)
        with pytest.raises(RuntimeError, match="on_abandon exploded"):
            await hooks.run_on_abandon(object(), "run-1")
