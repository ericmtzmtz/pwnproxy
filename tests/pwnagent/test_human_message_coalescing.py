"""A human message that groups into an automatic queued turn (D9/D11, lot 6).

When a person posts through ``post_human_message`` while a ``scheduled`` or
``external_message`` turn is still queued, the turn is the person's -- so it
must become ``human_message`` with the new message's id as ``trigger_ref``,
in the same transaction. Left automatic, the worker would treat the person's
request as automatic/untrusted and cancel it under a brake.

Every other trigger (``task_result``, ``approval_decided``, ``kickoff``...)
keeps its existing coalescing untouched.
"""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from pwnproxy.services.hunt.service import HuntService
from pwnproxy.services.hunt.storage import HuntStorage
from pwnproxy.services.pwnagent.service import PwnAgentService
from pwnproxy.services.pwnagent.storage import PwnAgentStorage

pytestmark = pytest.mark.asyncio


async def _env(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'hunt.db').as_posix()}")
    await HuntStorage(engine).create_table()
    await PwnAgentStorage(engine).create_table()
    service = PwnAgentService(engine)
    hunt = HuntService(engine)
    run_id = (await hunt.create_run()).item["id"]
    return service, hunt, engine, run_id


class TestHumanMessageConvertsAutomaticQueuedTurn:
    async def test_scheduled_turn_becomes_human_message(self, tmp_path):
        service, _, engine, run_id = await _env(tmp_path)
        await service.enqueue_turn(run_id, trigger="scheduled", trigger_ref=None)
        result = await service.post_human_message(run_id, participant="eric", text="look here")
        turn = result.turn.item
        assert (
            turn["trigger"],
            turn["trigger_ref"],
            turn["state"],
        ) == ("human_message", str(result.message.item["id"]), "queued")
        # Still one turn (grouped), not a second row.
        turns = (await service.list_turns(run_id)).item["turns"]
        assert len(turns) == 1
        await engine.dispose()

    async def test_external_message_turn_becomes_human_message(self, tmp_path):
        service, _, engine, run_id = await _env(tmp_path)
        await service.enqueue_turn(run_id, trigger="external_message", trigger_ref="7")
        result = await service.post_human_message(run_id, participant="eric", text="look here")
        turn = result.turn.item
        assert (
            turn["trigger"],
            turn["trigger_ref"],
            turn["state"],
        ) == ("human_message", str(result.message.item["id"]), "queued")
        await engine.dispose()

    async def test_converted_turn_is_a_human_signal(self, tmp_path):
        """After the conversion the brake counts it as a human signal."""
        from pwnproxy.services.pwnagent.brake import brake_status
        from pwnproxy.services.pwnagent.config import PwnAgentConfig

        service, _, engine, run_id = await _env(tmp_path)
        await service.enqueue_turn(run_id, trigger="scheduled", trigger_ref=None)
        await service.post_human_message(run_id, participant="eric", text="look here")
        status = await brake_status(engine, run_id, PwnAgentConfig())
        assert status.turns_without_human == 0
        await engine.dispose()


class TestOtherTriggersUnchanged:
    async def test_task_result_turn_keeps_its_trigger(self, tmp_path):
        service, _, engine, run_id = await _env(tmp_path)
        await service.enqueue_turn(run_id, trigger="task_result", trigger_ref="42")
        result = await service.post_human_message(run_id, participant="eric", text="hello")
        turn = result.turn.item
        assert (turn["trigger"], turn["trigger_ref"]) == ("task_result", "42")
        await engine.dispose()

    async def test_kickoff_turn_keeps_its_trigger(self, tmp_path):
        service, _, engine, run_id = await _env(tmp_path)
        await service.enqueue_turn(run_id, trigger="kickoff", trigger_ref=None)
        result = await service.post_human_message(run_id, participant="eric", text="hello")
        turn = result.turn.item
        assert (turn["trigger"], turn["trigger_ref"]) == ("kickoff", None)
        await engine.dispose()
