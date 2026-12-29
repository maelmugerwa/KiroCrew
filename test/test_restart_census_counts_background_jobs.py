"""A restart waits for a chat's background job, though the chat's turn ended.

A restart stops every engine, and a job dies with its engine, so ``restart
--when-idle`` and the other restart gates read each live job of a chat as work.
"""

from __future__ import annotations

import pytest
from slack_gateway_helpers import _make_orchestrator

from kiro_crew import quiescence, restart_admission, work_holders
from kiro_crew.agent_sdk import background_tasks as bt
from kiro_crew.slack import gateway as gw


@pytest.fixture(autouse=True)
def _no_shutdown():
    gw.shutdown_event.clear()
    yield
    gw.shutdown_event.clear()


@pytest.fixture
def orch(monkeypatch):
    """A real orchestrator with nothing running and no session manager."""
    orchestrator = _make_orchestrator()
    orchestrator.dashboard_state = None
    orchestrator.sessions = None
    orchestrator.subagent_mgr = None
    orchestrator.task_runner = None
    orchestrator._session_tasks = {}
    monkeypatch.setattr(gw.inbound_spool, "pending_refusal_write_count", lambda: 0)
    monkeypatch.setattr("kiro_crew.messaging.approval.pending_count", lambda: 0)
    return orchestrator


@pytest.fixture
def store(monkeypatch) -> bt.BackgroundTaskStore:
    store = bt.BackgroundTaskStore()
    monkeypatch.setattr(bt, "STORE", store)
    monkeypatch.setattr(work_holders, "slot_names", lambda _state: {"dashboard:chat-1": "chat-1"})
    return store


def _job(store, session_id: str, key: str, job: str, **fields) -> None:
    store.upsert(session_id, fields.pop("backend", bt.BACKEND_KAS), job, **fields)
    store.bind(session_id, key, None)


@pytest.mark.asyncio
async def test_a_chats_running_job_holds_a_restart(orch, store):
    _job(store, "s-chat", "dashboard:chat-1", "j1", status=bt.STATUS_RUNNING)
    _job(store, "s-chat", "dashboard:chat-1", "j2", status=bt.STATUS_RUNNING)

    census = quiescence.assess(orch, quiet_window_secs=0.0, now=0.0)

    assert orch._in_flight_work_counts() == (0, 2)
    assert census.busy == 2
    assert work_holders.describe(*census.named_holders()) == "chat-1 background job x2"
    admission = await restart_admission.admit_restart(orch)
    assert admission.reason == restart_admission.REASON_BUSY
    assert (await restart_admission.admit_restart(orch, force=True)).admitted is True


def test_an_ended_job_no_longer_holds_it(orch, store):
    _job(store, "s-chat", "dashboard:chat-1", "j1", status=bt.STATUS_RUNNING)
    store.upsert("s-chat", bt.BACKEND_KAS, "j1", status=bt.STATUS_COMPLETED)

    assert quiescence.assess(orch, quiet_window_secs=0.0, now=0.0).busy == 0


def test_claudes_launched_command_counts(orch, store):
    claude = {"status": bt.STATUS_LAUNCHED, "backend": bt.BACKEND_CLAUDE}
    _job(store, "s-cl", "dashboard:chat-1", "a", **claude)

    assert orch._in_flight_work_counts() == (0, 1)


def test_a_cron_runs_or_sub_agents_job_is_not_a_second_item(orch, store):
    _job(store, "s-cron", "cron:nightly", "j1", status=bt.STATUS_RUNNING)
    _job(store, "s-sub", "subagent:run-1", "j1", status=bt.STATUS_RUNNING)

    assert orch._in_flight_work_counts() == (0, 0)


def test_an_unreadable_job_store_still_holds_it(orch, store, monkeypatch):
    def broken():
        raise RuntimeError("boom")

    monkeypatch.setattr(store, "live_session_ids", broken)

    assert orch._in_flight_work_counts() == (0, 1)
