"""A queued slot carry is skipped, before any read, once a newer unit's carry is queued.

A cron slot opens a unit every run. When each carry's walk of the slot takes longer than
the run interval, the old carries queue up, walk every unit, and then stand down because
the slot moved on. The newest unit's carry folds every older unit, so the older ones
skip at once instead.
"""

from __future__ import annotations

import itertools
import json
from typing import Any

import pytest
from crew_log_drain import assert_drained, settle

from kiro_crew import crew_log as lg
from kiro_crew.crew_log import emit
from kiro_crew.crew_log import session_tree_projection as stp
from kiro_crew.crew_log import store
from kiro_crew.session_ledger import _store_name

SLOT = "cron-newest-only"
SLOT_SESSION_KEY = f"cron:{SLOT}"


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, _floor_monkeypatch):
    _floor_monkeypatch.setenv("KIROCREW_HOME", str(tmp_path / "home"))
    yield


@pytest.fixture
def folds(monkeypatch) -> "list[str]":
    """The live emitter with no unit mapped; returns the units whose carry read the store."""
    monkeypatch.setenv(emit.CREW_LOG_ENV, "1")
    emit.reset_caches()
    stp.reset_for_tests()
    stamps = itertools.count(1_700_000_000_000, 1000)
    monkeypatch.setattr(store, "now_ms", lambda: next(stamps))  # flake-ok: stepped header stamps
    monkeypatch.setattr(emit, "_retry_delay", lambda _attempts: 0.0)
    monkeypatch.setattr(emit, "_submit_carry_fold", lambda job: job())
    read: "list[str]" = []
    real = emit._fold_held

    def _recording(session_id: str, slot: str) -> Any:
        read.append(session_id)
        return real(session_id, slot)

    monkeypatch.setattr(emit, "_fold_held", _recording)
    emit.set_session_key_probe(lambda session_id: None)
    try:
        yield read
    finally:
        emit.set_session_key_probe(None)
        settle()
        stp.reset_for_tests()


def _open(unit: str, previous: str = "") -> "list[Any]":
    """Open *unit* for SLOT and return its carry's fold job, not yet run."""
    jobs: "list[Any]" = []
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(emit, "_submit_carry_fold", jobs.append)
        chain = {"previous_sid": previous} if previous else {}
        emit.on_session_opened(
            unit, agent="kirocrew", slot=SLOT, session_key=SLOT_SESSION_KEY, **chain
        )
        assert_drained()
    return jobs


def _types(unit_id: str) -> "list[str]":
    path = lg.crew_log_root(lg.KIND_SESSION) / _store_name(unit_id) / "log.jsonl"
    return [json.loads(line)["type"] for line in path.read_text(encoding="utf-8").splitlines()]


def test_an_older_carry_skips_once_a_newer_one_is_queued(folds):
    _open("run-1")
    older = _open("run-2", "run-1")
    newer = _open("run-3", "run-2")
    assert len(older) == 1 and len(newer) == 1

    older[0]()
    assert "run-2" not in folds

    newer[0]()
    assert_drained()
    assert folds == ["run-3"]
    assert "session/carried" in _types("run-3")
    assert "session/carried" not in _types("run-2")


def test_the_newest_carry_still_reads_when_it_runs_first(folds):
    _open("run-1")
    older = _open("run-2", "run-1")
    newer = _open("run-3", "run-2")

    newer[0]()
    older[0]()
    assert_drained()
    assert folds == ["run-3"]
