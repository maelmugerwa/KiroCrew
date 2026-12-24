"""A bulk walk resolves the gate's anchor roots once, not once per decision."""

from __future__ import annotations

from pathlib import Path

import pytest

from kiro_crew import skills_discovery
from kiro_crew.security import is_sensitive_resolved_path
from kiro_crew.security import paths as gate
from kiro_crew.security import paths_targets
from kiro_crew.security.paths_resolver import PathResolutionStalled


@pytest.fixture
def anchor_calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []
    real = paths_targets._resolve_root_anchors

    def counting(logical_home: str, **kwargs):  # type: ignore[no-untyped-def]
        calls.append(logical_home)
        return real(logical_home, **kwargs)

    monkeypatch.setattr(gate, "_resolve_root_anchors", counting)
    return calls


def test_each_decision_resolves_the_anchors_outside_a_block(anchor_calls, tmp_path):
    is_sensitive_resolved_path(str(tmp_path / "warm"))
    anchor_calls.clear()
    for i in range(3):
        is_sensitive_resolved_path(str(tmp_path / f"f{i}"))
    assert len(anchor_calls) == 3


def test_a_block_resolves_the_anchors_once_and_decides_the_same(anchor_calls, tmp_path):
    ssh = str(Path.home() / ".ssh" / "id_rsa")
    plain = str(tmp_path / "f")
    expected = (is_sensitive_resolved_path(ssh), is_sensitive_resolved_path(plain))
    anchor_calls.clear()
    with paths_targets.held_decision_roots():
        got = (is_sensitive_resolved_path(ssh), is_sensitive_resolved_path(plain))
        for i in range(5):
            is_sensitive_resolved_path(str(tmp_path / f"g{i}"))
    assert got == expected == (True, False)
    assert len(anchor_calls) == 1
    is_sensitive_resolved_path(plain)
    assert len(anchor_calls) == 2


def test_a_stall_on_entry_holds_nothing(monkeypatch, anchor_calls, tmp_path):
    real = paths_targets._resolve_root_anchors
    stalls = [True]

    def stalling_once(logical_home: str, **kwargs):  # type: ignore[no-untyped-def]
        if stalls.pop() if stalls else False:
            raise PathResolutionStalled(logical_home, logical_home)
        return real(logical_home, **kwargs)

    monkeypatch.setattr(gate, "_resolve_root_anchors", stalling_once)
    with paths_targets.held_decision_roots():
        assert paths_targets._walk_roots.get() is None
        assert is_sensitive_resolved_path(str(tmp_path / "f")) is False


def test_the_skill_walk_resolves_the_anchors_once(anchor_calls, tmp_path):
    for name in ("a", "b/c", "d"):
        (tmp_path / name).mkdir(parents=True)
        (tmp_path / name / "SKILL.md").write_text("---\nname: x\n---\n", encoding="utf-8")
    is_sensitive_resolved_path(str(tmp_path / "warm"))
    anchor_calls.clear()
    found = skills_discovery._iter_skill_files(tmp_path)
    assert [name for name, _ in found] == ["a", "b/c", "d"]
    assert len(anchor_calls) == 1
