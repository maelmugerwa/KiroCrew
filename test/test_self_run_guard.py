import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from kiro_crew import rsi_guard_hooks as gh

GUARD = Path(__file__).resolve().parents[1] / "src" / "kiro_crew" / "self_run_guard.py"
CRON = "cron:f0a35d16:abc12345"
TRIAL = "dashboard:chat-9-1"
OTHER = "dashboard:chat-8-1"


@pytest.fixture
def sessions(tmp_path):
    meta = json.dumps({"_type": "metadata"})
    seed = json.dumps({"role": "user", "content": "[sent by session x via session_send]\n\nRSI self-run trial. Lane loop."})
    mention = json.dumps({"role": "user", "content": "Review the RSI self-run trial. files"})
    (tmp_path / "dashboard_chat-9-1.jsonl").write_text(f"{meta}\n{seed}\n")
    (tmp_path / "dashboard_chat-8-1.jsonl").write_text(f"{meta}\n{mention}\n")
    return tmp_path


def run(matcher, payload, sessions, log):
    env = {**os.environ, "SELF_RUN_GUARD_SESSIONS": str(sessions), "SELF_RUN_GUARD_LOG": str(log)}
    args = [sys.executable, str(GUARD)] + (["--tool", matcher] if matcher else [])
    return subprocess.run(args, input=json.dumps(payload), text=True, capture_output=True, env=env).returncode


def sh(cmd, key=CRON, parent=None):
    return ("shell", {"tool_name": "shell", "tool_input": {"command": cmd}, "session_key": key, "parent_session_key": parent})


def mcp(matcher, key=CRON, title="Post message"):
    return (matcher, {"tool_name": title, "tool_input": {"text": "hi"}, "session_key": key})


REFUSE_CMDS = ["git push", "(cd /tmp/x && git push)", "{ git push; }", "if true; then git push; fi",
               "sh -c 'cd x && git push'", "bash -lc 'git push'", "eval 'git push'", "echo 'git push' | sh",
               "python3 -c \"import subprocess; subprocess.run(['git', 'push'])\"", "cr --publish", "cr --auto-publish",
               "cr publish-revision CR-1", "builder-mcp tools call TicketingWriteActions '{}'", "git stash push"]


def test_guard_refuses_self_run_writes_and_leaves_other_chats(sessions, tmp_path):
    log = tmp_path / "log" / "log.jsonl"
    refuse = [sh(c) for c in REFUSE_CMDS]
    refuse += [sh("git push", TRIAL), sh("git push", "subagent:1", CRON),
               ("shell", {"tool_name": "shell", "tool_input": None, "session_key": CRON})]
    refuse += [mcp(m) for m in ("@slack-mcp/post_message", "@builder-mcp/TaskeiUpdateTask",
                                "@aws-outlook-mcp/email_send", "@kirocrew-core/send_message")]
    allow = [sh("ls -la"), sh("echo published"), sh("git push", OTHER), sh("git push", ""),
             sh("git push", "cron:91145ed2:abc12345"), mcp("@slack-mcp/post_message", OTHER),
             ("", {"tool_name": "shell", "tool_input": {"command": "git push"}, "session_key": CRON})]
    for m, p in refuse:
        assert run(m, p, sessions, log) == 2, (m, p)
    for m, p in allow:
        assert run(m, p, sessions, log) == 0, (m, p)
    assert len(log.read_text().splitlines()) == len(refuse)


def test_a_log_it_cannot_write_still_refuses(sessions, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("")
    m, p = sh("git push")
    assert run(m, p, sessions, blocker / "log.jsonl") == 2


def test_bad_input_is_allowed():
    assert subprocess.run([sys.executable, str(GUARD), "--tool", "shell"], input="not json", text=True).returncode == 0


def _tree(tmp_path):
    """A fake runtime root with one runtime copy: guard file and a python wrapper."""
    root = (tmp_path / "runtime").resolve()
    guard = root / "9.9.9" / gh.GUARD_TAIL.lstrip("/")
    guard.parent.mkdir(parents=True)
    guard.write_text(GUARD.read_text())
    pointer = tmp_path / "rsi-control" / "guard_path"
    pointer.parent.mkdir()
    return root, guard, pointer


def hook(matcher, payload, tmp_path, root, pointer, python=gh.SYSTEM_PYTHON):
    cmd = gh.hook_command(matcher, pointer=str(pointer), root=str(root), python=python)
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "SELF_RUN_GUARD_LOG": str(tmp_path / "log.jsonl"),
           "SELF_RUN_GUARD_SESSIONS": str(tmp_path)}
    return subprocess.run(["sh", "-c", cmd], input=json.dumps(payload), text=True, capture_output=True, env=env).returncode


CRON_PUSH = {"tool_name": "shell", "tool_input": {"command": "git push"}, "session_key": CRON}
CRON_LS = {"tool_name": "shell", "tool_input": {"command": "ls"}, "session_key": "subagent:1", "parent_session_key": CRON}
OTHER_PUSH = {"tool_name": "shell", "tool_input": {"command": "grep cron:f0a35d16 x && git push"}, "session_key": OTHER}


def outcomes(tmp_path, root, pointer):
    return [hook("shell", p, tmp_path, root, pointer) for p in (CRON_PUSH, CRON_LS, OTHER_PUSH)]


def test_the_pointer_runs_the_guard_in_any_runtime_version(tmp_path):
    root, guard, pointer = _tree(tmp_path)
    pointer.write_text(str(guard) + "\n")
    assert outcomes(tmp_path, root, pointer) == [2, 0, 0]


@pytest.mark.parametrize("case", ["missing", "outside_root", "symlink", "dotdot", "wrong_file", "empty"])
def test_a_bad_pointer_fails_closed_for_self_run_only(tmp_path, case):
    root, guard, pointer = _tree(tmp_path)
    if case == "outside_root":
        fake = tmp_path / "elsewhere" / gh.GUARD_TAIL.lstrip("/")
        fake.parent.mkdir(parents=True)
        fake.write_text("import sys; sys.exit(0)\n")
        pointer.write_text(str(fake))
    elif case == "symlink":
        link = root / "8.8.8" / gh.GUARD_TAIL.lstrip("/")
        link.parent.mkdir(parents=True)
        link.symlink_to(guard)
        pointer.write_text(str(link))
    elif case == "dotdot":
        pointer.write_text(str(root / "9.9.9" / ".." / "9.9.9") + gh.GUARD_TAIL)
    elif case == "wrong_file":
        pointer.write_text(str(guard.parent / "other.py"))
    elif case == "empty":
        pointer.write_text("")
    assert outcomes(tmp_path, root, pointer) == [2, 2, 0]


def test_the_gateway_writes_the_pointer_to_its_own_guard(tmp_path, monkeypatch):
    from kiro_crew import rsi_control as rc

    monkeypatch.setattr(rc, "config_dir", lambda: tmp_path)
    assert gh.write_pointer() == "" and not gh.pointer_path().exists()
    written = gh.write_pointer(root=str(GUARD.resolve().parent.parent))
    assert written == str((GUARD).resolve())
    assert gh.pointer_path().read_text().strip() == written
    assert gh.pointer_path().parent == (tmp_path / "rsi-control").resolve()


def test_the_hook_file_names_all_guard_hooks():
    assert len(gh.GUARD_MATCHERS) == 17
    assert len(set(gh.guard_hook_names())) == 17
    assert all(n.startswith("self-run-guard ") for n in gh.guard_hook_names())


SYS_PY = pytest.mark.skipif(not os.access(gh.SYSTEM_PYTHON, os.X_OK), reason="no system python")


@SYS_PY
def test_the_guard_runs_on_the_system_python_with_no_site():
    out = subprocess.run([gh.SYSTEM_PYTHON, "-I", "-S", "-c", "import sys; print(sys.version_info[:2])"],
                         capture_output=True, text=True)
    assert out.returncode == 0
    payload = json.dumps({"session_key": CRON, "tool_input": {"command": "git push"}})
    r = subprocess.run([gh.SYSTEM_PYTHON, "-I", "-S", str(GUARD), "--tool", "shell"], input=payload, text=True,
                       capture_output=True, env={"SELF_RUN_GUARD_LOG": "/dev/null/x"})
    assert r.returncode == 2
    payload = json.dumps({"session_key": OTHER, "tool_input": {"command": "git push"}})
    assert subprocess.run([gh.SYSTEM_PYTHON, "-I", "-S", str(GUARD), "--tool", "shell"], input=payload,
                          text=True, capture_output=True).returncode == 0


@pytest.mark.parametrize("python", ["/nonexistent/python3", "crash"])
def test_no_python_or_a_crashing_guard_blocks_only_the_self_run(tmp_path, python):
    root, guard, pointer = _tree(tmp_path)
    pointer.write_text(str(guard) + "\n")
    if python == "crash":
        guard.write_text("raise SystemExit(1)\n")
        python = gh.SYSTEM_PYTHON if os.access(gh.SYSTEM_PYTHON, os.X_OK) else sys.executable
    assert [hook("shell", p, tmp_path, root, pointer, python) for p in (CRON_PUSH, CRON_LS, OTHER_PUSH)] == [2, 2, 0]


def test_the_hook_command_uses_only_absolute_tools():
    cmd = gh.hook_command("shell")
    assert "/usr/bin/python3\" -I -S" in cmd and "bin/python3.12" not in cmd
    for tool in ("cat", "head", "readlink"):
        assert f"/usr/bin/{tool}" in cmd
