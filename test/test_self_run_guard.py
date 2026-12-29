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


def hook(matcher, payload, home, guard_present):
    cmd = gh.hook_command(matcher, guard=str(home / "g.py"))
    if guard_present:
        (home / "g.py").write_text(GUARD.read_text())
    elif (home / "g.py").exists():
        (home / "g.py").unlink()
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "SELF_RUN_GUARD_LOG": str(home / "log.jsonl"),
           "SELF_RUN_GUARD_SESSIONS": str(home)}
    return subprocess.run(["sh", "-c", cmd], input=json.dumps(payload), text=True, capture_output=True, env=env).returncode


def test_the_hook_command_fails_closed_for_self_run_only(tmp_path):
    cron = {"tool_name": "shell", "tool_input": {"command": "git push"}, "session_key": CRON}
    cron_ls = {"tool_name": "shell", "tool_input": {"command": "ls"}, "session_key": "subagent:1", "parent_session_key": CRON}
    other = {"tool_name": "shell", "tool_input": {"command": "grep cron:f0a35d16 x && git push"}, "session_key": OTHER}
    assert hook("shell", cron, tmp_path, True) == 2
    assert hook("shell", cron_ls, tmp_path, True) == 0
    assert hook("shell", other, tmp_path, True) == 0
    assert hook("shell", cron, tmp_path, False) == 2
    assert hook("shell", cron_ls, tmp_path, False) == 2
    assert hook("shell", other, tmp_path, False) == 0


def test_the_hook_file_names_all_guard_hooks():
    assert len(gh.GUARD_MATCHERS) == 17
    assert len(set(gh.guard_hook_names())) == 17
    assert all(n.startswith("self-run-guard ") for n in gh.guard_hook_names())
