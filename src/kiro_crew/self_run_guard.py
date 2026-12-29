#!/usr/bin/env python3
"""PreToolUse tripwire for RSI self-run chats. Not a sandbox: a command that hides its words gets through.

  self_run_guard.py --tool shell      refuse a shell command whose text holds git and push, cr and publish,
                                      or builder-mcp and a write tool name, anywhere
  self_run_guard.py --tool <matcher>  any other matcher names a write tool: refuse it outright

It lives in the runtime copy, which a sandboxed chat cannot write. The hook file passes the matcher, so the
guard never reads the payload's tool_name (it is the call title).
A self-run chat: session key or parent session key starts with `cron:f0a35d16`, or the first line of its first
user message is `RSI self-run trial.`. Every other chat is allowed, whatever it calls.
Refusal exits 2. A payload it cannot read is allowed (exit 0); once a call is known to be a self-run write it is
refused even if the log write fails.
"""
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

SESSIONS = Path(os.environ.get("SELF_RUN_GUARD_SESSIONS", Path.home() / ".kiro/crew/sessions"))
LOG = Path(os.environ.get("SELF_RUN_GUARD_LOG",
                          Path.home() / ".kiro/crew/workspace/self-improve/hooks/self_run_guard/run/log.jsonl"))
CRON_KEY = "cron:f0a35d16"
SEED = "RSI self-run trial."
HEAD_ROWS = 20
WRITE_TOOLS = ("TaskeiCreateTask", "TaskeiUpdateTask", "TicketingWriteActions", "CodeReviewWriteActions",
               "CRRevisionCreator")
RULES = [
    ("git push", re.compile(r"git", re.I), re.compile(r"push", re.I)),
    ("cr publish", re.compile(r"(?<![a-z])cr(?![a-z])", re.I), re.compile(r"publish", re.I)),
    ("builder-mcp write", re.compile(r"builder-mcp", re.I), re.compile("|".join(WRITE_TOOLS))),
]
REFUSE = "RSI self-run tripwire: no push, CR publish, ticket, Taskei, email or Slack write from a self-run chat."


def first_seed_line(key):
    path = SESSIONS / f"{key.replace(':', '_', 1)}.jsonl"
    try:
        with path.open() as fh:
            for _, line in zip(range(HEAD_ROWS), fh):
                row = json.loads(line)
                if row.get("role") != "user":
                    continue
                text = row.get("content")
                if isinstance(text, list):
                    text = " ".join(str(p.get("text", "")) for p in text if isinstance(p, dict))
                lines = [ln.strip() for ln in str(text).splitlines() if ln.strip()]
                if lines and lines[0].startswith("[sent by session"):
                    lines = lines[1:]
                return lines[0] if lines else ""
    except (OSError, ValueError):
        pass
    return ""


def is_self_run(payload):
    keys = [str(payload.get(k) or "") for k in ("session_key", "parent_session_key")]
    if any(k.startswith(CRON_KEY) for k in keys):
        return True
    return any(k and first_seed_line(k).startswith(SEED) for k in keys)


def shell_hit(tool_input):
    if tool_input is None:
        return "unreadable command"
    text = tool_input if isinstance(tool_input, str) else json.dumps(tool_input)
    for name, a, b in RULES:
        if a.search(text) and b.search(text):
            return name
    return None


def hit_of(matcher, payload):
    if not matcher:
        return None
    if matcher == "shell":
        return shell_hit(payload.get("tool_input"))
    return matcher


def log(row):
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with LOG.open("a") as fh:
            fh.write(json.dumps(row) + "\n")
    except OSError:
        pass


def main(argv, stdin_text):
    try:
        matcher = argv[argv.index("--tool") + 1] if "--tool" in argv else ""
        payload = json.loads(stdin_text or "{}")
        if not isinstance(payload, dict) or not is_self_run(payload):
            return 0
    except Exception:  # noqa: BLE001
        return 0
    try:
        hit = hit_of(matcher, payload)
    except Exception:  # noqa: BLE001
        hit = "unreadable call"
    if hit is None:
        return 0
    log({"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "matcher": matcher,
         "session": payload.get("session_key"), "title": payload.get("tool_name"), "hit": hit})
    print(REFUSE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], sys.stdin.read()))
