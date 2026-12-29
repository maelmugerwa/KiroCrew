"""The RSI self-run write guard's hooks: their names, matchers and command, and the servers they guard.

The hook command finds the guard through a pointer file the gateway writes at start into the RSI control
folder, which a sandboxed chat cannot write. The pointer names the guard inside the runtime copy the gateway
runs, so a Toolbox update needs no hook edit.
"""
from __future__ import annotations

import os
from pathlib import Path

RUNTIME_ROOT = str(Path.home().joinpath(".local/state/kirocrew-internal/runtime").resolve())
GUARD_TAIL = "/lib/python3.12/site-packages/kiro_crew/self_run_guard.py"
PYTHON_TAIL = "/python3.12/bin/python3.12"
POINTER_NAME = "guard_path"
NAME_PREFIX = "self-run-guard "
GUARD_MATCHERS = (
    "shell",
    "@kirocrew-core/send_message",
    "@builder-mcp/TaskeiCreateTask",
    "@builder-mcp/TaskeiUpdateTask",
    "@builder-mcp/TicketingWriteActions",
    "@builder-mcp/CodeReviewWriteActions",
    "@builder-mcp/CRRevisionCreator",
    "@aws-outlook-mcp/email_send",
    "@aws-outlook-mcp/email_reply",
    "@aws-outlook-mcp/email_forward",
    "@slack-mcp/post_message",
    "@slack-mcp/post_block_message",
    "@slack-mcp/bulk_post_message",
    "@slack-mcp/bulk_post_block_message",
    "@slack-mcp/schedule_message",
    "@slack-mcp/schedule_block_message",
    "@slack-mcp/edit_message",
)
GUARDED_SERVERS = tuple(sorted({m[1:].split("/", 1)[0] for m in GUARD_MATCHERS if m.startswith("@")} - {"kirocrew-core"}))


def guard_hook_names() -> list[str]:
    return [NAME_PREFIX + m for m in GUARD_MATCHERS]


def pointer_path() -> Path:
    from kiro_crew import rsi_control

    return rsi_control.journal_path().parent.resolve() / POINTER_NAME


def write_pointer(root: str = RUNTIME_ROOT) -> str:
    """Write the guard's real path into the pointer file. Returns it, or ``""`` when this code runs outside a
    runtime copy (a test checkout) or has no guard; the pointer is then left as it was."""
    guard = Path(__file__).resolve().parent / "self_run_guard.py"
    if not guard.is_file() or not str(guard).startswith(root.rstrip("/") + "/"):
        return ""
    pointer = pointer_path()
    pointer.parent.mkdir(parents=True, exist_ok=True)
    tmp = pointer.with_name(POINTER_NAME + ".tmp")
    tmp.write_text(str(guard) + "\n", encoding="utf-8")
    os.replace(tmp, pointer)
    return str(guard)


def hook_command(matcher: str, pointer: str | None = None, root: str = RUNTIME_ROOT) -> str:
    """The hook's shell command.

    It runs the guard named by the pointer only when that path is a regular, non-symlink file under the runtime
    root, ends in the guard's place in a runtime copy, and is its own real path; it runs it with that runtime's
    python in isolated mode. Otherwise it refuses self-run calls and allows every other chat.
    """
    pointer = pointer or str(pointer_path())
    return (
        f'f="{pointer}"; p=$(cat); g=$(head -n 1 "$f" 2>/dev/null); '
        f'case "$g" in "{root}"/*"{GUARD_TAIL}") ;; *) g="";; esac; '
        'if [ -n "$g" ] && [ -f "$g" ] && [ ! -L "$g" ] && [ "$(readlink -f "$g")" = "$g" ]; then '
        f'py="${{g%{GUARD_TAIL}}}{PYTHON_TAIL}"; '
        f"printf '%s' \"$p\" | \"$py\" -I \"$g\" --tool '{matcher}'; exit $?; fi; "
        'case "$p" in *\'_key": "cron:f0a35d16\'*) echo "RSI self-run guard is not reachable" >&2; exit 2;; esac; '
        "exit 0"
    )
