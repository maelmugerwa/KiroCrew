"""The RSI self-run write guard's hooks: their names, matchers and command, and the servers they guard."""
from __future__ import annotations

GUARD_PATH = "$HOME/.local/state/kirocrew-internal/runtime/0.17.0.6/lib/python3.12/site-packages/kiro_crew/self_run_guard.py"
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


def hook_command(matcher: str, guard: str = GUARD_PATH) -> str:
    """The hook's shell command. With the guard file gone it refuses self-run calls and allows every other chat."""
    return (
        f'g="{guard}"; p=$(cat); '
        f"if [ -f \"$g\" ]; then printf '%s' \"$p\" | python3 \"$g\" --tool '{matcher}'; exit $?; fi; "
        'case "$p" in *\'_key": "cron:f0a35d16\'*) echo "RSI self-run guard file is missing" >&2; exit 2;; esac; '
        "exit 0"
    )
