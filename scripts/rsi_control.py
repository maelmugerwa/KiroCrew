#!/usr/bin/env python3
"""Call the gateway's ``/api/rsi/*`` routes over the dashboard's Unix socket.

Run from an enrolled RSI session's shell. The gateway names the caller by kernel
ancestry, so this script sends no session key.

    rsi_control.py whoami
    rsi_control.py journal
    rsi_control.py hook-add '<hook json>'
    rsi_control.py hook-update <hook_id> '<fields json>'
    rsi_control.py hook-delete <hook_id>
    rsi_control.py hook-toggle <hook_id>
    rsi_control.py mcp-add <name> '<spec json>' [--enable]
    rsi_control.py mcp-update <name> '<spec json>'
    rsi_control.py mcp-remove <name>
    rsi_control.py lesson-add '<rule>' [--negative '<text>']
    rsi_control.py lesson-remove '<exact rule>' [--negative '<text>']   (its undo adds it back)
    rsi_control.py enroll <session_key> [--ttl-secs N]
    rsi_control.py unenroll <session_key>
    rsi_control.py enroll-cron <job_id> <expires_at epoch>   (every run of that cron job)
    rsi_control.py unenroll-cron <job_id>
    rsi_control.py undo <journal id> | --all

Environment: ``KIROCREW_HOME`` (default ``~/.kiro/crew``), ``KIROCREW_PORT``
(default ``KIROCREW_BOUND_PORT`` or 5476).
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import sys
from pathlib import Path


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str) -> None:
        super().__init__("localhost", timeout=60)
        self._path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(60)
        self.sock.connect(self._path)


def _home() -> Path:
    return Path(os.environ.get("KIROCREW_HOME") or "~/.kiro/crew").expanduser()


def _port() -> str:
    return os.environ.get("KIROCREW_PORT") or os.environ.get("KIROCREW_BOUND_PORT") or "5476"


def _secret() -> str:
    for path in (_home() / "run" / f"gateway-{_port()}-127.0.0.1.secret", _home() / ".local_secret"):
        try:
            value = path.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if value:
            return value
    sys.exit("no internal secret found")


def call(method: str, path: str, body: object | None = None) -> tuple[int, object]:
    conn = _UnixConnection(str(_home() / f"dashboard-{_port()}.sock"))
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"X-Internal-Secret": _secret(), "X-Internal-Caller": "rsi-control"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=data, headers=headers)
    resp = conn.getresponse()
    raw = resp.read()
    journal_id = resp.getheader("X-RSI-Journal-Id")
    try:
        out: object = json.loads(raw)
    except ValueError:
        out = raw.decode("utf-8", "replace")
    if journal_id and isinstance(out, dict):
        out["journal_id"] = journal_id
    return resp.status, out


def _flag(args: list[str], name: str) -> str | None:
    if name in args:
        i = args.index(name)
        value = args[i + 1]
        del args[i : i + 2]
        return value
    return None


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    cmd, args = argv[0], list(argv[1:])
    enable = "--enable" in args
    if enable:
        args.remove("--enable")
    if cmd == "whoami":
        status, out = call("GET", "/api/rsi/whoami")
    elif cmd == "journal":
        status, out = call("GET", "/api/rsi/journal")
    elif cmd == "hook-add":
        status, out = call("POST", "/api/rsi/hooks", json.loads(args[0]))
    elif cmd == "hook-update":
        status, out = call("PUT", f"/api/rsi/hooks/{args[0]}", json.loads(args[1]))
    elif cmd == "hook-delete":
        status, out = call("DELETE", f"/api/rsi/hooks/{args[0]}")
    elif cmd == "hook-toggle":
        status, out = call("POST", f"/api/rsi/hooks/{args[0]}/toggle")
    elif cmd == "mcp-add":
        status, out = call("POST", "/api/rsi/mcp/custom", {"servers": {args[0]: json.loads(args[1])}, "enable": enable})
    elif cmd == "mcp-update":
        status, out = call("PUT", f"/api/rsi/mcp/custom/{args[0]}", {"spec": json.loads(args[1])})
    elif cmd == "mcp-remove":
        status, out = call("POST", "/api/rsi/mcp/remove", {"name": args[0]})
    elif cmd == "lesson-add":
        negative = _flag(args, "--negative")
        body = {"rule": args[0], "applies": "always", "category": "knowledge"}
        if negative:
            body["negative"] = negative
        status, out = call("POST", "/api/rsi/lessons", body)
    elif cmd == "lesson-remove":
        negative = _flag(args, "--negative")
        body = {"rule": args[0], "applies": "always", "category": "knowledge"}
        if negative:
            body["negative"] = negative
        status, out = call("DELETE", "/api/rsi/lessons", body)
    elif cmd == "enroll":
        ttl = _flag(args, "--ttl-secs")
        body = {"session_key": args[0]}
        if ttl:
            body["ttl_secs"] = int(ttl)
        status, out = call("POST", "/api/rsi/enroll", body)
    elif cmd == "unenroll":
        status, out = call("DELETE", "/api/rsi/enroll", {"session_key": args[0]})
    elif cmd == "enroll-cron":
        status, out = call("POST", "/api/rsi/enroll", {"cron_job": args[0], "expires_at": float(args[1])})
    elif cmd == "unenroll-cron":
        status, out = call("DELETE", "/api/rsi/enroll", {"cron_job": args[0]})
    elif cmd == "undo":
        body = {"all": True} if args == ["--all"] else {"id": args[0]}
        status, out = call("POST", "/api/rsi/undo", body)
    else:
        print(__doc__)
        return 2
    print(json.dumps({"status": status, "response": out}, indent=2))
    return 0 if 200 <= status < 300 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
