"""RSI control: let named self-improvement sessions change hooks, MCP servers and always lessons.

The owner enrolls one or more chat sessions as RSI sessions. An enrolled session may
run a fixed set of owner-only operations through ``/api/rsi/*`` with no owner click.
Every change is written to a journal on the keystone floor, and each one can be undone.

Who the caller is comes from the kernel, not from a credential:

* the peer pid of the connection (``SO_PEERCRED`` on the Unix socket, the socket table
  for TCP loopback);
* its real ``/proc`` parent chain;
* the live session manager's in-memory table of which runtime pid hosts which session.

The internal secret is still needed to reach the route, but it never names the
caller, so a process that reads ``.local_secret`` gains nothing here. A pid that hosts
more than one session (a shared runtime, or a sub-agent beside the chat) is refused,
because the kernel cannot tell those sessions apart.

The enrollment record and the journal sit on the keystone floor, which the OS sandbox
mounts read-only for an agent shell. Only the gateway writes them.
"""

from __future__ import annotations

import json
import re
import logging
import os
import secrets
import threading
import time
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from kiro_crew import platform_compat
from kiro_crew.atomic_write import rewrite_in_place
from kiro_crew.config.loader import config_dir

logger = logging.getLogger(__name__)

ENROLL_FILE = "rsi_control.json"
JOURNAL_DIR = "rsi-control"
JOURNAL_FILE = "journal.jsonl"

#: At most this many sessions hold the power at once.
MAX_SESSIONS = 4
#: An enrollment lapses after this long unless renewed.
DEFAULT_TTL_SECS = 7 * 24 * 3600
MAX_TTL_SECS = 30 * 24 * 3600

#: Request key an RSI route sets to the one owner operation it admitted.
GRANT_KEY = "rsi_control_grant"
#: Request key an RSI route sets on a lesson write it admitted.
LESSON_GRANT_KEY = "rsi_control_lesson_grant"
#: ``source`` of a lesson an RSI session stored. Ranks below ``user_explicit``.
LESSON_SOURCE = "rsi_control"

#: How far up the process tree the caller walk looks.
_MAX_ANCESTRY = 64

_LOCK = threading.Lock()


def enroll_path() -> Path:
    return config_dir() / ENROLL_FILE


def journal_path() -> Path:
    return config_dir() / JOURNAL_DIR / JOURNAL_FILE


def _now() -> float:
    return time.time()


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


# ── Enrollment ─────────────────────────────────────────────────────────────


def _read_enrollment() -> dict[str, dict[str, Any]]:
    """Enrolled sessions by key; ``{}`` when missing or unreadable (fails closed)."""
    try:
        raw = json.loads(enroll_path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, RecursionError):
        logger.warning("rsi control enrollment is unreadable; no session is enrolled")
        return {}
    sessions = raw.get("sessions") if isinstance(raw, dict) else None
    if not isinstance(sessions, dict):
        return {}
    return {k: v for k, v in sessions.items() if isinstance(k, str) and isinstance(v, dict)}


def enrolled_sessions(now: float | None = None) -> dict[str, dict[str, Any]]:
    """Live enrollments: expired rows are left out."""
    now = _now() if now is None else now
    out = {}
    for key, row in _read_enrollment().items():
        exp = row.get("expires_at")
        if isinstance(exp, (int, float)) and not isinstance(exp, bool) and exp > now:
            out[key] = row
    return out


#: Cron jobs whose runs may be enrolled as one, and the row key their enrollment uses.
CRON_JOBS_ALLOWED = ("f0a35d16",)
CRON_JOB_PREFIX = "cron-job:"
_CRON_SESSION = re.compile(r"cron:([0-9a-f]{8}):[0-9a-f]{4,32}")


def cron_job_of(key: str | None) -> str | None:
    """The cron job id of a cron run's session key, else ``None``."""
    m = _CRON_SESSION.fullmatch(key or "")
    return m.group(1) if m else None


def is_enrolled(key: str | None) -> bool:
    if not key or key.startswith(CRON_JOB_PREFIX):
        return False
    live = enrolled_sessions()
    job = cron_job_of(key)
    return key in live or (job is not None and CRON_JOB_PREFIX + job in live)


def expiry_of(key: str | None) -> float:
    """When *key*'s power lapses: its own row, or its cron job's; 0 when not enrolled."""
    live = enrolled_sessions()
    job = cron_job_of(key)
    row = live.get(key or "") or (live.get(CRON_JOB_PREFIX + job) if job else None) or {}
    return float(row.get("expires_at", 0))


def enroll_cron_job(job: str, *, by: str, expires_at: float) -> dict[str, Any]:
    """Enroll every run of cron *job* until *expires_at*. Raises ``ValueError``."""
    if job not in CRON_JOBS_ALLOWED:
        raise ValueError(f"cron job {job!r} may not be enrolled")
    now = _now()
    if not isinstance(expires_at, (int, float)) or isinstance(expires_at, bool) or not now + 60 <= expires_at <= now + MAX_TTL_SECS:
        raise ValueError("expires_at must be between 1 minute and the longest enrollment from now")
    with _LOCK:
        sessions = enrolled_sessions(now)
        key = CRON_JOB_PREFIX + job
        if key not in sessions and len(sessions) >= MAX_SESSIONS:
            raise ValueError(f"at most {MAX_SESSIONS} sessions may be enrolled")
        row = {"enrolled_at": now, "expires_at": float(expires_at), "by": by, "cron_job": job}
        sessions[key] = row
        _write_enrollment(sessions)
    return row


def _write_enrollment(sessions: dict[str, dict[str, Any]]) -> None:
    path = enroll_path()
    if not path.exists():
        path.touch(mode=0o600)
    rewrite_in_place(path, json.dumps({"sessions": sessions}, indent=2, sort_keys=True), restrict_to_owner=True)


def enroll(key: str, *, by: str, ttl_secs: int = DEFAULT_TTL_SECS) -> dict[str, Any]:
    """Enroll *key*, or renew it. Raises ``ValueError`` past :data:`MAX_SESSIONS`."""
    if not isinstance(key, str) or not key or len(key) > 256:
        raise ValueError("session key is required")
    if key.startswith(CRON_JOB_PREFIX):
        raise ValueError("enroll a cron job with enroll_cron_job")
    ttl = max(60, min(int(ttl_secs), MAX_TTL_SECS))
    now = _now()
    with _LOCK:
        sessions = enrolled_sessions(now)
        if key not in sessions and len(sessions) >= MAX_SESSIONS:
            raise ValueError(f"at most {MAX_SESSIONS} sessions may be enrolled")
        row = {"enrolled_at": now, "expires_at": now + ttl, "by": by}
        sessions[key] = row
        _write_enrollment(sessions)
    return row


def unenroll(key: str) -> bool:
    with _LOCK:
        sessions = enrolled_sessions()
        if key not in sessions:
            return False
        del sessions[key]
        _write_enrollment(sessions)
    return True


# ── Who is calling ─────────────────────────────────────────────────────────


def _chain(pid: int) -> list[int]:
    """The real parent chain of *pid*, peer first, from ``/proc``."""
    chain: list[int] = []
    seen: set[int] = set()
    while pid > 1 and pid not in seen and len(chain) < _MAX_ANCESTRY:
        seen.add(pid)
        chain.append(pid)
        try:
            pid = platform_compat.get_ppid(pid)
        except (OSError, ValueError):
            break
    return chain


def session_on_chain(rows: Sequence[dict[str, Any]], chain: Sequence[int]) -> tuple[str | None, str]:
    """The one session the nearest runtime on *chain* hosts, and why.

    ``rows`` is the live manager's ``runtime_pids()``. The nearest pid that hosts any
    row decides. It must host exactly one row, a session that owns its runtime;
    anything else (a shared runtime, a sub-agent row on the same pid) is refused.
    """
    on_pid: dict[int, list[dict[str, Any]]] = {}
    for row in rows:
        pid = row.get("pid")
        if isinstance(pid, int) and not isinstance(pid, bool):
            on_pid.setdefault(pid, []).append(row)
    for pid in chain:
        hits = on_pid.get(pid)
        if not hits:
            continue
        if len(hits) != 1:
            return None, "shared_runtime"
        row = hits[0]
        key = row.get("key")
        if "sid" not in row or row.get("owns_runtime") is False or not isinstance(key, str) or not key:
            return None, "shared_runtime"
        return key, "attested"
    return None, "no_session"


def caller_session(request: Any) -> tuple[str | None, str]:
    """``(session key, reason)`` for the process that sent *request*. Blocking."""
    from kiro_crew.member_memory_auth import _request_peer_pid

    try:
        pid = _request_peer_pid(request)
    except Exception:
        logger.debug("rsi control: peer pid lookup failed", exc_info=True)
        pid = None
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return None, "no_peer"
    start = platform_compat.get_process_start_id(pid)
    chain = _chain(pid)
    try:
        rows = request.app["state"].sessions.runtime_pids()
    except Exception:
        logger.debug("rsi control: session table unreadable", exc_info=True)
        return None, "no_session_table"
    key, reason = session_on_chain(rows, chain)
    # The peer must still be the process the chain was read from.
    if not start or platform_compat.get_process_start_id(pid) != start:
        return None, "peer_changed"
    return key, reason


# ── Journal ────────────────────────────────────────────────────────────────


def new_entry_id() -> str:
    return f"{time.time_ns():x}-{secrets.token_hex(3)}"


_JOURNAL_KEY_DOMAIN = b"kiro-crew:rsi-control:journal:key:v1\x00"


def journal_key() -> bytes:
    """The journal's signing key, derived from ``token_signing.key``.

    That file is a hidden leaf in the agent sandbox, so a chat can read the journal
    but cannot sign a row it writes there.
    """
    import hashlib
    import hmac

    from kiro_crew.dashboard import token_secret

    return hmac.new(token_secret._get_secret(), _JOURNAL_KEY_DOMAIN, hashlib.sha256).digest()


def _row_sig(key: bytes, prev: str, row: dict[str, Any]) -> str:
    import hashlib
    import hmac

    body = json.dumps({k: v for k, v in row.items() if k != "sig"}, sort_keys=True, separators=(",", ":"))
    return hmac.new(key, f"{prev}\n{body}".encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()


def _raw_rows() -> list[dict[str, Any]]:
    try:
        text = journal_path().read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    rows = []
    for line in text.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _verified(rows: list[dict[str, Any]], key: bytes) -> list[dict[str, Any]]:
    """The rows whose signature chains to the last good row before them.

    A row the gateway did not sign never verifies and is skipped. A real row whose
    predecessor was deleted or edited no longer verifies either, so every later
    reader fails closed.
    """
    import hmac

    good: list[dict[str, Any]] = []
    prev = ""
    for row in rows:
        sig = row.get("sig")
        if isinstance(sig, str) and hmac.compare_digest(sig, _row_sig(key, prev, row)):
            good.append(row)
            prev = sig
    return good


def append_journal(entry: dict[str, Any]) -> None:
    key = journal_key()
    path = journal_path()
    with _LOCK:
        good = _verified(_raw_rows(), key)
        entry["sig"] = _row_sig(key, good[-1]["sig"] if good else "", entry)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (json.dumps(entry, sort_keys=True) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)


def read_journal() -> list[dict[str, Any]]:
    """The signed rows only. Every RSI decision reads the journal through this."""
    return _verified(_raw_rows(), journal_key())


def journal_unverified() -> int:
    """How many rows in the file do not verify: forged, edited, or cut from the chain."""
    rows = _raw_rows()
    return len(rows) - len(_verified(rows, journal_key()))


def journal_state() -> list[dict[str, Any]]:
    """Change rows, each with ``undone_by`` filled from later undo rows."""
    rows = read_journal()
    undo_rows: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        if r.get("undoes"):
            undo_rows.setdefault(r["undoes"], []).append(r)
    changes = [r for r in rows if not r.get("undoes")]
    for row in changes:
        # Undone when its latest undo step succeeded; a failed undo stays open for a retry.
        steps = undo_rows.get(row.get("id"), [])
        last = steps[-1] if steps else {}
        ok = isinstance(last.get("status"), int) and last["status"] // 100 == 2
        row["undone_by"] = last.get("id") if ok else None
    return changes


_SECRET_MAPS = ("env", "headers")


def redact(value: Any) -> Any:
    """*value* with MCP ``env`` and ``headers`` values hidden, for the journal view."""
    if isinstance(value, dict):
        return {
            k: ({n: "<redacted>" for n in v} if k in _SECRET_MAPS and isinstance(v, dict) else redact(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def at_iso(ts: float | None = None) -> str:
    return _iso(_now() if ts is None else ts)
