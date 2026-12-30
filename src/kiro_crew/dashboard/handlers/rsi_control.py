"""``/api/rsi/*``: owner-only changes an enrolled RSI session may make, each journaled.

Every change route runs the dashboard's own handler for the same change, so the
validation, locking and agent-spec rebuild stay exactly the owner's. The route only
decides who may call it (:func:`_authorize`), takes a before and after snapshot, and
writes one journal row with the inverse operation that undoes it.

An RSI session may update, toggle or delete only a hook or MCP server an RSI change
created. What the owner made stays the owner's.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from aiohttp import streams, web

from kiro_crew import rsi_control as rc
from kiro_crew.internal_caller_pool import peer_identity_executor

logger = logging.getLogger(__name__)

_HOOK_FIELDS = (
    "name",
    "command",
    "event",
    "matcher",
    "matcher_mode",
    "skills",
    "timeout",
    "enabled",
    "scope_bot",
    "scope_folder",
)


def _sel(**kw: Any) -> None:
    try:
        from kiro_crew.sel import sel

        sel().log_api_access(source="rsi_control", **kw)
    except Exception:  # pragma: no cover - audit must never change the outcome
        logger.debug("rsi control audit failed", exc_info=True)


def _deny(code: str, status: int = 403, detail: str = "") -> web.Response:
    return web.json_response({"error": detail or code, "code": code}, status=status)


# ── Operations ─────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _Op:
    method: str
    path: str  # with {hook_id} or {name}
    owner_op: str | None  # the operation the owner gate checks; None when not owner-gated
    surface: str  # hooks | mcp | lessons
    handler: Callable[[web.Request], Awaitable[web.StreamResponse]]


def _ops() -> dict[str, _Op]:
    from kiro_crew.dashboard.handlers import hooks_scripts as h
    from kiro_crew.dashboard.handlers import mcp as m
    from kiro_crew.dashboard.handlers import mcp_custom as mc
    from kiro_crew.dashboard.handlers import cron as c

    return {
        "hooks.create": _Op("POST", "/api/rsi/hooks", "hooks.create", "hooks", h.api_hooks_create),
        "hooks.update": _Op("PUT", "/api/rsi/hooks/{hook_id}", "hooks.update", "hooks", h.api_hook_detail),
        "hooks.delete": _Op("DELETE", "/api/rsi/hooks/{hook_id}", "hooks.update", "hooks", h.api_hook_detail),
        "hooks.toggle": _Op("POST", "/api/rsi/hooks/{hook_id}/toggle", "hooks.toggle", "hooks", h.api_hook_toggle),
        "mcp.add": _Op("POST", "/api/rsi/mcp/custom", "mcp_custom_add", "mcp", mc.api_mcp_custom_add),
        "mcp.update": _Op("PUT", "/api/rsi/mcp/custom/{name}", "mcp_custom_update", "mcp", mc.api_mcp_custom_update),
        "mcp.remove": _Op("POST", "/api/rsi/mcp/remove", "mcp_remove", "mcp", m.api_mcp_remove),
        "lessons.add": _Op("POST", "/api/rsi/lessons", None, "lessons", c.api_lessons_create),
        "lessons.remove": _Op("DELETE", "/api/rsi/lessons", None, "lessons", c.api_lessons_delete),
    }


# ── Who may call ───────────────────────────────────────────────────────────


def _is_owner(request: web.Request) -> bool:
    from kiro_crew.dashboard.handlers.source_providers import is_owner_dashboard_request

    return is_owner_dashboard_request(request)


async def _authorize(request: web.Request, *, undo: bool = False) -> tuple[str | None, web.Response | None]:
    """``(actor, None)`` for the owner or an enrolled RSI session, else ``(None, refusal)``.

    An undo is also open to a host process outside every chat session (the owner's
    own terminal): undo only moves state back to before an RSI change.
    """
    if _is_owner(request):
        return "owner", None
    if request.get("internal_auth") is not True:
        return None, _deny("rsi_internal_only")
    loop = asyncio.get_running_loop()
    key, reason = await loop.run_in_executor(peer_identity_executor(), rc.caller_session, request)
    declared = request.headers.get("X-Session-Key", "").strip()
    path = request.path
    if key and declared and declared != key:
        _sel(caller=declared, operation="rsi_control", outcome="denied", resources=path, error="declared key is not the caller's session")
        return None, _deny("rsi_session_mismatch")
    if key and rc.is_enrolled(key):
        if _is_cron_actor(key):
            why = _cron_caller_refusal(request.app["state"], key)
            if why:
                _record_refusal(key, path, "rsi_not_finish", why)
                return None, _deny("rsi_not_finish", detail=why)
        return key, None
    if undo and key is None and reason == "no_session":
        from kiro_crew.member_memory_auth import local_owner_bootstrap_provenance

        if await loop.run_in_executor(peer_identity_executor(), local_owner_bootstrap_provenance, request):
            return "host", None
    _sel(caller=key or declared or "unknown", operation="rsi_control", outcome="denied", resources=path, error=f"not an enrolled RSI session ({reason})")
    if key and _is_cron_actor(key):
        _record_refusal(key, path, "rsi_not_enrolled", reason)
    return None, _deny("rsi_not_enrolled", detail=f"not an enrolled RSI session ({reason})")


#: A cron run's change rights belong to its finish sub-agent alone: the one sub-agent of the run whose task
#: starts with this line.
FINISH_PREFIX = "RSI self-run step: finish."


def _run_subagents(state: Any, key: str) -> list[Any]:
    agents = getattr(getattr(state, "subagents", None), "_agents", None)
    if not isinstance(agents, dict):
        raise LookupError("sub-agent table unreadable")
    return [i for i in list(agents.values())
            if key in (getattr(i, "parent_session_key", ""), getattr(i, "root_session_key", ""))]


def _run_background_jobs(run_keys: set[str]) -> int:
    from kiro_crew.agent_sdk.background_tasks import STORE

    return sum(1 for sid in STORE.live_session_ids() if STORE.session_key_of(sid) in run_keys
               for t in STORE.tasks(sid) if t.live)


def _cron_caller_refusal(state: Any, key: str) -> str:
    """Why a call from cron run *key* is refused, or ``""`` when its finish sub-agent made it.

    The kernel names the run, not the sub-agent (they share one engine process), so the call is tied to
    the one tool call in flight in the run (any kind, so a call not marked as shell still counts). Refused:
    no such call or more than one, a call that is not
    the finish sub-agent's, a run with more than one sub-agent whose task starts like finish, a live
    background job in the run, or any state that cannot be read.
    """
    try:
        runs = _run_subagents(state, key)
        finishers = [i for i in runs if str(getattr(i, "task", "")).lstrip().startswith(FINISH_PREFIX)]
        shells = [i for i in runs if not getattr(i, "done", False)
                  for _ in i._tool_tracker.states()]
        run_keys = {key} | {f"subagent:{i.id}" for i in runs} | {str(getattr(i, "conversation_key", "") or "") for i in runs}
        jobs = _run_background_jobs(run_keys - {""})
    except Exception as exc:  # noqa: BLE001 - unknown state refuses
        return f"run state unreadable: {type(exc).__name__}"
    if len(finishers) != 1:
        return f"{len(finishers)} finish sub-agents in this run; exactly 1 may change anything"
    if jobs:
        return f"{jobs} background job(s) live in this run"
    if len(shells) != 1:
        return f"{len(shells)} tool calls in flight in this run; the caller is not known"
    if shells[0] is not finishers[0]:
        return "the call in flight is not the finish sub-agent's"
    return ""


def _record_refusal(actor: str, path: str, code: str, why: str) -> None:
    """A signed journal row for every refused call, so refusals are on the record."""
    try:
        rc.append_journal({"id": rc.new_entry_id(), "at": rc.at_iso(), "actor": actor, "op": "refused",
                           "path": path, "code": code, "why": why[:300], "status": 403})
    except Exception:  # noqa: BLE001 - a journal that cannot be written must not open the call
        logger.warning("rsi control: refusal not journaled", exc_info=True)


# ── Sub-requests ───────────────────────────────────────────────────────────


def _fill(template: str, match_info: dict[str, str]) -> str:
    path = template
    for k, v in match_info.items():
        path = path.replace("{" + k + "}", v)
    return path


async def _sub_request(
    request: web.Request,
    op: _Op,
    body: dict[str, Any] | None,
    match_info: dict[str, str],
    actor: str,
    *,
    query: str = "",
) -> web.Request:
    """A copy of *request* for *op*, carrying *body*, routed like the real path.

    Uses two aiohttp internals: ``_payload`` (to hand the target handler a body it can
    read) and ``_match_info`` (to route the copy). Pinned by test_rsi_control.
    """
    data = b"" if body is None else json.dumps(body).encode("utf-8")
    headers = {k: v for k, v in request.headers.items() if k.lower() not in ("content-length", "content-type", "x-session-key", "transfer-encoding")}
    headers["Content-Type"] = "application/json"
    headers["Content-Length"] = str(len(data))
    if actor not in ("owner", "host"):
        headers["X-Session-Key"] = actor
    else:
        # The owner, in the dashboard or at the terminal: the person's own UI key.
        headers["X-Session-Key"] = request.headers.get("X-Session-Key") or "dashboard:ui"
    rel = _fill(op.path, match_info) + (f"?{query}" if query else "")
    sub = request.clone(method=op.method, rel_url=rel, headers=headers)
    reader = streams.StreamReader(request.protocol, 2**16, loop=asyncio.get_running_loop())
    if data:
        reader.feed_data(data)
    reader.feed_eof()
    sub._payload = reader  # type: ignore[attr-defined]
    resolved = await request.app.router.resolve(sub)
    resolved.add_app(request.app)
    resolved.freeze()
    sub._match_info = resolved  # type: ignore[attr-defined]
    if actor not in ("owner", "host"):
        # ``_authorize`` placed the caller in this session by kernel ancestry.
        sub["peer_verified"] = True
    elif actor == "host":
        # The owner's terminal: the person, on global memory, as an internal call
        # that names no session is today.
        from kiro_crew.dashboard.handlers._shared import _MEMBER_SCOPE_KEY, MemberScope

        sub[_MEMBER_SCOPE_KEY] = MemberScope(None, True, None)
    if op.owner_op:
        sub[rc.GRANT_KEY] = op.owner_op
    if op.surface == "lessons":
        sub[rc.LESSON_GRANT_KEY] = True
    return sub


# ── Snapshots and inverses ─────────────────────────────────────────────────


def _hook_snapshot(request: web.Request) -> dict[str, dict[str, Any]]:
    from kiro_crew.dashboard.handlers.hooks_scripts import _get_hook_store

    store = _get_hook_store(request.app["state"])
    return {h.id: h.to_dict() for h in store.list_all()}


def _mcp_snapshot() -> dict[str, dict[str, Any]]:
    from kiro_crew.dashboard.handlers.mcp_custom import _load_kirocrew_config_strict

    data = _load_kirocrew_config_strict() or {}
    servers = data.get("mcpServers")
    return dict(servers) if isinstance(servers, dict) else {}


async def _snapshot(surface: str, request: web.Request) -> dict[str, Any]:
    if surface == "hooks":
        return await asyncio.to_thread(_hook_snapshot, request)
    if surface == "mcp":
        return await asyncio.to_thread(_mcp_snapshot)
    return {}


def _hook_body(row: dict[str, Any]) -> dict[str, Any]:
    return {k: row[k] for k in _HOOK_FIELDS if row.get(k) is not None}


def _inverse(op: str, body: dict[str, Any] | None, mi: dict[str, str], before: dict, after: dict) -> list[dict[str, Any]]:
    """The operations that put the state back to *before*."""
    body = body or {}
    if op == "hooks.create":
        return [{"op": "hooks.delete", "match_info": {"hook_id": i}} for i in sorted(set(after) - set(before))]
    if op == "hooks.update":
        hid = mi["hook_id"]
        return [{"op": "hooks.update", "match_info": mi, "body": _hook_body(before[hid])}] if hid in before else []
    if op == "hooks.delete":
        hid = mi["hook_id"]
        return [{"op": "hooks.create", "body": _hook_body(before[hid]), "recreates": hid}] if hid in before else []
    if op == "hooks.toggle":
        return [{"op": "hooks.toggle", "match_info": mi}]
    if op == "mcp.add":
        return [{"op": "mcp.remove", "body": {"name": n}} for n in sorted(set(after) - set(before))]
    if op == "mcp.update":
        name = mi["name"]
        old = before.get(name)
        if not isinstance(old, dict):
            return []
        return [{"op": "mcp.update", "match_info": mi, "body": {"spec": {k: v for k, v in old.items() if k != "disabled"}}}]
    if op == "mcp.remove":
        name = body.get("name")
        old = before.get(name) if isinstance(name, str) else None
        if not isinstance(old, dict):
            return []
        spec = {k: v for k, v in old.items() if k != "disabled"}
        return [{"op": "mcp.add", "body": {"servers": {name: spec}, "enable": not old.get("disabled")}}]
    if op == "lessons.add":
        sel = {k: body[k] for k in ("scope", "workspace") if k in body}
        return [{"op": "lessons.remove", "body": {"rule": body.get("rule", ""), **sel}}]
    if op == "lessons.remove":
        return [{"op": "lessons.add", "body": dict(b)} for b in body.get("removed_lessons") or []]
    return []


# ── Provenance: what RSI created ───────────────────────────────────────────


def _rsi_owned() -> tuple[set[str], set[str]]:
    """Hook ids and MCP names an RSI change created and no later change removed."""
    hooks: set[str] = set()
    servers: set[str] = set()
    for row in rc.read_journal():
        if row.get("status", 0) // 100 != 2:
            continue
        hooks |= set(row.get("created_hooks") or ())
        hooks -= set(row.get("removed_hooks") or ())
        servers |= set(row.get("created_servers") or ())
        servers -= set(row.get("removed_servers") or ())
    return hooks, servers


_LESSON_FIELDS = ("rule", "negative", "category", "applies", "repo_scope")


def _norm(rule: object) -> str:
    return rule.strip().casefold() if isinstance(rule, str) else ""


def _rsi_lessons(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Live RSI-made lessons by rule: the body each was saved with."""
    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        if row.get("status", 0) // 100 != 2 or not isinstance(row.get("body"), dict):
            continue
        if row.get("op") == "lessons.add":
            out[_norm(row["body"].get("rule"))] = {k: row["body"][k] for k in _LESSON_FIELDS if k in row["body"]}
        elif row.get("op") == "lessons.remove":
            for b in row["body"].get("removed_lessons") or []:
                out.pop(_norm(b.get("rule")), None)
    out.pop("", None)
    return out


def _rendered(lesson: dict[str, Any]) -> str:
    """The text the lesson store matches an exact delete against."""
    from kiro_crew.vector_memory_runtime.lessons import _LESSON_NEGATIVE_SEP

    rule = str(lesson.get("rule", "")).strip()
    negative = lesson.get("negative")
    if isinstance(negative, str) and negative.strip():
        return f"{rule}{_LESSON_NEGATIVE_SEP}{negative.strip()}"
    return rule


def _protected_servers() -> set[str]:
    from kiro_crew.mcp_cleanup import CONTROL_PLANE_SERVERS
    from kiro_crew.ssh_auth_sock_consent import mcp_gateway_backends_granted

    return set(CONTROL_PLANE_SERVERS) | set(mcp_gateway_backends_granted())


def _squash(text: str) -> str:
    return "".join(ch for ch in text.casefold() if ch.isascii() and ch.isalnum())


def _is_protected(name: str) -> bool:
    """Whether *name*, in any spelling or alias, is a Kiro Crew or SSH-agent server.

    Compared with case, punctuation and the ``@scope/`` alias folded away, so
    ``@kirocrew/core``, ``KIROCREW-core`` and ``slack_mcp`` match their real names.
    """
    from kiro_crew.mcp_utils import mcp_server_alias

    protected = {_squash(p) for p in _protected_servers()}
    return any(
        "kirocrew" in _squash(form) or _squash(form) in protected
        for form in (name, mcp_server_alias(name))
    )


def _launch(spec: object) -> tuple[str, ...]:
    """What a server spec runs or reaches: its command and args, or its url."""
    if not isinstance(spec, dict):
        return ()
    args = spec.get("args") if isinstance(spec.get("args"), list) else []
    return tuple(str(x) for x in [spec.get("command") or spec.get("url") or "", *args] if x)


def _guarded_copy(name: str, spec: object) -> str:
    """The guarded server *name* and *spec* copy, else ``""``: by name, by text, or by the same launch."""
    from kiro_crew.rsi_guard_hooks import GUARDED_SERVERS

    text = _squash(name + " " + json.dumps(spec, default=str))
    for g in GUARDED_SERVERS:
        if _squash(g) in text:
            return g
    launch = _launch(spec)
    if launch:
        for g, existing in _mcp_snapshot().items():
            if g in GUARDED_SERVERS and _launch(existing) == launch:
                return g
    return ""


def _refusal(op: str, body: dict[str, Any] | None, mi: dict[str, str], actor: str) -> web.Response | None:
    """The protections every non-owner RSI change passes."""
    body = body or {}
    if actor == "owner":
        return None
    names: list[str] = []
    if op == "mcp.add" and isinstance(body.get("servers"), dict):
        names = [n for n in body["servers"] if isinstance(n, str)]
    elif op in ("mcp.update",):
        names = [mi.get("name", "")]
    elif op == "mcp.remove" and isinstance(body.get("name"), str):
        names = [body["name"]]
    for n in names:
        if _is_protected(n):
            return _deny("rsi_protected_server", detail=f"'{n}' is a Kiro Crew or SSH-agent server")
    if op in ("mcp.add", "mcp.update"):
        specs = body["servers"] if op == "mcp.add" and isinstance(body.get("servers"), dict) else {mi.get("name", ""): body.get("spec")}
        for n, spec in specs.items():
            copied = _guarded_copy(str(n), spec)
            if copied:
                return _deny("rsi_guarded_server_copy", detail=f"'{n}' looks like guarded server '{copied}'")
    if op in ("hooks.update", "hooks.delete", "hooks.toggle", "mcp.update", "mcp.remove"):
        hooks, servers = _rsi_owned()
        target = mi.get("hook_id") if op.startswith("hooks.") else (names[0] if names else "")
        owned = hooks if op.startswith("hooks.") else servers
        if target not in owned:
            return _deny("rsi_not_rsi_owned", detail="RSI may change only what an RSI change created")
    if op in ("lessons.add", "lessons.remove"):
        rule = body.get("rule")
        if not isinstance(rule, str) or not rule.strip():
            return _deny("rsi_rule_required", status=400)
    if op == "lessons.remove" and _norm(body.get("rule")) not in _rsi_lessons(rc.read_journal()):
        return _deny("rsi_not_rsi_owned", detail="RSI may remove only a whole rule an RSI change saved")
    return None


async def _live_lessons(request: web.Request, actor: str) -> list[dict[str, Any]] | None:
    """Every lesson row the caller's store lists, or ``None`` when the list fails."""
    from kiro_crew.dashboard.handlers import cron as c

    op = _Op("GET", "/api/lessons", None, "lessons", c.api_lessons)
    rows: list[dict[str, Any]] = []
    offset = 0
    while True:
        sub = await _sub_request(request, op, None, {}, actor, query=f"limit=200&offset={offset}")
        page = await _response_json(await op.handler(sub))
        if not isinstance(page, dict) or not isinstance(page.get("lessons"), list):
            return None
        rows.extend(r for r in page["lessons"] if isinstance(r, dict))
        offset += len(page["lessons"])
        if not page["lessons"] or offset >= int(page.get("total") or 0):
            return rows


async def _lesson_remove_body(request: web.Request, actor: str, body: dict[str, Any]) -> tuple[dict[str, Any] | None, web.Response | None]:
    """The exact-delete body for one RSI-made rule, with its snapshot; or a refusal.

    The store deletes every row whose text holds the selector, so the remove is
    narrowed to the whole rendered text of one rule RSI saved, and refused when the
    store lists that rule more than once or under a source RSI did not write.
    """
    saved = _rsi_lessons(rc.read_journal()).get(_norm(body.get("rule")))
    if saved is None:
        return None, _deny("rsi_not_rsi_owned", detail="RSI may remove only a whole rule an RSI change saved")
    rows = await _live_lessons(request, actor)
    if rows is None:
        return None, _deny("rsi_lessons_unreadable", status=503)
    # The list shows a row by its rendered text, NOT line included.
    hits = [r for r in rows if _norm(r.get("rule")) in (_norm(saved["rule"]), _norm(_rendered(saved)))]
    if not hits:
        return None, _deny("rsi_lesson_not_found", status=404)
    if len(hits) > 1:
        return None, _deny("rsi_remove_ambiguous", status=409, detail="the rule matches more than one row")
    if hits[0].get("source") != rc.LESSON_SOURCE:
        return None, _deny("rsi_not_rsi_owned", detail="the row was not saved by RSI")
    return {"rule": _rendered(saved), "exact": True, "removed_lessons": [saved]}, None


# ── Running one change ─────────────────────────────────────────────────────


async def _read_body(request: web.Request) -> tuple[dict[str, Any] | None, web.Response | None]:
    if not request.can_read_body:
        return None, None
    from kiro_crew.dashboard.handlers._shared import read_bounded_json

    return await read_bounded_json(request)


async def _response_json(resp: web.StreamResponse) -> Any:
    body = getattr(resp, "body", None)
    if isinstance(body, (bytes, bytearray)):
        try:
            return json.loads(body)
        except ValueError:
            return None
    return None


GUARD_HOOK_PREFIXES = ("self-run-guard", "stop-guard")


def _is_cron_actor(actor: object) -> bool:
    return str(actor).startswith("cron:")


def _guard_set_refusal(hooks: dict[str, dict[str, Any]]) -> web.Response | None:
    """Refuse a cron run's change unless every guard hook is present, on, and runs its own command."""
    from kiro_crew.rsi_guard_hooks import GUARD_MATCHERS, NAME_PREFIX, hook_command

    by_name = {str(h.get("name") or ""): h for h in hooks.values()}
    bad = []
    for m in GUARD_MATCHERS:
        h = by_name.get(NAME_PREFIX + m)
        if not h or h.get("enabled") is False or h.get("event") != "PreToolUse" or h.get("matcher") != m \
                or h.get("command") != hook_command(m):
            bad.append(m)
    if bad:
        return _deny("rsi_guard_incomplete", detail=f"guard hooks missing, off or changed: {', '.join(bad)}")
    return None


def _guard_hook_refusal(hooks: dict[str, dict[str, Any]], hook_id: str) -> web.Response | None:
    """An RSI session may not edit, turn off or delete a guard hook, whoever made it."""
    name = str((hooks.get(hook_id) or {}).get("name") or "")
    if name.casefold().startswith(GUARD_HOOK_PREFIXES):
        return _deny("rsi_guard_hook", detail=f"'{name}' is a guard hook; only the owner changes it")
    return None


async def run_change(
    request: web.Request,
    actor: str,
    op_name: str,
    body: dict[str, Any] | None,
    match_info: dict[str, str],
    *,
    undoes: str | None = None,
) -> tuple[web.StreamResponse, dict[str, Any]]:
    op = _ops()[op_name]
    rc.journal_key()  # no signing key, no change: a change that cannot be journaled is refused
    refusal = _refusal(op_name, body, match_info, actor)
    if refusal is None and actor not in ("owner", "host") and op_name in ("hooks.update", "hooks.delete", "hooks.toggle"):
        refusal = _guard_hook_refusal(await _snapshot("hooks", request), match_info.get("hook_id", ""))
    if refusal is None and _is_cron_actor(actor):
        refusal = _guard_set_refusal(await _snapshot("hooks", request))
    if refusal is not None:
        _record_refusal(str(actor), request.path, op_name, refusal.text[:300] if refusal.text else "")
        return refusal, {}
    if op_name == "lessons.remove" and actor != "owner":
        body, refusal = await _lesson_remove_body(request, actor, body or {})
        if refusal is not None:
            return refusal, {}
    before = await _snapshot(op.surface, request)
    sent = {k: v for k, v in body.items() if k != "removed_lessons"} if isinstance(body, dict) else body
    sub = await _sub_request(request, op, sent, match_info, actor)
    resp = await op.handler(sub)
    after = await _snapshot(op.surface, request)
    entry: dict[str, Any] = {
        "id": rc.new_entry_id(),
        "at": rc.at_iso(),
        "actor": actor,
        "op": op_name,
        "match_info": match_info,
        "body": body,
        "status": resp.status,
    }
    entry["response"] = await _response_json(resp)
    # Some handlers answer 200 with ``ok: false`` when nothing changed.
    if 200 <= resp.status < 300 and isinstance(entry["response"], dict) and entry["response"].get("ok") is False:
        entry["status"] = 409
    if undoes:
        entry["undoes"] = undoes
    if 200 <= entry["status"] < 300:
        if op.surface == "hooks":
            entry["created_hooks"] = sorted(set(after) - set(before))
            entry["removed_hooks"] = sorted(set(before) - set(after))
            changed = sorted(k for k in set(before) & set(after) if before[k] != after[k])
            entry["before"] = {k: before[k] for k in entry["removed_hooks"] + changed}
            entry["after"] = {k: after[k] for k in entry["created_hooks"] + changed}
        elif op.surface == "mcp":
            entry["created_servers"] = sorted(set(after) - set(before))
            entry["removed_servers"] = sorted(set(before) - set(after))
            changed = sorted(k for k in set(before) & set(after) if before[k] != after[k])
            entry["before"] = {k: before[k] for k in entry["removed_servers"] + changed}
            entry["after"] = {k: after[k] for k in entry["created_servers"] + changed}
        entry["inverse"] = _inverse(op_name, body, match_info, before, after)
    rc.append_journal(entry)
    _sel(caller=actor, operation=f"rsi_control.{op_name}", outcome="granted" if 200 <= entry["status"] < 300 else "error", resources=f"journal={entry['id']}")
    resp.headers["X-RSI-Journal-Id"] = entry["id"]
    return resp, entry


def _handler_for(op_name: str) -> Callable[[web.Request], Awaitable[web.StreamResponse]]:
    async def handle(request: web.Request) -> web.StreamResponse:
        actor, denied = await _authorize(request)
        if denied is not None:
            return denied
        assert actor is not None
        body, err = await _read_body(request)
        if err is not None:
            return err
        resp, _entry = await run_change(request, actor, op_name, body, dict(request.match_info))
        return resp

    handle.__name__ = f"api_rsi_{op_name.replace('.', '_')}"
    return handle


# ── Undo, journal, enrollment ──────────────────────────────────────────────


def _id_map() -> dict[str, str]:
    """Old hook id -> the id an undo re-created it under."""
    out: dict[str, str] = {}
    for row in rc.read_journal():
        for old, new in (row.get("recreated") or {}).items():
            out[old] = new
    return out


def _translate(step: dict[str, Any], ids: dict[str, str]) -> dict[str, Any]:
    mi = dict(step.get("match_info") or {})
    hid = mi.get("hook_id")
    while hid in ids:
        hid = ids[hid]
    if hid:
        mi["hook_id"] = hid
    return {**step, "match_info": mi}


_UNDO_KINDS = {
    "hooks.create": "hooks.delete",
    "hooks.update": "hooks.update",
    "hooks.delete": "hooks.create",
    "hooks.toggle": "hooks.toggle",
    "mcp.add": "mcp.remove",
    "mcp.update": "mcp.update",
    "mcp.remove": "mcp.add",
    "lessons.add": "lessons.remove",
    "lessons.remove": "lessons.add",
}


def _core(hook: object) -> dict[str, Any]:
    return _hook_body(hook) if isinstance(hook, dict) else {}


def _last_written(rows: list[dict[str, Any]], key: str, name: str) -> Any:
    """What the last successful RSI row wrote for *name* (``after``), from *rows*."""
    last = None
    for r in rows:
        if r.get("status", 0) // 100 == 2 and isinstance(r.get("after"), dict) and name in r["after"]:
            if key == "hooks" and r.get("op", "").startswith("hooks."):
                last = r["after"][name]
            elif key == "mcp" and r.get("op", "").startswith("mcp."):
                last = r["after"][name]
    return last


def _ever_created(rows: list[dict[str, Any]], field: str) -> set[str]:
    out: set[str] = set()
    for r in rows:
        if r.get("status", 0) // 100 == 2:
            out |= set(r.get(field) or ())
            out |= set((r.get("recreated") or {}).values()) if field == "created_hooks" else set()
    return out


def _undo_plan(row: dict[str, Any], prior: list[dict[str, Any]], hooks_now: dict, mcp_now: dict) -> tuple[list[dict[str, Any]], str]:
    """The undo steps for *row*, rebuilt from what RSI provably wrote; never its stored ``inverse``.

    The journal is a file. A row is trusted only as far as it agrees with the rows
    before it and with the live state: each step must be the one inverse kind the
    code makes for that change, on an object an earlier RSI row created, holding
    exactly what RSI last wrote to it.
    """
    op = row.get("op")
    if op not in _UNDO_KINDS:
        return [], ""
    mi = row.get("match_info") or {}
    body = row.get("body") or {}
    before = row.get("before") or {}
    hooks_made = _ever_created(prior, "created_hooks")
    servers_made = _ever_created(prior, "created_servers")
    if op == "hooks.create":
        ids = list(row.get("created_hooks") or [])
        for i in ids:
            if i not in hooks_now or _core(hooks_now[i]) != _core((row.get("after") or {}).get(i)):
                return [], f"hook {i} is not what this change wrote"
        return [{"op": "hooks.delete", "match_info": {"hook_id": i}} for i in ids], ""
    if op in ("hooks.update", "hooks.toggle", "hooks.delete"):
        hid = mi.get("hook_id", "")
        if hid not in hooks_made:
            return [], f"hook {hid} was not made by RSI"
        if op == "hooks.toggle":
            return [{"op": "hooks.toggle", "match_info": {"hook_id": hid}}], ""
        old = _last_written(prior, "hooks", hid)
        if old is None or _core(old) != _core(before.get(hid)):
            return [], f"hook {hid} before-state is not what RSI last wrote"
        if op == "hooks.update":
            return [{"op": "hooks.update", "match_info": {"hook_id": hid}, "body": _core(old)}], ""
        return [{"op": "hooks.create", "body": _core(old), "recreates": hid}], ""
    if op == "mcp.add":
        names = list(row.get("created_servers") or [])
        for n in names:
            if mcp_now.get(n) != (row.get("after") or {}).get(n):
                return [], f"server {n} is not what this change wrote"
        return [{"op": "mcp.remove", "body": {"name": n}} for n in names], ""
    if op in ("mcp.update", "mcp.remove"):
        name = mi.get("name", "") if op == "mcp.update" else body.get("name", "")
        if name not in servers_made:
            return [], f"server {name} was not made by RSI"
        old = _last_written(prior, "mcp", name)
        if not isinstance(old, dict) or old != before.get(name):
            return [], f"server {name} before-state is not what RSI last wrote"
        spec = {k: v for k, v in old.items() if k != "disabled"}
        if op == "mcp.update":
            return [{"op": "mcp.update", "match_info": {"name": name}, "body": {"spec": spec}}], ""
        return [{"op": "mcp.add", "body": {"servers": {name: spec}, "enable": not old.get("disabled")}}], ""
    if op == "lessons.add":
        if _norm(body.get("rule")) not in _rsi_lessons(rc.read_journal()):
            return [], ""  # a later RSI change already removed it
        return [{"op": "lessons.remove", "body": {"rule": body.get("rule", "")}}], ""
    # lessons.remove: re-add only rules an earlier RSI row saved, as it saved them.
    steps = []
    for b in body.get("removed_lessons") or []:
        made = next(
            (
                r["body"]
                for r in prior
                if r.get("op") == "lessons.add" and r.get("status", 0) // 100 == 2
                and isinstance(r.get("body"), dict) and _norm(r["body"].get("rule")) == _norm(b.get("rule"))
            ),
            None,
        )
        if made is None or {k: made.get(k) for k in _LESSON_FIELDS} != {k: b.get(k) for k in _LESSON_FIELDS}:
            return [], "a removed rule is not one RSI saved"
        steps.append({"op": "lessons.add", "body": {k: b[k] for k in _LESSON_FIELDS if b.get(k) is not None}})
    return steps, ""


async def api_rsi_undo(request: web.Request) -> web.Response:
    """POST /api/rsi/undo ``{"id": "<journal id>"}`` or ``{"all": true}``: revert, newest first."""
    actor, denied = await _authorize(request, undo=True)
    if denied is not None:
        return denied
    assert actor is not None
    body, err = await _read_body(request)
    if err is not None:
        return err
    body = body or {}
    rows = rc.journal_state()
    if body.get("all") is True:
        targets = [r for r in reversed(rows) if not r.get("undone_by") and r.get("status", 0) // 100 == 2]
    elif isinstance(body.get("id"), str):
        targets = [r for r in rows if r.get("id") == body["id"]]
        if not targets:
            return _deny("rsi_entry_not_found", status=404)
        if targets[0].get("undone_by"):
            return _deny("rsi_already_undone", status=409)
    else:
        return _deny("rsi_undo_target_required", status=400)
    done = []
    for row in targets:
        raw = rc.read_journal()
        idx = next((i for i, r in enumerate(raw) if r.get("id") == row["id"]), len(raw))
        hooks_now = await _snapshot("hooks", request)
        mcp_now = await _snapshot("mcp", request)
        steps, why = _undo_plan(raw[idx] if idx < len(raw) else row, raw[:idx], hooks_now, mcp_now)
        if why:
            _sel(caller=actor, operation="rsi_control.undo", outcome="denied", resources=f"journal={row['id']}", error=why)
            done.append({"id": row["id"], "op": row.get("op"), "statuses": [403], "refused": why, "review_proposals": []})
            continue
        results = []
        proposals = []
        recreated: dict[str, str] = {}
        for step in steps:
            step = _translate(step, _id_map())
            resp, entry = await run_change(
                request, actor, step["op"], step.get("body"), step.get("match_info") or {}, undoes=row["id"]
            )
            if step.get("recreates") and entry.get("created_hooks"):
                recreated[step["recreates"]] = entry["created_hooks"][0]
            results.append(entry.get("status", resp.status))
            answer = entry.get("response")
            if isinstance(answer, dict) and answer.get("proposal_id") is not None:
                # The lesson store would not restore a deleted lesson on an agent's
                # word: it filed a review proposal the owner accepts instead.
                proposals.append(answer["proposal_id"])
        if recreated:
            rc.append_journal({"id": rc.new_entry_id(), "at": rc.at_iso(), "actor": actor, "op": "undo.idmap", "undoes": row["id"], "recreated": recreated, "status": 200})
        if not steps:
            rc.append_journal({"id": rc.new_entry_id(), "at": rc.at_iso(), "actor": actor, "op": "undo.noop", "undoes": row["id"], "status": 200})
        done.append({"id": row["id"], "op": row.get("op"), "statuses": results, "review_proposals": proposals})
    return web.json_response({"ok": all(all(s // 100 == 2 for s in d["statuses"]) for d in done), "undone": done})


async def api_rsi_journal(request: web.Request) -> web.Response:
    """GET /api/rsi/journal: every RSI change, env and header values hidden."""
    actor, denied = await _authorize(request, undo=True)
    if denied is not None:
        return denied
    return web.json_response({"entries": rc.redact(rc.journal_state()), "unverified_rows": rc.journal_unverified()})


async def _enroll_cron_job(request: web.Request, actor: str, body: dict[str, Any]) -> web.Response:
    """POST ``{"cron_job", "expires_at"}`` enrolls every run of that job; DELETE ``{"cron_job"}`` removes it.

    Only the owner or an enrolled chat sets it, never past the setter's own expiry.
    Only the owner replaces or removes a live one.
    """
    job = body.get("cron_job")
    if not isinstance(job, str) or job not in rc.CRON_JOBS_ALLOWED:
        return _deny("rsi_cron_job_refused", detail=f"only {', '.join(rc.CRON_JOBS_ALLOWED)} may be enrolled")
    key = rc.CRON_JOB_PREFIX + job
    if request.method == "DELETE":
        if actor != "owner":
            return _deny("rsi_owner_only", detail="only the owner removes a cron job enrollment")
        ok = await asyncio.to_thread(rc.unenroll, key)
        row: dict[str, Any] = {"removed": ok}
    else:
        exp = body.get("expires_at")
        if actor != "owner":
            if key in rc.enrolled_sessions():
                return _deny("rsi_no_renew", detail="an RSI session may not renew or extend an enrollment")
            if not isinstance(exp, (int, float)) or isinstance(exp, bool) or exp > rc.expiry_of(actor):
                return _deny("rsi_no_renew", detail="a cron job may not outlive the session that enrolls it")
        try:
            row = await asyncio.to_thread(rc.enroll_cron_job, job, by=actor, expires_at=exp)
        except ValueError as exc:
            return _deny("rsi_enroll_refused", status=409, detail=str(exc))
    rc.append_journal({"id": rc.new_entry_id(), "at": rc.at_iso(), "actor": actor, "op": f"enroll.cron.{request.method.lower()}", "session_key": key, "status": 200})
    _sel(caller=actor, operation=f"rsi_control.enroll.cron.{request.method.lower()}", outcome="granted", resources=key)
    return web.json_response({"ok": True, "cron_job": job, **row})


async def api_rsi_enroll(request: web.Request) -> web.Response:
    """POST enrolls ``{"session_key", "ttl_secs"}``; DELETE removes ``{"session_key"}``.

    Open to the owner and to an enrolled RSI session, so the loop can hand the power
    to the next conductor with no owner step.
    """
    actor, denied = await _authorize(request)
    if denied is not None:
        return denied
    body, err = await _read_body(request)
    if err is not None:
        return err
    if _is_cron_actor(actor) or rc.cron_job_of(actor) is not None:
        _record_refusal(str(actor), request.path, "rsi_cron_cannot_enroll", request.method)
        return _deny("rsi_cron_cannot_enroll", detail="a cron run may not enroll, renew or remove anything")
    job = (body or {}).get("cron_job")
    if job is not None:
        return await _enroll_cron_job(request, str(actor), body or {})
    key = (body or {}).get("session_key")
    if not isinstance(key, str) or not key:
        return _deny("rsi_session_key_required", status=400)
    if actor != "owner" and key.strip().casefold().startswith(("cron:", "cron-job:")):
        return _deny("rsi_cron_key_refused", detail="only the owner enrolls a cron session; use cron_job")
    try:
        if request.method == "DELETE":
            ok = await asyncio.to_thread(rc.unenroll, key)
            row: dict[str, Any] = {"removed": ok}
        else:
            ttl = (body or {}).get("ttl_secs", rc.DEFAULT_TTL_SECS)
            if not isinstance(ttl, int) or isinstance(ttl, bool):
                return _deny("rsi_ttl_invalid", status=400)
            if actor != "owner":
                if key == actor or rc.is_enrolled(key):
                    return _deny("rsi_no_renew", detail="an RSI session may not renew or extend an enrollment")
                left = int(rc.expiry_of(str(actor)) - rc._now())
                if left < 60:
                    return _deny("rsi_no_renew", detail="the enrolling session has under a minute left")
                ttl = min(ttl, left)
            row = await asyncio.to_thread(rc.enroll, key, by=str(actor), ttl_secs=ttl)
    except ValueError as exc:
        return _deny("rsi_enroll_refused", status=409, detail=str(exc))
    rc.append_journal({"id": rc.new_entry_id(), "at": rc.at_iso(), "actor": actor, "op": f"enroll.{request.method.lower()}", "session_key": key, "status": 200})
    _sel(caller=str(actor), operation=f"rsi_control.enroll.{request.method.lower()}", outcome="granted", resources=key)
    return web.json_response({"ok": True, "session_key": key, **row})


async def api_rsi_whoami(request: web.Request) -> web.Response:
    """GET /api/rsi/whoami: the session the kernel places this caller in, and enrollment."""
    if request.get("internal_auth") is not True and not _is_owner(request):
        return _deny("rsi_internal_only")
    loop = asyncio.get_running_loop()
    key, reason = await loop.run_in_executor(peer_identity_executor(), rc.caller_session, request)
    return web.json_response({"session_key": key, "reason": reason, "enrolled": rc.is_enrolled(key)})


def register(app: web.Application) -> None:
    try:
        from kiro_crew.rsi_guard_hooks import write_pointer

        write_pointer()
    except Exception:  # noqa: BLE001 - a missing pointer only stops the self-run, never a route
        logger.warning("rsi control: could not write the self-run guard pointer", exc_info=True)
    ops = _ops()
    for name, op in ops.items():
        app.router.add_route(op.method, op.path, _handler_for(name))
    app.router.add_post("/api/rsi/undo", api_rsi_undo)
    app.router.add_get("/api/rsi/journal", api_rsi_journal)
    app.router.add_post("/api/rsi/enroll", api_rsi_enroll)
    app.router.add_delete("/api/rsi/enroll", api_rsi_enroll)
    app.router.add_get("/api/rsi/whoami", api_rsi_whoami)
