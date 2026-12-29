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
        return key, None
    if undo and key is None and reason == "no_session":
        from kiro_crew.member_memory_auth import local_owner_bootstrap_provenance

        if await loop.run_in_executor(peer_identity_executor(), local_owner_bootstrap_provenance, request):
            return "host", None
    _sel(caller=key or declared or "unknown", operation="rsi_control", outcome="denied", resources=path, error=f"not an enrolled RSI session ({reason})")
    return None, _deny("rsi_not_enrolled", detail=f"not an enrolled RSI session ({reason})")


# ── Sub-requests ───────────────────────────────────────────────────────────


def _fill(template: str, match_info: dict[str, str]) -> str:
    path = template
    for k, v in match_info.items():
        path = path.replace("{" + k + "}", v)
    return path


async def _sub_request(
    request: web.Request, op: _Op, body: dict[str, Any] | None, match_info: dict[str, str], actor: str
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
    sub = request.clone(method=op.method, rel_url=_fill(op.path, match_info), headers=headers)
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
        return [{"op": "lessons.add", "body": {k: v for k, v in body.items() if k in ("rule", "applies", "category", "negative", "repo_scope", "scope", "workspace")}}]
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


def _protected_servers() -> set[str]:
    from kiro_crew.mcp_cleanup import CONTROL_PLANE_SERVERS
    from kiro_crew.ssh_auth_sock_consent import mcp_gateway_backends_granted

    return set(CONTROL_PLANE_SERVERS) | set(mcp_gateway_backends_granted())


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
        if n in _protected_servers() or n.startswith("kirocrew"):
            return _deny("rsi_protected_server", detail=f"'{n}' is a Kiro Crew or SSH-agent server")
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
    return None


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


async def run_change(
    request: web.Request,
    actor: str,
    op_name: str,
    body: dict[str, Any] | None,
    match_info: dict[str, str],
    *,
    undoes: str | None = None,
    skip_protect: bool = False,
) -> tuple[web.StreamResponse, dict[str, Any]]:
    op = _ops()[op_name]
    if not skip_protect:
        refusal = _refusal(op_name, body, match_info, actor)
        if refusal is not None:
            return refusal, {}
    before = await _snapshot(op.surface, request)
    sub = await _sub_request(request, op, body, match_info, actor)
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
        steps = row.get("inverse") or []
        results = []
        proposals = []
        recreated: dict[str, str] = {}
        for step in steps:
            step = _translate(step, _id_map())
            resp, entry = await run_change(
                request, actor, step["op"], step.get("body"), step.get("match_info") or {}, undoes=row["id"], skip_protect=True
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
    return web.json_response({"entries": rc.redact(rc.journal_state())})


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
    key = (body or {}).get("session_key")
    if not isinstance(key, str) or not key:
        return _deny("rsi_session_key_required", status=400)
    try:
        if request.method == "DELETE":
            ok = await asyncio.to_thread(rc.unenroll, key)
            row: dict[str, Any] = {"removed": ok}
        else:
            ttl = (body or {}).get("ttl_secs", rc.DEFAULT_TTL_SECS)
            if not isinstance(ttl, int) or isinstance(ttl, bool):
                return _deny("rsi_ttl_invalid", status=400)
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
    ops = _ops()
    for name, op in ops.items():
        app.router.add_route(op.method, op.path, _handler_for(name))
    app.router.add_post("/api/rsi/undo", api_rsi_undo)
    app.router.add_get("/api/rsi/journal", api_rsi_journal)
    app.router.add_post("/api/rsi/enroll", api_rsi_enroll)
    app.router.add_delete("/api/rsi/enroll", api_rsi_enroll)
    app.router.add_get("/api/rsi/whoami", api_rsi_whoami)
