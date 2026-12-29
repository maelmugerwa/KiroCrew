"""RSI control: who may call /api/rsi/*, what it records, and how it undoes."""

from __future__ import annotations

import asyncio
import json

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from kiro_crew import rsi_control as rc
from kiro_crew.dashboard.handlers import rsi_control as h

RSI = "dashboard:chat-1-1"
OTHER = "dashboard:chat-2-2"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("KIROCREW_HOME", str(tmp_path))
    monkeypatch.setattr(rc, "config_dir", lambda: tmp_path)
    return tmp_path


# ── Who is calling ─────────────────────────────────────────────────────────


def _row(key, pid, sid=True, owns=True):
    row = {"key": key, "pid": pid, "owns_runtime": owns}
    if sid:
        row["sid"] = "s-" + key
    return row


def test_nearest_single_session_on_chain_is_the_caller():
    rows = [_row(RSI, 100), _row(OTHER, 200)]
    assert rc.session_on_chain(rows, [555, 444, 100, 1]) == (RSI, "attested")


def test_a_shared_runtime_names_no_one():
    rows = [_row(RSI, 100), _row(OTHER, 100)]
    assert rc.session_on_chain(rows, [555, 100]) == (None, "shared_runtime")


def test_a_subagent_row_beside_the_chat_names_no_one():
    rows = [_row(RSI, 100), _row("subagent:x", 100, sid=False)]
    assert rc.session_on_chain(rows, [555, 100]) == (None, "shared_runtime")


def test_a_runtime_the_session_does_not_own_names_no_one():
    assert rc.session_on_chain([_row(RSI, 100, owns=False)], [100]) == (None, "shared_runtime")


def test_a_process_outside_every_session_tree_has_no_session():
    assert rc.session_on_chain([_row(RSI, 100)], [900, 800]) == (None, "no_session")


# ── Enrollment ─────────────────────────────────────────────────────────────


def test_enroll_renew_cap_and_expiry(home, monkeypatch):
    rc.enroll(RSI, by="owner")
    assert rc.is_enrolled(RSI)
    assert not rc.is_enrolled(OTHER)
    for i in range(rc.MAX_SESSIONS - 1):
        rc.enroll(f"k{i}", by="owner")
    with pytest.raises(ValueError):
        rc.enroll("one-too-many", by="owner")
    rc.enroll(RSI, by="owner")  # a renewal is not a new seat
    assert rc.unenroll(RSI) and not rc.is_enrolled(RSI)
    rc.enroll(RSI, by="owner", ttl_secs=60)
    monkeypatch.setattr(rc, "_now", lambda: 10**12)
    assert not rc.is_enrolled(RSI)


def test_unreadable_enrollment_enrolls_no_one(home):
    (home / rc.ENROLL_FILE).write_text("{not json")
    assert rc.enrolled_sessions() == {}


def test_enrollment_does_not_take_globs(home):
    rc.enroll(RSI, by="owner")
    assert not rc.is_enrolled("*")
    assert not rc.is_enrolled("dashboard:*")


# ── The owner gate admits exactly the granted operation ────────────────────


def test_grant_key_admits_only_its_own_operation(monkeypatch):
    from kiro_crew.dashboard.handlers import _shared_access, source_providers

    monkeypatch.setattr(source_providers, "is_owner_dashboard_request", lambda r: False)
    monkeypatch.setattr(_shared_access, "_owner_denial_response", lambda r: web.Response(status=403))

    class Req(dict):
        app = None

    req = Req()
    req[rc.GRANT_KEY] = "hooks.create"
    ok = asyncio.run(_shared_access.require_owner_dashboard_request(req, "hooks.create"))
    other = asyncio.run(_shared_access.require_owner_dashboard_request(req, "hooks.test"))
    assert ok is None
    assert other is not None and other.status == 403


# ── Routes: authorization, sub-request, journal, undo ──────────────────────


class _State:
    sessions = None


def _app(monkeypatch, caller, *, owner=False, host=False):
    """An app with the RSI routes, fake handlers behind them, and *caller* as the kernel answer."""
    store: dict[str, dict] = {}

    async def fake_create(request):
        from kiro_crew.dashboard.handlers._shared_access import require_owner_dashboard_request

        denied = await require_owner_dashboard_request(request, "hooks.create")
        if denied is not None:
            return denied
        assert request.app["state"] is not None  # the sub-request is routed like a real one
        assert request.get("peer_verified") is True
        body = await request.json()
        hid = f"h{len(store) + 1}"
        store[hid] = {"id": hid, **body}
        return web.json_response({"ok": True, "hook": store[hid], "seen_key": request.headers.get("X-Session-Key")})

    async def fake_delete(request):
        from kiro_crew.dashboard.handlers._shared_access import require_owner_dashboard_request

        denied = await require_owner_dashboard_request(request, "hooks.update")
        if denied is not None:
            return denied
        if store.pop(request.match_info["hook_id"], None) is None:
            return web.json_response({"error": "not found"}, status=404)
        return web.json_response({"ok": True})

    ops = {
        "hooks.create": h._Op("POST", "/api/rsi/hooks", "hooks.create", "hooks", fake_create),
        "hooks.delete": h._Op("DELETE", "/api/rsi/hooks/{hook_id}", "hooks.update", "hooks", fake_delete),
    }
    monkeypatch.setattr(h, "_ops", lambda: ops)

    async def snap(surface, request):
        return {k: dict(v) for k, v in store.items()}

    monkeypatch.setattr(h, "_snapshot", snap)
    monkeypatch.setattr(h, "_is_owner", lambda r: owner)
    monkeypatch.setattr(rc, "caller_session", lambda r: caller)
    from kiro_crew import member_memory_auth

    monkeypatch.setattr(member_memory_auth, "local_owner_bootstrap_provenance", lambda r: object() if host else None)
    from kiro_crew.dashboard.handlers import _shared_access, source_providers

    monkeypatch.setattr(source_providers, "is_owner_dashboard_request", lambda r: owner)
    monkeypatch.setattr(_shared_access, "_owner_denial_response", lambda r: web.json_response({"code": "owner_only"}, status=403))

    @web.middleware
    async def internal(request, handler):
        request["internal_auth"] = True
        return await handler(request)

    app = web.Application(middlewares=[internal])
    app["state"] = _State()
    h.register(app)
    return app, store


async def _call(app, method, path, body=None, headers=None):
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(method, path, json=body, headers=headers or {})
        return resp.status, await resp.json(), resp.headers.get("X-RSI-Journal-Id")


def test_an_enrolled_session_creates_and_the_journal_records_it(home, monkeypatch):
    rc.enroll(RSI, by="owner")
    app, store = _app(monkeypatch, (RSI, "attested"))
    status, out, jid = asyncio.run(_call(app, "POST", "/api/rsi/hooks", {"name": "g", "event": "Stop"}))
    assert status == 200 and out["hook"]["name"] == "g"
    assert out["seen_key"] == RSI  # the handler sees the attested session
    [row] = rc.journal_state()
    assert row["id"] == jid and row["actor"] == RSI and row["op"] == "hooks.create"
    assert row["created_hooks"] == ["h1"]
    assert row["inverse"] == [{"op": "hooks.delete", "match_info": {"hook_id": "h1"}}]


@pytest.mark.parametrize(
    "caller",
    [(OTHER, "attested"), (None, "no_session"), (None, "shared_runtime"), (None, "no_peer")],
)
def test_anyone_else_with_the_secret_is_refused(home, monkeypatch, caller):
    rc.enroll(RSI, by="owner")
    app, store = _app(monkeypatch, caller)
    status, out, _ = asyncio.run(_call(app, "POST", "/api/rsi/hooks", {"name": "g", "event": "Stop"}))
    assert status == 403 and out["code"] == "rsi_not_enrolled"
    assert store == {} and rc.read_journal() == []


def test_declaring_another_session_is_refused(home, monkeypatch):
    rc.enroll(RSI, by="owner")
    app, _ = _app(monkeypatch, (OTHER, "attested"))
    status, out, _ = asyncio.run(_call(app, "POST", "/api/rsi/hooks", {"name": "g", "event": "Stop"}, {"X-Session-Key": RSI}))
    assert status == 403 and out["code"] == "rsi_session_mismatch"


def test_rsi_may_not_delete_what_it_did_not_create(home, monkeypatch):
    rc.enroll(RSI, by="owner")
    app, store = _app(monkeypatch, (RSI, "attested"))
    store["owner1"] = {"id": "owner1", "name": "owner guard"}
    status, out, _ = asyncio.run(_call(app, "DELETE", "/api/rsi/hooks/owner1"))
    assert status == 403 and out["code"] == "rsi_not_rsi_owned"
    assert "owner1" in store


def test_undo_reverts_and_is_marked(home, monkeypatch):
    rc.enroll(RSI, by="owner")
    app, store = _app(monkeypatch, (RSI, "attested"))

    async def flow():
        async with TestClient(TestServer(app)) as client:
            r = await client.post("/api/rsi/hooks", json={"name": "g", "event": "Stop"})
            jid = r.headers["X-RSI-Journal-Id"]
            assert "h1" in store
            u = await client.post("/api/rsi/undo", json={"id": jid})
            again = await client.post("/api/rsi/undo", json={"id": jid})
            return jid, u.status, await u.json(), again.status

    jid, status, out, again = asyncio.run(flow())
    assert status == 200 and out["ok"] is True
    assert store == {}
    assert again == 409
    [change] = rc.journal_state()
    assert change["id"] == jid and change["undone_by"]


def test_undo_all_from_the_owners_terminal(home, monkeypatch):
    rc.enroll(RSI, by="owner")
    app, store = _app(monkeypatch, (RSI, "attested"))

    async def make():
        async with TestClient(TestServer(app)) as client:
            for n in ("a", "b"):
                await client.post("/api/rsi/hooks", json={"name": n, "event": "Stop"})

    asyncio.run(make())
    assert len(store) == 2
    app2, _ = _app(monkeypatch, (None, "no_session"), host=True)
    # the second app shares the module patches; point it at the same store
    app2_store = store
    monkeypatch.setattr(h, "_snapshot", lambda s, r: asyncio.sleep(0, {k: dict(v) for k, v in app2_store.items()}))

    async def fake_delete(request):
        app2_store.pop(request.match_info["hook_id"], None)
        return web.json_response({"ok": True})

    ops = h._ops()
    ops["hooks.delete"] = h._Op("DELETE", "/api/rsi/hooks/{hook_id}", "hooks.update", "hooks", fake_delete)
    monkeypatch.setattr(h, "_ops", lambda: ops)
    status, out, _ = asyncio.run(_call(app2, "POST", "/api/rsi/undo", {"all": True}))
    assert status == 200 and out["ok"] is True and store == {}


def test_a_chat_session_may_not_undo(home, monkeypatch):
    rc.enroll(RSI, by="owner")
    app, _ = _app(monkeypatch, (OTHER, "attested"))
    status, out, _ = asyncio.run(_call(app, "POST", "/api/rsi/undo", {"all": True}))
    assert status == 403


def test_enrolled_session_hands_power_to_the_next_and_other_chats_cannot(home, monkeypatch):
    rc.enroll(RSI, by="owner")
    app, _ = _app(monkeypatch, (RSI, "attested"))
    status, _, _ = asyncio.run(_call(app, "POST", "/api/rsi/enroll", {"session_key": "dashboard:next"}))
    assert status == 200 and rc.is_enrolled("dashboard:next")
    app, _ = _app(monkeypatch, (OTHER, "attested"))
    status, _, _ = asyncio.run(_call(app, "POST", "/api/rsi/enroll", {"session_key": OTHER}))
    assert status == 403 and not rc.is_enrolled(OTHER)


# ── Protections ────────────────────────────────────────────────────────────


def test_protected_servers_are_refused(monkeypatch):
    monkeypatch.setattr(h, "_protected_servers", lambda: {"slack-mcp", "kirocrew-core"})
    assert h._refusal("mcp.add", {"servers": {"slack-mcp": {}}}, {}, RSI).status == 403
    assert h._refusal("mcp.update", None, {"name": "kirocrew-panel"}, RSI).status == 403
    assert h._refusal("mcp.add", {"servers": {"slack-mcp": {}}}, {}, "owner") is None


def test_inverse_of_each_operation():
    before = {"h1": {"id": "h1", "name": "x", "event": "Stop", "created_at": 1}}
    assert h._inverse("hooks.delete", None, {"hook_id": "h1"}, before, {}) == [
        {"op": "hooks.create", "body": {"name": "x", "event": "Stop"}, "recreates": "h1"}
    ]
    old = {"command": "a", "disabled": True}
    assert h._inverse("mcp.remove", {"name": "s"}, {}, {"s": old}, {}) == [
        {"op": "mcp.add", "body": {"servers": {"s": {"command": "a"}}, "enable": False}}
    ]
    assert h._inverse("mcp.add", None, {}, {}, {"s": {}}) == [{"op": "mcp.remove", "body": {"name": "s"}}]
    assert h._inverse("lessons.add", {"rule": "r", "applies": "always"}, {}, {}, {}) == [
        {"op": "lessons.remove", "body": {"rule": "r"}}
    ]


def test_journal_view_hides_env_and_header_values():
    out = rc.redact([{"before": {"s": {"command": "x", "env": {"TOKEN": "v"}, "headers": {"A": "b"}}}}])
    assert out[0]["before"]["s"]["env"] == {"TOKEN": "<redacted>"}
    assert out[0]["before"]["s"]["headers"] == {"A": "<redacted>"}


# ── Paths ──────────────────────────────────────────────────────────────────


def test_rsi_routes_are_strict_internal_and_the_webhook_keeps_its_bypass():
    from kiro_crew.dashboard.server_internal_paths import _MIXED_INTERNAL_API_PATHS, _STRICT_INTERNAL_API_PATHS
    from kiro_crew.dashboard.token_auth import internal_path_matches

    assert internal_path_matches("/api/rsi/hooks", _STRICT_INTERNAL_API_PATHS)
    assert not internal_path_matches("/api/rsi/hooks", _MIXED_INTERNAL_API_PATHS)
    for path in ("/api/hooks/agent", "/api/hooks/agent/status", "/api/hooks"):
        assert not internal_path_matches(path, _STRICT_INTERNAL_API_PATHS | _MIXED_INTERNAL_API_PATHS)


def test_enrollment_and_journal_sit_on_the_keystone_floor():
    from kiro_crew import sandbox_leaves
    from kiro_crew.security.paths_lists import _CREW_SECRET_LEAVES

    for leaf in (rc.ENROLL_FILE, rc.JOURNAL_DIR):
        assert leaf in _CREW_SECRET_LEAVES
        assert leaf in sandbox_leaves._CREW_READONLY_LEAVES
        assert leaf in sandbox_leaves._CREW_CHILD_WITHHELD_LEAVES


# ── Session-tree binding for the internal secret ───────────────────────────


def _binding(monkeypatch, caller, declared, enrolled=()):
    from kiro_crew.dashboard import session_tree_binding as t

    monkeypatch.setattr(rc, "caller_session", lambda r: caller)
    monkeypatch.setattr(rc, "is_enrolled", lambda k: k in enrolled)

    class _Sel:
        def log_api_access(self, **kw):
            pass

    monkeypatch.setattr(t, "_sel_fn", lambda: _Sel())

    async def run():
        seen = {}

        async def handler(request):
            out, refusal = await t.bind_to_session_tree(request)
            seen["key"] = out.headers.get("X-Session-Key")
            seen["verified"] = out.get("peer_verified")
            return web.json_response({"refusal": refusal})

        app = web.Application()
        app.router.add_get("/x", handler)
        async with TestClient(TestServer(app)) as client:
            headers = {"X-Session-Key": declared} if declared is not None else {}
            r = await client.get("/x", headers=headers)
            refusal = (await r.json())["refusal"]
            if seen.get("key") and not refusal and caller[0] == seen["key"] and caller[0] not in enrolled:
                assert seen["verified"] is True
            return refusal, seen.get("key")

    return asyncio.run(run())


def test_a_chat_shell_naming_no_session_acts_as_its_own_session(monkeypatch):
    assert _binding(monkeypatch, (OTHER, "attested"), None) == (None, OTHER)
    assert _binding(monkeypatch, (OTHER, "attested"), "dashboard:ui") == (None, OTHER)


def test_a_chat_shell_naming_another_session_is_refused(monkeypatch):
    refusal, _ = _binding(monkeypatch, (OTHER, "attested"), RSI)
    assert refusal


def test_host_processes_and_enrolled_rsi_are_left_as_they_are(monkeypatch):
    assert _binding(monkeypatch, (None, "no_session"), None) == (None, None)
    assert _binding(monkeypatch, (RSI, "attested"), None, enrolled=(RSI,)) == (None, None)
    assert _binding(monkeypatch, (OTHER, "attested"), OTHER) == (None, OTHER)


def test_a_failed_undo_leaves_the_change_open(home):
    rc.append_journal({"id": "c1", "op": "mcp.add", "status": 200})
    rc.append_journal({"id": "u1", "op": "mcp.remove", "undoes": "c1", "status": 409})
    assert rc.journal_state()[0]["undone_by"] is None
    rc.append_journal({"id": "u2", "op": "mcp.remove", "undoes": "c1", "status": 200})
    assert rc.journal_state()[0]["undone_by"] == "u2"


def test_a_call_with_its_own_session_token_skips_the_walk(monkeypatch):
    from kiro_crew.dashboard import session_tree_binding as t

    walks = []

    def walk(request):
        walks.append(1)
        return (None, "no_session")

    monkeypatch.setattr(rc, "caller_session", walk)
    monkeypatch.setattr(t, "verify_session_token", lambda tok: OTHER if tok == "good" else None)

    async def run(token):
        async def handler(request):
            out, refusal = await t.bind_to_session_tree(request)
            return web.json_response({"refusal": refusal})

        app = web.Application()
        app.router.add_get("/x", handler)
        async with TestClient(TestServer(app)) as client:
            r = await client.get("/x", headers={"X-Session-Key": OTHER, "X-Session-Token": token})
            return (await r.json())["refusal"]

    assert asyncio.run(run("good")) is None and walks == []
    asyncio.run(run("forged"))
    assert walks == [1]  # a token that does not verify gets the kernel walk


def test_a_200_with_ok_false_counts_as_not_done(home, monkeypatch):
    rc.enroll(RSI, by="owner")
    app, store = _app(monkeypatch, (RSI, "attested"))

    async def refused(request):
        return web.json_response({"ok": False, "outcome": "refused"})

    ops = h._ops()
    ops["hooks.create"] = h._Op("POST", "/api/rsi/hooks", "hooks.create", "hooks", refused)
    monkeypatch.setattr(h, "_ops", lambda: ops)
    status, out, _ = asyncio.run(_call(app, "POST", "/api/rsi/hooks", {"name": "g", "event": "Stop"}))
    [row] = rc.journal_state()
    assert row["status"] == 409 and "inverse" not in row
