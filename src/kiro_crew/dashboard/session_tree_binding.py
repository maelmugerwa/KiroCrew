"""Bind an internal-secret caller to the chat session whose process tree it runs in.

The internal secret file is readable by every agent shell, so it cannot say WHO is
calling. The kernel can: :func:`kiro_crew.rsi_control.caller_session` walks the
caller's real parent chain to the runtime the live session manager placed a session
on. A caller found there acts as that session:

* it names no session: the request is rebound to that session's key;
* it names another session: refused.

A host process outside every session tree (the owner's terminal, a pooled MCP
backend, a cron script the manager did not place) and a shared runtime are left as
they are. An enrolled RSI session keeps today's behaviour.
"""

from __future__ import annotations

import asyncio

from aiohttp import web

from kiro_crew import rsi_control
from kiro_crew.internal_caller_pool import peer_identity_executor
from kiro_crew.dashboard.token_auth_sessionless import _NO_SESSION_KEYS
from kiro_crew.sel import sel as _sel_fn
from kiro_crew.session_token_sig import verify_session_token


async def bind_to_session_tree(request: web.Request) -> tuple[web.Request, str | None]:
    """``(request, None)`` to go on (maybe rebound), or ``(request, reason)`` to refuse."""
    loop = asyncio.get_running_loop()
    declared = request.headers.get("X-Session-Key", "").strip()
    token = request.headers.get("X-Session-Token", "")
    if declared and token:
        # A Kiro Crew server's own call: its per-session token already names the
        # caller, and the process walk would only cost time.
        if await loop.run_in_executor(peer_identity_executor(), verify_session_token, token) == declared:
            return request, None
    try:
        key, _reason = await loop.run_in_executor(
            peer_identity_executor(), rsi_control.caller_session, request
        )
    except Exception:
        return request, None
    if key is None or rsi_control.is_enrolled(key):
        return request, None
    if declared == key:
        request["peer_verified"] = True
        return request, None
    if declared not in _NO_SESSION_KEYS:
        _sel_fn().log_api_access(
            caller=declared,
            operation="internal_auth.session_tree",
            outcome="denied",
            source="token_auth",
            resources=request.path,
            error="declared session is not the caller's own session",
        )
        return request, "declared session is not the caller's session"
    headers = request.headers.copy()
    headers["X-Session-Key"] = key
    _sel_fn().log_api_access(
        caller=key,
        operation="internal_auth.session_tree",
        outcome="bound",
        source="token_auth",
        resources=request.path,
    )
    bound = request.clone(headers=headers)
    # The kernel placed the caller in this session, the attestation
    # ``member_memory_auth.session_key_is_attested`` reads.
    bound["peer_verified"] = True
    return bound, None
