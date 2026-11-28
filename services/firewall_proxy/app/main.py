"""Agent Semantic Firewall - dual-protocol transparent proxy.

* ``POST /v1/chat/completions`` - OpenAI-compatible. Unauthorized tools are
  stripped from the request schema before forwarding upstream, and every
  assistant ``tool_call`` returned by the LLM is inspected before it reaches
  the agent.
* ``POST /mcp/rpc`` - MCP JSON-RPC 2.0 (``tools/call``, ``resources/read``,
  plus filtered ``tools/list``/``resources/list``) using the same engine.
* ``GET /api/traces`` - recent audit events (PostgreSQL).

Audit records are persisted via FastAPI BackgroundTasks, after the response
has been sent, so they never add to the response latency.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
import uuid
from collections import Counter
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Iterator

import httpx
from fastapi import BackgroundTasks, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import ValidationError

from .config import PolicyStore, Settings
from .database import AuditLogger, SessionTracker
from .models import (
    AuditRecord,
    ChatCompletionRequest,
    JsonRpcRequest,
    PolicyViolation,
    ResourcesReadParams,
    ToolsCallParams,
    TracesResponse,
)
from .policy_engine import LAYER, Decision, Policy, tool_name_of

logger = logging.getLogger("firewall.proxy")

MCP_PASSTHROUGH_METHODS = frozenset({"initialize", "ping", "notifications/initialized", "tools/list", "resources/list"})


# ============================================================ request context
@dataclass(slots=True)
class RequestContext:
    trace_id: str
    session_id: str
    role: str
    protocol: str
    payload_hash: str
    started: float
    upstream_ms: float = 0.0
    events: list[tuple[str | None, str, str | None, str | None]] = field(default_factory=list)

    def add(self, tool_name: str | None, decision: str, reason: str | None, layer: str | None = None) -> None:
        self.events.append((tool_name[:128] if tool_name else None, decision, layer, reason))

    def add_decision(self, decision: Decision) -> None:
        self.add(decision.tool_name, "ALLOW" if decision.allowed else "BLOCK", decision.reason, decision.layer)

    def overhead_ms(self) -> float:
        return max(0.0, (time.perf_counter() - self.started) * 1000.0 - self.upstream_ms)

    def records(self, latency_ms: float) -> list[AuditRecord]:
        now = datetime.now(timezone.utc)
        events = self.events or [(None, "ALLOW", None, "no tool activity")]
        return [
            AuditRecord(
                trace_id=self.trace_id,
                session_id=self.session_id,
                role=self.role,
                protocol=self.protocol,  # type: ignore[arg-type]
                tool_name=tool_name,
                layer_triggered=layer,
                decision=decision,  # type: ignore[arg-type]
                reason=reason,
                latency_ms=round(latency_ms, 4),
                payload_hash=self.payload_hash,
                created_at=now,
            )
            for tool_name, decision, layer, reason in events
        ]


def _build_context(request: Request, raw: bytes, protocol: str, started: float, policy: Policy) -> RequestContext:
    role = (request.headers.get("x-user-role") or "").strip()[:64] or policy.default_role
    session_id = (request.headers.get("x-session-id") or "").strip()[:128] or f"anon-{uuid.uuid4().hex[:16]}"
    return RequestContext(
        trace_id=uuid.uuid4().hex,
        session_id=session_id,
        role=role,
        protocol=protocol,
        payload_hash=hashlib.sha256(raw).hexdigest(),
        started=started,
    )


# ================================================================== helpers
def _openai_error(status: int, err_type: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": {"type": err_type, "message": message}})


def _rpc_error(status: int, rpc_id: Any, code: int, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status, content={"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}
    )


def _violation_response(ctx: RequestContext, violations: list[Decision], rpc_id: Any = None) -> JSONResponse:
    primary = violations[0]
    body = PolicyViolation(
        layer=primary.layer or LAYER,
        reason=primary.reason,
        rule=primary.rule,
        tool_name=primary.tool_name,
        trace_id=ctx.trace_id,
        violations=[v.as_dict() for v in violations],
        jsonrpc="2.0" if ctx.protocol == "mcp" else None,
        id=rpc_id,
    ).model_dump(exclude_none=True)
    if ctx.protocol == "mcp":
        body.setdefault("id", rpc_id)
    return JSONResponse(status_code=403, content=body)


def _adjust_choice(body: dict[str, Any], choice_key: str, kept_names: set[str]) -> None:
    """Keep tool_choice/function_call consistent with the filtered tool list."""
    if not kept_names:
        body.pop(choice_key, None)
        if choice_key == "tool_choice":
            body.pop("parallel_tool_calls", None)
        return
    choice = body.get(choice_key)
    if isinstance(choice, dict):
        forced = choice.get("function", {}).get("name") if isinstance(choice.get("function"), dict) else choice.get("name")
        if not isinstance(forced, str) or forced.lower() not in kept_names:
            body[choice_key] = "auto"


def _sse_from_completion(data: dict[str, Any]) -> Iterator[bytes]:
    """Re-emit a buffered (already inspected) completion as an OpenAI SSE stream."""
    base = {
        "id": data.get("id"),
        "object": "chat.completion.chunk",
        "created": data.get("created", int(time.time())),
        "model": data.get("model"),
    }
    for choice in data.get("choices") or []:
        message = choice.get("message") or {}
        delta: dict[str, Any] = {"role": message.get("role", "assistant")}
        if message.get("content") is not None:
            delta["content"] = message["content"]
        if message.get("tool_calls"):
            delta["tool_calls"] = [{"index": i, **tc} for i, tc in enumerate(message["tool_calls"])]
        index = choice.get("index", 0)
        yield f"data: {json.dumps({**base, 'choices': [{'index': index, 'delta': delta, 'finish_reason': None}]})}\n\n".encode()
        final = {"index": index, "delta": {}, "finish_reason": choice.get("finish_reason", "stop")}
        yield f"data: {json.dumps({**base, 'choices': [final]})}\n\n".encode()
    yield b"data: [DONE]\n\n"


# ================================================================ app factory
def create_app(settings: Settings | None = None, http_client: httpx.AsyncClient | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    logging.basicConfig(level=settings.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = settings
        app.state.policy_store = PolicyStore(settings.policy_path, Policy.from_dict, settings.policy_reload_interval_s)
        app.state.audit = AuditLogger(settings.database_url)
        await app.state.audit.init(settings.db_init_retries, settings.db_init_delay_s)
        app.state.sessions = SessionTracker(settings.redis_url)
        owns_client = http_client is None
        app.state.http = http_client or httpx.AsyncClient(
            timeout=httpx.Timeout(settings.upstream_timeout_s, connect=5.0),
            limits=httpx.Limits(max_connections=200, max_keepalive_connections=50),
        )
        logger.info(
            "firewall proxy ready: upstream=%s mock_mode=%s mcp_upstream=%s",
            settings.chat_completions_url,
            settings.mock_mode,
            settings.mcp_upstream_url,
        )
        try:
            yield
        finally:
            if owns_client:
                await app.state.http.aclose()
            await app.state.sessions.close()
            await app.state.audit.close()

    app = FastAPI(title="Agent Semantic Firewall", version="0.1.0", lifespan=lifespan)

    # --------------------------------------------------------------- finish
    def finish(ctx: RequestContext, response: Response, background: BackgroundTasks, policy: Policy) -> Response:
        overhead = ctx.overhead_ms()
        response.headers["X-Trace-ID"] = ctx.trace_id
        response.headers["X-Session-ID"] = ctx.session_id
        response.headers["X-Firewall-Overhead-Ms"] = f"{overhead:.3f}"
        response.headers["X-Firewall-Policy-Version"] = policy.version
        stripped = [name or "<invalid>" for name, decision, _, _ in ctx.events if decision == "STRIPPED"]
        if stripped:
            response.headers["X-Firewall-Stripped-Tools"] = ",".join(stripped)
        background.add_task(app.state.audit.write, ctx.records(overhead))
        if app.state.sessions.enabled:
            background.add_task(app.state.sessions.record, ctx.session_id, dict(Counter(e[1] for e in ctx.events)))
        response.background = background
        return response

    def require_admin(request: Request) -> None:
        token = settings.admin_token
        if not token:
            return
        provided = request.headers.get("x-admin-token") or ""
        auth = request.headers.get("authorization") or ""
        if auth.lower().startswith("bearer "):
            provided = provided or auth[7:]
        if not hmac.compare_digest(provided.encode(), token.encode()):
            raise HTTPException(status_code=401, detail="admin token required")

    # ======================================================= OpenAI endpoint
    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request, background: BackgroundTasks) -> Response:
        started = time.perf_counter()
        raw = await request.body()
        policy: Policy = app.state.policy_store.get()
        ctx = _build_context(request, raw, "openai", started, policy)

        try:
            body = json.loads(raw)
            ChatCompletionRequest.model_validate(body)
        except (ValueError, ValidationError) as exc:
            ctx.add(None, "ERROR", f"invalid chat completion request: {type(exc).__name__}")
            message = exc.errors()[0]["msg"] if isinstance(exc, ValidationError) else "request body is not valid JSON"
            return finish(ctx, _openai_error(400, "invalid_request_error", message), background, policy)

        # ---- 1. strip unauthorized tools from the schema sent to the LLM
        for key, choice_key in (("tools", "tool_choice"), ("functions", "function_call")):
            items = body.get(key)
            if items is None:
                continue
            kept, stripped = policy.filter_tools(ctx.role, items)
            for name, decision in stripped:
                ctx.add(name or "<invalid>", "STRIPPED", decision.reason, LAYER)
            if kept:
                body[key] = kept
            else:
                body.pop(key, None)
            _adjust_choice(body, choice_key, {(tool_name_of(t) or "").lower() for t in kept})

        wants_stream = bool(body.get("stream"))
        if wants_stream:  # tool_calls must be inspected as a whole before release
            body["stream"] = False
            body.pop("stream_options", None)

        # ---- 2. forward upstream (re-serialized: no parser differentials)
        headers = {"Content-Type": "application/json", "X-Firewall-Trace-ID": ctx.trace_id}
        if settings.openai_api_key:
            headers["Authorization"] = f"Bearer {settings.openai_api_key}"
        upstream_started = time.perf_counter()
        try:
            upstream = await app.state.http.post(
                settings.chat_completions_url, content=json.dumps(body).encode(), headers=headers
            )
        except httpx.HTTPError as exc:
            ctx.upstream_ms = (time.perf_counter() - upstream_started) * 1000.0
            ctx.add(None, "ERROR", f"upstream LLM unreachable: {type(exc).__name__}")
            return finish(ctx, _openai_error(502, "upstream_error", "upstream LLM is unreachable"), background, policy)
        ctx.upstream_ms = (time.perf_counter() - upstream_started) * 1000.0

        if upstream.status_code >= 400:
            ctx.add(None, "ERROR", f"upstream returned HTTP {upstream.status_code}")
            passthrough = Response(
                content=upstream.content,
                status_code=upstream.status_code,
                media_type=upstream.headers.get("content-type", "application/json"),
            )
            return finish(ctx, passthrough, background, policy)
        try:
            data = upstream.json()
            if not isinstance(data, dict):
                raise ValueError("completion is not an object")
        except ValueError:
            ctx.add(None, "ERROR", "upstream returned a non-JSON completion")
            return finish(ctx, _openai_error(502, "upstream_error", "upstream returned invalid JSON"), background, policy)

        # ---- 3. inspect every assistant tool call before it reaches the agent
        violations: list[Decision] = []
        for choice in data.get("choices") or []:
            message = choice.get("message") if isinstance(choice, dict) else None
            if not isinstance(message, dict):
                continue
            calls = message.get("tool_calls") or []
            legacy = message.get("function_call")
            if legacy:
                calls = [*calls, {"function": legacy}] if isinstance(calls, list) else calls
            if not isinstance(calls, list):
                decision = Decision.deny(None, "upstream returned malformed tool_calls", "response.malformed")
                ctx.add_decision(decision)
                violations.append(decision)
                continue
            for call in calls:
                fn = call.get("function") if isinstance(call, dict) else None
                if not isinstance(fn, dict):
                    decision = Decision.deny(None, "upstream returned a malformed tool call", "response.malformed")
                else:
                    decision = policy.evaluate_tool_call(ctx.role, fn.get("name"), fn.get("arguments"))
                ctx.add_decision(decision)
                if not decision.allowed:
                    violations.append(decision)

        if violations:
            return finish(ctx, _violation_response(ctx, violations), background, policy)
        if wants_stream:
            return finish(ctx, StreamingResponse(_sse_from_completion(data), media_type="text/event-stream"), background, policy)
        return finish(ctx, JSONResponse(content=data), background, policy)

    # ========================================================= MCP endpoint
    @app.post("/mcp/rpc")
    async def mcp_rpc(request: Request, background: BackgroundTasks) -> Response:
        started = time.perf_counter()
        raw = await request.body()
        policy: Policy = app.state.policy_store.get()
        ctx = _build_context(request, raw, "mcp", started, policy)

        try:
            payload = json.loads(raw)
        except ValueError:
            ctx.add(None, "ERROR", "JSON-RPC parse error")
            return finish(ctx, _rpc_error(400, None, -32700, "Parse error"), background, policy)
        if isinstance(payload, list):
            ctx.add(None, "ERROR", "JSON-RPC batch rejected")
            return finish(
                ctx, _rpc_error(400, None, -32600, "batch requests are not supported by the firewall"), background, policy
            )
        try:
            rpc = JsonRpcRequest.model_validate(payload)
        except ValidationError:
            rpc_id = payload.get("id") if isinstance(payload, dict) else None
            ctx.add(None, "ERROR", "invalid JSON-RPC 2.0 request")
            return finish(ctx, _rpc_error(400, rpc_id, -32600, "Invalid Request"), background, policy)

        method = rpc.method
        if method == "tools/call":
            try:
                params = ToolsCallParams.model_validate(rpc.params if rpc.params is not None else {})
            except ValidationError:
                ctx.add(None, "ERROR", "invalid tools/call params")
                return finish(ctx, _rpc_error(400, rpc.id, -32602, "Invalid params"), background, policy)
            decision = policy.evaluate_tool_call(ctx.role, params.name, params.arguments)
            ctx.add_decision(decision)
            if not decision.allowed:
                return finish(ctx, _violation_response(ctx, [decision], rpc.id), background, policy)
        elif method == "resources/read":
            try:
                params_r = ResourcesReadParams.model_validate(rpc.params if rpc.params is not None else {})
            except ValidationError:
                ctx.add(None, "ERROR", "invalid resources/read params")
                return finish(ctx, _rpc_error(400, rpc.id, -32602, "Invalid params"), background, policy)
            decision = policy.evaluate_resource(ctx.role, params_r.uri)
            ctx.add(f"resources/read:{params_r.uri}", "ALLOW" if decision.allowed else "BLOCK", decision.reason, decision.layer)
            if not decision.allowed:
                return finish(ctx, _violation_response(ctx, [decision], rpc.id), background, policy)
        elif method in MCP_PASSTHROUGH_METHODS:
            ctx.add(None, "ALLOW", f"passthrough method {method}")
        else:
            ctx.add(method, "BLOCK", f"JSON-RPC method '{method}' is not exposed through the firewall", LAYER)
            return finish(ctx, _rpc_error(404, rpc.id, -32601, f"Method not found: {method}"), background, policy)

        forward_headers = {
            "Content-Type": "application/json",
            "X-User-Role": ctx.role,
            "X-Session-ID": ctx.session_id,
            "X-Firewall-Trace-ID": ctx.trace_id,
        }
        upstream_started = time.perf_counter()
        try:
            upstream = await app.state.http.post(
                settings.mcp_upstream_url,
                content=json.dumps(rpc.model_dump(exclude_unset=True)).encode(),
                headers=forward_headers,
            )
        except httpx.HTTPError as exc:
            ctx.upstream_ms = (time.perf_counter() - upstream_started) * 1000.0
            ctx.add(None, "ERROR", f"MCP upstream unreachable: {type(exc).__name__}")
            return finish(ctx, _rpc_error(502, rpc.id, -32603, "upstream MCP server unreachable"), background, policy)
        ctx.upstream_ms = (time.perf_counter() - upstream_started) * 1000.0

        if method in ("tools/list", "resources/list") and upstream.status_code == 200:
            try:
                data = upstream.json()
            except ValueError:
                data = None
            result = data.get("result") if isinstance(data, dict) else None
            if isinstance(result, dict):
                if method == "tools/list" and isinstance(result.get("tools"), list):
                    kept, stripped = policy.filter_tools(ctx.role, result["tools"])
                    for name, decision in stripped:
                        ctx.add(name or "<invalid>", "STRIPPED", decision.reason, LAYER)
                    result["tools"] = kept
                if method == "resources/list" and isinstance(result.get("resources"), list):
                    result["resources"] = [
                        r
                        for r in result["resources"]
                        if isinstance(r, dict) and policy.evaluate_resource(ctx.role, r.get("uri")).allowed
                    ]
                return finish(ctx, JSONResponse(content=data), background, policy)

        passthrough = Response(
            content=upstream.content,
            status_code=upstream.status_code,
            media_type=upstream.headers.get("content-type", "application/json"),
        )
        return finish(ctx, passthrough, background, policy)

    # ======================================================== admin/inspect
    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        policy: Policy = app.state.policy_store.get()
        return {
            "status": "ok",
            "policy_version": policy.version,
            "mock_mode": settings.mock_mode,
            "upstream": settings.chat_completions_url,
            "audit_backend": app.state.audit.dialect,
            "redis": app.state.sessions.enabled,
        }

    @app.get("/api/traces", response_model=TracesResponse)
    async def traces(
        request: Request,
        limit: int = Query(50, ge=1, le=500),
        session_id: str | None = Query(None, max_length=128),
        decision: str | None = Query(None, pattern="^(ALLOW|BLOCK|STRIPPED|ERROR|allow|block|stripped|error)$"),
        trace_id: str | None = Query(None, max_length=64),
    ) -> TracesResponse:
        require_admin(request)
        items = await app.state.audit.recent(limit=limit, session_id=session_id, decision=decision, trace_id=trace_id)
        return TracesResponse(count=len(items), traces=items)

    @app.get("/api/policy")
    async def policy_summary(request: Request) -> dict[str, Any]:
        require_admin(request)
        policy: Policy = app.state.policy_store.get()
        return {"path": str(app.state.policy_store.path), **policy.summary()}

    @app.get("/api/sessions/{session_id}")
    async def session_counters(request: Request, session_id: str) -> dict[str, Any]:
        require_admin(request)
        if not app.state.sessions.enabled:
            raise HTTPException(status_code=404, detail="session tracking disabled (REDIS_URL not set)")
        counters = await app.state.sessions.get(session_id)
        if not counters:
            raise HTTPException(status_code=404, detail="unknown session")
        return {"session_id": session_id, "counters": counters}

    return app


app = create_app()
