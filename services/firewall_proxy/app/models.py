"""Pydantic schemas for OpenAI chat completions, MCP JSON-RPC 2.0 and audit logs."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

# --------------------------------------------------------------------- OpenAI


class ChatCompletionRequest(BaseModel):
    """Shape validation for /v1/chat/completions.

    Unknown fields are allowed and forwarded untouched; only ``tools``,
    ``functions``, ``tool_choice``/``function_call`` and ``stream`` are rewritten.
    """

    model_config = ConfigDict(extra="allow")

    model: str = Field(min_length=1)
    messages: list[dict[str, Any]] = Field(min_length=1)
    tools: list[dict[str, Any]] | None = None
    functions: list[dict[str, Any]] | None = None
    tool_choice: str | dict[str, Any] | None = None
    function_call: str | dict[str, Any] | None = None
    stream: bool | None = False


class ToolCallFunction(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    arguments: str | dict[str, Any] = "{}"


class AssistantToolCall(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str | None = None
    type: str = "function"
    function: ToolCallFunction


# ------------------------------------------------------------------ MCP / RPC


class JsonRpcRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    jsonrpc: Literal["2.0"]
    method: str = Field(min_length=1, max_length=128)
    params: dict[str, Any] | list[Any] | None = None
    id: str | int | None = None


class ToolsCallParams(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ResourcesReadParams(BaseModel):
    model_config = ConfigDict(extra="allow")

    uri: str = Field(min_length=1)


# ------------------------------------------------------------------ responses


class PolicyViolation(BaseModel):
    """Structured HTTP 403 body returned on any Layer 1 violation."""

    error: Literal["POLICY_VIOLATION"] = "POLICY_VIOLATION"
    layer: str = "L1_DETERMINISTIC"
    reason: str
    rule: str
    tool_name: str | None = None
    trace_id: str
    violations: list[dict[str, Any]] = Field(default_factory=list)
    # Present only for MCP requests so JSON-RPC clients can correlate the reply.
    jsonrpc: Literal["2.0"] | None = None
    id: str | int | None = None


# ---------------------------------------------------------------------- audit

Decision = Literal["ALLOW", "BLOCK", "STRIPPED", "ERROR"]
Protocol = Literal["openai", "mcp"]


class AuditRecord(BaseModel):
    trace_id: str
    session_id: str
    role: str
    protocol: Protocol
    tool_name: str | None = None
    layer_triggered: str | None = None
    decision: Decision
    reason: str | None = None
    latency_ms: float
    payload_hash: str
    created_at: datetime


class TraceOut(AuditRecord):
    model_config = ConfigDict(from_attributes=True)

    id: int


class TracesResponse(BaseModel):
    count: int
    traces: list[TraceOut]
