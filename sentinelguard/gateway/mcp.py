"""Authorize MCP requests before handing them to an upstream executor."""

from __future__ import annotations

import json
import math
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Mapping

from sentinelguard.gateway.config import GatewayConfig
from sentinelguard.gateway.operations import GatewayClient

SESSION_METHODS = {"initialize", "ping", "notifications/initialized", "notifications/cancelled"}
APPROVAL_CONTEXT_HEADERS = (
    "mcp-session-id",
    "mcp-protocol-version",
    "idempotency-key",
    "content-type",
)
APPROVAL_TTL_SECONDS = 300
MAX_PENDING_APPROVALS = 256


@dataclass
class McpApproval:
    client_id: str
    call: str
    context: tuple[str, ...]
    expires_at: float
    approved: bool = False


class McpApprovalStore:
    """Bounded, single-process approval state with atomic single-use consumption."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pending: dict[str, McpApproval] = {}

    def create(self, client_id: str, call: str, context: tuple[str, ...]) -> str | None:
        with self._lock:
            now = time.monotonic()
            self._pending = {
                key: item for key, item in self._pending.items() if item.expires_at > now
            }
            if len(self._pending) >= MAX_PENDING_APPROVALS:
                return None
            approval_id = secrets.token_urlsafe(24)
            self._pending[approval_id] = McpApproval(
                client_id, call, context, now + APPROVAL_TTL_SECONDS
            )
            return approval_id

    def review(self, approval_id: str, *, approve: bool = False) -> dict[str, Any] | None:
        with self._lock:
            item = self._get(approval_id)
            if item is None:
                return None
            if approve:
                item.approved = True
            return {
                "approval_id": approval_id,
                "client_id": item.client_id,
                "request": json.loads(item.call),
                "request_json": item.call,
                "approved": item.approved,
                "expires_in_seconds": max(0, int(item.expires_at - time.monotonic())),
            }

    def consume(
        self, approval_id: str, client_id: str, call: str, context: tuple[str, ...]
    ) -> bool:
        with self._lock:
            item = self._get(approval_id)
            if item is None or not item.approved:
                return False
            if (item.client_id, item.call, item.context) != (client_id, call, context):
                return False
            del self._pending[approval_id]
            return True

    def _get(self, approval_id: str) -> McpApproval | None:
        item = self._pending.get(approval_id)
        if item is not None and item.expires_at <= time.monotonic():
            del self._pending[approval_id]
            return None
        return item


def validate_mcp_policies(config: GatewayConfig) -> None:
    """Reject invalid operator schemas at startup."""
    from jsonschema import Draft202012Validator

    for key in config.virtual_keys:
        if not isinstance(key.mcp_tools, dict):
            raise ValueError("mcp_tools must map tool names to argument schemas")
        for tool, schema in key.mcp_tools.items():
            if not isinstance(tool, str) or not tool or not isinstance(schema, dict):
                raise ValueError("mcp_tools must map tool names to argument schemas")
            Draft202012Validator.check_schema(schema)
    if not isinstance(config.mcp_require_approval, list) or any(
        not isinstance(tool, str) or not tool for tool in config.mcp_require_approval
    ):
        raise ValueError("mcp_require_approval must be a list of tool names")


def read_mcp_message(body: bytes) -> dict[str, Any]:
    """Parse a single unambiguous JSON-RPC 2.0 message."""
    message = json.loads(
        body.decode("utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=_invalid_constant,
        parse_float=_finite_float,
    )
    if (
        not isinstance(message, dict)
        or message.get("jsonrpc") != "2.0"
        or set(message) - {"jsonrpc", "method", "params", "id"}
    ):
        raise ValueError("Expected one JSON-RPC 2.0 message")
    if "id" in message and type(message["id"]) not in (str, int):
        raise ValueError("Invalid JSON-RPC request ID")
    json.dumps(message, ensure_ascii=False).encode("utf-8")
    return message


def tool_call_rejection(message: Mapping[str, Any], client: GatewayClient) -> str:
    """Return a public reason code for a denied request."""
    from jsonschema import Draft202012Validator
    from referencing import Registry
    from referencing.exceptions import Unresolvable

    method = message.get("method")
    if not isinstance(method, str):
        return "mcp_method_not_allowed"
    if method in SESSION_METHODS:
        return ""
    if not client.mcp_tools or method not in {"tools/list", "tools/call"}:
        return "mcp_method_not_allowed"
    if method == "tools/list":
        return ""

    params = message.get("params")
    if "id" not in message or not isinstance(params, dict):
        return "mcp_invalid_tool_call"
    tool = params.get("name")
    if not isinstance(tool, str) or tool not in client.mcp_tools:
        return "mcp_tool_not_allowed"
    arguments = params.get("arguments", {})
    if not isinstance(arguments, dict):
        return "mcp_invalid_tool_arguments"

    # An empty registry supports local schema references without retrieving remote ones.
    validator = Draft202012Validator(client.mcp_tools[tool], registry=Registry())
    try:
        if validator.is_valid(arguments):
            return ""
    except (Unresolvable, RecursionError):
        return "mcp_policy_unavailable"
    return "mcp_invalid_tool_arguments"


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate JSON object member")
        result[name] = value
    return result


def _invalid_constant(_: str) -> Any:
    raise ValueError("Invalid JSON constant")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Invalid JSON number")
    return number
