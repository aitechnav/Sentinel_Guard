"""Exercise execution-time MCP authorization."""

import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from sentinelguard.core.config import GuardConfig
from sentinelguard.gateway.config import GatewayConfig
from sentinelguard.gateway.mcp import McpApprovalStore
from sentinelguard.gateway.server import create_gateway_app


@pytest.fixture
def gateway(monkeypatch):
    httpx = pytest.importorskip("httpx")
    fastapi = pytest.importorskip("fastapi.testclient")
    async_client = httpx.AsyncClient
    calls = []

    async def upstream(request):
        body = await request.aread()
        calls.append((request.url, request.headers, body))
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream", "mcp-session-id": "demo-session"},
            stream=httpx.ByteStream(b'data: {"jsonrpc":"2.0","id":1,"result":{}}\n\n'),
        )

    monkeypatch.setenv("SENTINELGUARD_MCP_APPROVER_KEY", "review-key")
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kwargs: async_client(transport=httpx.MockTransport(upstream), **kwargs),
    )
    config = GatewayConfig.from_dict(
        {
            "admin_ui_enabled": False,
            "mcp_gateway_enabled": True,
            "mcp_authorization_enabled": True,
            "mcp_require_approval": ["update"],
            "mcp_upstream_url": "http://tools.internal/mcp",
            "virtual_keys": [
                {"name": "no-tool-access", "key": "guest-key"},
                {
                    "name": "reader",
                    "key": "reader-key",
                    "mcp_tools": {
                        "lookup": {
                            "type": "object",
                            "properties": {"project": {"const": "demo"}},
                            "required": ["project"],
                            "additionalProperties": False,
                        },
                        "update": {"type": "object", "required": ["project"]},
                    },
                },
                {
                    "name": "other-editor",
                    "key": "other-editor-key",
                    "mcp_tools": {"update": {"type": "object"}},
                },
            ],
        }
    )
    app = create_gateway_app(GuardConfig.preset_empty(), config)
    return fastapi.TestClient(app), calls


def test_mcp_approval_binds_call_key_and_session_and_is_single_use(gateway):
    client, calls = gateway
    caller = {"Authorization": "Bearer reader-key", "Mcp-Session-Id": "session-one"}
    reviewer = {"Authorization": "Bearer review-key"}
    tool_call = call_tool(name="update")
    pending = client.post("/mcp", headers=caller, json=tool_call)
    assert pending.status_code == 409
    approval_id = pending.json()["error"]["data"]["approval_id"]
    review_url = f"/gateway/v1/mcp/approvals/{approval_id}"
    approved_call = dict(caller, **{"X-SentinelGuard-Approval-ID": approval_id})
    assert client.post("/mcp", headers=approved_call, json=tool_call).status_code == 403
    assert client.post(review_url, headers=caller, json={"approved": True}).status_code == 401
    assert client.post(review_url, headers=reviewer, json={"approved": 1}).status_code == 400
    assert client.get(review_url, headers=reviewer).json()["request"] == tool_call
    assert client.post(review_url, headers=reviewer, json={"approved": True}).status_code == 200
    assert (
        client.post(
            "/mcp", headers=approved_call, json=call_tool(name="update", project="changed")
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/mcp",
            headers=approved_call | {"Authorization": "Bearer other-editor-key"},
            json=tool_call,
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/mcp", headers=approved_call | {"Mcp-Session-Id": "session-two"}, json=tool_call
        ).status_code
        == 403
    )
    assert calls == []
    assert client.post("/mcp", headers=approved_call, json=tool_call).status_code == 200
    assert client.post("/mcp", headers=approved_call, json=tool_call).status_code == 403
    assert len(calls) == 1
    assert "x-sentinelguard-approval-id" not in calls[0][1]


def test_mcp_expired_approval_and_missing_approver_fail_closed(gateway, monkeypatch):
    client, calls = gateway
    caller = {"Authorization": "Bearer reader-key"}
    reviewer = {"Authorization": "Bearer review-key"}
    monkeypatch.setattr("sentinelguard.gateway.mcp.APPROVAL_TTL_SECONDS", 0)
    pending = client.post("/mcp", headers=caller, json=call_tool(name="update"))
    approval_id = pending.json()["error"]["data"]["approval_id"]
    response = client.post(
        f"/gateway/v1/mcp/approvals/{approval_id}", headers=reviewer, json={"approved": True}
    )
    assert response.status_code == 404
    monkeypatch.delenv("SENTINELGUARD_MCP_APPROVER_KEY")
    assert client.post("/mcp", headers=caller, json=call_tool(name="update")).status_code == 503
    assert calls == []


def test_mcp_approval_is_consumed_atomically():
    store = McpApprovalStore()
    approval_id = store.create("caller", "{}", ("session",))
    assert approval_id is not None
    assert store.review(approval_id, approve=True) is not None

    def consume(_):
        return store.consume(approval_id, "caller", "{}", ("session",))

    with ThreadPoolExecutor(max_workers=4) as workers:
        assert sum(workers.map(consume, range(8))) == 1


def call_tool(name="lookup", project="demo"):
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": {"project": project}},
    }


def test_mcp_relays_allowed_tool_and_preserves_stream_and_session(gateway):
    client, calls = gateway
    response = client.post("/mcp", headers={"Authorization": "Bearer reader-key"}, json=call_tool())
    assert response.status_code == 200
    assert response.text.startswith("data:")
    assert response.headers["mcp-session-id"] == "demo-session"
    url, headers, body = calls[0]
    assert str(url) == "http://tools.internal/mcp"
    assert headers["authorization"] == "Bearer reader-key"
    assert json.loads(body) == call_tool()


@pytest.mark.parametrize(
    "key,path,message,reason",
    [
        ("guest-key", "/mcp", call_tool(), "mcp_access_not_granted"),
        ("reader-key", "/mcp", call_tool(name="write"), "mcp_tool_not_allowed"),
        ("reader-key", "/mcp", call_tool(project="other"), "mcp_invalid_tool_arguments"),
        ("reader-key", "/mcp/other", call_tool(), "mcp_endpoint_not_allowed"),
        ("reader-key", "/mcp", [call_tool()], "mcp_invalid_message"),
        (
            "reader-key",
            "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "resources/read"},
            "mcp_method_not_allowed",
        ),
    ],
)
def test_mcp_denials_never_reach_executor(gateway, key, path, message, reason):
    client, calls = gateway
    response = client.post(path, headers={"Authorization": f"Bearer {key}"}, json=message)
    assert response.status_code in (400, 403)
    assert reason in response.text
    assert calls == []


def test_mcp_rejects_ambiguous_messages(gateway):
    client, calls = gateway
    response = client.post(
        "/mcp",
        headers={"Authorization": "Bearer reader-key", "Content-Type": "application/json"},
        content='{"jsonrpc":"2.0","method":"ping","method":"tools/call","id":1}',
    )
    assert response.status_code == 400
    assert calls == []


@pytest.mark.parametrize(
    "options",
    [{"require_approval": "never"}, {"tools": [{"type": "mcp", "server_label": "demo"}]}],
)
def test_chat_cannot_enable_provider_side_tool_execution(gateway, options):
    client, calls = gateway
    response = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer reader-key"},
        json={"model": "example", "messages": [{"role": "user", "content": "Hello"}], **options},
    )
    assert response.status_code == 400
    assert response.json()["error"]["type"] == "mcp_execution_endpoint_required"
    assert calls == []
