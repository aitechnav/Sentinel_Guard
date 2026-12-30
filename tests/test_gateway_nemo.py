"""Regression tests for enforced gateway text checks."""

import json

import pytest

from sentinelguard.core.config import GuardConfig
from sentinelguard.gateway.config import GatewayConfig
from sentinelguard.gateway.guardrails import active_guardrails
from sentinelguard.gateway.server import create_gateway_app


def test_required_named_guardrail_survives_client_selection():
    config = GatewayConfig.from_dict(
        {
            "guardrails": [
                {"name": "baseline", "required": True},
                {"name": "default"},
                {"name": "shadow", "mode": "logging_only"},
            ],
            "default_guardrail_names": ["default"],
        }
    )
    assert config.to_dict()["guardrails"][0]["required"] is True
    defaults = active_guardrails(config, stage="pre_call", direction="prompt")
    selected = active_guardrails(
        config, stage="pre_call", direction="prompt", requested_guardrails=["shadow"]
    )
    assert [rail.name for rail in defaults] == ["baseline", "default"]
    assert [rail.name for rail in selected] == ["baseline", "shadow"]


@pytest.fixture
def nemo_gateway(monkeypatch):
    httpx = pytest.importorskip("httpx")
    fastapi = pytest.importorskip("fastapi.testclient")
    async_client = httpx.AsyncClient
    checks = []
    provider_calls = []
    verdicts = {"input": "passed", "output": "passed"}

    def mock_checks(request):
        assert request.url == "http://nemo.test/v1/checks"
        assert request.headers["authorization"] == "Bearer nemo-service-key"
        body = json.loads(request.content)
        assert body["model"] == "check-model"
        assert body["guardrails"]["config_id"] == "gateway-policy"
        (rail,) = body["guardrails"]["rail_types"]
        checks.append((rail, body["messages"]))
        if verdicts[rail] == "timeout":
            raise httpx.ReadTimeout("check exceeded its deadline")
        return httpx.Response(200, json={"status": verdicts[rail], "content": "sidecar text"})

    async def fake_provider(payload, headers, config):
        provider_calls.append(payload)
        return 200, {
            "choices": [
                {"message": {"role": "assistant", "content": "first choice"}},
                {"message": {"role": "assistant", "content": "second choice"}},
            ]
        }

    monkeypatch.setenv("TEST_NEMO_KEY", "nemo-service-key")
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kwargs: async_client(transport=httpx.MockTransport(mock_checks), **kwargs),
    )
    monkeypatch.setattr(
        "sentinelguard.gateway.providers._forward_chat_completion_single", fake_provider
    )

    def create_client(mode="enforce", *, cache=False):
        config = GatewayConfig.from_dict(
            {
                "admin_ui_enabled": False,
                "cache_enabled": cache,
                "nemo_guardrails": {
                    "base_url": "http://nemo.test",
                    "config_id": "gateway-policy",
                    "model": "check-model",
                    "mode": mode,
                    "api_key_env": "TEST_NEMO_KEY",
                },
            }
        )
        return fastapi.TestClient(create_gateway_app(GuardConfig.preset_empty(), config))

    return create_client, checks, provider_calls, verdicts


def post_chat(client, *, stream=False, prompt="new message"):
    return client.post(
        "/v1/chat/completions",
        json={
            "model": "chat-model",
            "messages": [
                {"role": "user", "content": "earlier message"},
                {"role": "user", "content": [{"type": "text", "text": prompt}]},
            ],
            "stream": stream,
            "metadata": {"config_id": "client-policy"},
        },
    )


@pytest.mark.parametrize(
    "verdict, expected_status, error",
    [
        ("blocked", 400, "nemo_blocked"),
        ("modified", 400, "nemo_modified"),
        ("timeout", 503, "nemo_unavailable"),
        ("invalid", 503, "nemo_unavailable"),
    ],
)
def test_nemo_rejects_before_forwarding(nemo_gateway, verdict, expected_status, error):
    create_client, checks, provider_calls, verdicts = nemo_gateway
    verdicts["input"] = verdict

    response = post_chat(create_client())

    assert response.status_code == expected_status
    assert response.json()["error"]["type"] == error
    assert checks == [("input", [{"role": "user", "content": "earlier message\n\nnew message"}])]
    assert provider_calls == []
    assert "sidecar text" not in response.text


def test_nemo_blocks_output_before_buffered_stream(nemo_gateway):
    create_client, checks, provider_calls, verdicts = nemo_gateway
    verdicts["output"] = "blocked"

    response = post_chat(create_client(), stream=True)

    assert response.status_code == 502
    assert response.json()["error"]["type"] == "nemo_blocked"
    assert "first choice" not in response.text
    assert checks[-1] == (
        "output",
        [{"role": "assistant", "content": "first choice\n\nsecond choice"}],
    )
    assert provider_calls[0]["stream"] is False


def test_nemo_rechecks_cached_output(nemo_gateway):
    create_client, checks, provider_calls, verdicts = nemo_gateway
    client = create_client(cache=True)
    assert post_chat(client, prompt="cache fixture").status_code == 200
    verdicts["output"] = "blocked"

    response = post_chat(client, prompt="cache fixture")

    assert response.status_code == 502
    assert len(provider_calls) == 1
    assert [rail for rail, _ in checks] == ["input", "output", "input", "output"]


def test_nemo_logging_only_records_checks_and_returns_original(nemo_gateway):
    create_client, checks, provider_calls, verdicts = nemo_gateway
    verdicts.update(input="blocked", output="timeout")

    response = post_chat(create_client("logging_only"))

    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"] == "first choice"
    assert [rail for rail, _ in checks] == ["input", "output"]
    assert len(provider_calls) == 1
