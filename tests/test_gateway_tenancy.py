"""Verify tenant boundaries on the dashboard API and model traffic."""

import sqlite3

import pytest

from sentinelguard.core.config import GuardConfig
from sentinelguard.core.guard import SentinelGuard
from sentinelguard.core.scanner import AggregatedResult, RiskLevel, ScanResult
from sentinelguard.gateway.admin import ADMIN_COOKIE_NAME, GatewayAdminStore, _hash_password
from sentinelguard.gateway.config import GatewayConfig, NemoGuardrailsConfig, ProviderConfig
from sentinelguard.gateway.server import create_gateway_app


@pytest.fixture
def tenant_gateway(tmp_path, monkeypatch):
    fastapi = pytest.importorskip("fastapi.testclient")
    monkeypatch.setenv("SENTINELGUARD_ADMIN_PASSWORD", "bootstrap-owner-password")
    config = GatewayConfig(
        admin_state_path=str(tmp_path / "accounts.sqlite3"),
        state_path=str(tmp_path / "usage.sqlite3"),
        state_backend="sqlite",
        cache_backend="sqlite",
        cache_enabled=True,
        admin_auth_enabled=False,
        providers=[
            ProviderConfig(
                name=tenant,
                tenant_id=tenant,
                team_id="apps",
                model_name="local",
                upstream_url=f"http://{tenant}.internal/v1",
                api_key=f"upstream-{tenant}",
            )
            for tenant in ("acme", "globex")
        ],
    )
    app = create_gateway_app(GuardConfig.preset_empty(), config)
    owner = fastapi.TestClient(app)
    assert owner.get("/admin/api/summary").status_code == 401
    owner.post(
        "/admin/api/login", json={"username": "admin", "password": "bootstrap-owner-password"}
    )
    for username, role, tenant, team in (
        ("acme-admin", "admin", "acme", "apps"),
        ("acme-member", "member", "acme", "apps"),
        ("acme-viewer", "viewer", "acme", "other"),
        ("globex-admin", "admin", "globex", "apps"),
    ):
        response = owner.post(
            "/admin/api/users",
            json={
                "username": username,
                "password": "tenant-test-password",
                "role": role,
                "tenant_id": tenant,
                "team_id": team,
            },
        )
        assert response.status_code == 201, response.text

    def login(username):
        client = fastapi.TestClient(app)
        response = client.post(
            "/admin/api/login", json={"username": username, "password": "tenant-test-password"}
        )
        assert response.status_code == 200
        return client

    return config, owner, login


def test_dashboard_enforces_scope_on_reads_and_writes(tenant_gateway):
    config, owner, login = tenant_gateway
    acme = login("acme-admin")
    globex = login("globex-admin")
    member = login("acme-member")
    viewer = login("acme-viewer")

    acme_key = acme.post("/admin/api/clients", json={"name": "acme-app"}).json()["client"]
    other_key = globex.post("/admin/api/clients", json={"name": "globex-app"}).json()["client"]
    assert acme_key["tenant_id"] == "acme" and acme_key["team_id"] == "apps"
    assert [entry["name"] for entry in member.get("/admin/api/summary").json()["clients"]] == [
        "acme-app"
    ]
    assert viewer.get("/admin/api/summary").json()["clients"] == []
    assert len(owner.get("/admin/api/clients").json()["clients"]) == 2
    assert (
        acme.get("/admin/api/summary").json()["provider_secrets"]["providers"][0]["name"] == "acme"
    )
    assert "globex" not in acme.get("/admin/api/summary").text
    assert acme.get(f'/admin/api/clients/{other_key["id"]}/usage').status_code == 404
    assert (
        acme.patch(f'/admin/api/clients/{other_key["id"]}', json={"enabled": False}).status_code
        == 404
    )
    assert acme.post(f'/admin/api/clients/{other_key["id"]}/rotate').status_code == 404
    assert (
        acme.patch(
            "/admin/api/providers/globex/secret", json={"api_key": "replacement"}
        ).status_code
        == 404
    )
    assert acme.delete("/admin/api/providers/globex/secret").status_code == 404
    assert (
        member.patch(
            "/admin/api/providers/acme/secret", json={"api_key": "replacement"}
        ).status_code
        == 403
    )
    assert (
        acme.post("/admin/api/clients", json={"name": "foreign", "tenant_id": "globex"}).status_code
        == 403
    )
    assert acme.post("/admin/api/users", json={"role": "owner"}).status_code == 403
    assert (
        owner.post(
            "/admin/api/users",
            json={
                "username": "extra-owner",
                "password": "valid-test-password",
                "role": "owner",
                "tenant_id": "acme",
                "team_id": "apps",
            },
        ).status_code
        == 400
    )
    assert (
        owner.patch(
            f'/admin/api/clients/{acme_key["id"]}', json={"tenant_id": "globex"}
        ).status_code
        == 400
    )

    # Sessions survive the creation of a fresh store pointing at the same database.
    session = acme.cookies.get(ADMIN_COOKIE_NAME)
    identity = GatewayAdminStore(config).get_session(session)
    assert identity is not None and identity.can_access("acme", "apps")
    acme.post("/admin/api/logout")
    assert GatewayAdminStore(config).get_session(session) is None


def test_legacy_builtin_password_is_replaced_before_owner_promotion(tmp_path, monkeypatch):
    path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE gateway_admin_users (username TEXT PRIMARY KEY, "
            "password_hash TEXT NOT NULL, role TEXT NOT NULL, created_at INTEGER NOT NULL)"
        )
        conn.execute(
            "INSERT INTO gateway_admin_users VALUES (?, ?, ?, 0)",
            ("admin", _hash_password("sentinelguard"), "admin"),
        )
    monkeypatch.setenv("SENTINELGUARD_ADMIN_PASSWORD", "replacement-test-password")
    store = GatewayAdminStore(GatewayConfig(admin_state_path=str(path)))
    assert store.verify_user("admin", "sentinelguard") is None
    identity = store.verify_user("admin", "replacement-test-password")
    assert identity is not None and identity.role == "owner"


def test_team_admin_can_write_only_its_provider_credential(tenant_gateway, monkeypatch):
    fernet = pytest.importorskip("cryptography.fernet")
    config, owner, login = tenant_gateway
    monkeypatch.setenv(config.provider_secret_key_env, fernet.Fernet.generate_key().decode())
    acme = login("acme-admin")
    globex = login("globex-admin")
    updated = acme.patch("/admin/api/providers/acme/secret", json={"api_key": "stored-test-key"})
    assert updated.status_code == 200
    assert "stored-test-key" not in updated.text
    assert "acme" not in globex.get("/admin/api/providers").text
    assert owner.delete("/admin/api/providers/acme/secret").status_code == 200


def test_team_policy_simulation_compares_without_saving_or_forwarding(tenant_gateway, monkeypatch):
    config, owner, login = tenant_gateway
    config.nemo_guardrails = NemoGuardrailsConfig(
        base_url="http://checks.internal", config_id="configured", model="checks"
    )
    acme = login("acme-admin")
    globex = login("globex-admin")
    member = login("acme-member")
    creation = acme.post(
        "/admin/api/clients",
        json={"name": "preview-client", "policy_actions": {"pii": "block"}},
    )
    client_id = creation.json()["client"]["id"]
    path = f"/admin/api/clients/{client_id}/policy/simulate"
    scans = []

    async def scan(self, text, *, direction, prompt):
        scans.append((text, direction, prompt))
        return AggregatedResult(
            is_valid=False,
            failed_scanners=["pii"],
            results=[
                ScanResult(
                    is_valid=False,
                    risk_level=RiskLevel.HIGH,
                    score=1.0,
                    scanner_name="pii",
                    details={"secret_fixture": "should not be returned"},
                )
            ],
            sanitized_output="Contact [REDACTED]",
        ), ["url_reachability"]

    def live_side_effect(*args, **kwargs):
        pytest.fail("Simulation must not record live events or forward traffic")

    monkeypatch.setattr(SentinelGuard, "preview_scan_async", scan)
    monkeypatch.setattr("sentinelguard.gateway.guardrails.record_scan", live_side_effect)
    monkeypatch.setattr("sentinelguard.gateway.guardrails.emit_gateway_event", live_side_effect)
    monkeypatch.setattr(
        "sentinelguard.gateway.server.forward_chat_completion_with_failover", live_side_effect
    )
    monkeypatch.setattr("sentinelguard.gateway.server.check_chat_text", live_side_effect)
    payload = {
        "direction": "output",
        "text": "Contact fixture@example.test",
        "prompt": "Show the sample contact.",
        "policy_actions": {"pii": "redact"},
    }
    assert globex.post(path, json=payload).status_code == 404
    assert member.post(path, json=payload).status_code == 403
    assert scans == []

    response = acme.post(path, json=payload)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert "fixture@example.test" not in response.text
    assert "secret_fixture" not in response.text
    result = response.json()
    assert result["stage"] == "post_call"
    assert result["current"]["action"] == "block"
    assert result["draft"]["action"] == "redact"
    assert result["draft"]["matched_category_actions"] == {"pii": "redact"}
    assert result["draft"]["sanitized_text"] == "Contact [REDACTED]"
    assert result["draft"]["guardrails"][0]["enforced"] is True
    assert result["scan"]["scanners"][0]["name"] == "pii"
    assert result["skipped_scanners"] == ["url_reachability"]
    assert result["nemo_skipped"] is True
    assert scans == [(payload["text"], "output", payload["prompt"])]
    assert owner.get(f"/admin/api/clients/{client_id}/usage").json()["client"][
        "policy_actions"
    ] == {"pii": "block"}
    assert (
        acme.post(path, json={**payload, "policy_actions": {"pii": "unrecognized"}}).status_code
        == 400
    )
    assert 'id="policySimulator"' in acme.get("/admin").text


def test_chat_does_not_reuse_another_tenants_credentials_or_cache(tenant_gateway, monkeypatch):
    _, owner, login = tenant_gateway
    acme = login("acme-admin")
    globex = login("globex-admin")
    first_key = acme.post("/admin/api/clients", json={"name": "first"}).json()["token"]
    second_key = globex.post("/admin/api/clients", json={"name": "second"}).json()["token"]
    calls = []

    async def forward(payload, headers, config):
        calls.append(config.api_key)
        return 200, {"choices": [{"message": {"content": f"reply from {config.upstream_url}"}}]}

    monkeypatch.setattr("sentinelguard.gateway.providers._forward_chat_completion_single", forward)
    body = {"model": "local", "messages": [{"role": "user", "content": "hello"}]}
    for key, expected in ((first_key, "acme"), (second_key, "globex"), (first_key, "acme")):
        headers = {"Authorization": f"Bearer {key}"}
        response = owner.post("/v1/chat/completions", headers=headers, json=body)
        assert response.status_code == 200
        assert f"http://{expected}.internal/" in response.json()["choices"][0]["message"]["content"]
        assert [
            provider["name"]
            for provider in owner.get("/gateway/v1/provider-health", headers=headers).json()[
                "providers"
            ]
        ] == [expected]
    assert calls == ["upstream-acme", "upstream-globex"]
    assert owner.get("/gateway/v1/provider-health").json()["providers"] == []
