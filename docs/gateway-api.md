# SentinelGuard Gateway API

SentinelGuard has two API surfaces:

- OpenAI-compatible runtime traffic under `/v1`
- SentinelGuard management and observability APIs under `/gateway/v1`

The `/gateway/v1` management API is the stable contract for dashboards,
automation, health checks, and operational integrations. Existing unversioned
management endpoints remain available as compatibility aliases.

## Stable Management Endpoints

```text
GET /gateway/v1
GET /gateway/v1/contract
GET /gateway/v1/health
GET /gateway/v1/routes
GET /gateway/v1/models
GET /gateway/v1/usage
GET /gateway/v1/provider-health
POST /gateway/v1/guardrails/apply
POST /gateway/v1/client/token/rotate
```

`/gateway/v1/contract` returns the current stable contract:

```json
{
  "object": "sentinelguard.gateway.contract",
  "gateway": "sentinelguard",
  "api_version": "v1",
  "stability": "stable",
  "base_path": "/gateway/v1",
  "openai_base_path": "/v1"
}
```


## Guardrail Apply Endpoint

Use `POST /gateway/v1/guardrails/apply` when an application, test harness, or
security workflow wants SentinelGuard to evaluate text without forwarding it to
an upstream model. The same named guardrail policy used by gateway traffic is
applied here.

```json
{
  "input": "Draft a note for Alice at alice@example.com",
  "direction": "prompt",
  "guardrails": ["privacy"]
}
```

The response includes the final enforcement decision, matched scanners, named
guardrail decisions, and `sanitized_text` when redaction is available. Unsafe
content still returns HTTP 200 so callers can inspect the decision and decide
whether to block, redact, or route. Authentication uses the same gateway client
token headers as `/v1/chat/completions`.

Runtime chat requests can also select configured guardrails with the
`X-SentinelGuard-Guardrails` header or a JSON `metadata.guardrails` field.

## OpenAI-Compatible Runtime Endpoints

```text
POST /v1/chat/completions
GET /v1/models
```

Applications, SDKs, and IDEs should use `/v1` as the OpenAI-compatible base URL:

```text
Base URL: http://localhost:8080/v1
API key:  the same sgw_... value from SENTINELGUARD_GATEWAY_API_KEY
Model:    sentinel-auto, fast-chat, smart-chat, or private-chat
```

When `complexity_router.enabled` is true, `/gateway/v1/contract`,
`/gateway/v1/health`, and `/gateway/v1/routes` include the active
`complexity_router` settings. `/v1/models` and `/gateway/v1/models` also expose
auto-routing model aliases such as `sentinel-auto`.

## Compatibility Aliases

These older paths remain available, but new dashboards and integrations should
prefer `/gateway/v1`.

```text
GET /health
GET /gateway/health
GET /routes
GET /models
GET /gateway/usage
GET /gateway/provider-health
```

## Authentication

Runtime traffic and usage endpoints use the gateway client key when configured.
This is the token you set with `SENTINELGUARD_GATEWAY_API_KEY`; it is separate
from upstream provider keys such as `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`.
Supported client headers:

```text
Authorization: Bearer <token>
X-API-Key: <token>
X-SentinelGuard-API-Key: <token>
```

`GET /gateway/v1/usage` requires an authenticated gateway client because usage
is scoped to the client or virtual key.

## Admin Dashboard API

When `admin_ui_enabled` is true, the dashboard is served from `/admin` and uses
these internal API routes:

```text
POST /admin/api/login
POST /admin/api/logout
GET  /admin/api/me
GET  /admin/api/summary
GET  /admin/api/users
POST /admin/api/users
GET  /admin/api/clients
POST /admin/api/clients
PATCH /admin/api/clients/{client_id}
POST /admin/api/clients/{client_id}/policy/simulate
POST /admin/api/clients/{client_id}/rotate
GET  /admin/api/clients/{client_id}/usage
```

Dashboard sessions use an HTTP-only cookie. User and session records are stored
in the gateway's SQLite dashboard database. Use `gateway.admin_state_path` to
configure its location.

The owner can register a dashboard account with `POST /admin/api/users`.
Supply `username`, `password`, `role` (`admin`, `member`, or `viewer`),
`tenant_id`, and `team_id`. The owners can list all accounts and access
resources across scopes. A team admin can create, update, disable, and rotate
managed client tokens and manage provider credentials within the assigned
tenant and team. Members and viewers have scoped, read-only access.

To preview a draft, POST `direction` (`prompt` or `output`), `text`, and a
`policy_actions` object to the simulation route. Include `prompt` as optional
context for an output preview. The policy object is the full draft set of
client overrides. Use an empty object to test gateway defaults. The caller
must be an owner or an admin in the client's team. The response compares the
saved and draft decisions and includes the shared scan trace. The request
leaves the saved policy in place.

Client tokens created from the dashboard are stored as hashes. The raw `sgw_...`
token is returned only when it is created or rotated.

## Stability Rule

Within `/gateway/v1`, response fields may receive additive fields over time.
Existing field names and meanings should not be removed or changed without a
new versioned base path such as `/gateway/v2`.
