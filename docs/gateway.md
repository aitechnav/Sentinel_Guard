# LLM Gateway

Gateway mode lets SentinelGuard run as a separate proxy in front of model
providers. Applications, SDKs, and IDEs send OpenAI-compatible traffic to
SentinelGuard first.

```text
Application or IDE
  -> SentinelGuard /v1/chat/completions
  -> OpenAI, Anthropic, Gemini, Kimi, Ollama, Mistral, DeepSeek, or another provider
```

## Start Locally

The example below uses two different keys:

- `OPENAI_API_KEY` is the upstream provider key used by SentinelGuard to call OpenAI.
- `SENTINELGUARD_GATEWAY_API_KEY` is the gateway client token created by the
  team running SentinelGuard. Apps, IDEs, and SDKs use this token when calling
  SentinelGuard at `http://localhost:8080/v1`.

This token is separate from upstream provider API keys. Generate it once for
your gateway, then use the same value in both places:

- The SentinelGuard gateway environment, as `SENTINELGUARD_GATEWAY_API_KEY`.
- Your app, SDK, or IDE API-key field when its base URL points to
  `http://localhost:8080/v1`.

After installing SentinelGuard, generate the token with:

```bash
sentinelguard token
```

Or print the shell export command directly:

```bash
sentinelguard token --env
```

If you prefer SentinelGuard to create a local `.env` file for Docker Compose,
use:

```bash
sentinelguard init --with-env
```

```bash
pip install "sentinelguard[gateway,monitoring]"
export OPENAI_API_KEY="sk-..."
export SENTINELGUARD_GATEWAY_API_KEY="$(sentinelguard token)"

sentinelguard init
sentinelguard gateway \
  --config sentinelguard.yaml \
  --gateway-config sentinelguard-gateway.yaml \
  --port 8080
```

For local testing, `sentinelguard token` generates a secure random local token.
Copy the generated `sgw_...` value into your app or IDE as the API key. Do not
run `sentinelguard token` again for the app or IDE, because that would create a
different token. In shared or production deployments, keep the token out of
source code.
If you remove `client_api_key_env` and all `virtual_keys` from the gateway YAML,
client-token authentication is disabled; keep it enabled for shared Docker,
Kubernetes, or team gateways.

## Where Keys Are Stored

SentinelGuard does not store generated tokens in a hosted service or hidden
account. The gateway reads secrets from the place you configure:

- Local shell: `export SENTINELGUARD_GATEWAY_API_KEY=...`
- Local Docker Compose: `.env`, generated with `sentinelguard init --with-env`
- Kubernetes: a Kubernetes Secret mounted as environment variables
- Production: your platform secret manager or vault

The gateway YAML usually stores only environment-variable names, not secret
values:

```yaml
gateway:
  api_key_env: OPENAI_API_KEY
  client_api_key_env: SENTINELGUARD_GATEWAY_API_KEY
```

Technically, SentinelGuard also supports putting direct values in YAML:

```yaml
gateway:
  api_key: sk-...
  client_api_key: sgw_...
```

For real use, prefer environment variables, `.env` files that are ignored by
Git, Kubernetes Secrets, or a secret manager. Do not commit real LLM API keys or
gateway tokens into `sentinelguard-gateway.yaml`.

## Admin Dashboard And Per-Client Tokens

SentinelGuard includes its own gateway dashboard at:

```text
http://localhost:8080/admin
```

Dashboard accounts have four roles:

| Role | Access |
| --- | --- |
| `owner` | Manage dashboard accounts and access resources across all tenants and teams |
| `admin` | Read usage and manage client tokens and provider credentials for the assigned tenant and team |
| `member` | Read usage and resource status for the assigned tenant and team |
| `viewer` | Read usage and resource status for the assigned tenant and team |

Provision the first owner with the existing bootstrap environment variables:

```bash
export SENTINELGUARD_ADMIN_USERNAME="admin"
export SENTINELGUARD_ADMIN_PASSWORD="use-a-strong-password"
```

An existing bootstrap administrator migrates to the owner role. An old built-in
password must be replaced with a configured password before it can be used to
bootstrap the owner. Sign in as the owner and use **Dashboard access** to
register accounts with a tenant, team, and role. Account registration is
owner-managed. Each account is assigned to one team.

Dashboard accounts, hashed sessions, managed client tokens, and encrypted
provider secrets are stored in **SQLite**. Set `gateway.admin_state_path` to
use a dedicated database file. If it is unset, the gateway uses
`gateway.state_path`, then `/tmp/sentinelguard_gateway_state.sqlite3`.
Use a persistent file on a durable volume if the dashboard needs to survive
container replacement. Dashboard login is required even if an old configuration
sets `admin_auth_enabled: false`. A legacy viewer account without an assigned
team has no team-resource access.

When an admin creates or rotates a client token, SentinelGuard displays the raw
`sgw_...` value once. After that, it stores only a hash and a masked prefix.
The generated token is what a client uses in its API-key field:

```text
Base URL: http://localhost:8080/v1
API key:  generated client token from the dashboard
Model:    sentinel-auto
```

To change the models allowed for an existing dashboard-managed token, select the
client in `/admin`, edit **Allowed models**, and save. For example:
`sentinel-auto, fast-chat, smart-chat, private-chat`. This updates the existing
client token policy; it does not require rotating the token.

Admins can also update policy actions per client from the same dashboard form.
The key's tenant and team are set at creation. Disable the existing key and
issue a new one to move a workload between teams.
Use this when one app should block attacks and secrets but redact PII, while
another app should audit PII or block PCI data. Supported actions are `block`,
`redact`, `audit`, and `allow` for attack, secret, PII, PCI, PHI, and other
scanner categories.

### Simulate a client policy before saving

Select a dashboard-managed client, change its policy actions in **Update
Selected Client**, then choose **Run simulation** in **Policy simulator**.
Owners and team admins can simulate policies on clients they manage. The
simulator compares the saved settings with the unsaved settings using the
same sample and one scan. Select **Model input** to check sample input or
**Model output** to check a pasted response. An output test can include the
original prompt for context-sensitive scanners.

The trace includes the active guardrails and their modes, scanner results,
matched policy actions, final decision, and any sanitized text that the live
configuration would apply. Use synthetic samples. The preview covers built-in
local text checks, and reports skipped URL reachability, custom scanners, or
NeMo checks when applicable. It does not exercise model routing, MCP
approvals, or live traffic metrics. **Save changes** is a separate action.

Admins can update upstream provider API keys from the dashboard when encrypted
provider-secret storage is enabled. Set one stable encryption key on the
gateway process:

```bash
export SENTINELGUARD_ENCRYPTION_KEY="$(sentinelguard token --prefix sgencrypt)"
```

`sentinelguard init --with-env` also generates this value in the local `.env`
file used by Docker Compose.

Dashboard-entered OpenAI, Anthropic, Gemini, or other provider keys are stored
encrypted in the gateway SQLite database and shown only as a masked hint. They
override the environment/YAML key for that provider route until the dashboard
key is removed. SentinelGuard cannot rotate provider API keys because those are
issued by the provider; it can update, replace, test, or remove the configured
key.

A dashboard-managed client can also rotate its own token while it still has a
valid current token:

```bash
curl -X POST http://localhost:8080/gateway/v1/client/token/rotate \
  -H "Authorization: Bearer $SENTINELGUARD_CLIENT_TOKEN"
```

If a client loses its token, an admin should rotate that client from the
dashboard and update the application, IDE, Kubernetes Secret, ECS task secret,
or VM environment variable that uses it.

## Lost Or Rotated Gateway Token

This section applies to CLI-generated or config-managed gateway tokens. For
dashboard-managed clients, rotate the client from `/admin` and update only that
client's app or service secret.

`sentinelguard token` is stateless. It does not look up, refresh, or remember
old tokens. Every time you run it, it prints a new random token.

If you lose the gateway token:

```bash
export SENTINELGUARD_GATEWAY_API_KEY="$(sentinelguard token)"
echo "$SENTINELGUARD_GATEWAY_API_KEY"
```

Then restart the SentinelGuard gateway and update every app, SDK, or IDE that
uses the gateway so its API key matches the new `sgw_...` value.

The old token will stop working unless it is still configured on the running
gateway. For planned rotation, keep both old and new tokens temporarily by
configuring two virtual keys:

```yaml
gateway:
  virtual_keys:
    - name: current
      key_env: SENTINELGUARD_GATEWAY_API_KEY
      allowed_models: ["*"]
    - name: previous
      key_env: SENTINELGUARD_GATEWAY_API_KEY_OLD
      allowed_models: ["*"]
```

After clients move to the new token, remove the old virtual key and restart the
gateway again. For Docker or Kubernetes, update the Secret or `.env` value and
restart the container or pod.


## Named Guardrails And Sensitive Routing

Gateway guardrails can be named so teams can expose a stable policy contract to
apps, IDEs, benchmark jobs, and dashboards. If no custom guardrails are
configured, SentinelGuard uses the default scanner policy.

```yaml
gateway:
  guardrails:
    - name: privacy
      mode: enforce
      required: true
      stages: [pre_call, post_call, passthrough]
      directions: [prompt, output]
      description: PII, secret, and prompt-security enforcement

  default_guardrail_names: [privacy]
  route_sensitive_to_private_provider: true
  sensitive_session_routing_enabled: true
  sensitive_session_ttl_seconds: 1800
```

`required: true` keeps an enabled guardrail active in its configured stages and
directions even when a client requests other names in a header or request body.
Add it to each named policy that clients must always receive.

When sticky sensitive-session routing is enabled, SentinelGuard can keep a
conversation on a private provider after PII or secrets are detected. Clients can
provide `X-SentinelGuard-Session-ID`, `X-Session-ID`, or `X-Conversation-ID` so
only that conversation is pinned instead of the whole client token.

To scan text without calling an LLM provider, use the stable apply endpoint:

```bash
curl http://localhost:8080/gateway/v1/guardrails/apply \
  -H "Authorization: Bearer $SENTINELGUARD_CLIENT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"input":"Contact Alice at alice@example.com","direction":"prompt"}'
```

The response contains the final action, named guardrail decisions, scanner
summary, and sanitized text when available.

## NeMo Guardrails

SentinelGuard can send chat text to a separate NeMo Guardrails API server for a
second policy decision. Start a private
[NeMo Guardrails API server](https://docs.nvidia.com/nemo/guardrails/v0.25.0/run-guardrailed-inference/using-fastapi-server/run-guardrails-server)
with a configuration that enables both input and output rails. Add the following
to the gateway configuration file and set the URL, config ID, and model for
your NeMo deployment.

```yaml
gateway:
  nemo_guardrails:
    base_url: https://nemo.internal.example
    config_id: gateway-policy
    model: your-configured-model
    mode: logging_only
    timeout_seconds: 5
    api_key_env: SENTINELGUARD_NEMO_API_KEY
```

Set the token in the gateway environment if a reverse proxy authenticates the
NeMo endpoint with bearer tokens. Omit `api_key_env` for a private endpoint
without bearer authentication. Use a trusted network and configure NeMo's
logging and any judge-model providers for the sensitivity of the content they
will receive.

For a development smoke test with NeMo 0.25, save this configuration as
`nemo-configs/gateway-policy/config.yml`. It uses synthetic markers so it can
verify the connection without calling a judge model.

```yaml
colang_version: "1.0"
rails:
  config:
    regex_detection:
      input:
        patterns: ["INPUT_SMOKE_MARKER"]
      output:
        patterns: ["OUTPUT_SMOKE_MARKER"]
  input:
    flows: [regex check input]
  output:
    flows: [regex check output]
```

Run `nemoguardrails server --config nemo-configs --port 8001 --disable-chat-ui`
inside a private test environment. Point the gateway to the test server, set
`config_id: gateway-policy`, and use `mode: enforce`. A chat input containing
`INPUT_SMOKE_MARKER` should return `nemo_blocked`. A test provider that returns
`OUTPUT_SMOKE_MARKER` in assistant text should also trigger `nemo_blocked`.

The adapter uses [`POST /v1/checks`](https://docs.nvidia.com/nemo/guardrails/reference/guardrails-api-server/checks/check-content)
with the operator's policy ID. SentinelGuard runs the native policy first, then
sends the text from the remaining chat messages as a single input. It checks
assistant text across response choices before returning it, including cache hits
and buffered streaming. Checks are skipped when there is no text in that
direction. The NeMo integration covers chat message text on
`/v1/chat/completions`. Tool arguments, images, audio, structured fields,
Realtime, MCP, A2A, and the standalone apply endpoint are outside that scope.

Use `logging_only` to observe NeMo decisions and latency on requests that reach
the adapter. Switch to `enforce` to require a pass. A policy block or rewrite
returns HTTP 400 on input and 502 on output. A failed check, missing configured
credential, or unexpected verdict returns 503. The adapter uses the verdict
only and does not substitute text returned by NeMo.

Before replacing a native detector, evaluate both configurations independently
on the same labeled benign and policy-violation examples. Compare detection
recall, benign false-positive rate, p95 end-to-end latency, and failure behavior.
Evaluate PII redaction and private-provider routing separately because those are
gateway policy outcomes.

## Supported Providers

SentinelGuard can run as one gateway in front of public, private, and local
model providers:

| Provider | CLI shortcut | Key environment variable |
| --- | --- | --- |
| OpenAI | `--provider openai` | `OPENAI_API_KEY` |
| Anthropic Claude | `--provider anthropic` | `ANTHROPIC_API_KEY` |
| Google Gemini | `--provider gemini` | `GEMINI_API_KEY` or `GOOGLE_API_KEY` |
| Kimi / Moonshot | `--provider kimi` | `MOONSHOT_API_KEY` or `KIMI_API_KEY` |
| DeepSeek | `--provider deepseek` | `DEEPSEEK_API_KEY` |
| Mistral | `--provider mistral` | `MISTRAL_API_KEY` |
| MiniMax | `--provider minimax` | `MINIMAX_API_KEY` |
| Ollama | `--provider ollama` | optional `OLLAMA_API_KEY` |
| Hugging Face router | `--provider huggingface` | `HF_TOKEN` or `HUGGINGFACE_API_KEY` |
| vLLM, TGI, llama.cpp, private gateways | `--provider openai-compatible` | your configured key env |

Set `tenant_id` and `team_id` on a provider route to restrict it to client keys
in both scopes. A provider with only `tenant_id` is available to teams in that
tenant. An unscoped provider is shared. Owners can manage all provider
credentials. A team admin can manage credentials only on provider routes
assigned to that exact tenant and team. API responses expose a masked status
or hint for authorized managers.

The gateway applies provider scope before routing and failover, and isolates
cached responses by client key and scope. Provider discovery and health views
exclude routes outside the authenticated scope. When scoped providers are
configured, the unfiltered Prometheus endpoint requires an owner session.

Examples:

```bash
export ANTHROPIC_API_KEY="sk-ant-..."
sentinelguard gateway --provider anthropic --port 8080

export GEMINI_API_KEY="..."
sentinelguard gateway --provider gemini --port 8080

export MOONSHOT_API_KEY="..."
sentinelguard gateway --provider kimi --port 8080
```

## MCP execution authorization

Enable `mcp_authorization_enabled` for an authenticated, server-to-server MCP
endpoint. Each configured virtual key receives only the tool names and argument
schemas in its `mcp_tools` mapping. A missing grant, invalid argument, or
unavailable schema policy prevents forwarding. The schema is local to
SentinelGuard and does not retrieve remote references.

```yaml
gateway:
  mcp_gateway_enabled: true
  mcp_authorization_enabled: true
  mcp_upstream_url: https://tools.internal.example/mcp
  mcp_require_approval: [update]
  mcp_approver_key_env: SENTINELGUARD_MCP_APPROVER_KEY
  virtual_keys:
    - name: demo-reader
      key_env: DEMO_READER_KEY
      mcp_tools:
        lookup:
          type: object
          properties:
            project:
              const: demo
          required: [project]
          additionalProperties: false
        update:
          type: object
          properties:
            project:
              const: demo
            title:
              type: string
              minLength: 1
          required: [project, title]
          additionalProperties: false
```

Direct authenticated MCP clients to `/mcp`. The policy profile accepts
Streamable HTTP at this fixed endpoint, with tools and session methods.
It rejects positional arrays of JSON-RPC messages and requests carrying a
browser Origin, and accepts JSON-RPC bodies up to 128 KiB. The upstream
server owns session identity and tool discovery. Use a private upstream or network
access rules to route governed tool calls through SentinelGuard. The gateway
forwards the caller's bearer token, so give each participating caller the
credential expected by the upstream. Configure grants on YAML virtual keys.

To verify the example policy, send a `tools/call` for `lookup` with
`{"project":"demo"}` and then repeat with another synthetic project name. The
upstream should receive just the authorized call. The MCP execution policy
checks the action independently of any model's tool selection or text verdict.

### Approve an exact tool call

Set a separate secret in `SENTINELGUARD_MCP_APPROVER_KEY`. Give it only to the
reviewer service or operator. A gateway client key cannot review approvals.
The server owns the list of tools that require approval. When the protected
MCP profile is enabled, the chat endpoint rejects provider-managed tool
declarations and client-supplied approval options so those requests get an
explicit error.

1. Send the protected `tools/call` to `/mcp` with the caller's gateway key.
   HTTP 409 with `mcp_approval_required` returns an approval ID in
   `error.data.approval_id`. SentinelGuard has withheld the request.
2. With the reviewer key, send `GET /gateway/v1/mcp/approvals/{approval_id}`.
   Review the exact JSON request and caller identifier. If approved, send a
   POST to the same URL with `{"approved":true}`.
3. Resubmit the identical request body, caller credentials, and session
   headers with `X-SentinelGuard-Approval-ID`. The gateway rechecks the policy
   and consumes the approval immediately before forwarding. A modified
   request or a second use receives HTTP 403.

Approvals expire after five minutes and live in memory in a single gateway
process. Use one gateway worker for this preview. The review response contains
the original tool arguments, so restrict the reviewer endpoint to trusted
operators and keep approval responses out of shared logs. If the upstream
call times out after forwarding, confirm its outcome before requesting a new
approval.

## Automatic Model Routing

SentinelGuard supports gateway-side routing in three practical layers:

| Routing type | Status | How to use it |
| --- | --- | --- |
| Rule-based routing | Supported | Use `complexity_router` with `sentinel-auto` to send simple prompts to a lower-cost route and complex prompts to a stronger route. |
| Cost-aware routing | Supported | Use `routing_strategy: cost-based-routing` inside a provider pool serving the same model alias. |
| LLM-based routing | Not enabled by default | Keep this as an optional future mode when you want a separate router model; rule-based routing is faster and safer for the default gateway path. |

The generated gateway config exposes these friendly model names:

- `sentinel-auto`: SentinelGuard chooses the route.
- `fast-chat`: lower-cost route for simple prompts.
- `smart-chat`: stronger route for complex prompts.
- `private-chat`: local/private route for sensitive traffic when private routing is enabled.

Example:

```yaml
gateway:
  route_pii_to_private_provider: true
  routing_strategy: cost-based-routing
  complexity_router:
    enabled: true
    strategy: rule-based
    auto_model_names:
      - sentinel-auto
      - auto
    simple_model: fast-chat
    complex_model: smart-chat
    private_model: private-chat
    preserve_explicit_model: true
    complexity_threshold: 0.65

  providers:
    - name: openai-fast
      provider: openai
      model_name: fast-chat
      upstream_model: gpt-4o-mini
      input_cost_per_token: 0.00000015
      output_cost_per_token: 0.0000006

    - name: openai-smart
      provider: openai
      model_name: smart-chat
      upstream_model: gpt-4o
      input_cost_per_token: 0.000003
      output_cost_per_token: 0.000015

    - name: ollama-private
      provider: ollama
      model_name: private-chat
      upstream_model: llama3.1
      private: true
```

Apps and IDEs can then use:

```text
Base URL: http://localhost:8080/v1
API key:  the same sgw_... value from SENTINELGUARD_GATEWAY_API_KEY
Model:    sentinel-auto
```

With `preserve_explicit_model: true`, SentinelGuard only auto-routes requests
whose model is one of `auto_model_names`. If a client explicitly requests
`fast-chat` or `smart-chat`, SentinelGuard keeps that route. Set
`preserve_explicit_model: false` only when you want the gateway to override
client-selected model names.

## Configure Apps And IDEs

Use this OpenAI-compatible base URL:

```text
http://localhost:8080/v1
```

If gateway client authentication is enabled, use the configured gateway token as
the client API key. That value is your `SENTINELGUARD_GATEWAY_API_KEY`, not the
upstream provider key.

For OpenAI SDK-compatible settings, this usually means:

```text
Base URL: http://localhost:8080/v1
API key:  the same sgw_... value from SENTINELGUARD_GATEWAY_API_KEY
```

The purpose of this token is to protect the gateway endpoint. Without it,
anyone who can reach the gateway could indirectly use the upstream provider key
stored on the gateway process.

For EKS, EC2, Docker Compose, SDK, IDE, and browser-chat integration examples,
see [Client Integration Patterns](client-integrations.md).

For an application that uses the OpenAI SDK, the app uses the gateway URL and
the SentinelGuard gateway token:

```bash
export OPENAI_BASE_URL="http://localhost:8080/v1"
export OPENAI_API_KEY="$SENTINELGUARD_GATEWAY_API_KEY"
```

In this app environment, `OPENAI_API_KEY` is intentionally the SentinelGuard
gateway token because the app is authenticating to SentinelGuard. The real
upstream provider key, such as `sk-...`, stays only on the SentinelGuard
gateway process.

## Change Gateway Settings

Generated gateway YAML can be changed from the CLI:

```bash
sentinelguard gateway-config set gateway.routing_strategy weighted --file sentinelguard-gateway.yaml
sentinelguard gateway-config set gateway.fallback_enabled true --file sentinelguard-gateway.yaml
sentinelguard gateway-config set gateway.providers.0.priority 5 --file sentinelguard-gateway.yaml
sentinelguard gateway-config get gateway.providers.0.name --file sentinelguard-gateway.yaml
```

Scanner policy can be changed the same way:

```bash
sentinelguard config set prompt_scanners.secrets.threshold 0.3 --file sentinelguard.yaml
sentinelguard config enable pii --type output --file sentinelguard.yaml
```

## Stable Management API

Use `/gateway/v1` for dashboards and automation:

```bash
curl http://localhost:8080/gateway/v1/contract
curl http://localhost:8080/gateway/v1/health
curl http://localhost:8080/gateway/v1/routes
curl http://localhost:8080/gateway/v1/provider-health
```

## Docker Compose

```bash
sentinelguard init --with-env
# Edit .env and set at least one upstream provider key, such as OPENAI_API_KEY.
docker compose -f docker-compose.sentinelguard.yml up --build
```

The generated Dockerfile installs the selected SentinelGuard PyPI version into
a small gateway image.
