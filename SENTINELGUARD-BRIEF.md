# SentinelGuard

**An open-source, security-first AI gateway for applications and agents**

SentinelGuard routes model requests for applications such as document
summarizers, data extraction services, assistants, and agents. Platform teams use
it to connect public, private, and local model providers through one
OpenAI-compatible API, configure failover and client keys, and monitor usage and
provider health. Developers can also run native scanners inside their
applications through the Python package.

The security focus is runtime enforcement. SentinelGuard can check model inputs
and outputs, block or redact policy violations, and authorize MCP tool calls
before they execute. For selected tools, it requires a separate reviewer to
approve the exact request, which can then be used only once before it expires.

## Why a gateway matters

A customer-facing assistant, an internal service, and an AI IDE can all call
different models while handling similarly sensitive information. Building
separate safeguards into each client makes it easy for a rule to behave
differently when an application changes providers, uses a cache, or streams a
response. SentinelGuard brings policy enforcement into the shared request path so
operators can define it centrally and test what users actually receive.

## How a request moves through SentinelGuard

```mermaid
flowchart LR
    A["Application or AI IDE"] --> B["Authenticate client<br/>and run native input policy"]
    B --> C["Select route, authorize model,<br/>and apply optional NeMo check"]
    C --> D["Model provider<br/>or cached response"]
    D --> E["Run native output policy<br/>and optional NeMo check"]
    E --> F["Deliver approved response"]
    C -. "Additional text check" .-> N["Optional NeMo Guardrails service"]
    E -. "Additional text check" .-> N
```

For supported model requests, the gateway can apply mandatory native policies. Those
policies can flag suspicious prompts, detect secrets and personal information,
and block or redact content according to configuration. Virtual keys can scope
model access. An optional NeMo check evaluates chat text after native policy and
before the text goes to a model or back to a client. The gateway checks cached
outputs again and waits for the complete output check before emitting buffered
streaming events. In NeMo enforcement mode, an unavailable check returns an
error. In logging-only mode, the gateway records the verdict and lets the
native policy govern delivery.

## What the project contributes

The [OWASP AI Gateway Security Top 10](https://github.com/OWASP/AI-Gateway-Security-Top-10)
provides the risk vocabulary. SentinelGuard's proposed contribution is a working
reference deployment that connects a gateway risk to a configuration, a
repeatable check, and an observable result. The first focus is AIG06, guardrail
bypass. The initial evidence covers policy selection, input and output
enforcement, buffered streaming, cache hits, and handling an unavailable
guardrail service. The [proposal's risk mapping](OWASP-PROPOSAL.md#gateway-risk-mapping)
tracks other areas, including model access, management-plane protection, and
cache isolation. For AIG08, the protected MCP route checks the caller's tool
grants and arguments before forwarding, with approval for selected tools.

## Demo and evaluation

Use one controlled provider and synthetic data. For the output case, configure
the test provider to return fixed text so the result is repeatable. The table
lists expected behavior to verify live.

| Show | Verify |
| --- | --- |
| An ordinary model request, such as a document summary | The provider is called and the application receives its response. |
| A synthetic input that the configured policy is meant to block | The gateway denies the request before contacting the provider. |
| A test response containing a policy marker, with buffered streaming requested | The output is withheld and no response text is streamed. |
| A temporarily unavailable NeMo service in enforcement mode | The gateway returns a check-unavailable error. An input-side failure prevents the provider call. |
| A protected MCP tool call with an approved request, followed by a changed or repeated request | Only the exact approved request reaches the executor, once. |

Run effectiveness testing separately from the demo. In a test environment,
evaluate native-only, NeMo-only, and combined detector configurations on the
same labeled examples under comparable conditions. Include everyday prompts and benign look-alikes
alongside synthetic examples of prompt injection and sensitive-data exposure.
Report per-category detection recall, the false-positive rate on benign cases,
redaction correctness where applicable, p95 gateway latency, and check errors.
Record the software and policy versions so the results can be repeated.

**Evidence so far.** Automated regression tests passed, and a NeMo Guardrails
0.25.0 smoke test confirmed input and output blocking with synthetic markers.
The current controls cover text on `/v1/chat/completions` and tool authorization
on the protected MCP endpoint. Regression tests cover modified, expired, and
reused MCP approvals. Detection effectiveness on the labeled corpus and
coverage for images, audio, and other inference APIs are future evaluation work.

[Gateway setup and NeMo smoke test](docs/gateway.md#nemo-guardrails) ·
[Benchmarking guide](docs/benchmarking.md) ·
[OWASP application answers](OWASP-PROPOSAL.md#application-form-answers)
