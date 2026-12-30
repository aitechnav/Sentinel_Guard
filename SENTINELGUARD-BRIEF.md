# SentinelGuard

**An open-source gateway for enforcing and verifying AI traffic policies**

SentinelGuard sits between applications and model providers. It gives security
and platform teams one place to control which models applications can use, check
what goes into and comes out of those models, and see which policies fired. It
exposes an OpenAI-compatible chat API and also ships a Python package for teams
that want to run native scanners inside their applications.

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

For chat requests, the gateway can apply mandatory native policies. Those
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
tracks other areas, including model access, management-plane protection, cache
isolation, and tool authorization.

## Demo and evaluation

Use one controlled provider and synthetic data. For the output case, configure
the test provider to return fixed text so the result is repeatable. The table
lists expected behavior to verify live.

| Show | Verify |
| --- | --- |
| A normal chat message | The provider is called and the user receives its response. |
| A synthetic input that the configured policy is meant to block | The gateway denies the request before contacting the provider. |
| A test response containing a policy marker, with buffered streaming requested | The output is withheld and no response text is streamed. |
| A temporarily unavailable NeMo service in enforcement mode | The gateway returns a check-unavailable error. An input-side failure prevents the provider call. |

Run effectiveness testing separately from the demo. In a test environment,
evaluate native-only, NeMo-only, and combined detector configurations on the
same labeled examples under comparable conditions. Include everyday prompts and benign look-alikes
alongside synthetic examples of prompt injection and sensitive-data exposure.
Report per-category detection recall, the false-positive rate on benign cases,
redaction correctness where applicable, p95 gateway latency, and check errors.
Record the software and policy versions so the results can be repeated.

**Evidence so far.** Automated regression tests passed, and a NeMo Guardrails
0.25.0 smoke test confirmed input and output blocking with synthetic markers.
The pilot covers text in chat completions. Detection effectiveness on the
labeled corpus is pending, and structured tool arguments, images, audio, and
alternate protocols need separate controls and validation.

[Gateway setup and NeMo smoke test](docs/gateway.md#nemo-guardrails) ·
[Benchmarking guide](docs/benchmarking.md) ·
[OWASP application answers](OWASP-PROPOSAL.md#application-form-answers)
