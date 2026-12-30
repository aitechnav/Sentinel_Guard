# SentinelGuard OWASP Tool Project proposal

## New Project Request draft

| Field | Proposed response |
| --- | --- |
| Project name | SentinelGuard |
| Project type | Tool Project |
| Proposed project lead | Anuj Tyagi, pending confirmation |
| Project lead contact email | To be provided by the project lead |
| Source and issues | [GitHub repository](https://github.com/aitechnav/Sentinel_Guard) |
| Code license | Apache-2.0 |
| Deliverables | A deployable OpenAI-compatible gateway, a Python package, deployment guides, and repeatable security evaluations. |

**Short description**  
SentinelGuard is an open-source AI gateway that applies guardrails to model
traffic, detects prompt attacks and sensitive data, and gives operators a place
to enforce and audit policy across model providers.

## Application form answers

### 1. Project classification

**Defender** is the primary classification. Add **Builder** if the form accepts
multiple selections. Select **Tool Project** if the form separately asks for
project type.

> SentinelGuard serves defenders by enforcing and auditing policies on live AI
> traffic. It also serves builders through a reusable gateway API, Python package,
> reference deployment, and tests that application and platform teams can adopt.

### 2. Problem space

When AI applications call model providers directly, each application needs its own
rules for what it may send, what it may return, and how failures are handled.
Enforcement can vary by application, provider, or response mode. An externally
supplied prompt can contain an instruction that conflicts with application
policy, or carry sensitive data that should never reach a provider. Model output
can also disclose sensitive data, including in a cached or streamed response.

Application security teams need a common point to enforce approved policies
across model traffic and a repeatable way to verify that controls run at the
right time. Platform teams need to do this while preserving provider choice and
understanding the impact on latency and availability.

### 3. Innovation

LiteLLM offers broad model and provider APIs. agentgateway offers MCP
federation, protocol-aware routing, and configurable authorization. Their
public discussions also illustrate a specific operator need: when an action
requires approval, the policy must be explicit and must apply to the same
request that reaches the executor.

SentinelGuard provides a standalone reference deployment for **enforcing and
verifying policy at the model and action boundaries**. In addition to required
chat checks, it authorizes MCP tools and arguments before execution. For tools
that require approval, a separate reviewer sees the request and an approved
action can execute once, under the same caller and session. The gateway returns
an explicit pending or denied decision so the application can distinguish a
blocked action from a successful tool operation.

We will publish a threat model, executable tests, and the exact limits of the
supported deployment. The reference demo measures downstream calls: use a
permitted tool, request an approved mutation, change an argument, and replay the
same approval. Only the permitted and precisely approved operations should
reach the executor. Teams can adopt the deployment or use its verification
cases to evaluate their own gateway.

References for review

- [OWASP AI Gateway Security Top 10](https://github.com/OWASP/AI-Gateway-Security-Top-10)
- [LiteLLM AI Gateway](https://docs.litellm.ai/docs/simple_proxy)
- [agentgateway architecture](https://agentgateway.dev/docs/kubernetes/latest/documentation/about/architecture/)
- [agentgateway discussion on request-bound approvals](https://github.com/agentgateway/agentgateway/discussions/1823)
- [LiteLLM issue on silently ignored approval options](https://github.com/BerriAI/litellm/issues/58367)
- [NVIDIA NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails)

The next isolation milestone is deny-by-default ownership for any resource or
cache entry shared by the gateway. An authenticated caller should receive only
the resources in its tenant and policy scope. This extends the same execution
principle to stored data and gives reviewers a second measurable case.
[LiteLLM discussion of missing resource ownership](https://github.com/BerriAI/litellm/issues/35536)

### 4. Purpose of the project

SentinelGuard is an open-source, OpenAI-compatible gateway and Python package
for applying and evaluating AI traffic policies. The gateway sits between
applications and public, private, or local model providers. Operators can use it
to configure client and model access, route requests across providers, apply
native input and output scanners, and observe policy decisions. An optional
NeMo Guardrails integration provides an additional policy check for chat text.
The protected MCP endpoint authorizes tools and arguments before forwarding to
the executor. Selected tools can require time-limited, single-use approval.
The reference deployment documents where each check runs and what it covers.

### 5. Project deliverables

1. A documented, deployable gateway release, Python package, and container image
   with a local quickstart and example policy configurations.
2. A reference deployment with mandatory chat policies, native scanners, an
   optional NeMo service, execution-time MCP authorization, and a single-use
   approval workflow for selected tools.
3. An OWASP gateway risk-to-control matrix and regression checks that show the
   configuration, expected outcome, available evidence, and limits of each
   documented control.
4. A repeatable demo and labeled evaluation kit with benign and synthetic
   policy-violation cases. Publish block and redaction results, missed detections,
   false positives, p95 latency, and check failures for each tested configuration.

### 6. First-year roadmap

| Period after acceptance | Planned milestone |
| --- | --- |
| Months 1–3 | Publish the project page, threat model, risk-to-control matrix, and chat and MCP quickstart. Demonstrate policy enforcement, guardrail service failure, and a denied MCP call with zero downstream executions. |
| Months 4–6 | Run a labeled evaluation of native-only, NeMo-only, and combined checks on the same corpus. Publish the configurations, per-category results, latency, and limitations. Use the results to revise defaults. |
| Months 7–9 | Review management access, routing and failover, and cache isolation. Evaluate the same security cases on pinned gateway releases and publish each tested configuration and observed result. |
| Months 10–12 | Publish a versioned gateway and evaluation kit with a coverage matrix, benchmark report, and release notes. Invite maintainer and adopter feedback and use it to prioritize the next year. |

### 7. Additional information

SentinelGuard is an existing Apache-2.0 codebase with a public repository,
documentation, automated tests, and a security disclosure policy. The optional
NeMo adapter has passed input and output smoke tests against NeMo Guardrails
0.25.0. These tests verify the integration path. Detection effectiveness and
comparative performance are still being evaluated. We welcome feedback from
the OWASP AI Gateway Security Top 10 community on the risk mapping,
deployment guidance, and repeatable checks.

[Source repository](https://github.com/aitechnav/Sentinel_Guard) ·
[Project brief](SENTINELGUARD-BRIEF.md)

## Gateway risk mapping

This mapping uses the 2026 OWASP AI Gateway Security Top 10 draft. Each row
describes a control or area to verify. Coverage depends on configuration and
the endpoints in use.

| OWASP ID | Current control and remaining work |
| --- | --- |
| AIG01 | Native scanners detect secrets and can redact some PII. Verify sensitive-data handling across every message field and deployment log sink. |
| AIG02 | Dashboard mutations use admin role checks. Review authorization across the management API and document a private admin deployment. |
| AIG03 | Virtual keys can restrict model names. Verify authorization through alias resolution, provider failover, and alternate endpoints. |
| AIG04 | Chat has baseline payload validation and provider adapters. Define and validate provider-specific parameter allowlists. |
| AIG05 | The NeMo destination is operator-configured and its HTTP client does not follow redirects. Validate egress restrictions across all outbound integrations. |
| AIG06 | Named policies can be required and NeMo can enforce chat text before forwarding or delivery. Extend verification to structured fields, tool traffic, and alternate protocols. |
| AIG07 | Cached chat text is checked again before delivery. Keep the cache disabled in shared deployments until tenant, provider, and policy isolation are verified. |
| AIG08 | The protected MCP endpoint checks tool grants and schemas before forwarding. Selected tools require expiring, single-use approval. Verify upstream identity binding and deployment isolation. |
| AIG09 | Virtual keys support request, token, and spend budgets. Add request-time ceilings and verify usage accounting under concurrency. |
| AIG10 | Container builds generate SBOM and provenance attestations. Define verification for container, package, and optional model artifacts. |

## Before submission

- Confirm the project lead and contact email, and confirm who can commit to the
  responsibilities in the [OWASP Project Policy](https://policy.owasp.org/operational/projects.html).
- Decide how to adopt the Developer Certificate of Origin and how to license
  documentation under an OWASP-accepted open license. The repository's current
  license is Apache-2.0.
- Review OWASP's source-hosting and project-page requirements and identify the
  release or commit that reviewers should evaluate.

[New Project Request](https://owasporg.atlassian.net/servicedesk/customer/portal/7/group/18/create/70) ·
[OWASP service desk](https://owasporg.atlassian.net/servicedesk/customer/portal/43) ·
[OWASP Contact Us](https://owasp.org/contact)
