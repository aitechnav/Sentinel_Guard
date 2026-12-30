"""Provider forwarding helpers for OpenAI-compatible gateway requests."""

from __future__ import annotations

import copy
import json
import os
import threading
import time
from dataclasses import dataclass, replace
from itertools import groupby
from typing import Any, Iterator, Mapping, Optional, Tuple

from sentinelguard.gateway.config import GatewayConfig, ProviderConfig

OPENAI_DEFAULT_UPSTREAM = "https://api.openai.com/v1"
ANTHROPIC_DEFAULT_UPSTREAM = "https://api.anthropic.com/v1"
GEMINI_DEFAULT_UPSTREAM = "https://generativelanguage.googleapis.com/v1beta"

OPENAI_COMPATIBLE_DEFAULTS = {
    "deepseek": ("https://api.deepseek.com", ["DEEPSEEK_API_KEY", "OPENAI_API_KEY"]),
    "huggingface": (
        "https://router.huggingface.co/v1",
        ["HF_TOKEN", "HUGGINGFACE_API_KEY", "OPENAI_API_KEY"],
    ),
    "kimi": (
        "https://api.moonshot.ai/v1",
        ["MOONSHOT_API_KEY", "KIMI_API_KEY", "OPENAI_API_KEY"],
    ),
    "minimax": ("https://api.minimaxi.com/v1", ["MINIMAX_API_KEY", "OPENAI_API_KEY"]),
    "mistral": ("https://api.mistral.ai/v1", ["MISTRAL_API_KEY", "OPENAI_API_KEY"]),
    "ollama": ("http://localhost:11434/v1", ["OLLAMA_API_KEY"]),
}

PROVIDER_ALIASES = {
    "anthropic": "anthropic",
    "claude": "anthropic",
    "deep-seek": "deepseek",
    "deepseek": "deepseek",
    "gemini": "gemini",
    "google": "gemini",
    "google-gemini": "gemini",
    "hf": "huggingface",
    "hugging-face": "huggingface",
    "huggingface": "huggingface",
    "kimi": "kimi",
    "moonshot": "kimi",
    "moonshot-ai": "kimi",
    "minimax": "minimax",
    "mini-max": "minimax",
    "minimaxi": "minimax",
    "mistral": "mistral",
    "ollama": "ollama",
    "openai": "openai",
    "openai-compatible": "openai-compatible",
}

_ROUTER_LOCK = threading.Lock()
_ROUTER_COUNTERS: dict[tuple[int, str], int] = {}


@dataclass(frozen=True)
class ProviderAttempt:
    """One provider attempt made by the gateway router."""

    name: str
    provider: str
    status_code: Optional[int] = None
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "provider": self.provider,
            "status_code": self.status_code,
            "error": self.error,
        }


@dataclass(frozen=True)
class ForwardResult:
    """Provider forwarding result with routing metadata."""

    status_code: int
    body: dict
    provider_name: str
    provider: str
    attempts: tuple[ProviderAttempt, ...] = ()


@dataclass
class ProviderRuntimeStats:
    """Process-local runtime health and routing stats for one provider."""

    inflight: int = 0
    attempts: int = 0
    successes: int = 0
    failures: int = 0
    avg_latency_ms: Optional[float] = None
    last_status_code: Optional[int] = None
    last_error: Optional[str] = None
    unhealthy_until: float = 0.0

    def to_dict(self, provider: ProviderConfig) -> dict[str, Any]:
        now = time.time()
        return {
            "name": provider.name,
            "provider": _normalize_provider(provider.provider),
            "model_name": provider.model_name,
            "upstream_model": provider.upstream_model,
            "healthy": self.unhealthy_until <= now,
            "unhealthy_until": int(self.unhealthy_until) if self.unhealthy_until > now else 0,
            "inflight": self.inflight,
            "attempts": self.attempts,
            "successes": self.successes,
            "failures": self.failures,
            "avg_latency_ms": self.avg_latency_ms,
            "last_status_code": self.last_status_code,
            "last_error": self.last_error,
        }


_PROVIDER_STATE: dict[str, ProviderRuntimeStats] = {}


def extract_last_user_text(messages: list) -> str:
    """Extract text from the last user message in an OpenAI-style chat payload."""
    for message in reversed(messages):
        if message.get("role") != "user":
            continue
        return _content_to_text(message.get("content", ""))
    return ""


def replace_last_user_text(messages: list, replacement: str) -> list:
    """Return a copy of messages with the last user message content replaced."""
    updated = copy.deepcopy(messages)
    for message in reversed(updated):
        if message.get("role") != "user":
            continue
        content = message.get("content", "")
        if isinstance(content, str):
            message["content"] = replacement
            return updated
        if isinstance(content, list):
            message["content"] = [{"type": "text", "text": replacement}]
            return updated
    return updated


def extract_assistant_text(response_json: Mapping[str, Any]) -> str:
    """Extract the first assistant text from an OpenAI-style chat response."""
    choices = response_json.get("choices") or []
    if not choices:
        return ""
    first = choices[0] or {}
    message = first.get("message") or {}
    if message:
        return _content_to_text(message.get("content", ""))
    return _content_to_text(first.get("text", ""))


def replace_assistant_text(response_json: Mapping[str, Any], replacement: str) -> dict:
    """Return a copy of an OpenAI-style response with assistant text replaced."""
    updated = copy.deepcopy(dict(response_json))
    choices = updated.get("choices") or []
    if not choices:
        return updated
    first = choices[0] or {}
    message = first.get("message")
    if isinstance(message, dict):
        message["content"] = replacement
    elif "text" in first:
        first["text"] = replacement
    return updated


def iter_openai_stream_events(
    response_json: Mapping[str, Any],
    chunk_size: int = 160,
) -> Iterator[str]:
    """Yield OpenAI-compatible SSE chat completion chunks from a full response."""
    response_id = str(response_json.get("id") or f"chatcmpl-sentinel-{int(time.time())}")
    created = int(response_json.get("created") or time.time())
    model = response_json.get("model")
    choice = _first(response_json.get("choices")) or {}
    message = choice.get("message") or {}
    text = _content_to_text(message.get("content", ""))
    finish_reason = choice.get("finish_reason") or "stop"

    yield _sse_event(
        {
            "id": response_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "delta": {"role": "assistant"},
                    "finish_reason": None,
                }
            ],
        }
    )

    for chunk in _text_chunks(text, chunk_size):
        yield _sse_event(
            {
                "id": response_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "delta": {"content": chunk},
                        "finish_reason": None,
                    }
                ],
            }
        )

    yield _sse_event(
        {
            "id": response_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "delta": {},
                    "finish_reason": finish_reason,
                }
            ],
        }
    )
    yield "data: [DONE]\n\n"


async def forward_chat_completion(
    payload: Mapping[str, Any],
    incoming_headers: Mapping[str, str],
    config: GatewayConfig,
) -> Tuple[int, dict]:
    """Forward a chat completion request to the configured upstream provider."""
    return await _forward_chat_completion_single(payload, incoming_headers, config)


async def forward_chat_completion_with_failover(
    payload: Mapping[str, Any],
    incoming_headers: Mapping[str, str],
    config: GatewayConfig,
    *,
    route_constraint: str = "any",
    scope: Optional[tuple[Optional[str], Optional[str]]] = None,
) -> ForwardResult:
    """Forward a chat completion request using provider-pool failover.

    Only provider or network failures are eligible for failover. Policy blocks
    happen before this function is called, so blocked prompts are never retried
    against another provider.
    """
    requested_model = str(payload.get("model") or "")
    candidates = select_provider_sequence(
        config,
        route_constraint=route_constraint,
        requested_model=requested_model,
        scope=scope,
    )
    if not candidates:
        body = {
            "error": {
                "message": "No eligible upstream provider for SentinelGuard route",
                "type": "sentinelguard_no_eligible_provider",
                "route_constraint": route_constraint,
            }
        }
        return ForwardResult(
            status_code=503,
            body=body,
            provider_name="none",
            provider="none",
            attempts=(),
        )

    attempts: list[ProviderAttempt] = []
    last_body: dict = {}
    last_status = 502

    for candidate in candidates:
        candidate_config = _gateway_config_for_provider(config, candidate)
        provider = effective_provider(candidate_config)
        started_at = _mark_provider_start(candidate)
        try:
            candidate_payload = _payload_for_provider(payload, candidate, requested_model)
            status_code, body = await _forward_chat_completion_single(
                candidate_payload,
                incoming_headers,
                candidate_config,
            )
        except Exception as exc:
            _mark_provider_end(
                candidate,
                started_at,
                config,
                status_code=None,
                error=exc.__class__.__name__,
            )
            attempts.append(
                ProviderAttempt(
                    name=candidate.name,
                    provider=provider,
                    error=exc.__class__.__name__,
                )
            )
            last_status = 502
            last_body = {
                "error": {
                    "message": str(exc),
                    "type": "sentinelguard_upstream_exception",
                }
            }
            if not config.fallback_enabled:
                break
            continue

        attempts.append(
            ProviderAttempt(
                name=candidate.name,
                provider=provider,
                status_code=status_code,
            )
        )
        _mark_provider_end(candidate, started_at, config, status_code=status_code)
        if (
            status_code < 400
            or not config.fallback_enabled
            or not _is_failover_status(status_code, config)
        ):
            return ForwardResult(
                status_code=status_code,
                body=body,
                provider_name=candidate.name,
                provider=provider,
                attempts=tuple(attempts),
            )

        last_status = status_code
        last_body = body

    last_attempt = attempts[-1] if attempts else None
    return ForwardResult(
        status_code=last_status,
        body=last_body,
        provider_name=last_attempt.name if last_attempt else "none",
        provider=last_attempt.provider if last_attempt else "none",
        attempts=tuple(attempts),
    )


async def _forward_chat_completion_single(
    payload: Mapping[str, Any],
    incoming_headers: Mapping[str, str],
    config: GatewayConfig,
) -> Tuple[int, dict]:
    """Forward a chat completion request to one configured provider."""
    httpx = _load_httpx()
    provider = effective_provider(config)

    if provider == "anthropic":
        return await _forward_anthropic(httpx, payload, incoming_headers, config)
    if provider == "gemini":
        return await _forward_gemini(httpx, payload, incoming_headers, config)
    return await _forward_openai_compatible(httpx, payload, incoming_headers, config)


def effective_provider(config: GatewayConfig) -> str:
    """Return the adapter provider name used by the gateway."""
    return _normalize_provider(config.provider)


def configured_providers(
    config: GatewayConfig, *, scope: Optional[tuple[Optional[str], Optional[str]]] = None
) -> list[ProviderConfig]:
    """Return configured provider candidates, preserving single-provider compatibility."""
    if config.providers:
        providers = [
            provider for provider in config.providers
            if provider.enabled and (scope is None or _provider_in_scope(provider, *scope))
        ]
        return _with_dashboard_provider_secrets(config, providers)
    providers = [
        ProviderConfig(
            name=effective_provider(config),
            provider=config.provider,
            model_name=None,
            upstream_model=None,
            upstream_url=config.upstream_url,
            api_key_env=config.api_key_env,
            api_key=config.api_key,
            enabled=True,
            private=False,
            priority=100,
            weight=1,
            timeout_seconds=config.timeout_seconds,
        )
    ]
    return _with_dashboard_provider_secrets(config, providers)


def _with_dashboard_provider_secrets(
    config: GatewayConfig,
    providers: list[ProviderConfig],
) -> list[ProviderConfig]:
    if not config.admin_ui_enabled or not getattr(config, "provider_secret_storage_enabled", True):
        return providers
    try:
        from sentinelguard.gateway.admin import gateway_admin_store

        admin_store = gateway_admin_store(config)
        updated = []
        for provider in providers:
            dashboard_key = admin_store.provider_secret(provider.name)
            updated.append(replace(provider, api_key=dashboard_key) if dashboard_key else provider)
        return updated
    except Exception:
        return providers


def _provider_in_scope(
    provider: ProviderConfig, tenant_id: Optional[str], team_id: Optional[str]
) -> bool:
    return (
        (provider.tenant_id is None or provider.tenant_id == tenant_id)
        and (provider.team_id is None or provider.team_id == team_id)
    )


def select_provider_sequence(
    config: GatewayConfig,
    *,
    route_constraint: str = "any",
    requested_model: Optional[str] = None,
    scope: Optional[tuple[Optional[str], Optional[str]]] = None,
) -> list[ProviderConfig]:
    """Return ordered provider attempts for one request.

    Providers are sorted by priority, and providers with the same priority use
    a small weighted rotation for the first attempt while preserving a unique
    fallback sequence.
    """
    providers = configured_providers(config, scope=scope)
    if route_constraint == "private":
        providers = [provider for provider in providers if provider.private]
    if requested_model:
        matched = [
            provider
            for provider in providers
            if _provider_matches_requested_model(provider, requested_model)
        ]
        has_model_bound_provider = any(provider.model_name for provider in providers)
        if matched or has_model_bound_provider:
            providers = matched
    if not providers:
        return []
    available_providers = [
        provider for provider in providers if _provider_available(provider, config)
    ]
    if available_providers:
        providers = available_providers

    ordered: list[ProviderConfig] = []
    sorted_providers = sorted(
        providers,
        key=lambda provider: (int(provider.priority), provider.name),
    )
    for _priority, group_iter in groupby(sorted_providers, key=lambda p: int(p.priority)):
        group = list(group_iter)
        ordered.extend(
            _route_group(
                group,
                config.routing_strategy,
                f"{route_constraint}:{requested_model or '*'}",
            )
        )
    return ordered


def available_gateway_models(
    config: GatewayConfig, *, scope: Optional[tuple[Optional[str], Optional[str]]] = None
) -> list[dict[str, Any]]:
    """Return OpenAI-compatible model metadata for configured gateway routes."""
    models: dict[str, dict[str, Any]] = {}
    for provider in configured_providers(config, scope=scope):
        model_name = provider.model_name or provider.upstream_model or "*"
        models.setdefault(
            model_name,
            {
                "id": model_name,
                "object": "model",
                "owned_by": "sentinelguard",
                "providers": [],
            },
        )
        models[model_name]["providers"].append(
            {
                "name": provider.name,
                "provider": _normalize_provider(provider.provider),
                "upstream_model": provider.upstream_model,
                "private": provider.private,
                "priority": provider.priority,
                "weight": provider.weight,
            }
        )
    router = config.complexity_router
    if router.enabled:
        configured_names = router.auto_model_names or []
        auto_model_names = [configured_names] if isinstance(configured_names, str) else configured_names
        for model_name in auto_model_names:
            if not model_name:
                continue
            models.setdefault(
                model_name,
                {
                    "id": model_name,
                    "object": "model",
                    "owned_by": "sentinelguard",
                    "routing": {
                        "type": "complexity",
                        "strategy": router.strategy,
                        "simple_model": router.simple_model,
                        "complex_model": router.complex_model,
                        "private_model": router.private_model,
                        "preserve_explicit_model": router.preserve_explicit_model,
                        "complexity_threshold": router.complexity_threshold,
                    },
                    "providers": [],
                },
            )
    return list(models.values())


def provider_health_snapshot(
    config: GatewayConfig, *, scope: Optional[tuple[Optional[str], Optional[str]]] = None
) -> list[dict[str, Any]]:
    """Return process-local provider health/routing stats."""
    with _ROUTER_LOCK:
        return [
            _PROVIDER_STATE.get(provider.name, ProviderRuntimeStats()).to_dict(provider)
            for provider in configured_providers(config, scope=scope)
        ]


def _normalize_provider(provider: str) -> str:
    provider = (provider or "openai").strip().lower().replace("_", "-")
    return PROVIDER_ALIASES.get(provider, "openai-compatible")


def _weighted_rotation(
    providers: list[ProviderConfig],
    route_constraint: str,
) -> list[ProviderConfig]:
    expanded: list[ProviderConfig] = []
    for provider in providers:
        weight = max(1, min(100, int(provider.weight or 1)))
        expanded.extend([provider] * weight)
    if not expanded:
        return providers

    key = (hash(tuple(provider.name for provider in providers)), route_constraint)
    with _ROUTER_LOCK:
        counter = _ROUTER_COUNTERS.get(key, 0)
        _ROUTER_COUNTERS[key] = counter + 1

    rotated = expanded[counter % len(expanded) :] + expanded[: counter % len(expanded)]
    unique: list[ProviderConfig] = []
    seen = set()
    for provider in rotated:
        if provider.name in seen:
            continue
        unique.append(provider)
        seen.add(provider.name)
    return unique


def _route_group(
    providers: list[ProviderConfig],
    strategy: str,
    route_key: str,
) -> list[ProviderConfig]:
    normalized = (strategy or "priority").strip().lower().replace("_", "-")
    if normalized in {"least-busy", "least-busy-routing"}:
        return sorted(providers, key=lambda provider: (_inflight(provider), provider.name))
    if normalized in {"latency", "latency-based", "latency-based-routing"}:
        return sorted(providers, key=lambda provider: (_avg_latency(provider), provider.name))
    if normalized in {"cost", "cost-based", "cost-based-routing"}:
        return sorted(providers, key=lambda provider: (_estimated_cost(provider), provider.name))
    return _weighted_rotation(providers, route_key)


def _provider_available(provider: ProviderConfig, config: GatewayConfig) -> bool:
    state = _provider_state(provider.name)
    if provider.max_parallel_requests is not None and state.inflight >= provider.max_parallel_requests:
        return False
    if config.health_check_enabled and state.unhealthy_until > time.time():
        return False
    return True


def _mark_provider_start(provider: ProviderConfig) -> float:
    with _ROUTER_LOCK:
        state = _provider_state(provider.name)
        state.inflight += 1
        state.attempts += 1
    return time.perf_counter()


def _mark_provider_end(
    provider: ProviderConfig,
    started_at: float,
    config: GatewayConfig,
    *,
    status_code: Optional[int] = None,
    error: Optional[str] = None,
) -> None:
    latency_ms = max(0.0, (time.perf_counter() - started_at) * 1000.0)
    with _ROUTER_LOCK:
        state = _provider_state(provider.name)
        state.inflight = max(0, state.inflight - 1)
        state.avg_latency_ms = (
            latency_ms
            if state.avg_latency_ms is None
            else (state.avg_latency_ms * 0.8 + latency_ms * 0.2)
        )
        state.last_status_code = status_code
        state.last_error = error
        failed = error is not None or (
            isinstance(status_code, int) and _is_failover_status(status_code, config)
        )
        if failed:
            state.failures += 1
            if config.health_check_enabled:
                state.unhealthy_until = time.time() + max(1, int(config.unhealthy_ttl_seconds))
        else:
            state.successes += 1
            state.unhealthy_until = 0.0


def _provider_state(provider_name: str) -> ProviderRuntimeStats:
    return _PROVIDER_STATE.setdefault(provider_name, ProviderRuntimeStats())


def _inflight(provider: ProviderConfig) -> int:
    return _provider_state(provider.name).inflight


def _avg_latency(provider: ProviderConfig) -> float:
    value = _provider_state(provider.name).avg_latency_ms
    return value if value is not None else float("inf")


def _estimated_cost(provider: ProviderConfig) -> float:
    input_cost = provider.input_cost_per_token
    output_cost = provider.output_cost_per_token
    if input_cost is None and output_cost is None:
        return float("inf")
    return float(input_cost or 0.0) + float(output_cost or 0.0)


def _gateway_config_for_provider(
    config: GatewayConfig,
    provider: ProviderConfig,
) -> GatewayConfig:
    return replace(
        config,
        provider=provider.provider,
        upstream_url=provider.upstream_url,
        api_key_env=provider.api_key_env,
        api_key=provider.api_key,
        timeout_seconds=(
            provider.timeout_seconds
            if provider.timeout_seconds is not None
            else config.timeout_seconds
        ),
        providers=[],
    )


def _payload_for_provider(
    payload: Mapping[str, Any],
    provider: ProviderConfig,
    requested_model: str,
) -> dict:
    updated = dict(payload)
    upstream_model = _upstream_model_for_provider(provider, requested_model)
    if upstream_model:
        updated["model"] = upstream_model
    return updated


def _upstream_model_for_provider(
    provider: ProviderConfig,
    requested_model: str,
) -> Optional[str]:
    if not provider.upstream_model:
        return None
    if (
        provider.model_name
        and provider.model_name.endswith("*")
        and provider.upstream_model.endswith("*")
    ):
        return provider.upstream_model[:-1] + requested_model[len(provider.model_name[:-1]) :]
    return provider.upstream_model


def _provider_matches_requested_model(provider: ProviderConfig, requested_model: str) -> bool:
    if not provider.model_name:
        return True
    return _model_matches(provider.model_name, requested_model)


def _model_matches(pattern: str, model: str) -> bool:
    if pattern == "*":
        return True
    if pattern.endswith("/*"):
        return model.startswith(pattern[:-1])
    if pattern.endswith("*"):
        return model.startswith(pattern[:-1])
    return pattern == model


def _is_failover_status(status_code: int, config: GatewayConfig) -> bool:
    return status_code in set(config.failover_status_codes)


def effective_upstream_url(config: GatewayConfig) -> str:
    """Return the provider-aware upstream URL."""
    url = (config.upstream_url or "").rstrip("/")
    provider = effective_provider(config)

    if provider == "anthropic" and (not url or url == OPENAI_DEFAULT_UPSTREAM):
        return ANTHROPIC_DEFAULT_UPSTREAM
    if provider == "gemini" and (not url or url == OPENAI_DEFAULT_UPSTREAM):
        return GEMINI_DEFAULT_UPSTREAM
    if provider in OPENAI_COMPATIBLE_DEFAULTS and (not url or url == OPENAI_DEFAULT_UPSTREAM):
        return OPENAI_COMPATIBLE_DEFAULTS[provider][0]
    return url or OPENAI_DEFAULT_UPSTREAM


def effective_api_key_env(config: GatewayConfig) -> str:
    """Return the provider-aware default API key environment variable."""
    provider = effective_provider(config)
    configured = config.api_key_env or ""
    if provider == "anthropic" and configured == "OPENAI_API_KEY":
        return "ANTHROPIC_API_KEY"
    if provider == "gemini" and configured == "OPENAI_API_KEY":
        return "GEMINI_API_KEY"
    if provider in OPENAI_COMPATIBLE_DEFAULTS and configured == "OPENAI_API_KEY":
        return OPENAI_COMPATIBLE_DEFAULTS[provider][1][0]
    return configured or "OPENAI_API_KEY"


def api_key_env_names_for_provider(
    config: GatewayConfig,
    provider: Optional[ProviderConfig] = None,
) -> list[str]:
    """Return all environment variable names checked for a provider key."""
    provider_config = _gateway_config_for_provider(config, provider) if provider else config
    return _api_key_env_names(provider_config)


async def _forward_openai_compatible(
    httpx: Any,
    payload: Mapping[str, Any],
    incoming_headers: Mapping[str, str],
    config: GatewayConfig,
) -> Tuple[int, dict]:
    headers = _build_openai_headers(incoming_headers, config)
    url = f"{effective_upstream_url(config)}/chat/completions"
    body = dict(payload)
    return await _post_json(httpx, url, body, headers, config)


async def _forward_anthropic(
    httpx: Any,
    payload: Mapping[str, Any],
    incoming_headers: Mapping[str, str],
    config: GatewayConfig,
) -> Tuple[int, dict]:
    headers = _build_anthropic_headers(incoming_headers, config)
    url = f"{effective_upstream_url(config)}/messages"
    body = _openai_to_anthropic_payload(payload, config)
    status_code, upstream_body = await _post_json(httpx, url, body, headers, config)
    if status_code >= 400:
        return status_code, upstream_body
    return status_code, _anthropic_to_openai_response(upstream_body, payload)


async def _forward_gemini(
    httpx: Any,
    payload: Mapping[str, Any],
    incoming_headers: Mapping[str, str],
    config: GatewayConfig,
) -> Tuple[int, dict]:
    headers = _build_gemini_headers(incoming_headers, config)
    model = _gemini_model_path(str(payload.get("model") or "gemini-1.5-flash"))
    url = f"{effective_upstream_url(config)}/{model}:generateContent"
    body = _openai_to_gemini_payload(payload)
    status_code, upstream_body = await _post_json(httpx, url, body, headers, config)
    if status_code >= 400:
        return status_code, upstream_body
    return status_code, _gemini_to_openai_response(upstream_body, payload)


async def _post_json(
    httpx: Any,
    url: str,
    body: Mapping[str, Any],
    headers: Mapping[str, str],
    config: GatewayConfig,
) -> Tuple[int, dict]:
    async with httpx.AsyncClient(timeout=config.timeout_seconds) as client:
        response = await client.post(url, json=dict(body), headers=dict(headers))
    try:
        response_body = response.json()
    except ValueError:
        response_body = {"error": {"message": response.text, "type": "upstream_non_json"}}
    return response.status_code, response_body


def _content_to_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("text"), str):
                parts.append(item["text"])
            elif item.get("type") == "text" and isinstance(item.get("content"), str):
                parts.append(item["content"])
        return " ".join(parts)
    return ""


def _sse_event(payload: Mapping[str, Any]) -> str:
    return f"data: {json.dumps(dict(payload), separators=(',', ':'))}\n\n"


def _text_chunks(text: str, chunk_size: int) -> Iterator[str]:
    chunk_size = max(1, int(chunk_size or 1))
    for start in range(0, len(text), chunk_size):
        yield text[start : start + chunk_size]


def _openai_to_anthropic_payload(
    payload: Mapping[str, Any],
    config: GatewayConfig,
) -> dict:
    system_text = _system_text(payload.get("messages", []))
    messages = []
    for message in payload.get("messages", []):
        role = message.get("role")
        if role in {"system", "developer"}:
            continue

        text = _content_to_text(message.get("content", ""))
        if not text:
            continue

        anthropic_role = "assistant" if role == "assistant" else "user"
        messages.append({"role": anthropic_role, "content": text})

    body = {
        "model": payload.get("model"),
        "max_tokens": _request_max_tokens(payload, config.default_max_tokens),
        "messages": messages,
    }
    if system_text:
        body["system"] = system_text
    if payload.get("temperature") is not None:
        body["temperature"] = payload["temperature"]
    if payload.get("top_p") is not None:
        body["top_p"] = payload["top_p"]

    stop_sequences = _stop_sequences(payload.get("stop"))
    if stop_sequences:
        body["stop_sequences"] = stop_sequences

    if payload.get("user"):
        body["metadata"] = {"user_id": str(payload["user"])}

    return body


def _anthropic_to_openai_response(
    response_json: Mapping[str, Any],
    original_payload: Mapping[str, Any],
) -> dict:
    text = _anthropic_text(response_json)
    usage = response_json.get("usage") or {}
    prompt_tokens = usage.get("input_tokens")
    completion_tokens = usage.get("output_tokens")
    total_tokens = _sum_tokens(prompt_tokens, completion_tokens)

    return {
        "id": response_json.get("id") or f"chatcmpl-anthropic-{int(time.time())}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": response_json.get("model") or original_payload.get("model"),
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": text},
                "finish_reason": _anthropic_finish_reason(response_json.get("stop_reason")),
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens or 0,
            "completion_tokens": completion_tokens or 0,
            "total_tokens": total_tokens,
        },
    }


def _openai_to_gemini_payload(payload: Mapping[str, Any]) -> dict:
    system_text = _system_text(payload.get("messages", []))
    contents = []
    for message in payload.get("messages", []):
        role = message.get("role")
        if role in {"system", "developer"}:
            continue

        text = _content_to_text(message.get("content", ""))
        if not text:
            continue

        gemini_role = "model" if role == "assistant" else "user"
        contents.append({"role": gemini_role, "parts": [{"text": text}]})

    body: dict = {"contents": contents}
    if system_text:
        body["systemInstruction"] = {"parts": [{"text": system_text}]}

    generation_config = _gemini_generation_config(payload)
    if generation_config:
        body["generationConfig"] = generation_config

    return body


def _gemini_to_openai_response(
    response_json: Mapping[str, Any],
    original_payload: Mapping[str, Any],
) -> dict:
    candidate = _first(response_json.get("candidates"))
    usage = response_json.get("usageMetadata") or {}
    prompt_tokens = usage.get("promptTokenCount")
    completion_tokens = usage.get("candidatesTokenCount")
    total_tokens = usage.get("totalTokenCount") or _sum_tokens(
        prompt_tokens,
        completion_tokens,
    )

    return {
        "id": f"chatcmpl-gemini-{int(time.time())}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": original_payload.get("model"),
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": _gemini_text(candidate)},
                "finish_reason": _gemini_finish_reason(
                    candidate.get("finishReason") if candidate else None
                ),
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens or 0,
            "completion_tokens": completion_tokens or 0,
            "total_tokens": total_tokens,
        },
    }


def _system_text(messages: Any) -> str:
    parts = []
    for message in messages or []:
        if not isinstance(message, Mapping):
            continue
        if message.get("role") in {"system", "developer"}:
            text = _content_to_text(message.get("content", ""))
            if text:
                parts.append(text)
    return "\n\n".join(parts)


def _request_max_tokens(
    payload: Mapping[str, Any],
    fallback: Optional[int] = None,
) -> Optional[int]:
    value = payload.get("max_tokens")
    if value is None:
        value = payload.get("max_completion_tokens")
    if value is None:
        return fallback
    try:
        return int(value)
    except (TypeError, ValueError):
        return fallback


def _stop_sequences(stop: Any) -> list:
    if isinstance(stop, str):
        return [stop]
    if isinstance(stop, list):
        return [str(item) for item in stop if item]
    return []


def _gemini_generation_config(payload: Mapping[str, Any]) -> dict:
    generation_config = {}
    max_tokens = _request_max_tokens(payload)
    if max_tokens is not None:
        generation_config["maxOutputTokens"] = max_tokens
    if payload.get("temperature") is not None:
        generation_config["temperature"] = payload["temperature"]
    if payload.get("top_p") is not None:
        generation_config["topP"] = payload["top_p"]
    if payload.get("top_k") is not None:
        generation_config["topK"] = payload["top_k"]

    stop_sequences = _stop_sequences(payload.get("stop"))
    if stop_sequences:
        generation_config["stopSequences"] = stop_sequences

    if isinstance(payload.get("n"), int) and payload["n"] > 1:
        generation_config["candidateCount"] = payload["n"]

    response_format = payload.get("response_format")
    if isinstance(response_format, Mapping) and response_format.get("type") == "json_object":
        generation_config["responseMimeType"] = "application/json"

    return generation_config


def _anthropic_text(response_json: Mapping[str, Any]) -> str:
    parts = []
    for item in response_json.get("content") or []:
        if isinstance(item, Mapping) and isinstance(item.get("text"), str):
            parts.append(item["text"])
    return "".join(parts)


def _gemini_text(candidate: Optional[Mapping[str, Any]]) -> str:
    if not candidate:
        return ""
    content = candidate.get("content") or {}
    parts = []
    for item in content.get("parts") or []:
        if isinstance(item, Mapping) and isinstance(item.get("text"), str):
            parts.append(item["text"])
    return "".join(parts)


def _anthropic_finish_reason(reason: Optional[str]) -> Optional[str]:
    return {
        "end_turn": "stop",
        "max_tokens": "length",
        "stop_sequence": "stop",
        "tool_use": "tool_calls",
        "refusal": "content_filter",
    }.get(reason or "", reason)


def _gemini_finish_reason(reason: Optional[str]) -> Optional[str]:
    return {
        "STOP": "stop",
        "MAX_TOKENS": "length",
        "SAFETY": "content_filter",
        "RECITATION": "content_filter",
        "BLOCKLIST": "content_filter",
        "PROHIBITED_CONTENT": "content_filter",
        "SPII": "content_filter",
    }.get(reason or "", reason.lower() if reason else None)


def _gemini_model_path(model: str) -> str:
    model = model.strip("/")
    if model.startswith("models/"):
        return model
    return f"models/{model}"


def _sum_tokens(*values: Optional[int]) -> int:
    return sum(value for value in values if isinstance(value, int))


def _first(items: Any) -> Optional[Mapping[str, Any]]:
    if isinstance(items, list) and items:
        first = items[0]
        if isinstance(first, Mapping):
            return first
    return None


def _build_openai_headers(
    incoming_headers: Mapping[str, str],
    config: GatewayConfig,
) -> dict:
    headers = {"content-type": "application/json"}
    incoming = {key.lower(): value for key, value in incoming_headers.items()}

    api_key = _api_key(config)
    if api_key:
        headers["authorization"] = f"Bearer {api_key}"
    elif config.forward_authorization and incoming.get("authorization"):
        headers["authorization"] = incoming["authorization"]

    for name in ("openai-organization", "openai-project"):
        if incoming.get(name):
            headers[name] = incoming[name]

    return headers


def _build_anthropic_headers(
    incoming_headers: Mapping[str, str],
    config: GatewayConfig,
) -> dict:
    headers = {
        "content-type": "application/json",
        "anthropic-version": config.anthropic_version,
    }
    incoming = {key.lower(): value for key, value in incoming_headers.items()}

    api_key = _api_key(config)
    if api_key:
        headers["x-api-key"] = api_key
    elif config.forward_authorization and incoming.get("x-api-key"):
        headers["x-api-key"] = incoming["x-api-key"]
    elif config.forward_authorization and incoming.get("authorization"):
        headers["x-api-key"] = _bearer_token(incoming["authorization"])

    if incoming.get("anthropic-beta"):
        headers["anthropic-beta"] = incoming["anthropic-beta"]

    return headers


def _build_gemini_headers(
    incoming_headers: Mapping[str, str],
    config: GatewayConfig,
) -> dict:
    headers = {"content-type": "application/json"}
    incoming = {key.lower(): value for key, value in incoming_headers.items()}

    api_key = _api_key(config)
    if api_key:
        headers["x-goog-api-key"] = api_key
    elif config.forward_authorization and incoming.get("x-goog-api-key"):
        headers["x-goog-api-key"] = incoming["x-goog-api-key"]
    elif config.forward_authorization and incoming.get("authorization"):
        headers["authorization"] = incoming["authorization"]

    return headers


def _bearer_token(value: str) -> str:
    prefix = "Bearer "
    if value.startswith(prefix):
        return value[len(prefix) :]
    return value


def _api_key(config: GatewayConfig) -> Optional[str]:
    if config.api_key:
        return config.api_key
    for env_name in _api_key_env_names(config):
        value = os.getenv(env_name)
        if value:
            return value
    return None


def _api_key_env_names(config: GatewayConfig) -> list:
    provider = effective_provider(config)
    configured = config.api_key_env or ""

    if provider == "anthropic":
        if configured and configured != "OPENAI_API_KEY":
            return [configured]
        return ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"]

    if provider == "gemini":
        if configured and configured != "OPENAI_API_KEY":
            return [configured]
        return ["GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENAI_API_KEY"]

    if provider in OPENAI_COMPATIBLE_DEFAULTS:
        if configured and configured != "OPENAI_API_KEY":
            return [configured]
        return OPENAI_COMPATIBLE_DEFAULTS[provider][1]

    return [configured or "OPENAI_API_KEY"]


def _load_httpx() -> Any:
    try:
        import httpx
    except ImportError as exc:
        raise ImportError(
            "httpx is required for gateway mode. "
            "Install with: pip install sentinelguard[gateway]"
        ) from exc

    return httpx
