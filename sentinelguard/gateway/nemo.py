"""Optional NeMo Guardrails Checks API integration for gateway chat text."""

from __future__ import annotations

import asyncio
import os
import time
from typing import Any, Mapping

from sentinelguard.gateway.config import GatewayConfig, NemoGuardrailsConfig
from sentinelguard.gateway.observability import emit_gateway_event
from sentinelguard.gateway.providers import _content_to_text, extract_assistant_text
from sentinelguard.monitoring import record_guardrail_decision


async def check_chat_text(
    config: GatewayConfig, payload: Mapping[str, Any], *, output: bool = False
) -> str:
    """Return a rejection reason for enforced NeMo checks, otherwise an empty string."""
    nemo = config.nemo_guardrails
    if nemo is None:
        return ""

    if output:
        texts = (
            extract_assistant_text({"choices": [choice]}) for choice in payload.get("choices") or []
        )
    else:
        texts = (_content_to_text(message.get("content")) for message in payload["messages"])
    text = "\n\n".join(part for part in texts if part)
    if not text:
        return ""

    started = time.perf_counter()
    verdict = await _check_text(nemo, text, output=output)
    allowed = verdict == "passed"
    stage, direction = ("post_call", "output") if output else ("pre_call", "prompt")
    action = "allow" if allowed else "block"
    record_guardrail_decision(
        "nemo", stage, direction, nemo.mode, action, (time.perf_counter() - started) * 1000
    )
    emit_gateway_event(
        config,
        "sentinelguard.guardrail.decision",
        {
            "guardrail": "nemo",
            "stage": stage,
            "direction": direction,
            "mode": nemo.mode,
            "allowed": allowed,
            "action": action,
            "reason_code": f"nemo_{verdict}",
        },
    )
    return f"nemo_{verdict}" if not allowed and nemo.mode == "enforce" else ""


async def _check_text(nemo: NemoGuardrailsConfig, text: str, *, output: bool) -> str:
    import httpx

    headers = {}
    if nemo.api_key_env:
        key = os.environ.get(nemo.api_key_env)
        if not key:
            return "unavailable"
        headers["Authorization"] = f"Bearer {key}"

    role, rail = ("assistant", "output") if output else ("user", "input")
    payload = {
        "model": nemo.model,
        "guardrails": {"config_id": nemo.config_id, "rail_types": [rail]},
        "messages": [{"role": role, "content": text}],
    }
    try:
        async with httpx.AsyncClient(
            timeout=nemo.timeout_seconds, follow_redirects=False, trust_env=False
        ) as client:
            response = await asyncio.wait_for(
                client.post(
                    f"{nemo.base_url.rstrip('/')}/v1/checks", json=payload, headers=headers
                ),
                timeout=nemo.timeout_seconds,
            )
            response.raise_for_status()
            body = response.json()
    except (httpx.HTTPError, httpx.InvalidURL, asyncio.TimeoutError, ValueError):
        return "unavailable"

    if isinstance(body, dict) and body.get("status") in ("passed", "blocked", "modified"):
        return body["status"]
    return "unavailable"
