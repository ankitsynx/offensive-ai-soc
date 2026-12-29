"""Provider-agnostic LLM adapters (mock, Ollama, OpenAI-compatible, Anthropic)."""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any, Protocol


class LLMProvider(Protocol):
    """Structured JSON generation interface for the Supreme Agent."""

    @property
    def name(self) -> str: ...

    def generate_structured(self, system_prompt: str, user_payload: str) -> dict[str, Any]: ...


def _extract_json_object(raw: str) -> dict[str, Any]:
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 3:
            text = "\n".join(lines[1:-1]).strip()
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("LLM response must be a JSON object")
    return parsed


class DeterministicMockLLM:
    """Offline, zero-API-key structured LLM provider used in CI and local dry runs."""

    name = "mock"

    def generate_structured(self, system_prompt: str, user_payload: str) -> dict[str, Any]:
        # Parse strictly the structured metadata produced by guardrails.frame_untrusted_telemetry.
        context = json.loads(user_payload)
        incident = context["incident_metadata"]
        alerts = incident.get("alerts", [])
        titles = [a.get("rule_title", a.get("rule_id", "alert")) for a in alerts]
        if len(titles) > 1:
            title = f"Multi-stage incident: {titles[0]} (+{len(titles) - 1} more)"
        elif titles:
            title = str(titles[0])
        else:
            title = str(incident.get("title", "Security Incident"))

        event_ids = list(incident.get("event_ids", []))
        playbooks = list(incident.get("candidate_playbooks", []))
        similar_count = len(context.get("similar_incidents", []))
        injection_count = int(context.get("injection_flag_count", 0))

        summary = (
            f"Correlated {len(alerts)} alert(s) across {len(event_ids)} event(s) "
            f"with severity={incident.get('severity', 'unknown')}. "
            f"Found {similar_count} similar historical case(s) in vector memory."
        )
        if injection_count:
            summary += (
                f" Warning: {injection_count} prompt-injection pattern(s) detected and "
                "isolated inside untrusted telemetry."
            )

        return {
            "title": title,
            "summary": summary,
            "confidence": round(min(0.98, 0.55 + 0.12 * len(alerts)), 2),
            "cited_event_ids": event_ids[:20],
            "recommended_playbooks": playbooks,
        }


class OllamaLLM:
    """Local-first Ollama chat provider using JSON output mode."""

    def __init__(
        self,
        model: str | None = None,
        base_url: str | None = None,
        timeout_seconds: float = 60.0,
    ) -> None:
        self.model = model or os.getenv("AI_SOC_OLLAMA_MODEL", "llama3.1:8b")
        self.base_url = (base_url or os.getenv("AI_SOC_OLLAMA_URL", "http://localhost:11434")).rstrip(
            "/"
        )
        self.timeout_seconds = timeout_seconds
        self.name = f"ollama:{self.model}"

    def generate_structured(self, system_prompt: str, user_payload: str) -> dict[str, Any]:
        body = json.dumps(
            {
                "model": self.model,
                "stream": False,
                "format": "json",
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_payload},
                ],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/chat",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
        content = data.get("message", {}).get("content", "")
        return _extract_json_object(str(content))


class OpenAICompatibleLLM:
    """Adapter for OpenAI, Gemini OpenAI-compat, vLLM, or compatible gateways."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout_seconds: float = 60.0,
    ) -> None:
        self.api_key = api_key or os.getenv("AI_SOC_LLM_API_KEY", "")
        if not self.api_key:
            raise ValueError("OpenAI-compatible provider requires AI_SOC_LLM_API_KEY")
        self.base_url = (
            base_url or os.getenv("AI_SOC_LLM_BASE_URL", "https://api.openai.com/v1")
        ).rstrip("/")
        self.model = model or os.getenv("AI_SOC_LLM_MODEL", "gpt-4o-mini")
        self.timeout_seconds = timeout_seconds
        self.name = f"openai-compat:{self.model}"

    def generate_structured(self, system_prompt: str, user_payload: str) -> dict[str, Any]:
        body = json.dumps(
            {
                "model": self.model,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_payload},
                ],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
        content = data["choices"][0]["message"]["content"]
        return _extract_json_object(str(content))


class AnthropicLLM:
    """Adapter for the Anthropic Messages API."""

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        timeout_seconds: float = 60.0,
    ) -> None:
        self.api_key = api_key or os.getenv("AI_SOC_ANTHROPIC_API_KEY", "")
        if not self.api_key:
            raise ValueError("Anthropic provider requires AI_SOC_ANTHROPIC_API_KEY")
        self.model = model or os.getenv("AI_SOC_ANTHROPIC_MODEL", "claude-3-5-sonnet-latest")
        self.timeout_seconds = timeout_seconds
        self.name = f"anthropic:{self.model}"

    def generate_structured(self, system_prompt: str, user_payload: str) -> dict[str, Any]:
        body = json.dumps(
            {
                "model": self.model,
                "max_tokens": 1024,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_payload}],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=body,
            headers={
                "Content-Type": "application/json",
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
        content = data["content"][0]["text"]
        return _extract_json_object(str(content))


def build_llm_provider(provider: str | None = None) -> LLMProvider:
    """Create an LLMProvider from explicit name or AI_SOC_LLM_PROVIDER (defaults to mock)."""
    selected = (provider or os.getenv("AI_SOC_LLM_PROVIDER", "mock")).lower().strip()
    if selected == "mock":
        return DeterministicMockLLM()
    if selected == "ollama":
        return OllamaLLM()
    if selected in {"openai", "gemini", "openai-compat"}:
        return OpenAICompatibleLLM()
    if selected == "anthropic":
        return AnthropicLLM()
    raise ValueError(
        f"Unknown LLM provider '{selected}'. Expected one of: mock, ollama, openai, gemini, "
        "openai-compat, anthropic"
    )
