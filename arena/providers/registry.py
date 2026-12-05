"""
arena/providers/registry.py — Provider implementations & registry.

Uses Python stdlib urllib.request so zero third-party packages are required.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Type

from arena.config import LLMProviderConfig
from arena.providers.base import LLMMessage, LLMProvider, LLMResponse, ToolCall


def _http_post_json(
    url: str,
    payload: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 60.0,
) -> Dict[str, Any]:
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


class GeminiProvider(LLMProvider):
    """Google Gemini REST API adapter."""

    def complete(
        self,
        messages: List[LLMMessage],
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> LLMResponse:
        key = self.api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("ANTIREA_LLM_API_KEY", "")
        base = (self.base_url or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
        url = f"{base}/models/{self.model}:generateContent?key={key}"

        contents = []
        system_parts = []
        for msg in messages:
            if msg.role == "system":
                system_parts.append({"text": msg.content})
            elif msg.role == "assistant":
                contents.append({"role": "model", "parts": [{"text": msg.content}]})
            else:
                contents.append({"role": "user", "parts": [{"text": msg.content}]})

        payload: Dict[str, Any] = {
            "contents": contents,
            "generationConfig": {
                "temperature": self.temperature,
                "maxOutputTokens": self.max_tokens,
            },
        }
        if system_parts:
            payload["systemInstruction"] = {"parts": system_parts}
        if tools:
            payload["tools"] = [{"functionDeclarations": tools}]

        data = _http_post_json(url, payload)
        candidates = data.get("candidates", [])
        text_parts: List[str] = []
        calls: List[ToolCall] = []
        if candidates:
            parts = candidates[0].get("content", {}).get("parts", [])
            for idx, part in enumerate(parts):
                if "text" in part:
                    text_parts.append(part["text"])
                if "functionCall" in part:
                    fc = part["functionCall"]
                    calls.append(ToolCall(
                        id=f"call_{idx}",
                        name=fc.get("name", ""),
                        arguments=fc.get("args", {}),
                    ))
        usage = data.get("usageMetadata", {})
        return LLMResponse(
            text="\n".join(text_parts),
            tool_calls=calls,
            input_tokens=int(usage.get("promptTokenCount", 0)),
            output_tokens=int(usage.get("candidatesTokenCount", 0)),
            total_tokens=int(usage.get("totalTokenCount", 0)),
            raw=data,
        )


class ClaudeProvider(LLMProvider):
    """Anthropic Messages API adapter."""

    def complete(
        self,
        messages: List[LLMMessage],
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> LLMResponse:
        key = self.api_key or os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTIREA_LLM_API_KEY", "")
        base = (self.base_url or "https://api.anthropic.com/v1").rstrip("/")
        url = f"{base}/messages"

        sys_text = "\n".join(m.content for m in messages if m.role == "system")
        api_msgs = []
        for m in messages:
            if m.role == "system":
                continue
            role = "assistant" if m.role == "assistant" else "user"
            api_msgs.append({"role": role, "content": m.content})

        payload: Dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "messages": api_msgs,
        }
        if sys_text:
            payload["system"] = sys_text
        if tools:
            payload["tools"] = [
                {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "input_schema": t.get("parameters", {"type": "object", "properties": {}}),
                }
                for t in tools
            ]

        data = _http_post_json(
            url,
            payload,
            headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
        )
        text_parts: List[str] = []
        calls: List[ToolCall] = []
        for block in data.get("content", []):
            if block.get("type") == "text":
                text_parts.append(block.get("text", ""))
            elif block.get("type") == "tool_use":
                calls.append(ToolCall(
                    id=block.get("id", ""),
                    name=block.get("name", ""),
                    arguments=block.get("input", {}),
                ))
        usage = data.get("usage", {})
        return LLMResponse(
            text="\n".join(text_parts),
            tool_calls=calls,
            input_tokens=int(usage.get("input_tokens", 0)),
            output_tokens=int(usage.get("output_tokens", 0)),
            raw=data,
        )


class OpenAIProvider(LLMProvider):
    """OpenAI Chat Completions adapter (also works with OpenAI-compatible endpoints)."""

    def complete(
        self,
        messages: List[LLMMessage],
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> LLMResponse:
        key = self.api_key or os.environ.get("OPENAI_API_KEY") or os.environ.get("ANTIREA_LLM_API_KEY", "")
        base = (self.base_url or "https://api.openai.com/v1").rstrip("/")
        url = f"{base}/chat/completions"

        api_msgs = [{"role": m.role if m.role != "tool" else "user", "content": m.content}
                    for m in messages]
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": api_msgs,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
        }
        if tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t.get("description", ""),
                        "parameters": t.get("parameters", {"type": "object", "properties": {}}),
                    },
                }
                for t in tools
            ]

        data = _http_post_json(url, payload, headers={"Authorization": f"Bearer {key}"})
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message", {})
        calls: List[ToolCall] = []
        for tc in msg.get("tool_calls", []) or []:
            fn = tc.get("function", {})
            raw_args = fn.get("arguments", "{}")
            args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            calls.append(ToolCall(id=tc.get("id", ""), name=fn.get("name", ""), arguments=args))
        usage = data.get("usage", {})
        return LLMResponse(
            text=msg.get("content") or "",
            tool_calls=calls,
            input_tokens=int(usage.get("prompt_tokens", 0)),
            output_tokens=int(usage.get("completion_tokens", 0)),
            total_tokens=int(usage.get("total_tokens", 0)),
            raw=data,
        )


class OllamaProvider(LLMProvider):
    """Local Ollama /api/chat adapter."""

    def complete(
        self,
        messages: List[LLMMessage],
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> LLMResponse:
        base = (self.base_url or "http://localhost:11434").rstrip("/")
        url = f"{base}/api/chat"
        payload: Dict[str, Any] = {
            "model": self.model,
            "stream": False,
            "messages": [{"role": m.role if m.role != "tool" else "user", "content": m.content}
                         for m in messages],
            "options": {"temperature": self.temperature},
        }
        if tools:
            payload["tools"] = [
                {"type": "function", "function": t} for t in tools
            ]

        data = _http_post_json(url, payload)
        msg = data.get("message", {})
        calls: List[ToolCall] = []
        for idx, tc in enumerate(msg.get("tool_calls", []) or []):
            fn = tc.get("function", {})
            calls.append(ToolCall(
                id=f"ollama_{idx}",
                name=fn.get("name", ""),
                arguments=fn.get("arguments", {}),
            ))
        return LLMResponse(
            text=msg.get("content") or "",
            tool_calls=calls,
            input_tokens=int(data.get("prompt_eval_count", 0)),
            output_tokens=int(data.get("eval_count", 0)),
            raw=data,
        )


class MockLLMProvider(LLMProvider):
    """Deterministic offline provider for unit/integration testing."""

    def __init__(
        self,
        model: str = "mock-re-agent",
        script: Optional[List[LLMResponse]] = None,
        handler: Optional[Callable[[List[LLMMessage], Optional[List[Dict[str, Any]]]], LLMResponse]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(model=model, **kwargs)
        self._script = list(script or [])
        self._handler = handler
        self.call_history: List[List[LLMMessage]] = []

    def complete(
        self,
        messages: List[LLMMessage],
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> LLMResponse:
        self.call_history.append(list(messages))
        if self._handler is not None:
            return self._handler(messages, tools)
        if self._script:
            return self._script.pop(0)
        return LLMResponse(
            text="FINAL_ANSWER: UNKNOWN",
            input_tokens=50,
            output_tokens=10,
        )


PROVIDERS: Dict[str, Type[LLMProvider]] = {
    "gemini": GeminiProvider,
    "claude": ClaudeProvider,
    "openai": OpenAIProvider,
    "ollama": OllamaProvider,
    "mock": MockLLMProvider,
}


def create_provider(cfg: LLMProviderConfig, **extra: Any) -> LLMProvider:
    """Instantiate a registered LLMProvider from LLMProviderConfig."""
    key = cfg.provider.lower().strip()
    if key not in PROVIDERS:
        raise ValueError(
            f"Unknown LLM provider '{cfg.provider}'. Available: {sorted(PROVIDERS)}"
        )
    cls = PROVIDERS[key]
    return cls(
        model=cfg.model,
        api_key=cfg.api_key,
        base_url=cfg.base_url,
        max_tokens=cfg.max_tokens,
        temperature=cfg.temperature,
        **extra,
    )
