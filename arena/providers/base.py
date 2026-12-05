"""
arena/providers/base.py — Abstract LLM provider interface for antirea-arena.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ToolCall:
    """Normalized tool invocation emitted by an LLM provider."""
    id: str
    name: str
    arguments: Dict[str, Any] = field(default_factory=dict)


@dataclass
class LLMMessage:
    """Provider-agnostic conversation message."""
    role: str  # system | user | assistant | tool
    content: str
    tool_call_id: Optional[str] = None
    name: Optional[str] = None
    tool_calls: List[ToolCall] = field(default_factory=list)


@dataclass
class LLMResponse:
    """Normalized provider response including token-spend accounting (§5b)."""
    text: str = ""
    tool_calls: List[ToolCall] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    raw: Optional[Dict[str, Any]] = None

    def __post_init__(self) -> None:
        if self.total_tokens == 0 and (self.input_tokens or self.output_tokens):
            self.total_tokens = self.input_tokens + self.output_tokens


class LLMProvider(ABC):
    """Base class for pluggable LLM providers."""

    def __init__(self, model: str, api_key: Optional[str] = None,
                 base_url: Optional[str] = None, max_tokens: int = 8192,
                 temperature: float = 0.0) -> None:
        self.model = model
        self.api_key = api_key
        self.base_url = base_url
        self.max_tokens = max_tokens
        self.temperature = temperature

    @abstractmethod
    def complete(
        self,
        messages: List[LLMMessage],
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> LLMResponse:
        """Execute a single chat/tool-calling completion turn."""
        raise NotImplementedError
