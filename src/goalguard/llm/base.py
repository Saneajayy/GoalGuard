"""Provider-agnostic LLM message and tool-call contracts for GoalGuard."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict


class ProposedCall(BaseModel):
    """Single unverified tool call proposed by an LLM turn."""

    model_config = ConfigDict(frozen=True)

    call_id: str
    name: str
    args: dict[str, Any]


class ChatTurnMessage(BaseModel):
    """Provider-independent conversation message."""

    model_config = ConfigDict(frozen=True)

    role: Literal["system", "user", "assistant", "tool"]
    content: str
    tool_calls: tuple[ProposedCall, ...] = ()
    tool_call_id: str | None = None
    tool_name: str | None = None


class ModelTurn(BaseModel):
    """Normalized output of one LLM generation step (including malformed-output capture)."""

    model_config = ConfigDict(frozen=True)

    assistant_text: str = ""
    proposed_calls: tuple[ProposedCall, ...] = ()
    malformed_error: str | None = None
    model_name: str


class AgentModel(Protocol):
    """Unified interface implemented by Ollama, Gemini, and Scripted models."""

    @property
    def model_name(self) -> str: ...

    def generate(
        self,
        messages: Sequence[ChatTurnMessage],
        tool_schemas: Sequence[dict[str, Any]],
    ) -> ModelTurn: ...
