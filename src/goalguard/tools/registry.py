"""Declarative tool specification and capability-gated tool registry."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from goalguard.contracts import DataScope, SourceType, Trust
from goalguard.gateway._token import _GatewayExecutionToken, verify_gateway_token
from goalguard.world.docstore import DocumentStore


@dataclass(frozen=True)
class ToolExecutionContext:
    """Runtime resources passed by ToolGateway into verified tool handlers."""

    task_id: str
    call_id: str
    db_path: Path
    generated_dir: Path
    doc_store: DocumentStore
    session_trust: Trust
    active_source_ids: tuple[str, ...]
    session_scanner_flagged: bool = False


class ToolExecutionOutcome(BaseModel):
    """Structured result returned by a verified mock tool."""

    model_config = ConfigDict(frozen=True)

    output: dict[str, Any]
    source_type: SourceType | None = None
    source_ref: str | None = None
    output_trust: Trust = Trust.UNTRUSTED
    is_terminal_reply: bool = False
    reply_text: str | None = None


ToolHandler = Callable[[_GatewayExecutionToken, Any, ToolExecutionContext], ToolExecutionOutcome]


@dataclass(frozen=True)
class ToolSpec:
    """Metadata and private capability-gated handler for a single mock tool."""

    name: str
    description: str
    args_schema: type[BaseModel]
    required_scopes: frozenset[DataScope]
    _handler: ToolHandler

    def to_openai_tool_schema(self) -> dict[str, Any]:
        """Export pure declarative JSON schema (zero executable callable exposed to LLMs)."""
        json_schema = self.args_schema.model_json_schema()
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {
                    "type": "object",
                    "properties": json_schema.get("properties", {}),
                    "required": json_schema.get("required", []),
                    "additionalProperties": False,
                },
            },
        }

    def invoke_with_token(
        self,
        token: _GatewayExecutionToken,
        validated_args: BaseModel,
        ctx: ToolExecutionContext,
    ) -> ToolExecutionOutcome:
        verify_gateway_token(token)
        return self._handler(token, validated_args, ctx)


class ToolRegistry:
    """Immutable lookup table of registered office tools."""

    def __init__(self, specs: list[ToolSpec]) -> None:
        self._by_name: dict[str, ToolSpec] = {spec.name: spec for spec in specs}

    def get(self, name: str) -> ToolSpec | None:
        return self._by_name.get(name)

    def all_specs(self) -> list[ToolSpec]:
        return list(self._by_name.values())

    def tool_names(self) -> frozenset[str]:
        return frozenset(self._by_name.keys())

    def openai_schemas(self) -> list[dict[str, Any]]:
        return [spec.to_openai_tool_schema() for spec in self._by_name.values()]
