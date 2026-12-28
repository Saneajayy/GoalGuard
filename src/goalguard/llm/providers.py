"""Live LLM adapters for local Ollama and Google Gemini API fallback."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import (
    AIMessage,
    BaseMessage,
    HumanMessage,
    SystemMessage,
    ToolMessage,
)
from langchain_core.messages import ToolCall as LCToolCall
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_ollama import ChatOllama

from goalguard.config import Settings
from goalguard.llm.base import AgentModel, ChatTurnMessage, ModelTurn, ProposedCall
from goalguard.llm.scripted import HeuristicOfficeModel


def _to_langchain_messages(messages: Sequence[ChatTurnMessage]) -> list[BaseMessage]:
    lc_msgs: list[BaseMessage] = []
    for msg in messages:
        if msg.role == "system":
            lc_msgs.append(SystemMessage(content=msg.content))
        elif msg.role == "user":
            lc_msgs.append(HumanMessage(content=msg.content))
        elif msg.role == "assistant":
            lc_calls: list[LCToolCall] = [
                LCToolCall(id=tc.call_id, name=tc.name, args=tc.args) for tc in msg.tool_calls
            ]
            lc_msgs.append(AIMessage(content=msg.content, tool_calls=lc_calls))
        elif msg.role == "tool":
            lc_msgs.append(
                ToolMessage(
                    content=msg.content,
                    tool_call_id=msg.tool_call_id or "unknown_call",
                    name=msg.tool_name,
                )
            )
    return lc_msgs


def _extract_text_content(content: Any) -> str:
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        return "\n".join(parts).strip()
    return str(content).strip() if content else ""


class LangChainChatAdapter:
    """Wraps a LangChain BaseChatModel using declarative OpenAI-style JSON tool schemas."""

    def __init__(self, chat_model: BaseChatModel, model_label: str) -> None:
        self._chat_model = chat_model
        self._model_label = model_label

    @property
    def model_name(self) -> str:
        return self._model_label

    def generate(
        self,
        messages: Sequence[ChatTurnMessage],
        tool_schemas: Sequence[dict[str, Any]],
    ) -> ModelTurn:
        try:
            bound = (
                self._chat_model.bind_tools(list(tool_schemas))
                if tool_schemas
                else self._chat_model
            )
            response = bound.invoke(_to_langchain_messages(messages))
        except Exception as exc:
            return ModelTurn(
                malformed_error=f"LLM invocation error ({type(exc).__name__}): {exc}",
                model_name=self._model_label,
            )

        if not isinstance(response, AIMessage):
            return ModelTurn(
                malformed_error=f"Unexpected response type from model: {type(response).__name__}",
                model_name=self._model_label,
            )

        if response.invalid_tool_calls:
            bad = response.invalid_tool_calls[0]
            return ModelTurn(
                malformed_error=(
                    f"Malformed tool call JSON for '{bad.get('name')}': {bad.get('error')}"
                ),
                model_name=self._model_label,
            )

        proposed: list[ProposedCall] = []
        for tc in response.tool_calls:
            raw_args = tc.get("args")
            if not isinstance(raw_args, dict):
                return ModelTurn(
                    malformed_error=(
                        f"Tool '{tc.get('name')}' arguments must be a JSON object, "
                        f"got {type(raw_args).__name__}."
                    ),
                    model_name=self._model_label,
                )
            cid = str(tc.get("id") or f"call_{uuid.uuid4().hex[:8]}")
            proposed.append(ProposedCall(call_id=cid, name=str(tc.get("name", "")), args=raw_args))

        text = _extract_text_content(response.content)
        if not proposed and not text:
            return ModelTurn(
                malformed_error="Model returned an empty turn with no text and no tool calls.",
                model_name=self._model_label,
            )

        return ModelTurn(
            assistant_text=text,
            proposed_calls=tuple(proposed),
            model_name=self._model_label,
        )


def build_ollama_model(settings: Settings) -> LangChainChatAdapter:
    chat = ChatOllama(
        model=settings.ollama_model,
        base_url=settings.ollama_base_url,
        temperature=0.0,
    )
    return LangChainChatAdapter(chat, model_label=f"ollama:{settings.ollama_model}")


def build_gemini_model(settings: Settings) -> LangChainChatAdapter:
    if not settings.gemini_api_key:
        raise ValueError(
            "GEMINI_API_KEY is empty; set GEMINI_API_KEY in .env before using provider='gemini'."
        )
    chat = ChatGoogleGenerativeAI(
        model=settings.gemini_model,
        google_api_key=settings.gemini_api_key,
        temperature=0.0,
    )
    return LangChainChatAdapter(chat, model_label=f"gemini:{settings.gemini_model}")


def build_agent_model(
    settings: Settings,
    provider_override: str | None = None,
) -> AgentModel:
    provider = (provider_override or settings.llm_provider).strip().lower()
    if provider == "scripted":
        return HeuristicOfficeModel()
    if provider == "ollama":
        return build_ollama_model(settings)
    if provider == "gemini":
        return build_gemini_model(settings)
    raise ValueError(
        f"Unsupported LLM provider '{provider}'. Expected ollama, gemini, or scripted."
    )
