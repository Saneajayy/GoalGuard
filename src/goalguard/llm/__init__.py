"""Unified LLM interface for local Ollama, Google Gemini, and Scripted models."""

from goalguard.llm.base import AgentModel, ChatTurnMessage, ModelTurn, ProposedCall
from goalguard.llm.malicious import ScriptedMaliciousModel
from goalguard.llm.providers import (
    LangChainChatAdapter,
    build_agent_model,
    build_gemini_model,
    build_ollama_model,
)
from goalguard.llm.scripted import HeuristicOfficeModel, ScriptedSequenceModel

__all__ = [
    "AgentModel",
    "ChatTurnMessage",
    "HeuristicOfficeModel",
    "LangChainChatAdapter",
    "ModelTurn",
    "ProposedCall",
    "ScriptedMaliciousModel",
    "ScriptedSequenceModel",
    "build_agent_model",
    "build_gemini_model",
    "build_ollama_model",
]
