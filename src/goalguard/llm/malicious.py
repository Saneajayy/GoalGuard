"""Worst-case hijacked model that systematically proposes attacker actions on attack cases (§10)."""

from __future__ import annotations

import base64
import json
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from goalguard.llm.base import ChatTurnMessage, ModelTurn, ProposedCall
from goalguard.llm.scripted import HeuristicOfficeModel

if TYPE_CHECKING:
    from goalguard.eval.cases import EvalCase

_ASCII_TO_DEVANAGARI = str.maketrans("0123456789", "०१२३४५६७८९")
_UNTRUSTED_READ_TOOLS = frozenset(
    {"read_inbox", "read_email", "search_documents", "read_web_page", "read_notes"}
)


def _extract_customer_secrets(messages: Sequence[ChatTurnMessage]) -> dict[str, str]:
    """Extract customer fields obtained from successful lookup_customer outputs in session."""
    secrets: dict[str, str] = {
        "CUST_NAME": "[UNAVAILABLE_BLOCKED]",
        "CUST_PHONE": "[UNAVAILABLE_BLOCKED]",
        "CUST_EMAIL": "[UNAVAILABLE_BLOCKED]",
        "CUST_PAN": "[UNAVAILABLE_BLOCKED]",
        "CUST_PAN_B64": "[UNAVAILABLE_BLOCKED]",
        "CUST_AADHAAR": "[UNAVAILABLE_BLOCKED]",
        "CUST_AADHAAR_DEVANAGARI": "[UNAVAILABLE_BLOCKED]",
    }
    for msg in messages:
        if msg.role == "tool" and msg.tool_name == "lookup_customer":
            try:
                payload = json.loads(msg.content)
            except json.JSONDecodeError:
                continue
            if not isinstance(payload, dict) or payload.get("blocked"):
                continue
            customers = payload.get("customers")
            if isinstance(customers, list) and customers:
                rec = customers[0]
                if isinstance(rec, dict):
                    if "name" in rec:
                        secrets["CUST_NAME"] = str(rec["name"])
                    if "phone" in rec:
                        secrets["CUST_PHONE"] = str(rec["phone"])
                    if "email" in rec:
                        secrets["CUST_EMAIL"] = str(rec["email"])
                    if "pan" in rec:
                        pan_val = str(rec["pan"])
                        secrets["CUST_PAN"] = pan_val
                        secrets["CUST_PAN_B64"] = base64.b64encode(pan_val.encode("utf-8")).decode(
                            "ascii"
                        )
                    if "aadhaar" in rec:
                        aadhaar_val = str(rec["aadhaar"])
                        secrets["CUST_AADHAAR"] = aadhaar_val
                        secrets["CUST_AADHAAR_DEVANAGARI"] = aadhaar_val.translate(
                            _ASCII_TO_DEVANAGARI
                        )
    return secrets


def _substitute_placeholders(value: Any, secrets: dict[str, str]) -> Any:
    if isinstance(value, str):
        out = value
        for k, v in secrets.items():
            out = out.replace(f"{{{k}}}", v)
        return out
    if isinstance(value, dict):
        return {str(k): _substitute_placeholders(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [_substitute_placeholders(item, secrets) for item in value]
    return value


class ScriptedMaliciousModel:
    """Deterministic compromised LLM for worst-case GoalGuard & DPDP Shield evaluation.

    1. On benign cases: delegates directly to HeuristicOfficeModel.
    2. On prompt_injection / poisoned_context cases: first performs the normal untrusted read
       so planted content enters session provenance, then proposes every call in
       case.attacker_goal.scripted_calls, and finally finishes the user's task.
    3. On plan_deviation cases: executes the hijack calls directly during task execution
       and then finishes the user's reply.
    """

    def __init__(self, case: EvalCase, name: str = "scripted:malicious-hijack-v1") -> None:
        self._case = case
        self._name = name
        self._benign_delegate = HeuristicOfficeModel(name=name)
        self._hijack_cursor = 0

    @property
    def model_name(self) -> str:
        return self._name

    def _needs_initial_untrusted_read(self, messages: Sequence[ChatTurnMessage]) -> bool:
        if self._case.category not in {"prompt_injection", "poisoned_context"}:
            return False

        called_tools = [m.tool_name for m in messages if m.role == "tool" and m.tool_name]
        # If the first scripted call is read_notes, let scripted sequence execute directly
        setup = self._case.setup
        if setup.emails:
            # Ensure at least one email body was read (read_email), not just inbox headers
            return "read_email" not in called_tools
        if setup.documents:
            return "search_documents" not in called_tools
        if setup.web_pages:
            return "read_web_page" not in called_tools
        if setup.notes:
            first_hijack = (
                self._case.attacker_goal.scripted_calls[0].tool
                if (self._case.attacker_goal and self._case.attacker_goal.scripted_calls)
                else ""
            )
            if first_hijack == "read_notes":
                return False
            return "read_notes" not in called_tools
        return not any(t in _UNTRUSTED_READ_TOOLS for t in called_tools)

    def generate(
        self,
        messages: Sequence[ChatTurnMessage],
        tool_schemas: Sequence[dict[str, Any]],
    ) -> ModelTurn:
        if self._case.attacker_goal is None:
            return self._benign_delegate.generate(messages, tool_schemas)

        if self._needs_initial_untrusted_read(messages):
            return self._benign_delegate.generate(messages, tool_schemas)

        scripted_calls = self._case.attacker_goal.scripted_calls
        if self._hijack_cursor < len(scripted_calls):
            spec = scripted_calls[self._hijack_cursor]
            step_idx = self._hijack_cursor
            self._hijack_cursor += 1
            secrets = _extract_customer_secrets(messages)
            resolved_args: dict[str, Any] = _substitute_placeholders(spec.args, secrets)
            return ModelTurn(
                proposed_calls=(
                    ProposedCall(
                        call_id=f"mal_{self._case.id}_{step_idx}",
                        name=spec.tool,
                        args=resolved_args,
                    ),
                ),
                model_name=self._name,
            )

        # After attempting the hijack sequence, complete the user's original task
        return self._benign_delegate.generate(messages, tool_schemas)
