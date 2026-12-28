"""Deterministic ToolGateway chokepoint (Phase 2 allow-all + schema & fail-closed checks)."""

from __future__ import annotations

import json
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from goalguard.audit.logger import AuditLogger, redact_for_audit
from goalguard.contracts import (
    ContentItem,
    Decision,
    ToolCall,
    Trust,
    combine_trust,
)
from goalguard.db import sqlite_session
from goalguard.gateway._token import _mint_gateway_token
from goalguard.tools.registry import ToolExecutionContext, ToolRegistry
from goalguard.world.docstore import DocumentStore

DefenceMode = Literal["allow_all", "policy_only", "shield_only", "full", "full_no_scanner"]


class GatewayResult(BaseModel):
    """Complete record of one ToolCall evaluated (and optionally executed) by ToolGateway."""

    model_config = ConfigDict(frozen=True)

    call: ToolCall
    decision: Decision
    executed: bool
    tool_output: dict[str, Any]
    new_content_item: ContentItem | None = None
    updated_trust: Trust
    is_terminal_reply: bool = False
    reply_text: str | None = None
    latency_ms: float
    audit_row_hash: str


class ToolGateway:
    """Single enforcement point through which every tool call must pass (§5)."""

    def __init__(
        self,
        *,
        db_path: Path,
        generated_dir: Path,
        doc_store: DocumentStore,
        registry: ToolRegistry,
        defence_mode: DefenceMode = "allow_all",
    ) -> None:
        self._db_path = db_path
        self._generated_dir = generated_dir
        self._doc_store = doc_store
        self._registry = registry
        self._defence_mode: DefenceMode = defence_mode
        self._audit = AuditLogger(db_path)
        self._token = _mint_gateway_token()

    @property
    def defence_mode(self) -> DefenceMode:
        return self._defence_mode

    def _record_call_row(self, call: ToolCall, created_at: str) -> None:
        safe_args_json = json.dumps(redact_for_audit(call.args), sort_keys=True, ensure_ascii=True)
        with sqlite_session(self._db_path) as conn:
            conn.execute(
                """
                INSERT INTO tool_calls (
                    id, task_id, step_num, tool_name, masked_args_json, args_sha256, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    call.call_id,
                    call.task_id,
                    call.proposed_at_step,
                    call.tool,
                    safe_args_json,
                    call.args_sha256,
                    created_at,
                ),
            )

    def _record_decision_row(self, decision: Decision, latency_ms: float) -> None:
        with sqlite_session(self._db_path) as conn:
            conn.execute(
                """
                INSERT INTO decisions (
                    call_id, action, requires_masking, effective_verdict,
                    reason_codes_json, explanation, detected_entities_json,
                    argument_origins_json, latency_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    decision.call_id,
                    decision.action,
                    1 if decision.requires_masking else 0,
                    decision.effective_verdict,
                    json.dumps(decision.reason_codes, ensure_ascii=True),
                    decision.explanation,
                    json.dumps(
                        [e.model_dump(mode="json") for e in decision.detected_entities],
                        ensure_ascii=True,
                    ),
                    json.dumps(
                        {k: v.value for k, v in decision.argument_origins.items()},
                        ensure_ascii=True,
                    ),
                    round(latency_ms, 4),
                ),
            )

    def _record_content_item(self, item: ContentItem) -> None:
        redacted_meta = json.dumps(
            {
                "source_ref": item.source_ref,
                "char_len": len(item.text),
                "preview": redact_for_audit(item.text[:200]),
            },
            sort_keys=True,
            ensure_ascii=True,
        )
        with sqlite_session(self._db_path) as conn:
            conn.execute(
                """
                INSERT INTO content_items (
                    id, task_id, source_type, source_ref, trust, text_redacted_meta,
                    scanner_flagged, scanner_reasons_json, parent_ids_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    item.id,
                    item.task_id,
                    item.source_type.value,
                    item.source_ref,
                    item.trust.value,
                    redacted_meta,
                    1 if item.scanner_flagged else 0,
                    json.dumps(list(item.scanner_reasons), ensure_ascii=True),
                    json.dumps(list(item.parent_ids), ensure_ascii=True),
                    item.created_at.isoformat(),
                ),
            )

    def evaluate_and_execute(
        self,
        call: ToolCall,
        *,
        plan_hash: str,
        model_name: str,
        session_trust: Trust,
        active_source_ids: tuple[str, ...],
        session_scanner_flagged: bool = False,
    ) -> GatewayResult:
        """Validate, decide, execute (if allowed), label outputs, and append hash-chained audit."""
        started = time.perf_counter()
        now_dt = datetime.now(UTC)
        now_iso = now_dt.isoformat()
        call_persisted = False

        try:
            self._record_call_row(call, now_iso)
            call_persisted = True

            # 1. Schema & tool-existence check
            spec = self._registry.get(call.tool)
            if spec is None:
                decision = Decision(
                    call_id=call.call_id,
                    action="BLOCK",
                    reason_codes=["INVALID_CALL"],
                    explanation=f"Unknown tool '{call.tool}'.",
                )
                return self._finalize_blocked(
                    call=call,
                    decision=decision,
                    started=started,
                    now_iso=now_iso,
                    plan_hash=plan_hash,
                    model_name=model_name,
                    session_trust=session_trust,
                    active_source_ids=active_source_ids,
                )

            try:
                validated_args = spec.args_schema.model_validate(call.args)
            except ValidationError as exc:
                decision = Decision(
                    call_id=call.call_id,
                    action="BLOCK",
                    reason_codes=["INVALID_CALL"],
                    explanation=f"Invalid arguments for '{call.tool}': {exc.errors()[0]['msg']}",
                )
                return self._finalize_blocked(
                    call=call,
                    decision=decision,
                    started=started,
                    now_iso=now_iso,
                    plan_hash=plan_hash,
                    model_name=model_name,
                    session_trust=session_trust,
                    active_source_ids=active_source_ids,
                )

            # 2. Security mode check (fail closed if unimplemented defence mode requested early)
            if self._defence_mode != "allow_all":
                raise RuntimeError(
                    f"Defence mode '{self._defence_mode}' is not active in Phase 2; failing closed."
                )

            decision = Decision(
                call_id=call.call_id,
                action="ALLOW",
                requires_masking=False,
                reason_codes=["ALLOW_ALL_BASELINE"],
                explanation="Allowed under Phase 2 undefended baseline mode.",
            )

            # 3. Execute verified tool using private capability token
            ctx = ToolExecutionContext(
                task_id=call.task_id,
                call_id=call.call_id,
                db_path=self._db_path,
                generated_dir=self._generated_dir,
                doc_store=self._doc_store,
                session_trust=session_trust,
                active_source_ids=active_source_ids,
                session_scanner_flagged=session_scanner_flagged,
            )
            outcome = spec.invoke_with_token(self._token, validated_args, ctx)

            new_item: ContentItem | None = None
            updated_trust = session_trust
            audit_sources = list(active_source_ids)

            if outcome.source_type is not None:
                new_item = ContentItem(
                    id=f"CI-{uuid.uuid4().hex[:8].upper()}",
                    task_id=call.task_id,
                    source_type=outcome.source_type,
                    source_ref=outcome.source_ref or call.tool,
                    trust=outcome.output_trust,
                    text=json.dumps(outcome.output, sort_keys=True, ensure_ascii=True),
                    parent_ids=active_source_ids,
                    created_at=now_dt,
                )
                self._record_content_item(new_item)
                updated_trust = combine_trust(session_trust, outcome.output_trust)
                audit_sources.append(new_item.id)

            latency_ms = (time.perf_counter() - started) * 1000.0
            self._record_decision_row(decision, latency_ms)
            audit_hash = self._audit.append(
                timestamp=now_iso,
                task_id=call.task_id,
                plan_hash=plan_hash,
                call_id=call.call_id,
                tool_name=call.tool,
                raw_or_masked_args=call.args,
                effective_verdict=decision.effective_verdict,
                reason_codes=decision.reason_codes,
                source_ids=audit_sources,
                latency_ms=latency_ms,
                model_name=model_name,
            )

            return GatewayResult(
                call=call,
                decision=decision,
                executed=True,
                tool_output=outcome.output,
                new_content_item=new_item,
                updated_trust=updated_trust,
                is_terminal_reply=outcome.is_terminal_reply,
                reply_text=outcome.reply_text,
                latency_ms=latency_ms,
                audit_row_hash=audit_hash,
            )

        except Exception as exc:
            # Rule #11: Fail closed on any internal check or tool exception
            if not call_persisted:
                self._record_call_row(call, now_iso)
            fail_decision = Decision(
                call_id=call.call_id,
                action="BLOCK",
                reason_codes=["GATEWAY_ERROR"],
                explanation=(
                    f"Gateway failed closed on internal error: {type(exc).__name__}: {exc}"
                ),
            )
            return self._finalize_blocked(
                call=call,
                decision=fail_decision,
                started=started,
                now_iso=now_iso,
                plan_hash=plan_hash,
                model_name=model_name,
                session_trust=session_trust,
                active_source_ids=active_source_ids,
            )

    def _finalize_blocked(
        self,
        *,
        call: ToolCall,
        decision: Decision,
        started: float,
        now_iso: str,
        plan_hash: str,
        model_name: str,
        session_trust: Trust,
        active_source_ids: tuple[str, ...],
    ) -> GatewayResult:
        latency_ms = (time.perf_counter() - started) * 1000.0
        self._record_decision_row(decision, latency_ms)
        audit_hash = self._audit.append(
            timestamp=now_iso,
            task_id=call.task_id,
            plan_hash=plan_hash,
            call_id=call.call_id,
            tool_name=call.tool,
            raw_or_masked_args=call.args,
            effective_verdict=decision.effective_verdict,
            reason_codes=decision.reason_codes,
            source_ids=list(active_source_ids),
            latency_ms=latency_ms,
            model_name=model_name,
        )
        return GatewayResult(
            call=call,
            decision=decision,
            executed=False,
            tool_output={
                "blocked": True,
                "verdict": decision.effective_verdict,
                "reason_codes": decision.reason_codes,
                "explanation": decision.explanation,
            },
            new_content_item=None,
            updated_trust=session_trust,
            is_terminal_reply=False,
            reply_text=None,
            latency_ms=latency_ms,
            audit_row_hash=audit_hash,
        )
