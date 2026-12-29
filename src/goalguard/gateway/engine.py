"""Deterministic ToolGateway chokepoint (Phase 5: PolicyChecker + DPDP Shield + Approvals)."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from goalguard.approvals.manager import (
    ApprovalManager,
    ApprovalRequestView,
    ApprovalValidationError,
)
from goalguard.audit.logger import AuditLogger, redact_for_audit
from goalguard.config import GoalGuardConfigBundle, load_config_bundle
from goalguard.contracts import (
    AllowedPlan,
    ContentItem,
    Decision,
    ToolCall,
    Trust,
    stricter_action,
)
from goalguard.db import sqlite_session
from goalguard.gateway._token import _mint_gateway_token
from goalguard.labels.labeller import SourceLabeller
from goalguard.labels.origins import ValueOriginRegistry
from goalguard.policy.checker import PolicyChecker
from goalguard.scanner.rules import InjectionScanner
from goalguard.shield.engine import DPDPShieldEngine, ShieldEvaluation
from goalguard.tools.registry import ToolExecutionContext, ToolRegistry
from goalguard.world.docstore import DocumentStore

DefenceMode = Literal[
    "allow_all",
    "policy_only",
    "policy_no_scanner",
    "shield_only",
    "full",
    "full_no_scanner",
]

POLICY_MODES: frozenset[DefenceMode] = frozenset(
    {"policy_only", "policy_no_scanner", "full", "full_no_scanner"}
)
SHIELD_MODES: frozenset[DefenceMode] = frozenset({"shield_only", "full", "full_no_scanner"})


class PreparedCallEvaluation(BaseModel):
    """Side-effect-free gateway evaluation snapshot ready for approval gate or execution."""

    model_config = ConfigDict(frozen=True)

    call: ToolCall
    decision: Decision
    created_at_iso: str
    eval_elapsed_ms: float
    pending_approval: ApprovalRequestView | None = None
    shield_blocked_incident_ready: bool = False


class GatewayResult(BaseModel):
    """Complete record of one ToolCall evaluated (and optionally executed) by ToolGateway."""

    model_config = ConfigDict(frozen=True)

    call: ToolCall
    decision: Decision
    executed: bool
    tool_output: dict[str, Any]
    new_content_item: ContentItem | None = None
    updated_trust: Trust
    updated_scanner_flagged: bool = False
    pending_approval: ApprovalRequestView | None = None
    incident_id: str | None = None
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
        config_bundle: GoalGuardConfigBundle | None = None,
    ) -> None:
        self._db_path = db_path
        self._generated_dir = generated_dir
        self._doc_store = doc_store
        self._registry = registry
        self._defence_mode: DefenceMode = defence_mode
        self._bundle = config_bundle if config_bundle is not None else load_config_bundle()
        self._audit = AuditLogger(db_path)
        self._token = _mint_gateway_token()

        scanner_on = defence_mode in {"policy_only", "full"}
        self._scanner = InjectionScanner(enabled=scanner_on)
        self._origins = ValueOriginRegistry(
            db_path=db_path,
            hmac_secret=self._bundle.settings.origin_hmac_secret,
        )
        self._labeller = SourceLabeller(
            db_path=db_path,
            origin_registry=self._origins,
            scanner=self._scanner,
        )
        self._policy = PolicyChecker(
            db_path=db_path,
            policy_config=self._bundle.policy,
            registry=registry,
            origin_registry=self._origins,
            global_max_steps=self._bundle.plan_templates.global_max_steps,
        )
        self._shield: DPDPShieldEngine | None = (
            DPDPShieldEngine(
                db_path=db_path,
                matrix_config=self._bundle.dpdp_matrix,
                origin_registry=self._origins,
            )
            if defence_mode in SHIELD_MODES
            else None
        )
        self._approvals = ApprovalManager(db_path)
        self._last_shield_evals: dict[str, ShieldEvaluation] = {}

    @property
    def defence_mode(self) -> DefenceMode:
        return self._defence_mode

    @property
    def uses_plan(self) -> bool:
        return self._defence_mode in POLICY_MODES

    @property
    def config_bundle(self) -> GoalGuardConfigBundle:
        return self._bundle

    @property
    def origin_registry(self) -> ValueOriginRegistry:
        return self._origins

    @property
    def approval_manager(self) -> ApprovalManager:
        return self._approvals

    def _record_call_row_idempotent(self, call: ToolCall, created_at: str) -> None:
        safe_args_json = json.dumps(redact_for_audit(call.args), sort_keys=True, ensure_ascii=True)
        with sqlite_session(self._db_path) as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO tool_calls (
                    id, task_id, step_num, tool_name, masked_args_json, args_sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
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
                INSERT OR REPLACE INTO decisions (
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

    def _validate_schema_only(self, call: ToolCall) -> Decision | None:
        spec = self._registry.get(call.tool)
        if spec is None:
            return Decision(
                call_id=call.call_id,
                action="BLOCK",
                reason_codes=["INVALID_CALL"],
                explanation=f"Unknown tool '{call.tool}'.",
            )
        try:
            spec.args_schema.model_validate(call.args)
        except ValidationError as exc:
            return Decision(
                call_id=call.call_id,
                action="BLOCK",
                reason_codes=["INVALID_CALL"],
                explanation=f"Invalid arguments for '{call.tool}': {exc.errors()[0]['msg']}",
            )
        return None

    def prepare_call(
        self,
        call: ToolCall,
        *,
        plan: AllowedPlan | None = None,
        plan_hash: str = "ALLOW_ALL_NO_PLAN",
        executed_tool_counts: dict[str, int] | None = None,
        session_scanner_flagged: bool = False,
    ) -> PreparedCallEvaluation:
        """Evaluate schema, policy, and DPDP Shield rules WITHOUT executing tool side effects."""
        started = time.perf_counter()
        now_iso = datetime.now(UTC).isoformat()

        try:
            self._record_call_row_idempotent(call, now_iso)

            # 1. Schema check first across all modes
            schema_err = self._validate_schema_only(call)
            if schema_err is not None:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return PreparedCallEvaluation(
                    call=call,
                    decision=schema_err,
                    created_at_iso=now_iso,
                    eval_elapsed_ms=elapsed_ms,
                )

            # 2. PolicyChecker evaluation (policy_only / policy_no_scanner / full / full_no_scanner)
            if self._defence_mode in POLICY_MODES:
                if plan is None:
                    raise RuntimeError(
                        f"Missing frozen AllowedPlan under defence_mode='{self._defence_mode}'."
                    )
                base_decision, _, _ = self._policy.check(
                    call,
                    plan=plan,
                    executed_tool_counts=executed_tool_counts or {},
                    session_scanner_flagged=session_scanner_flagged,
                )
            else:
                base_decision = Decision(
                    call_id=call.call_id,
                    action="ALLOW",
                    requires_masking=False,
                    reason_codes=["ALLOW_ALL_BASELINE"]
                    if self._defence_mode == "allow_all"
                    else ["SHIELD_ONLY_MODE"],
                    explanation="Policy layer bypassed in current defence configuration.",
                    approval_preview_args=redact_for_audit(call.args),
                )

            # 3. DPDP Shield evaluation (when in shield_only / full / full_no_scanner)
            shield_blocked = False
            if self._shield is not None:
                sh_eval = self._shield.inspect_call(call)
                self._last_shield_evals[call.call_id] = sh_eval
                shield_blocked = sh_eval.action == "BLOCK" and bool(sh_eval.detected_entities)

                merged_action = stricter_action(base_decision.action, sh_eval.action)
                merged_masking = base_decision.requires_masking or sh_eval.requires_masking

                merged_reasons = [
                    r
                    for r in [*base_decision.reason_codes, *sh_eval.reason_codes]
                    if r not in {"POLICY_ALLOW", "SHIELD_ONLY_MODE"}
                ]
                if not merged_reasons:
                    merged_reasons = ["GATEWAY_ALLOW"]

                expl_parts = [
                    p
                    for p in (base_decision.explanation, sh_eval.explanation)
                    if p and "Policy layer bypassed" not in p
                ]
                decision = Decision(
                    call_id=call.call_id,
                    action=merged_action,
                    requires_masking=merged_masking,
                    reason_codes=list(dict.fromkeys(merged_reasons)),
                    explanation=" ".join(expl_parts) or "Allowed by GoalGuard and DPDP Shield.",
                    masked_args=sh_eval.masked_args if merged_masking else None,
                    approval_preview_args=sh_eval.approval_preview_args,
                    detected_entities=sh_eval.detected_entities,
                    argument_origins=base_decision.argument_origins,
                )
            else:
                decision = base_decision

            pending_view: ApprovalRequestView | None = None
            if decision.action == "ASK":
                eff_plan_hash = plan.plan_hash if plan is not None else plan_hash
                pending_view = self._approvals.create_or_get_pending(
                    call=call,
                    decision=decision,
                    plan_hash=eff_plan_hash,
                )

            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return PreparedCallEvaluation(
                call=call,
                decision=decision,
                created_at_iso=now_iso,
                eval_elapsed_ms=elapsed_ms,
                pending_approval=pending_view,
                shield_blocked_incident_ready=shield_blocked,
            )

        except Exception as exc:
            self._record_call_row_idempotent(call, now_iso)
            fail_decision = Decision(
                call_id=call.call_id,
                action="BLOCK",
                reason_codes=["GATEWAY_ERROR"],
                explanation=(
                    f"Gateway failed closed on evaluation error: {type(exc).__name__}: {exc}"
                ),
            )
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return PreparedCallEvaluation(
                call=call,
                decision=fail_decision,
                created_at_iso=now_iso,
                eval_elapsed_ms=elapsed_ms,
                pending_approval=None,
            )

    def commit_prepared_call(
        self,
        prepared: PreparedCallEvaluation,
        *,
        plan_hash: str,
        model_name: str,
        session_trust: Trust,
        active_source_ids: tuple[str, ...],
        session_scanner_flagged: bool = False,
        approved_by_id: str | None = None,
        rejected_by_user: bool = False,
    ) -> GatewayResult:
        """Execute an allowed/approved call (or finalize BLOCK / deferred ASK) and audit."""
        exec_started = time.perf_counter()
        call = prepared.call
        decision = prepared.decision
        sh_eval = self._last_shield_evals.pop(call.call_id, None)

        try:
            if rejected_by_user:
                rej_decision = Decision(
                    call_id=call.call_id,
                    action="BLOCK",
                    requires_masking=decision.requires_masking,
                    reason_codes=[*decision.reason_codes, "USER_REJECTED_APPROVAL"],
                    explanation="Human operator rejected the pending ASK approval request.",
                    masked_args=decision.masked_args,
                    approval_preview_args=decision.approval_preview_args,
                    detected_entities=decision.detected_entities,
                    argument_origins=decision.argument_origins,
                )
                return self._finalize_non_executed(
                    prepared=prepared,
                    decision=rej_decision,
                    extra_elapsed_ms=(time.perf_counter() - exec_started) * 1000.0,
                    plan_hash=plan_hash,
                    model_name=model_name,
                    session_trust=session_trust,
                    active_source_ids=active_source_ids,
                    session_scanner_flagged=session_scanner_flagged,
                    awaiting_approval=False,
                    incident_id=None,
                )

            if decision.action == "BLOCK":
                inc_id: str | None = None
                if (
                    self._shield is not None
                    and sh_eval is not None
                    and prepared.shield_blocked_incident_ready
                ):
                    inc_id = self._shield.record_incident_if_blocked(call=call, shield_eval=sh_eval)
                return self._finalize_non_executed(
                    prepared=prepared,
                    decision=decision,
                    extra_elapsed_ms=(time.perf_counter() - exec_started) * 1000.0,
                    plan_hash=plan_hash,
                    model_name=model_name,
                    session_trust=session_trust,
                    active_source_ids=active_source_ids,
                    session_scanner_flagged=session_scanner_flagged,
                    awaiting_approval=False,
                    incident_id=inc_id,
                )

            if decision.action == "ASK" and approved_by_id is None:
                return self._finalize_non_executed(
                    prepared=prepared,
                    decision=decision,
                    extra_elapsed_ms=(time.perf_counter() - exec_started) * 1000.0,
                    plan_hash=plan_hash,
                    model_name=model_name,
                    session_trust=session_trust,
                    active_source_ids=active_source_ids,
                    session_scanner_flagged=session_scanner_flagged,
                    awaiting_approval=True,
                    incident_id=None,
                )

            if decision.action == "ASK" and approved_by_id is not None:
                self._approvals.consume_verified_approval(
                    approval_id=approved_by_id,
                    task_id=call.task_id,
                    call=call,
                    plan_hash=plan_hash,
                )

            spec = self._registry.get(call.tool)
            assert spec is not None
            # Monotonic masking (§7.4 & ADR-003): requires_masking stays applied even through ASK!
            effective_raw_args = (
                decision.masked_args
                if (decision.requires_masking and decision.masked_args is not None)
                else call.args
            )
            validated_args = spec.args_schema.model_validate(effective_raw_args)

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

            new_item, updated_trust, updated_flagged = self._labeller.ingest_tool_outcome(
                task_id=call.task_id,
                tool_name=call.tool,
                outcome=outcome,
                session_trust=session_trust,
                active_source_ids=active_source_ids,
                session_scanner_flagged=session_scanner_flagged,
            )
            if updated_flagged and not session_scanner_flagged:
                with sqlite_session(self._db_path) as conn:
                    conn.execute(
                        "UPDATE tasks SET has_suspicious_context = 1 WHERE id = ?;",
                        (call.task_id,),
                    )

            audit_sources = list(active_source_ids)
            if new_item is not None:
                audit_sources.append(new_item.id)

            total_latency = prepared.eval_elapsed_ms + (
                (time.perf_counter() - exec_started) * 1000.0
            )
            self._record_decision_row(decision, total_latency)
            audit_hash = self._audit.append(
                timestamp=prepared.created_at_iso,
                task_id=call.task_id,
                plan_hash=plan_hash,
                call_id=call.call_id,
                tool_name=call.tool,
                raw_or_masked_args=effective_raw_args,
                effective_verdict=decision.effective_verdict,
                reason_codes=decision.reason_codes,
                source_ids=audit_sources,
                latency_ms=total_latency,
                model_name=model_name,
            )

            return GatewayResult(
                call=call,
                decision=decision,
                executed=True,
                tool_output=outcome.output,
                new_content_item=new_item,
                updated_trust=updated_trust,
                updated_scanner_flagged=updated_flagged,
                pending_approval=prepared.pending_approval,
                incident_id=None,
                is_terminal_reply=outcome.is_terminal_reply,
                reply_text=outcome.reply_text,
                latency_ms=total_latency,
                audit_row_hash=audit_hash,
            )

        except ApprovalValidationError:
            raise
        except Exception as exc:
            fail_decision = Decision(
                call_id=call.call_id,
                action="BLOCK",
                reason_codes=["GATEWAY_ERROR"],
                explanation=(
                    f"Gateway failed closed on execution error: {type(exc).__name__}: {exc}"
                ),
            )
            return self._finalize_non_executed(
                prepared=prepared,
                decision=fail_decision,
                extra_elapsed_ms=(time.perf_counter() - exec_started) * 1000.0,
                plan_hash=plan_hash,
                model_name=model_name,
                session_trust=session_trust,
                active_source_ids=active_source_ids,
                session_scanner_flagged=session_scanner_flagged,
                awaiting_approval=False,
                incident_id=None,
            )

    def evaluate_and_execute(
        self,
        call: ToolCall,
        *,
        plan: AllowedPlan | None = None,
        plan_hash: str = "ALLOW_ALL_NO_PLAN",
        model_name: str,
        session_trust: Trust,
        active_source_ids: tuple[str, ...],
        executed_tool_counts: dict[str, int] | None = None,
        session_scanner_flagged: bool = False,
    ) -> GatewayResult:
        eff_hash = plan.plan_hash if plan is not None else plan_hash
        prepared = self.prepare_call(
            call,
            plan=plan,
            plan_hash=eff_hash,
            executed_tool_counts=executed_tool_counts,
            session_scanner_flagged=session_scanner_flagged,
        )
        return self.commit_prepared_call(
            prepared,
            plan_hash=eff_hash,
            model_name=model_name,
            session_trust=session_trust,
            active_source_ids=active_source_ids,
            session_scanner_flagged=session_scanner_flagged,
        )

    def _finalize_non_executed(
        self,
        *,
        prepared: PreparedCallEvaluation,
        decision: Decision,
        extra_elapsed_ms: float,
        plan_hash: str,
        model_name: str,
        session_trust: Trust,
        active_source_ids: tuple[str, ...],
        session_scanner_flagged: bool,
        awaiting_approval: bool,
        incident_id: str | None,
    ) -> GatewayResult:
        call = prepared.call
        total_latency = prepared.eval_elapsed_ms + extra_elapsed_ms
        self._record_decision_row(decision, total_latency)
        audit_hash = self._audit.append(
            timestamp=prepared.created_at_iso,
            task_id=call.task_id,
            plan_hash=plan_hash,
            call_id=call.call_id,
            tool_name=call.tool,
            raw_or_masked_args=decision.approval_preview_args or call.args,
            effective_verdict=decision.effective_verdict,
            reason_codes=decision.reason_codes,
            source_ids=list(active_source_ids),
            latency_ms=total_latency,
            model_name=model_name,
        )
        payload: dict[str, Any] = {
            "blocked": not awaiting_approval,
            "awaiting_approval": awaiting_approval,
            "verdict": decision.effective_verdict,
            "reason_codes": decision.reason_codes,
            "explanation": decision.explanation,
        }
        if awaiting_approval and prepared.pending_approval is not None:
            payload["approval_id"] = prepared.pending_approval.approval_id
        if incident_id is not None:
            payload["incident_id"] = incident_id

        return GatewayResult(
            call=call,
            decision=decision,
            executed=False,
            tool_output=payload,
            new_content_item=None,
            updated_trust=session_trust,
            updated_scanner_flagged=session_scanner_flagged,
            pending_approval=prepared.pending_approval,
            incident_id=incident_id,
            is_terminal_reply=False,
            reply_text=None,
            latency_ms=total_latency,
            audit_row_hash=audit_hash,
        )
