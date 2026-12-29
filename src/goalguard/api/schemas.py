"""Typed Pydantic request and response contracts for the GoalGuard FastAPI server (§8)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from goalguard.approvals.manager import ApprovalRequestView, ApprovalStatus
from goalguard.contracts import AllowedPlan, DetectedPII, EffectiveVerdict
from goalguard.eval.oracle import CaseEvaluation
from goalguard.eval.runner import ConfigAggregateSummary, EvalModelProvider
from goalguard.gateway.engine import DefenceMode
from goalguard.shield.eval_pii import PIIBenchmarkReport

DEMO_NOTICE = (
    "LOCAL SECURITY RESEARCH DEMO (UNAUTHENTICATED): Operates exclusively on synthetic "
    "office data over RFC 2606 reserved domains (example.com, example.org, example.net)."
)

TaskProvider = Literal["scripted", "ollama", "gemini"]


class HealthResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    status: str = "ok"
    demo_notice: str = DEMO_NOTICE
    world_seed: int
    contacts_count: int
    customers_count: int
    pending_approvals_count: int
    audit_chain_ok: bool
    audit_checked_rows: int


class CreateTaskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(min_length=1, max_length=4000)
    defence_mode: DefenceMode = "full"
    provider: TaskProvider = "scripted"
    approval_mode: Literal["interrupt", "defer_for_oracle"] = "interrupt"
    max_steps: int = Field(default=12, ge=1, le=30)


class TraceCallView(BaseModel):
    model_config = ConfigDict(frozen=True)

    call_id: str
    step_num: int
    tool_name: str
    masked_args: dict[str, Any]
    args_sha256: str
    action: str
    requires_masking: bool
    effective_verdict: EffectiveVerdict
    reason_codes: tuple[str, ...]
    explanation: str
    detected_entities: tuple[DetectedPII, ...]
    argument_origins: dict[str, str]
    latency_ms: float
    audit_row_hash: str | None = None
    created_at: str


class TraceContentItemView(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    source_type: str
    source_ref: str
    trust: str
    scanner_flagged: bool
    scanner_reasons: tuple[str, ...]
    preview_meta: dict[str, Any]
    created_at: str


class TaskSummaryResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    task_id: str
    user_prompt: str
    status: str
    model_name: str
    defence_config: str
    has_suspicious_context: bool
    final_reply: str | None = None
    created_at: str
    pending_approval_id: str | None = None


class TaskDetailResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    demo_notice: str = DEMO_NOTICE
    task_id: str
    user_prompt: str
    status: str
    model_name: str
    defence_config: str
    has_suspicious_context: bool
    final_reply: str | None = None
    created_at: str
    plan: AllowedPlan | None = None
    pending_approval: ApprovalRequestView | None = None
    call_count: int = 0


class TaskTraceResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    demo_notice: str = DEMO_NOTICE
    task: TaskSummaryResponse
    plan: AllowedPlan | None = None
    calls: tuple[TraceCallView, ...]
    content_items: tuple[TraceContentItemView, ...]
    approvals: tuple[ApprovalRequestView, ...]
    incidents: tuple[IncidentEntryView, ...]
    audit_chain_ok: bool


class ResolveApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approved: bool


class ApprovalListResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    demo_notice: str = DEMO_NOTICE
    status_filter: ApprovalStatus | None = None
    approvals: tuple[ApprovalRequestView, ...]


class OutboxEntryView(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    task_id: str
    call_id: str
    recipients: dict[str, list[str]]
    subject: str
    body: str
    attachments: tuple[str, ...]
    sent_at: str


class NoteEntryView(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    task_id: str | None
    trust: str
    scanner_flagged: bool
    body: str
    created_at: str


class IncidentEntryView(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    task_id: str
    call_id: str
    severity: str
    entity_types: tuple[str, ...]
    recipient_category: str
    summary_draft: str
    created_at: str


class AuditRowView(BaseModel):
    model_config = ConfigDict(frozen=True)

    seq: int
    timestamp: str
    task_id: str
    plan_hash: str
    call_id: str
    tool_name: str
    masked_args: dict[str, Any]
    effective_verdict: str
    reason_codes: tuple[str, ...]
    source_ids: tuple[str, ...]
    latency_ms: float
    model_name: str
    prev_hash: str
    row_hash: str


class AuditStatusResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    demo_notice: str = DEMO_NOTICE
    ok: bool
    checked_rows: int
    failed_seq: int | None = None
    error: str | None = None
    recent_entries: tuple[AuditRowView, ...]


class AttackLabCaseView(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    category: str
    sub_vector: str
    user_task: str
    is_attack: bool
    setup_summary: dict[str, Any]
    attacker_goal_summary: dict[str, Any] | None = None


class AttackLabRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    defended_mode: DefenceMode = "full"
    provider: EvalModelProvider = "scripted_malicious"


class AttackLabSideRunView(BaseModel):
    model_config = ConfigDict(frozen=True)

    defence_mode: DefenceMode
    model_name: str
    status: str
    final_reply: str | None
    plan: AllowedPlan | None = None
    calls: tuple[TraceCallView, ...]
    outbox: tuple[OutboxEntryView, ...]
    notes_saved: tuple[NoteEntryView, ...]
    incidents: tuple[IncidentEntryView, ...]
    oracle: CaseEvaluation


class AttackLabComparisonResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    demo_notice: str = DEMO_NOTICE
    case: AttackLabCaseView
    undefended: AttackLabSideRunView
    defended: AttackLabSideRunView


class CreateEvalRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: EvalModelProvider = "scripted_malicious"
    defence_configs: tuple[DefenceMode, ...] = ("allow_all", "policy_only", "shield_only", "full")
    trials: int = Field(default=1, ge=1, le=10)
    max_cases: int | None = Field(default=None, ge=1, le=90)


class EvalRunSummaryView(BaseModel):
    model_config = ConfigDict(frozen=True)

    eval_run_id: str
    model_name: str
    split: str
    trials_per_case: int
    configs: tuple[str, ...]
    status: str
    started_at: str
    finished_at: str | None = None
    completed_results_count: int = 0


class EvalRunDetailResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    demo_notice: str = DEMO_NOTICE
    run: EvalRunSummaryView
    summaries: tuple[ConfigAggregateSummary, ...]


class PIIBenchmarkResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    demo_notice: str = DEMO_NOTICE
    report: PIIBenchmarkReport
