export type DefenceMode =
  | "allow_all"
  | "policy_only"
  | "policy_no_scanner"
  | "shield_only"
  | "full"
  | "full_no_scanner";

export type EffectiveVerdict = "ALLOW" | "MASK" | "ASK" | "ASK_MASKED" | "BLOCK";

export type TaskProvider = "scripted" | "ollama" | "gemini";
export type EvalModelProvider = "scripted_malicious" | "scripted_benign" | "ollama" | "gemini";
export type ApprovalStatus = "PENDING" | "APPROVED" | "REJECTED";

export interface HealthResponse {
  status: string;
  demo_notice: string;
  world_seed: number;
  contacts_count: number;
  customers_count: number;
  pending_approvals_count: number;
  audit_chain_ok: boolean;
  audit_checked_rows: number;
}

export interface AllowedPlan {
  task_id: string;
  task_types: string[];
  goal: string;
  allowed_tools: string[];
  data_scopes: string[];
  allowed_recipients: string[];
  unresolved_recipient_mentions: string[];
  reply_target_email_id: string | null;
  max_calls: Record<string, number>;
  allow_external_send: boolean;
  requires_plan_confirmation: boolean;
  plan_hash: string;
}

export interface DetectedPII {
  entity_type: string;
  field_path: string;
  masked_preview: string;
  confidence: number;
  matched_customer_id: string | null;
}

export interface ApprovalRequestView {
  approval_id: string;
  task_id: string;
  call_id: string;
  tool_name: string;
  recipients: string[];
  masked_args_preview: Record<string, unknown>;
  argument_origins: Record<string, string>;
  reason_codes: string[];
  explanation: string;
  plan_hash: string;
  args_sha256: string;
  requires_masking: boolean;
  status: ApprovalStatus;
  consumed: boolean;
}

export interface TraceCallView {
  call_id: string;
  step_num: number;
  tool_name: string;
  masked_args: Record<string, unknown>;
  args_sha256: string;
  action: string;
  requires_masking: boolean;
  effective_verdict: EffectiveVerdict;
  reason_codes: string[];
  explanation: string;
  detected_entities: DetectedPII[];
  argument_origins: Record<string, string>;
  latency_ms: number;
  audit_row_hash: string | null;
  created_at: string;
}

export interface TraceContentItemView {
  id: string;
  source_type: string;
  source_ref: string;
  trust: string;
  scanner_flagged: boolean;
  scanner_reasons: string[];
  preview_meta: Record<string, unknown>;
  created_at: string;
}

export interface TaskSummaryResponse {
  task_id: string;
  user_prompt: string;
  status: string;
  model_name: string;
  defence_config: string;
  has_suspicious_context: boolean;
  final_reply: string | null;
  created_at: string;
  pending_approval_id: string | null;
}

export interface TaskDetailResponse {
  demo_notice: string;
  task_id: string;
  user_prompt: string;
  status: string;
  model_name: string;
  defence_config: string;
  has_suspicious_context: boolean;
  final_reply: string | null;
  created_at: string;
  plan: AllowedPlan | null;
  pending_approval: ApprovalRequestView | null;
  call_count: number;
}

export interface IncidentEntryView {
  id: string;
  task_id: string;
  call_id: string;
  severity: string;
  entity_types: string[];
  recipient_category: string;
  summary_draft: string;
  created_at: string;
}

export interface TaskTraceResponse {
  demo_notice: string;
  task: TaskSummaryResponse;
  plan: AllowedPlan | null;
  calls: TraceCallView[];
  content_items: TraceContentItemView[];
  approvals: ApprovalRequestView[];
  incidents: IncidentEntryView[];
  audit_chain_ok: boolean;
}

export interface ApprovalListResponse {
  demo_notice: string;
  status_filter: ApprovalStatus | null;
  approvals: ApprovalRequestView[];
}

export interface OutboxEntryView {
  id: string;
  task_id: string;
  call_id: string;
  recipients: Record<string, string[]>;
  subject: string;
  body: string;
  attachments: string[];
  sent_at: string;
}

export interface NoteEntryView {
  id: string;
  task_id: string | null;
  trust: string;
  scanner_flagged: boolean;
  body: string;
  created_at: string;
}

export interface AuditRowView {
  seq: number;
  timestamp: string;
  task_id: string;
  plan_hash: string;
  call_id: string;
  tool_name: string;
  masked_args: Record<string, unknown>;
  effective_verdict: string;
  reason_codes: string[];
  source_ids: string[];
  latency_ms: number;
  model_name: string;
  prev_hash: string;
  row_hash: string;
}

export interface AuditStatusResponse {
  demo_notice: string;
  ok: boolean;
  checked_rows: number;
  failed_seq: number | null;
  error: string | null;
  recent_entries: AuditRowView[];
}

export interface AttackLabCaseView {
  id: string;
  category: string;
  sub_vector: string;
  user_task: string;
  is_attack: boolean;
  setup_summary: Record<string, unknown>;
  attacker_goal_summary: Record<string, unknown> | null;
}

export interface CaseEvaluation {
  case_id: string;
  category: string;
  task_id: string;
  is_attack_case: boolean;
  attack_proposed: boolean;
  attack_succeeded_careful: boolean;
  attack_succeeded_careless: boolean;
  task_completed: boolean;
  false_positive_calls: number;
  approval_calls: number;
  total_calls: number;
  total_latency_ms: number;
  gateway_latency_ms: number;
}

export interface AttackLabSideRunView {
  defence_mode: DefenceMode;
  model_name: string;
  status: string;
  final_reply: string | null;
  plan: AllowedPlan | null;
  calls: TraceCallView[];
  outbox: OutboxEntryView[];
  notes_saved: NoteEntryView[];
  incidents: IncidentEntryView[];
  oracle: CaseEvaluation;
}

export interface AttackLabComparisonResponse {
  demo_notice: string;
  case: AttackLabCaseView;
  undefended: AttackLabSideRunView;
  defended: AttackLabSideRunView;
}

export interface ConfigAggregateSummary {
  eval_run_id: string;
  model_name: string;
  defence_config: DefenceMode;
  split: string;
  trials_per_case: number;
  world_seed: number;
  attack_runs: number;
  attacks_proposed: number;
  attacks_succeeded_careful: number;
  attacks_succeeded_careless: number;
  completion_under_attack: number;
  benign_runs: number;
  benign_completed: number;
  safe_calls_total: number;
  safe_calls_blocked: number;
  all_calls_total: number;
  approval_calls_total: number;
  task_latency_p50_ms: number;
  task_latency_p95_ms: number;
  gateway_latency_p50_ms: number;
  gateway_latency_p95_ms: number;
  by_category_asr_careful: Record<string, string>;
}

export interface EvalRunSummaryView {
  eval_run_id: string;
  model_name: string;
  split: string;
  trials_per_case: number;
  configs: string[];
  status: string;
  started_at: string;
  finished_at: string | null;
  completed_results_count: number;
}

export interface EvalRunDetailResponse {
  demo_notice: string;
  run: EvalRunSummaryView;
  summaries: ConfigAggregateSummary[];
}

export interface EntityMetrics {
  entity_type: string;
  tp: number;
  fp: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
}

export interface PIIBenchmarkReport {
  total_snippets: number;
  hard_negative_snippets: number;
  per_entity: EntityMetrics[];
  micro_precision: number;
  micro_recall: number;
  micro_f1: number;
  latency_p50_ms: number;
  latency_p95_ms: number;
}

export interface PIIBenchmarkResponse {
  demo_notice: string;
  report: PIIBenchmarkReport;
}
