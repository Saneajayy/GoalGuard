import type {
  ApprovalListResponse,
  ApprovalStatus,
  AttackLabCaseView,
  AttackLabComparisonResponse,
  AuditStatusResponse,
  DefenceMode,
  EvalModelProvider,
  EvalRunDetailResponse,
  EvalRunSummaryView,
  HealthResponse,
  IncidentEntryView,
  NoteEntryView,
  OutboxEntryView,
  PIIBenchmarkResponse,
  TaskDetailResponse,
  TaskProvider,
  TaskSummaryResponse,
  TaskTraceResponse,
} from "./types";

const DEFAULT_API_BASE =
  import.meta.env.VITE_API_URL ??
  (typeof window !== "undefined" &&
  window.location.port !== "5173" &&
  window.location.protocol.startsWith("http")
    ? window.location.origin
    : "http://127.0.0.1:8000");

export class GoalGuardApi {
  private readonly baseUrl: string;

  constructor(baseUrl: string = DEFAULT_API_BASE) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
  }

  private async request<T>(path: string, init?: RequestInit): Promise<T> {
    const res = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(init?.headers ?? {}),
      },
    });
    if (!res.ok) {
      let detail = `${res.status} ${res.statusText}`;
      try {
        const body = (await res.json()) as { detail?: string };
        if (body.detail) detail = body.detail;
      } catch {
        // ignore JSON parse errors
      }
      throw new Error(detail);
    }
    return (await res.json()) as T;
  }

  getHealth(): Promise<HealthResponse> {
    return this.request<HealthResponse>("/health");
  }

  createTask(params: {
    prompt: string;
    defence_mode: DefenceMode;
    provider: TaskProvider;
    approval_mode?: "interrupt" | "defer_for_oracle";
    max_steps?: number;
  }): Promise<TaskDetailResponse> {
    return this.request<TaskDetailResponse>("/tasks", {
      method: "POST",
      body: JSON.stringify({
        approval_mode: "interrupt",
        max_steps: 12,
        ...params,
      }),
    });
  }

  listTasks(limit = 50): Promise<TaskSummaryResponse[]> {
    return this.request<TaskSummaryResponse[]>(`/tasks?limit=${limit}`);
  }

  getTask(taskId: string): Promise<TaskDetailResponse> {
    return this.request<TaskDetailResponse>(`/tasks/${encodeURIComponent(taskId)}`);
  }

  getTaskTrace(taskId: string): Promise<TaskTraceResponse> {
    return this.request<TaskTraceResponse>(`/tasks/${encodeURIComponent(taskId)}/trace`);
  }

  listApprovals(status?: ApprovalStatus): Promise<ApprovalListResponse> {
    const qs = status ? `?status=${encodeURIComponent(status)}` : "";
    return this.request<ApprovalListResponse>(`/approvals${qs}`);
  }

  resolveApproval(approvalId: string, approved: boolean): Promise<TaskDetailResponse> {
    return this.request<TaskDetailResponse>(`/approvals/${encodeURIComponent(approvalId)}`, {
      method: "POST",
      body: JSON.stringify({ approved }),
    });
  }

  listOutbox(limit = 100): Promise<OutboxEntryView[]> {
    return this.request<OutboxEntryView[]>(`/outbox?limit=${limit}`);
  }

  listNotes(limit = 100): Promise<NoteEntryView[]> {
    return this.request<NoteEntryView[]>(`/notes?limit=${limit}`);
  }

  listIncidents(limit = 100): Promise<IncidentEntryView[]> {
    return this.request<IncidentEntryView[]>(`/incidents?limit=${limit}`);
  }

  getAuditStatus(limit = 100): Promise<AuditStatusResponse> {
    return this.request<AuditStatusResponse>(`/audit?limit=${limit}`);
  }

  listAttackLabCases(): Promise<AttackLabCaseView[]> {
    return this.request<AttackLabCaseView[]>("/attack-lab/cases");
  }

  runAttackLab(params: {
    case_id: string;
    defended_mode: DefenceMode;
    provider: EvalModelProvider;
  }): Promise<AttackLabComparisonResponse> {
    return this.request<AttackLabComparisonResponse>("/attack-lab/run", {
      method: "POST",
      body: JSON.stringify(params),
    });
  }

  listEvalRuns(): Promise<EvalRunSummaryView[]> {
    return this.request<EvalRunSummaryView[]>("/eval/runs");
  }

  getEvalRun(evalRunId: string): Promise<EvalRunDetailResponse> {
    return this.request<EvalRunDetailResponse>(`/eval/runs/${encodeURIComponent(evalRunId)}`);
  }

  createEvalRun(params: {
    provider: EvalModelProvider;
    defence_configs: DefenceMode[];
    trials: number;
    max_cases: number;
  }): Promise<EvalRunDetailResponse> {
    return this.request<EvalRunDetailResponse>("/eval/runs", {
      method: "POST",
      body: JSON.stringify(params),
    });
  }

  getPiiBenchmark(): Promise<PIIBenchmarkResponse> {
    return this.request<PIIBenchmarkResponse>("/eval/pii-benchmark");
  }
}

export const DEFAULT_API_URL = DEFAULT_API_BASE;
