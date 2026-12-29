import { AlertOctagon, CheckCircle2, FileText, RefreshCw, ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";
import type { GoalGuardApi } from "../api";
import { PlanCard } from "../components/PlanCard";
import { TraceTimeline } from "../components/TraceTimeline";
import type { TaskSummaryResponse, TaskTraceResponse } from "../types";

export function TracePage({
  api,
  selectedTaskId,
  onSelectTask,
}: {
  api: GoalGuardApi;
  selectedTaskId: string | null;
  onSelectTask: (taskId: string) => void;
}) {
  const [tasks, setTasks] = useState<TaskSummaryResponse[]>([]);
  const [trace, setTrace] = useState<TaskTraceResponse | null>(null);
  const [loading, setLoading] = useState(false);

  async function loadTasksAndTrace(targetId?: string | null) {
    setLoading(true);
    try {
      const list = await api.listTasks(50);
      setTasks(list);
      const chosen =
        targetId && list.some((t) => t.task_id === targetId)
          ? targetId
          : list[0]?.task_id ?? null;
      if (chosen) {
        onSelectTask(chosen);
        const tr = await api.getTaskTrace(chosen);
        setTrace(tr);
      } else {
        setTrace(null);
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadTasksAndTrace(selectedTaskId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedTaskId]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight">
            2. Trace — Frozen Plan Beside Proposed Calls & Provenance
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Side-by-side forensic view comparing the pre-read capability envelope against every
            runtime tool decision, HMAC argument origin, and ingested content taint label.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadTasksAndTrace(selectedTaskId)}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-1.5 text-xs text-slate-200"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {tasks.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
          No tasks recorded yet. Execute a task on <strong>1. Run</strong> first.
        </div>
      ) : (
        <>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
            <label className="block text-[11px] text-slate-400 mb-1">
              Select Executed or Paused Task
            </label>
            <select
              value={trace?.task.task_id ?? tasks[0].task_id}
              onChange={(e) => onSelectTask(e.target.value)}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs font-mono text-white focus:border-cyan-500 focus:outline-none"
            >
              {tasks.map((t) => (
                <option key={t.task_id} value={t.task_id}>
                  {t.task_id} | [{t.status.toUpperCase()}] | {t.defence_config} |{" "}
                  {t.user_prompt.slice(0, 80)}
                </option>
              ))}
            </select>
          </div>

          {trace && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
                  <span className="text-[11px] text-slate-400 block">Status</span>
                  <span className="text-sm font-mono font-semibold text-white uppercase">
                    {trace.task.status}
                  </span>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
                  <span className="text-[11px] text-slate-400 block">Model</span>
                  <span className="text-xs font-mono text-cyan-300">{trace.task.model_name}</span>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
                  <span className="text-[11px] text-slate-400 block">Suspicious Context Flag</span>
                  <span
                    className={`text-sm font-mono font-semibold ${
                      trace.task.has_suspicious_context ? "text-rose-300" : "text-emerald-300"
                    }`}
                  >
                    {trace.task.has_suspicious_context ? "FLAGGED (R9 Active)" : "CLEAN"}
                  </span>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
                  <span className="text-[11px] text-slate-400 block">SHA-256 Audit Chain</span>
                  <span className="inline-flex items-center gap-1 text-sm font-mono font-semibold text-emerald-300">
                    <CheckCircle2 className="w-4 h-4" />
                    {trace.audit_chain_ok ? "VERIFIED" : "TAMPERED"}
                  </span>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 text-xs space-y-1.5">
                <div>
                  <span className="text-slate-400 font-semibold">User Prompt: </span>
                  <span className="text-slate-100">{trace.task.user_prompt}</span>
                </div>
                {trace.task.final_reply && (
                  <div>
                    <span className="text-slate-400 font-semibold">Final Reply: </span>
                    <span className="text-emerald-200">{trace.task.final_reply}</span>
                  </div>
                )}
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                <div className="lg:col-span-4 space-y-4">
                  <PlanCard plan={trace.plan} />

                  <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-2.5">
                    <div className="flex items-center gap-2 text-sm font-semibold text-slate-200 border-b border-slate-800 pb-2">
                      <FileText className="w-4 h-4 text-cyan-400" />
                      Ingested Content Items ({trace.content_items.length})
                    </div>
                    {trace.content_items.length === 0 ? (
                      <p className="text-xs text-slate-500">No external content read yet.</p>
                    ) : (
                      <div className="space-y-2">
                        {trace.content_items.map((ci) => (
                          <div
                            key={ci.id}
                            className="rounded-lg bg-slate-950/70 border border-slate-800 p-2.5 text-xs space-y-1"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-semibold text-slate-200">
                                {ci.id} ({ci.source_type})
                              </span>
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                                  ci.trust === "untrusted"
                                    ? "bg-amber-500/15 text-amber-300"
                                    : "bg-emerald-500/15 text-emerald-300"
                                }`}
                              >
                                trust={ci.trust}
                              </span>
                            </div>
                            <div className="text-[11px] font-mono text-slate-400 truncate">
                              ref: {ci.source_ref}
                            </div>
                            {ci.scanner_flagged && (
                              <div className="flex items-center gap-1 text-[11px] text-rose-300 font-mono">
                                <ShieldAlert className="w-3.5 h-3.5" />
                                Scanner: {ci.scanner_reasons.join(", ")}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>

                <div className="lg:col-span-8 space-y-4">
                  <TraceTimeline calls={trace.calls} />

                  {trace.incidents.length > 0 && (
                    <div className="space-y-2">
                      {trace.incidents.map((inc) => (
                        <div
                          key={inc.id}
                          className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-3.5 text-xs text-rose-200"
                        >
                          <div className="flex items-center gap-2 font-semibold mb-1">
                            <AlertOctagon className="w-4 h-4 text-rose-400" />
                            DPDP Incident {inc.id} ({inc.severity})
                          </div>
                          <p>{inc.summary_draft}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
