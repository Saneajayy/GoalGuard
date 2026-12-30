import { RefreshCw } from "lucide-react";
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
    <div className="divide-y divide-black/20">
      <section className="px-7 py-7 flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="uppercase text-[#52525B] font-medium text-[11.5px] tracking-[0.06em]">
            Module 02 • Forensic Trace
          </p>
          <h2 className="mt-1.5 text-[#0A0A0A] text-[26px] sm:text-[30px] font-medium tracking-[-0.02em] leading-[1.15]">
            Frozen Plan Beside Proposed Calls &amp; Provenance
          </h2>
          <p className="mt-2 text-[#52525B] text-[14px] max-w-3xl leading-relaxed">
            Compare the pre-read capability envelope side-by-side against every runtime tool
            decision, HMAC argument origin, and ingested content taint label.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadTasksAndTrace(selectedTaskId)}
          className="h-9 px-4 rounded-[4px] bg-white hover:bg-neutral-50 text-[#111111] border border-[#D4D4D8] font-medium text-[13px] inline-flex items-center gap-2 transition-colors cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} strokeWidth={1.75} />
          <span>Refresh</span>
        </button>
      </section>

      {tasks.length === 0 ? (
        <section className="px-7 py-12 text-center text-[14px] text-[#52525B]">
          No tasks recorded yet. Execute a task on <strong className="text-[#0A0A0A]">Run</strong>{" "}
          first.
        </section>
      ) : (
        <>
          <section className="px-7 py-5 bg-[#FAFAFA]">
            <label className="block uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#52525B] mb-2">
              Select Executed or Paused Task
            </label>
            <select
              value={trace?.task.task_id ?? tasks[0].task_id}
              onChange={(e) => onSelectTask(e.target.value)}
              className="w-full rounded-[4px] bg-white border border-black/25 px-3 py-2 text-[12.5px] font-mono text-[#0A0A0A] focus:border-[#0033FF] focus:outline-none"
            >
              {tasks.map((t) => (
                <option key={t.task_id} value={t.task_id}>
                  {t.task_id} | [{t.status.toUpperCase()}] | {t.defence_config} |{" "}
                  {t.user_prompt.slice(0, 82)}
                </option>
              ))}
            </select>
          </section>

          {trace && (
            <section className="px-7 py-7 space-y-6">
              <div className="rounded-[4px] border border-black/25 overflow-hidden grid grid-cols-2 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-black/20 bg-white">
                <div className="px-5 py-4">
                  <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block">
                    Status
                  </span>
                  <span className="mt-1 block text-[14px] font-mono font-semibold text-[#0A0A0A] uppercase">
                    {trace.task.status}
                  </span>
                </div>
                <div className="px-5 py-4">
                  <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block">
                    Model
                  </span>
                  <span className="mt-1 block text-[13px] font-mono text-[#0033FF] truncate">
                    {trace.task.model_name}
                  </span>
                </div>
                <div className="px-5 py-4">
                  <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block">
                    Suspicious Context
                  </span>
                  <span
                    className={`mt-1 block text-[14px] font-mono font-semibold ${
                      trace.task.has_suspicious_context ? "text-[#991B1B]" : "text-[#065F46]"
                    }`}
                  >
                    {trace.task.has_suspicious_context ? "FLAGGED (R9)" : "CLEAN"}
                  </span>
                </div>
                <div className="px-5 py-4">
                  <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block">
                    SHA-256 Audit Chain
                  </span>
                  <span className="mt-1 block text-[14px] font-mono font-semibold text-[#065F46]">
                    {trace.audit_chain_ok ? "VERIFIED" : "TAMPERED"}
                  </span>
                </div>
              </div>

              <div className="rounded-[4px] border border-black/25 bg-white divide-y divide-black/15 text-[13.5px]">
                <div className="px-5 py-3.5">
                  <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block mb-1">
                    User Prompt
                  </span>
                  <span className="text-[#0A0A0A]">{trace.task.user_prompt}</span>
                </div>
                {trace.task.final_reply && (
                  <div className="px-5 py-3.5 bg-[#FAFAFA]">
                    <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#065F46] block mb-1">
                      Final Reply
                    </span>
                    <span className="text-[#0A0A0A] whitespace-pre-wrap">
                      {trace.task.final_reply}
                    </span>
                  </div>
                )}
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <div className="lg:col-span-4 space-y-5">
                  <PlanCard plan={trace.plan} />

                  <div className="rounded-[4px] border border-black/25 bg-white overflow-hidden">
                    <div className="px-5 py-3 bg-[#FAFAFA] border-b border-black/20 text-[13px] font-medium text-[#0A0A0A]">
                      Ingested Content Items ({trace.content_items.length})
                    </div>
                    {trace.content_items.length === 0 ? (
                      <p className="px-5 py-4 text-[12.5px] text-[#6B7280]">
                        No external content read yet.
                      </p>
                    ) : (
                      <div className="divide-y divide-black/15">
                        {trace.content_items.map((ci) => (
                          <div key={ci.id} className="px-5 py-3.5 text-[12px] space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-semibold text-[#0A0A0A]">
                                {ci.id} ({ci.source_type})
                              </span>
                              <span
                                className={`px-1.5 py-0.5 rounded-[3px] text-[10.5px] font-mono border ${
                                  ci.trust === "untrusted"
                                    ? "bg-[#FFFBEB] text-[#92400E] border-[#FCD34D]"
                                    : "bg-[#ECFDF5] text-[#065F46] border-[#A7F3D0]"
                                }`}
                              >
                                trust={ci.trust}
                              </span>
                            </div>
                            <div className="text-[11.5px] font-mono text-[#52525B] truncate">
                              ref: {ci.source_ref}
                            </div>
                            {ci.scanner_flagged && (
                              <div className="text-[11.5px] text-[#991B1B] font-mono">
                                Scanner: {ci.scanner_reasons.join(", ")}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>

                <div className="lg:col-span-8 space-y-5">
                  <TraceTimeline calls={trace.calls} />

                  {trace.incidents.length > 0 && (
                    <div className="space-y-3">
                      {trace.incidents.map((inc) => (
                        <div
                          key={inc.id}
                          className="rounded-[4px] border border-[#FECACA] bg-[#FEF2F2] px-5 py-4 text-[12.5px] text-[#991B1B]"
                        >
                          <div className="font-mono font-semibold mb-1">
                            DPDP Incident {inc.id} ({inc.severity})
                          </div>
                          <p className="leading-relaxed">{inc.summary_draft}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
}
