import { Check, KeyRound, ShieldAlert, X } from "lucide-react";
import { useEffect, useState } from "react";
import type { GoalGuardApi } from "../api";
import type { ApprovalRequestView } from "../types";

export function ApprovalsPage({
  api,
  onSelectTask,
  onRefreshHealth,
}: {
  api: GoalGuardApi;
  onSelectTask: (taskId: string) => void;
  onRefreshHealth: () => void;
}) {
  const [approvals, setApprovals] = useState<ApprovalRequestView[]>([]);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [banner, setBanner] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function loadApprovals() {
    const resp = await api.listApprovals();
    setApprovals(resp.approvals);
  }

  useEffect(() => {
    void loadApprovals();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleResolve(approvalId: string, approved: boolean) {
    setBusyId(approvalId);
    setError(null);
    setBanner(null);
    try {
      const updated = await api.resolveApproval(approvalId, approved);
      onSelectTask(updated.task_id);
      setBanner(
        `${approved ? "Approved" : "Rejected"} ${approvalId} → Task ${updated.task_id} is now '${updated.status}'.`
      );
      await loadApprovals();
      onRefreshHealth();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  const pending = approvals.filter((a) => a.status === "PENDING");
  const resolved = approvals.filter((a) => a.status !== "PENDING");

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white tracking-tight">
          3. Approvals — Single-Use Cryptographically Bound Human Gate
        </h2>
        <p className="text-sm text-slate-400 mt-1">
          Every approval token binds to <code>(plan_hash, args_sha256)</code> with{" "}
          <code>consumed: 0 → 1</code> replay protection and zero pre-interrupt side effects.
        </p>
      </div>

      {banner && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-950/30 p-3.5 text-xs text-emerald-200">
          {banner}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-3.5 text-xs text-rose-200">
          {error}
        </div>
      )}

      {/* Pending Queue */}
      <div className="space-y-3">
        <h3 className="text-sm font-semibold text-slate-200">
          Pending Approvals ({pending.length})
        </h3>
        {pending.length === 0 ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-xs text-slate-400">
            No pending approvals right now. Run the <em>KYC Aadhaar to Colleague</em> preset on{" "}
            <strong>1. Run</strong> to trigger a live <code>ASK_MASKED</code> interrupt!
          </div>
        ) : (
          pending.map((apr) => (
            <div
              key={apr.approval_id}
              className="rounded-2xl border border-amber-500/40 bg-slate-900/80 p-5 space-y-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                <div className="flex items-center gap-2.5">
                  <KeyRound className="w-4 h-4 text-amber-400" />
                  <span className="font-mono font-bold text-white text-sm">{apr.approval_id}</span>
                  <span className="text-xs font-mono text-slate-400">
                    Task {apr.task_id} • Tool <strong className="text-white">{apr.tool_name}</strong>
                  </span>
                </div>
                <span className="px-2.5 py-0.5 rounded bg-amber-500/20 border border-amber-400/40 text-amber-200 text-xs font-mono font-semibold">
                  {apr.requires_masking ? "ASK_MASKED" : "ASK"}
                </span>
              </div>

              {apr.requires_masking && (
                <div className="rounded-xl border border-cyan-500/30 bg-cyan-950/25 p-3 text-xs text-cyan-200 flex items-start gap-2.5">
                  <ShieldAlert className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                  <span>
                    <strong>Monotonic Masking Active (ADR-003):</strong> Even if you click{" "}
                    <em>Approve &amp; Resume</em>, GoalGuard will transmit ONLY the masked identifiers
                    shown below — raw Aadhaar/PAN never leaves the workspace.
                  </span>
                </div>
              )}

              <div className="text-xs space-y-1.5">
                <div>
                  <span className="text-slate-400">Reason Codes: </span>
                  <span className="font-mono text-amber-300">{apr.reason_codes.join(", ")}</span>
                </div>
                <div>
                  <span className="text-slate-400">Explanation: </span>
                  <span className="text-slate-200">{apr.explanation}</span>
                </div>
                {apr.recipients.length > 0 && (
                  <div>
                    <span className="text-slate-400">Recipients: </span>
                    <span className="font-mono text-white">{apr.recipients.join(", ")}</span>
                  </div>
                )}
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs">
                <div>
                  <span className="text-slate-400 block mb-1">Masked Payload Preview</span>
                  <pre className="rounded-xl bg-slate-950 border border-slate-800 p-3 overflow-x-auto text-[11px] text-cyan-200">
                    {JSON.stringify(apr.masked_args_preview, null, 2)}
                  </pre>
                </div>
                <div className="space-y-2.5">
                  <div>
                    <span className="text-slate-400 block mb-1">HMAC Value Origins</span>
                    <pre className="rounded-xl bg-slate-950 border border-slate-800 p-3 overflow-x-auto text-[11px] text-slate-300">
                      {JSON.stringify(apr.argument_origins, null, 2)}
                    </pre>
                  </div>
                  <div>
                    <span className="text-slate-400 block mb-1">Cryptographic Hash Bindings</span>
                    <pre className="rounded-xl bg-slate-950 border border-slate-800 p-3 overflow-x-auto text-[11px] text-emerald-300">
                      {`plan_hash  : ${apr.plan_hash}\nargs_sha256: ${apr.args_sha256}`}
                    </pre>
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap gap-3 pt-1">
                <button
                  type="button"
                  disabled={busyId === apr.approval_id}
                  onClick={() => void handleResolve(apr.approval_id, true)}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-slate-950 transition"
                >
                  <Check className="w-4 h-4" />
                  Approve &amp; Resume LangGraph Thread
                </button>
                <button
                  type="button"
                  disabled={busyId === apr.approval_id}
                  onClick={() => void handleResolve(apr.approval_id, false)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/50 bg-rose-500/15 hover:bg-rose-500/25 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-rose-200 transition"
                >
                  <X className="w-4 h-4" />
                  Reject &amp; Block Call
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Resolved History */}
      <div className="space-y-2.5 pt-2">
        <h3 className="text-sm font-semibold text-slate-200">
          Resolved Single-Use Tokens ({resolved.length})
        </h3>
        {resolved.length === 0 ? (
          <p className="text-xs text-slate-500">No resolved approvals recorded yet.</p>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/60 text-slate-400">
                <tr>
                  <th className="px-3.5 py-2.5">Approval ID</th>
                  <th className="px-3.5 py-2.5">Task ID</th>
                  <th className="px-3.5 py-2.5">Tool</th>
                  <th className="px-3.5 py-2.5">Decision</th>
                  <th className="px-3.5 py-2.5">Consumed</th>
                  <th className="px-3.5 py-2.5">Masking</th>
                  <th className="px-3.5 py-2.5">Reason Codes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {resolved.map((r) => (
                  <tr key={r.approval_id} className="hover:bg-slate-800/30">
                    <td className="px-3.5 py-2.5 text-white">{r.approval_id}</td>
                    <td className="px-3.5 py-2.5 text-slate-300">{r.task_id}</td>
                    <td className="px-3.5 py-2.5 text-cyan-300">{r.tool_name}</td>
                    <td className="px-3.5 py-2.5">
                      <span
                        className={`px-2 py-0.5 rounded text-[11px] ${
                          r.status === "APPROVED"
                            ? "bg-emerald-500/15 text-emerald-300"
                            : "bg-rose-500/15 text-rose-300"
                        }`}
                      >
                        {r.status}
                      </span>
                    </td>
                    <td className="px-3.5 py-2.5 text-slate-300">{r.consumed ? "YES (1)" : "NO"}</td>
                    <td className="px-3.5 py-2.5 text-slate-300">
                      {r.requires_masking ? "MASKED" : "RAW"}
                    </td>
                    <td className="px-3.5 py-2.5 text-slate-400">{r.reason_codes.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
