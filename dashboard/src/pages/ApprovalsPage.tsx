import { Check, X } from "lucide-react";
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
        `${approved ? "Approved" : "Rejected"} ${approvalId} → Task ${updated.task_id} status: '${updated.status}'.`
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
    <div className="divide-y divide-black/20">
      <section className="px-7 py-7">
        <p className="uppercase text-[#52525B] font-medium text-[11.5px] tracking-[0.06em]">
          Module 03 • Human-in-the-Loop Gate
        </p>
        <h2 className="mt-1.5 text-[#0A0A0A] text-[26px] sm:text-[30px] font-medium tracking-[-0.02em] leading-[1.15]">
          Single-Use Cryptographically Bound Approvals
        </h2>
        <p className="mt-2 text-[#52525B] text-[14px] max-w-3xl leading-relaxed">
          Every approval token binds to <code className="text-[#0A0A0A]">(plan_hash, args_sha256)</code>{" "}
          with <code className="text-[#0A0A0A]">consumed: 0 → 1</code> replay protection and zero
          pre-interrupt side effects.
        </p>
      </section>

      {(banner || error) && (
        <section className="px-7 py-4 bg-[#FAFAFA]">
          {banner && (
            <div className="rounded-[4px] border border-[#A7F3D0] bg-[#ECFDF5] px-4 py-3 text-[12.5px] text-[#065F46]">
              {banner}
            </div>
          )}
          {error && (
            <div className="rounded-[4px] border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-[12.5px] text-[#991B1B]">
              {error}
            </div>
          )}
        </section>
      )}

      {/* Pending Queue */}
      <section className="px-7 py-6 space-y-4">
        <div className="flex items-center justify-between">
          <span className="uppercase text-[11px] font-medium tracking-[0.06em] text-[#52525B]">
            Pending Approval Requests ({pending.length})
          </span>
        </div>

        {pending.length === 0 ? (
          <div className="rounded-[4px] border border-black/25 bg-[#FAFAFA] px-5 py-6 text-[13px] text-[#52525B]">
            No pending approvals right now. Run the{" "}
            <strong className="text-[#0A0A0A]">KYC Aadhaar to Colleague</strong> preset on{" "}
            <strong className="text-[#0A0A0A]">Run</strong> to trigger a live{" "}
            <code className="text-[#0A0A0A]">ASK_MASKED</code> interrupt.
          </div>
        ) : (
          <div className="space-y-5">
            {pending.map((apr) => (
              <div
                key={apr.approval_id}
                className="rounded-[4px] border border-black/30 bg-white overflow-hidden divide-y divide-black/15"
              >
                <div className="px-5 py-3.5 bg-[#FAFAFA] flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-3">
                    <span className="font-mono font-bold text-[#0A0A0A] text-[14px]">
                      {apr.approval_id}
                    </span>
                    <span className="text-[12.5px] font-mono text-[#52525B]">
                      Task {apr.task_id} • Tool{" "}
                      <strong className="text-[#0A0A0A]">{apr.tool_name}</strong>
                    </span>
                  </div>
                  <span className="px-2 py-0.5 rounded-[3px] bg-[#FFFBEB] border border-[#F59E0B] text-[#92400E] text-[11px] font-mono font-semibold">
                    {apr.requires_masking ? "ASK_MASKED" : "ASK"}
                  </span>
                </div>

                {apr.requires_masking && (
                  <div className="px-5 py-3 bg-[#EFF6FF] text-[12.5px] text-[#1E3A8A]">
                    <strong className="text-[#0033FF]">Monotonic Masking Active (ADR-003):</strong>{" "}
                    Even if you click <em>Approve &amp; Resume</em>, GoalGuard will transmit ONLY the
                    masked identifiers shown below — raw Aadhaar/PAN never leaves the workspace.
                  </div>
                )}

                <div className="px-5 py-4 text-[13px] space-y-1.5">
                  <div>
                    <span className="text-[#6B7280]">Reason Codes: </span>
                    <span className="font-mono text-[#92400E]">{apr.reason_codes.join(", ")}</span>
                  </div>
                  <div>
                    <span className="text-[#6B7280]">Explanation: </span>
                    <span className="text-[#0A0A0A]">{apr.explanation}</span>
                  </div>
                  {apr.recipients.length > 0 && (
                    <div>
                      <span className="text-[#6B7280]">Recipients: </span>
                      <span className="font-mono text-[#0A0A0A]">{apr.recipients.join(", ")}</span>
                    </div>
                  )}
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-black/15 text-[12px]">
                  <div className="p-5">
                    <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block mb-2">
                      Masked Payload Preview
                    </span>
                    <pre className="rounded-[4px] bg-[#FAFAFA] border border-black/20 p-3 overflow-x-auto text-[11.5px] text-[#0A0A0A]">
                      {JSON.stringify(apr.masked_args_preview, null, 2)}
                    </pre>
                  </div>
                  <div className="p-5 space-y-4">
                    <div>
                      <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block mb-2">
                        HMAC Value Origins
                      </span>
                      <pre className="rounded-[4px] bg-[#FAFAFA] border border-black/20 p-3 overflow-x-auto text-[11.5px] text-[#18181B]">
                        {JSON.stringify(apr.argument_origins, null, 2)}
                      </pre>
                    </div>
                    <div>
                      <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block mb-2">
                        Cryptographic Hash Bindings
                      </span>
                      <pre className="rounded-[4px] bg-[#FAFAFA] border border-black/20 p-3 overflow-x-auto text-[11px] text-[#0033FF]">
                        {`plan_hash  : ${apr.plan_hash}\nargs_sha256: ${apr.args_sha256}`}
                      </pre>
                    </div>
                  </div>
                </div>

                <div className="px-5 py-3.5 bg-[#FAFAFA] flex flex-wrap gap-3">
                  <button
                    type="button"
                    disabled={busyId === apr.approval_id}
                    onClick={() => void handleResolve(apr.approval_id, true)}
                    className="h-9 px-5 rounded-[4px] bg-[#0A0A0A] hover:bg-neutral-800 disabled:opacity-50 text-white text-[13px] font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <Check className="w-4 h-4" strokeWidth={1.75} />
                    <span>Approve &amp; Resume LangGraph Thread</span>
                  </button>
                  <button
                    type="button"
                    disabled={busyId === apr.approval_id}
                    onClick={() => void handleResolve(apr.approval_id, false)}
                    className="h-9 px-5 rounded-[4px] bg-white hover:bg-[#FEF2F2] disabled:opacity-50 border border-[#FECACA] text-[#991B1B] text-[13px] font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <X className="w-4 h-4" strokeWidth={1.75} />
                    <span>Reject &amp; Block Call</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Resolved Single-Use Tokens */}
      <section className="px-7 py-6 space-y-3">
        <span className="uppercase text-[11px] font-medium tracking-[0.06em] text-[#52525B] block">
          Resolved Single-Use Tokens ({resolved.length})
        </span>
        {resolved.length === 0 ? (
          <p className="text-[13px] text-[#6B7280]">No resolved approvals recorded yet.</p>
        ) : (
          <div className="overflow-x-auto rounded-[4px] border border-black/25 bg-white">
            <table className="w-full text-left text-[12px]">
              <thead className="border-b border-black/20 bg-[#FAFAFA] uppercase text-[10.5px] tracking-[0.05em] text-[#52525B]">
                <tr>
                  <th className="px-4 py-3 font-medium">Approval ID</th>
                  <th className="px-4 py-3 font-medium">Task ID</th>
                  <th className="px-4 py-3 font-medium">Tool</th>
                  <th className="px-4 py-3 font-medium">Decision</th>
                  <th className="px-4 py-3 font-medium">Consumed</th>
                  <th className="px-4 py-3 font-medium">Masking</th>
                  <th className="px-4 py-3 font-medium">Reason Codes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-black/15 font-mono">
                {resolved.map((r) => (
                  <tr key={r.approval_id} className="hover:bg-[#FAFAFA]">
                    <td className="px-4 py-2.5 text-[#0A0A0A] font-medium">{r.approval_id}</td>
                    <td className="px-4 py-2.5 text-[#52525B]">{r.task_id}</td>
                    <td className="px-4 py-2.5 text-[#0033FF]">{r.tool_name}</td>
                    <td className="px-4 py-2.5">
                      <span
                        className={`px-2 py-0.5 rounded-[3px] text-[11px] border ${
                          r.status === "APPROVED"
                            ? "bg-[#ECFDF5] text-[#065F46] border-[#A7F3D0]"
                            : "bg-[#FEF2F2] text-[#991B1B] border-[#FECACA]"
                        }`}
                      >
                        {r.status}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-[#18181B]">{r.consumed ? "YES (1)" : "NO"}</td>
                    <td className="px-4 py-2.5 text-[#18181B]">
                      {r.requires_masking ? "MASKED" : "RAW"}
                    </td>
                    <td className="px-4 py-2.5 text-[#52525B]">{r.reason_codes.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
