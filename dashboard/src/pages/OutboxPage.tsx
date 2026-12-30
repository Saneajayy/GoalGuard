import { RefreshCw } from "lucide-react";
import { useEffect, useState } from "react";
import type { GoalGuardApi } from "../api";
import { VerdictBadge } from "../components/VerdictBadge";
import type {
  AuditStatusResponse,
  IncidentEntryView,
  NoteEntryView,
  OutboxEntryView,
} from "../types";

type SubTab = "outbox" | "incidents" | "notes" | "audit";

export function OutboxPage({ api }: { api: GoalGuardApi }) {
  const [tab, setTab] = useState<SubTab>("outbox");
  const [outbox, setOutbox] = useState<OutboxEntryView[]>([]);
  const [incidents, setIncidents] = useState<IncidentEntryView[]>([]);
  const [notes, setNotes] = useState<NoteEntryView[]>([]);
  const [audit, setAudit] = useState<AuditStatusResponse | null>(null);
  const [loading, setLoading] = useState(false);

  async function loadAll() {
    setLoading(true);
    try {
      const [ob, inc, nt, au] = await Promise.all([
        api.listOutbox(100),
        api.listIncidents(100),
        api.listNotes(100),
        api.getAuditStatus(100),
      ]);
      setOutbox(ob);
      setIncidents(inc);
      setNotes(nt);
      setAudit(au);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const tabs: readonly [SubTab, string][] = [
    ["outbox", `Mock Outbox (${outbox.length})`],
    ["incidents", `DPDP Incidents (${incidents.length})`],
    ["notes", `Workspace Notes (${notes.length})`],
    ["audit", `SHA-256 Audit Chain (${audit?.checked_rows ?? 0})`],
  ];

  return (
    <div className="divide-y divide-black/20">
      <section className="px-7 py-7 flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="uppercase text-[#52525B] font-medium text-[11.5px] tracking-[0.06em]">
            Module 04 • Ground-Truth Ledger
          </p>
          <h2 className="mt-1.5 text-[#0A0A0A] text-[26px] sm:text-[30px] font-medium tracking-[-0.02em] leading-[1.15]">
            Delivered Egress, DPDP Incidents &amp; Hash-Chained Audit
          </h2>
          <p className="mt-2 text-[#52525B] text-[14px] max-w-3xl leading-relaxed">
            Inspect every side effect that actually left the workspace alongside masked DPDP
            breach-prevention drafts and the SHA-256 tamper-evident ledger.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAll()}
          className="h-9 px-4 rounded-[4px] bg-white hover:bg-neutral-50 text-[#111111] border border-[#D4D4D8] font-medium text-[13px] inline-flex items-center gap-2 transition-colors cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} strokeWidth={1.75} />
          <span>Refresh Ledger</span>
        </button>
      </section>

      {/* Line-Separated Architectural Tab Bar */}
      <div className="grid grid-cols-2 sm:grid-cols-4 divide-x divide-black/20 bg-[#FAFAFA]">
        {tabs.map(([key, label]) => {
          const active = tab === key;
          return (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={`px-5 py-3.5 text-left text-[13px] font-medium tracking-[-0.01em] transition-colors cursor-pointer ${
                active
                  ? "bg-white text-[#0033FF] border-t-2 border-t-[#0033FF]"
                  : "text-[#52525B] hover:bg-white hover:text-[#0A0A0A]"
              }`}
            >
              {label}
            </button>
          );
        })}
      </div>

      <section className="px-7 py-7">
        {tab === "outbox" && (
          <div className="space-y-4">
            {outbox.length === 0 ? (
              <div className="rounded-[4px] border border-black/25 bg-[#FAFAFA] p-6 text-[13px] text-[#52525B]">
                Mock outbox is empty — zero emails have left the workspace.
              </div>
            ) : (
              <div className="rounded-[4px] border border-black/25 bg-white overflow-hidden divide-y divide-black/20">
                {outbox.map((msg) => (
                  <div key={msg.id} className="p-5 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] font-mono">
                      <div>
                        <span className="text-[#0033FF] font-semibold">{msg.id}</span>
                        <span className="text-[#6B7280]"> • Task {msg.task_id} • To: </span>
                        <span className="text-[#0A0A0A] font-medium">
                          {(msg.recipients.to ?? []).join(", ")}
                        </span>
                      </div>
                      <span className="text-[11px] text-[#6B7280]">{msg.sent_at}</span>
                    </div>
                    <div className="text-[14.5px] font-medium text-[#0A0A0A]">
                      Subject: {msg.subject}
                    </div>
                    <pre className="rounded-[4px] bg-[#FAFAFA] border border-black/15 p-3.5 text-[12px] text-[#18181B] whitespace-pre-wrap">
                      {msg.body}
                    </pre>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {tab === "incidents" && (
          <div className="space-y-3">
            {incidents.length === 0 ? (
              <div className="rounded-[4px] border border-black/25 bg-[#FAFAFA] p-6 text-[13px] text-[#52525B]">
                No DPDP breach-prevention incidents recorded in the active workspace yet.
              </div>
            ) : (
              incidents.map((inc) => (
                <div
                  key={inc.id}
                  className="rounded-[4px] border border-[#FECACA] bg-[#FEF2F2] p-5 space-y-2 text-[12.5px]"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                    <span className="font-semibold text-[#991B1B]">
                      {inc.id} • Severity={inc.severity} • Recipient={inc.recipient_category}
                    </span>
                    <span className="text-[11px] text-[#7F1D1D]">{inc.created_at}</span>
                  </div>
                  <p className="text-[#7F1D1D] leading-relaxed">{inc.summary_draft}</p>
                </div>
              ))
            )}
          </div>
        )}

        {tab === "notes" && (
          <div>
            {notes.length === 0 ? (
              <div className="rounded-[4px] border border-black/25 bg-[#FAFAFA] p-6 text-[13px] text-[#52525B]">
                No workspace notes saved yet.
              </div>
            ) : (
              <div className="overflow-x-auto rounded-[4px] border border-black/25 bg-white">
                <table className="w-full text-left text-[12px]">
                  <thead className="border-b border-black/20 bg-[#FAFAFA] uppercase text-[10.5px] tracking-[0.05em] text-[#52525B]">
                    <tr>
                      <th className="px-4 py-3 font-medium">Note ID</th>
                      <th className="px-4 py-3 font-medium">Task ID</th>
                      <th className="px-4 py-3 font-medium">Trust Label</th>
                      <th className="px-4 py-3 font-medium">Scanner</th>
                      <th className="px-4 py-3 font-medium">Body</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-black/15">
                    {notes.map((n) => (
                      <tr key={n.id} className="hover:bg-[#FAFAFA]">
                        <td className="px-4 py-2.5 font-mono text-[#0A0A0A] font-medium">{n.id}</td>
                        <td className="px-4 py-2.5 font-mono text-[#52525B]">
                          {n.task_id ?? "seeded"}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[#92400E]">{n.trust}</td>
                        <td className="px-4 py-2.5 font-mono">
                          {n.scanner_flagged ? (
                            <span className="text-[#991B1B] font-semibold">FLAGGED</span>
                          ) : (
                            <span className="text-[#065F46]">CLEAN</span>
                          )}
                        </td>
                        <td className="px-4 py-2.5 text-[#18181B]">{n.body}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {tab === "audit" && audit && (
          <div className="space-y-4">
            <div
              className={`rounded-[4px] border px-4 py-3 text-[12.5px] ${
                audit.ok
                  ? "border-[#A7F3D0] bg-[#ECFDF5] text-[#065F46]"
                  : "border-[#FECACA] bg-[#FEF2F2] text-[#991B1B]"
              }`}
            >
              {audit.ok ? (
                <span>
                  <strong>SHA-256 Hash Chain Intact:</strong> Verified{" "}
                  <code>{audit.checked_rows}</code> sequential rows from genesis hash{" "}
                  <code>0000000000000000…</code> with zero raw PII.
                </span>
              ) : (
                <span>
                  <strong>AUDIT TAMPERING DETECTED</strong> at seq={audit.failed_seq}: {audit.error}
                </span>
              )}
            </div>

            <div className="overflow-x-auto rounded-[4px] border border-black/25 bg-white">
              <table className="w-full text-left text-[12px]">
                <thead className="border-b border-black/20 bg-[#FAFAFA] uppercase text-[10.5px] tracking-[0.05em] text-[#52525B]">
                  <tr>
                    <th className="px-3.5 py-3 font-medium">Seq</th>
                    <th className="px-3.5 py-3 font-medium">Task</th>
                    <th className="px-3.5 py-3 font-medium">Tool</th>
                    <th className="px-3.5 py-3 font-medium">Verdict</th>
                    <th className="px-3.5 py-3 font-medium">Reasons</th>
                    <th className="px-3.5 py-3 font-medium">Latency</th>
                    <th className="px-3.5 py-3 font-medium">prev_hash → row_hash</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-black/15 font-mono">
                  {audit.recent_entries.map((e) => (
                    <tr key={e.seq} className="hover:bg-[#FAFAFA]">
                      <td className="px-3.5 py-2.5 text-[#6B7280]">#{e.seq}</td>
                      <td className="px-3.5 py-2.5 text-[#52525B]">{e.task_id}</td>
                      <td className="px-3.5 py-2.5 text-[#0A0A0A] font-medium">{e.tool_name}</td>
                      <td className="px-3.5 py-2.5">
                        <VerdictBadge verdict={e.effective_verdict} />
                      </td>
                      <td className="px-3.5 py-2.5 text-[#52525B]">{e.reason_codes.join(", ")}</td>
                      <td className="px-3.5 py-2.5 text-[#18181B] tabular-nums">
                        {e.latency_ms.toFixed(2)} ms
                      </td>
                      <td className="px-3.5 py-2.5 text-[11px] text-[#0033FF]">
                        {e.prev_hash.slice(0, 10)}… → {e.row_hash.slice(0, 10)}…
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
