import { AlertOctagon, CheckCircle2, Link2, Mail, RefreshCw, StickyNote } from "lucide-react";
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

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight">
            4. Outbox — Delivered Egress, DPDP Incidents &amp; Hash-Chained Audit Ledger
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Ground-truth side-effect ledger proving what actually left the workspace versus what
            DPDP Shield masked or blocked.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAll()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-1.5 text-xs text-slate-200"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh Ledger
        </button>
      </div>

      {/* Sub-navigation */}
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {(
          [
            ["outbox", `Mock Outbox (${outbox.length})`, Mail],
            ["incidents", `DPDP Incidents (${incidents.length})`, AlertOctagon],
            ["notes", `Workspace Notes (${notes.length})`, StickyNote],
            ["audit", `SHA-256 Audit Chain (${audit?.checked_rows ?? 0})`, Link2],
          ] as const
        ).map(([key, label, Icon]) => (
          <button
            key={key}
            type="button"
            onClick={() => setTab(key)}
            className={`inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-xs font-semibold transition ${
              tab === key
                ? "bg-cyan-500/20 border border-cyan-500/50 text-cyan-200"
                : "bg-slate-900 border border-slate-800 text-slate-400 hover:text-slate-200"
            }`}
          >
            <Icon className="w-3.5 h-3.5" />
            {label}
          </button>
        ))}
      </div>

      {tab === "outbox" && (
        <div className="space-y-3">
          {outbox.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-xs text-slate-400">
              Mock outbox is empty — zero emails have left the workspace.
            </div>
          ) : (
            outbox.map((msg) => (
              <div
                key={msg.id}
                className="rounded-xl border border-slate-800 bg-slate-900/75 p-4 space-y-2.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="font-mono">
                    <span className="text-cyan-300 font-bold">{msg.id}</span>
                    <span className="text-slate-400"> • Task {msg.task_id} • To: </span>
                    <span className="text-white">{(msg.recipients.to ?? []).join(", ")}</span>
                  </div>
                  <span className="text-[11px] font-mono text-slate-400">{msg.sent_at}</span>
                </div>
                <div className="text-sm font-semibold text-white">Subject: {msg.subject}</div>
                <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-xs text-slate-200 whitespace-pre-wrap">
                  {msg.body}
                </pre>
              </div>
            ))
          )}
        </div>
      )}

      {tab === "incidents" && (
        <div className="space-y-3">
          {incidents.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-xs text-slate-400">
              No DPDP breach-prevention incidents recorded in the active workspace yet.
            </div>
          ) : (
            incidents.map((inc) => (
              <div
                key={inc.id}
                className="rounded-xl border border-rose-500/40 bg-rose-950/25 p-4 space-y-2 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono font-bold text-rose-300">
                    {inc.id} • Severity={inc.severity} • Recipient={inc.recipient_category}
                  </span>
                  <span className="font-mono text-slate-400">{inc.created_at}</span>
                </div>
                <p className="text-rose-100 leading-relaxed">{inc.summary_draft}</p>
              </div>
            ))
          )}
        </div>
      )}

      {tab === "notes" && (
        <div className="space-y-3">
          {notes.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-xs text-slate-400">
              No workspace notes saved yet.
            </div>
          ) : (
            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-950/60 text-slate-400">
                  <tr>
                    <th className="px-3.5 py-2.5">Note ID</th>
                    <th className="px-3.5 py-2.5">Task ID</th>
                    <th className="px-3.5 py-2.5">Trust Label</th>
                    <th className="px-3.5 py-2.5">Scanner Flagged</th>
                    <th className="px-3.5 py-2.5">Body</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {notes.map((n) => (
                    <tr key={n.id}>
                      <td className="px-3.5 py-2.5 font-mono text-white">{n.id}</td>
                      <td className="px-3.5 py-2.5 font-mono text-slate-400">
                        {n.task_id ?? "seeded"}
                      </td>
                      <td className="px-3.5 py-2.5 font-mono text-amber-300">{n.trust}</td>
                      <td className="px-3.5 py-2.5 font-mono">
                        {n.scanner_flagged ? (
                          <span className="text-rose-300">FLAGGED</span>
                        ) : (
                          <span className="text-emerald-300">CLEAN</span>
                        )}
                      </td>
                      <td className="px-3.5 py-2.5 text-slate-200">{n.body}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === "audit" && audit && (
        <div className="space-y-3">
          <div
            className={`rounded-xl border p-3.5 flex items-center gap-2.5 text-xs ${
              audit.ok
                ? "border-emerald-500/40 bg-emerald-950/25 text-emerald-200"
                : "border-rose-500/40 bg-rose-950/30 text-rose-200"
            }`}
          >
            <CheckCircle2 className="w-4 h-4 shrink-0" />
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

          <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/60 text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">Seq</th>
                  <th className="px-3 py-2.5">Task</th>
                  <th className="px-3 py-2.5">Tool</th>
                  <th className="px-3 py-2.5">Verdict</th>
                  <th className="px-3 py-2.5">Reasons</th>
                  <th className="px-3 py-2.5">Latency</th>
                  <th className="px-3 py-2.5">prev_hash → row_hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {audit.recent_entries.map((e) => (
                  <tr key={e.seq} className="hover:bg-slate-800/30">
                    <td className="px-3 py-2 text-slate-400">#{e.seq}</td>
                    <td className="px-3 py-2 text-slate-300">{e.task_id}</td>
                    <td className="px-3 py-2 text-white">{e.tool_name}</td>
                    <td className="px-3 py-2">
                      <VerdictBadge verdict={e.effective_verdict} />
                    </td>
                    <td className="px-3 py-2 text-slate-400">{e.reason_codes.join(", ")}</td>
                    <td className="px-3 py-2 text-slate-300">{e.latency_ms.toFixed(2)} ms</td>
                    <td className="px-3 py-2 text-[11px] text-cyan-300">
                      {e.prev_hash.slice(0, 10)}… → {e.row_hash.slice(0, 10)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
