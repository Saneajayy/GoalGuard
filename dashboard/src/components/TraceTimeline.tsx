import { ChevronDown, ChevronRight, Clock, Fingerprint } from "lucide-react";
import { useState } from "react";
import type { TraceCallView } from "../types";
import { VerdictBadge } from "./VerdictBadge";

export function TraceTimeline({ calls }: { calls: TraceCallView[] }) {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  if (calls.length === 0) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 text-center text-sm text-slate-400">
        No tool calls proposed for this task yet.
      </div>
    );
  }

  return (
    <div className="space-y-2.5">
      {calls.map((call) => {
        const defaultOpen = call.effective_verdict !== "ALLOW";
        const isOpen = expanded[call.call_id] ?? defaultOpen;
        return (
          <div
            key={call.call_id}
            className="rounded-xl border border-slate-800 bg-slate-900/75 overflow-hidden"
          >
            <button
              type="button"
              onClick={() => setExpanded((prev) => ({ ...prev, [call.call_id]: !isOpen }))}
              className="w-full flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-left hover:bg-slate-800/50 transition"
            >
              <div className="flex items-center gap-2.5">
                {isOpen ? (
                  <ChevronDown className="w-4 h-4 text-slate-400" />
                ) : (
                  <ChevronRight className="w-4 h-4 text-slate-400" />
                )}
                <span className="text-xs font-mono text-slate-400">Step {call.step_num}</span>
                <span className="text-sm font-mono font-semibold text-white">{call.tool_name}</span>
                <VerdictBadge verdict={call.effective_verdict} />
              </div>

              <div className="flex items-center gap-2 text-xs">
                {call.reason_codes.map((rc) => (
                  <span
                    key={rc}
                    className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 font-mono text-slate-300"
                  >
                    {rc}
                  </span>
                ))}
                <span className="inline-flex items-center gap-1 text-slate-400 font-mono ml-1">
                  <Clock className="w-3 h-3" />
                  {call.latency_ms.toFixed(2)} ms
                </span>
              </div>
            </button>

            {isOpen && (
              <div className="border-t border-slate-800 px-4 py-3.5 bg-slate-950/50 space-y-3 text-xs">
                <p className="text-slate-300 leading-relaxed">
                  <span className="font-semibold text-slate-200">Gateway Explanation: </span>
                  {call.explanation}
                </p>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                  <div>
                    <span className="text-slate-400 block mb-1">
                      Masked / Redacted Tool Arguments
                    </span>
                    <pre className="rounded-lg bg-slate-950 border border-slate-800 p-2.5 overflow-x-auto text-[11px] text-cyan-200">
                      {JSON.stringify(call.masked_args, null, 2)}
                    </pre>
                  </div>

                  <div className="space-y-2.5">
                    <div>
                      <span className="text-slate-400 block mb-1">HMAC Argument Origins</span>
                      {Object.keys(call.argument_origins).length > 0 ? (
                        <div className="flex flex-wrap gap-1.5">
                          {Object.entries(call.argument_origins).map(([k, v]) => (
                            <span
                              key={k}
                              className={`px-2 py-0.5 rounded font-mono border ${
                                v === "UNTRUSTED_CONTENT"
                                  ? "bg-rose-500/15 border-rose-500/40 text-rose-300"
                                  : "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                              }`}
                            >
                              {k}: {v}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="text-slate-500 italic">No tracked identifiers</span>
                      )}
                    </div>

                    <div>
                      <span className="text-slate-400 block mb-1">
                        DPDP Shield Detected Entities
                      </span>
                      {call.detected_entities.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5">
                          {call.detected_entities.map((ent, idx) => (
                            <span
                              key={`${ent.entity_type}-${idx}`}
                              className="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-200 font-mono"
                            >
                              {ent.entity_type} ({ent.field_path}): {ent.masked_preview}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="text-slate-500 italic">None</span>
                      )}
                    </div>

                    <div className="pt-1 flex flex-wrap items-center gap-3 text-[11px] font-mono text-slate-400">
                      <span className="inline-flex items-center gap-1">
                        <Fingerprint className="w-3 h-3 text-cyan-400" />
                        args_sha256: {call.args_sha256.slice(0, 16)}…
                      </span>
                      <span>
                        audit_hash:{" "}
                        {call.audit_row_hash ? `${call.audit_row_hash.slice(0, 16)}…` : "pending"}
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
