import { ChevronDown, ChevronRight } from "lucide-react";
import { useState } from "react";
import type { TraceCallView } from "../types";
import { VerdictBadge } from "./VerdictBadge";

export function TraceTimeline({ calls }: { calls: TraceCallView[] }) {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  if (calls.length === 0) {
    return (
      <div className="rounded-[4px] border border-black/25 bg-[#FAFAFA] p-6 text-center text-[13px] text-[#52525B]">
        No tool calls proposed for this task yet.
      </div>
    );
  }

  return (
    <div className="rounded-[4px] border border-black/25 bg-white overflow-hidden divide-y divide-black/20">
      {calls.map((call) => {
        const defaultOpen = call.effective_verdict !== "ALLOW";
        const isOpen = expanded[call.call_id] ?? defaultOpen;
        return (
          <div key={call.call_id} className="bg-white">
            <button
              type="button"
              onClick={() => setExpanded((prev) => ({ ...prev, [call.call_id]: !isOpen }))}
              className="w-full flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 text-left hover:bg-[#FAFAFA] transition-colors cursor-pointer"
            >
              <div className="flex items-center gap-3">
                {isOpen ? (
                  <ChevronDown className="w-4 h-4 text-[#52525B]" strokeWidth={1.75} />
                ) : (
                  <ChevronRight className="w-4 h-4 text-[#52525B]" strokeWidth={1.75} />
                )}
                <span className="text-[11.5px] font-mono text-[#6B7280]">
                  STEP {String(call.step_num).padStart(2, "0")}
                </span>
                <span className="text-[14px] font-mono font-semibold text-[#0A0A0A]">
                  {call.tool_name}
                </span>
                <VerdictBadge verdict={call.effective_verdict} />
              </div>

              <div className="flex flex-wrap items-center gap-2 text-[11.5px]">
                {call.reason_codes.map((rc) => (
                  <span
                    key={rc}
                    className="px-2 py-0.5 rounded-[3px] bg-[#FAFAFA] border border-[#D4D4D8] font-mono text-[#18181B]"
                  >
                    {rc}
                  </span>
                ))}
                <span className="text-[#6B7280] font-mono ml-1 tabular-nums">
                  {call.latency_ms.toFixed(2)} ms
                </span>
              </div>
            </button>

            {isOpen && (
              <div className="border-t border-black/15 bg-[#FAFAFA]">
                <div className="px-5 py-3 border-b border-black/15 text-[13px] text-[#18181B] leading-relaxed">
                  <span className="font-medium text-[#0A0A0A]">Gateway Explanation: </span>
                  {call.explanation}
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-black/15 text-[12px]">
                  <div className="p-5">
                    <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block mb-2">
                      Masked / Redacted Tool Arguments
                    </span>
                    <pre className="rounded-[4px] bg-white border border-black/20 p-3 overflow-x-auto text-[11.5px] text-[#0A0A0A]">
                      {JSON.stringify(call.masked_args, null, 2)}
                    </pre>
                  </div>

                  <div className="divide-y divide-black/15">
                    <div className="px-5 py-3.5">
                      <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block mb-2">
                        HMAC Argument Origins
                      </span>
                      {Object.keys(call.argument_origins).length > 0 ? (
                        <div className="flex flex-wrap gap-1.5">
                          {Object.entries(call.argument_origins).map(([k, v]) => (
                            <span
                              key={k}
                              className={`px-2 py-0.5 rounded-[3px] font-mono text-[11px] border ${
                                v === "UNTRUSTED_CONTENT" || v === "unknown"
                                  ? "bg-[#FEF2F2] border-[#FECACA] text-[#991B1B]"
                                  : "bg-[#ECFDF5] border-[#A7F3D0] text-[#065F46]"
                              }`}
                            >
                              {k}: {v}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="text-[#6B7280]">No tracked identifiers</span>
                      )}
                    </div>

                    <div className="px-5 py-3.5">
                      <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block mb-2">
                        DPDP Shield Detected Entities
                      </span>
                      {call.detected_entities.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5">
                          {call.detected_entities.map((ent, idx) => (
                            <span
                              key={`${ent.entity_type}-${idx}`}
                              className="px-2 py-0.5 rounded-[3px] bg-[#FFFBEB] border border-[#FCD34D] text-[#92400E] font-mono text-[11px]"
                            >
                              {ent.entity_type} ({ent.field_path}): {ent.masked_preview}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="text-[#6B7280]">None</span>
                      )}
                    </div>

                    <div className="px-5 py-3 flex flex-wrap items-center gap-4 text-[11px] font-mono text-[#52525B]">
                      <span>args_sha256: {call.args_sha256.slice(0, 16)}…</span>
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
