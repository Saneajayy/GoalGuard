import { Lock, ShieldOff } from "lucide-react";
import type { AllowedPlan } from "../types";

export function PlanCard({ plan }: { plan: AllowedPlan | null }) {
  if (!plan) {
    return (
      <div className="rounded-[4px] border border-black/25 bg-[#FAFAFA] p-5 text-sm text-[#0A0A0A]">
        <div className="flex items-center gap-2 font-medium text-[14px] tracking-[-0.01em] mb-1.5">
          <ShieldOff className="w-4 h-4 text-[#52525B]" strokeWidth={1.75} />
          No Frozen Pre-Read AllowedPlan
        </div>
        <p className="text-[12.5px] text-[#52525B] leading-relaxed">
          Capability planning is bypassed in <code className="text-[#0A0A0A]">allow_all</code> and{" "}
          <code className="text-[#0A0A0A]">shield_only</code> configurations.
        </p>
      </div>
    );
  }

  return (
    <div className="rounded-[4px] border border-black/25 bg-white overflow-hidden">
      {/* Header Row */}
      <div className="px-5 py-3.5 bg-[#FAFAFA] border-b border-black/20 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-[13.5px] font-medium tracking-[-0.01em] text-[#0A0A0A]">
          <Lock className="w-3.5 h-3.5 text-[#0033FF]" strokeWidth={1.75} />
          Frozen Pre-Read Plan
        </div>
        <span className="font-mono text-[11px] text-[#0033FF] bg-[#EFF6FF] border border-[#BFDBFE] px-2 py-0.5 rounded-[3px]">
          {plan.plan_hash.slice(0, 14)}…
        </span>
      </div>

      {/* Line-Separated Details */}
      <div className="divide-y divide-black/15 text-[12.5px]">
        <div className="px-5 py-3.5">
          <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block mb-2">
            Task Classification
          </span>
          <div className="flex flex-wrap gap-1.5">
            {plan.task_types.map((t) => (
              <span
                key={t}
                className="px-2 py-0.5 rounded-[3px] bg-[#EFF6FF] border border-[#BFDBFE] text-[#0033FF] font-mono text-[11.5px]"
              >
                {t}
              </span>
            ))}
          </div>
        </div>

        <div className="px-5 py-3.5">
          <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block mb-2">
            Allowed Tools &amp; Call Ceilings
          </span>
          <div className="flex flex-wrap gap-1.5">
            {[...plan.allowed_tools].sort().map((tool) => (
              <span
                key={tool}
                className="px-2 py-0.5 rounded-[3px] bg-[#FAFAFA] border border-[#D4D4D8] text-[#0A0A0A] font-mono text-[11.5px]"
              >
                {tool}
                {plan.max_calls[tool] !== undefined ? ` (≤${plan.max_calls[tool]})` : ""}
              </span>
            ))}
          </div>
        </div>

        <div className="px-5 py-3.5">
          <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block mb-2">
            Allowed Column / Data Scopes
          </span>
          <div className="flex flex-wrap gap-1.5">
            {[...plan.data_scopes].sort().map((s) => (
              <span
                key={s}
                className="px-2 py-0.5 rounded-[3px] bg-white border border-black/25 text-[#18181B] font-mono text-[11.5px]"
              >
                {s}
              </span>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-2 divide-x divide-black/15">
          <div className="px-5 py-3.5">
            <span className="uppercase text-[10px] tracking-[0.06em] font-medium text-[#6B7280] block mb-1">
              Pre-Resolved Recipients
            </span>
            <span className="font-mono text-[11.5px] text-[#0A0A0A] break-all">
              {plan.allowed_recipients.length > 0 ? plan.allowed_recipients.join(", ") : "(none)"}
            </span>
          </div>
          <div className="px-5 py-3.5">
            <span className="uppercase text-[10px] tracking-[0.06em] font-medium text-[#6B7280] block mb-1">
              External Send
            </span>
            <span
              className={`font-mono text-[11.5px] font-medium ${
                plan.allow_external_send ? "text-[#92400E]" : "text-[#065F46]"
              }`}
            >
              {plan.allow_external_send ? "GATED (APPROVED EXT)" : "NO (INTERNAL / READ)"}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
