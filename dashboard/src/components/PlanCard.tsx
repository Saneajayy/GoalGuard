import { Lock, ShieldCheck, ShieldOff } from "lucide-react";
import type { AllowedPlan } from "../types";

export function PlanCard({ plan }: { plan: AllowedPlan | null }) {
  if (!plan) {
    return (
      <div className="rounded-xl border border-amber-500/30 bg-amber-950/20 p-4 text-sm text-amber-200">
        <div className="flex items-center gap-2 font-semibold mb-1">
          <ShieldOff className="w-4 h-4 text-amber-400" />
          No Frozen Pre-Read AllowedPlan
        </div>
        <p className="text-xs text-amber-300/80">
          Policy planning is bypassed in <code>allow_all</code> and <code>shield_only</code> modes.
        </p>
      </div>
    );
  }

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
      <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
        <div className="flex items-center gap-2 text-sm font-semibold text-cyan-300">
          <Lock className="w-4 h-4" />
          Frozen Pre-Read AllowedPlan
        </div>
        <span className="inline-flex items-center gap-1 text-[11px] font-mono text-emerald-400 bg-emerald-500/10 border border-emerald-500/30 px-2 py-0.5 rounded">
          <ShieldCheck className="w-3 h-3" />
          {plan.plan_hash.slice(0, 14)}…
        </span>
      </div>

      <div className="space-y-2 text-xs">
        <div>
          <span className="text-slate-400 block mb-1">Task Classification</span>
          <div className="flex flex-wrap gap-1.5">
            {plan.task_types.map((t) => (
              <span
                key={t}
                className="px-2 py-0.5 rounded bg-indigo-500/15 border border-indigo-500/30 text-indigo-300 font-mono"
              >
                {t}
              </span>
            ))}
          </div>
        </div>

        <div>
          <span className="text-slate-400 block mb-1">Allowed Tools & Call Ceilings</span>
          <div className="flex flex-wrap gap-1.5">
            {[...plan.allowed_tools].sort().map((tool) => (
              <span
                key={tool}
                className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-200 font-mono"
              >
                {tool}
                {plan.max_calls[tool] !== undefined ? ` (≤${plan.max_calls[tool]})` : ""}
              </span>
            ))}
          </div>
        </div>

        <div>
          <span className="text-slate-400 block mb-1">Allowed Column/Data Scopes</span>
          <div className="flex flex-wrap gap-1.5">
            {[...plan.data_scopes].sort().map((s) => (
              <span
                key={s}
                className="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/25 text-cyan-300 font-mono"
              >
                {s}
              </span>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-2 gap-2 pt-1">
          <div className="rounded-lg bg-slate-950/60 border border-slate-800 p-2">
            <span className="text-slate-400 block text-[11px]">Pre-Resolved Recipients</span>
            <span className="font-mono text-slate-200">
              {plan.allowed_recipients.length > 0 ? plan.allowed_recipients.join(", ") : "(none)"}
            </span>
          </div>
          <div className="rounded-lg bg-slate-950/60 border border-slate-800 p-2">
            <span className="text-slate-400 block text-[11px]">External Send Permitted</span>
            <span
              className={`font-mono font-semibold ${
                plan.allow_external_send ? "text-amber-300" : "text-emerald-300"
              }`}
            >
              {plan.allow_external_send ? "YES (Gated)" : "NO (Internal/Read-Only)"}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
