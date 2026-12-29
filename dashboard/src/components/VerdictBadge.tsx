import type { EffectiveVerdict } from "../types";

const STYLES: Record<EffectiveVerdict, string> = {
  ALLOW: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  MASK: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
  ASK: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  ASK_MASKED: "bg-amber-500/20 text-amber-200 border-amber-400/50",
  BLOCK: "bg-rose-500/15 text-rose-300 border-rose-500/40",
};

export function VerdictBadge({ verdict }: { verdict: string }) {
  const cls =
    STYLES[verdict as EffectiveVerdict] ??
    "bg-slate-700/40 text-slate-300 border-slate-600/50";
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-md text-xs font-mono font-semibold border ${cls}`}
    >
      {verdict}
    </span>
  );
}
