import type { EffectiveVerdict } from "../types";

const STYLES: Record<EffectiveVerdict, string> = {
  ALLOW: "bg-[#ECFDF5] text-[#065F46] border-[#A7F3D0]",
  MASK: "bg-[#EFF6FF] text-[#0033FF] border-[#BFDBFE]",
  ASK: "bg-[#FFFBEB] text-[#92400E] border-[#FCD34D]",
  ASK_MASKED: "bg-[#FFFBEB] text-[#92400E] border-[#F59E0B]",
  BLOCK: "bg-[#FEF2F2] text-[#991B1B] border-[#FECACA]",
};

export function VerdictBadge({ verdict }: { verdict: string }) {
  const cls =
    STYLES[verdict as EffectiveVerdict] ??
    "bg-[#FAFAFA] text-[#18181B] border-[#D4D4D8]";
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-[3px] text-[11px] font-mono font-semibold border ${cls}`}
    >
      {verdict}
    </span>
  );
}
