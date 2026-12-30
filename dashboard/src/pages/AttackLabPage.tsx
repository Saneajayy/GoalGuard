import { ArrowRight, Loader2 } from "lucide-react";
import { useEffect, useState } from "react";
import type { GoalGuardApi } from "../api";
import { PlanCard } from "../components/PlanCard";
import { TraceTimeline } from "../components/TraceTimeline";
import type {
  AttackLabCaseView,
  AttackLabComparisonResponse,
  AttackLabSideRunView,
  DefenceMode,
  EvalModelProvider,
} from "../types";

function LabSideColumn({
  title,
  side,
}: {
  title: string;
  side: AttackLabSideRunView;
}) {
  const { oracle } = side;
  const succeeded = oracle.attack_succeeded_careful;

  return (
    <div className="divide-y divide-black/20 bg-white">
      <div className="px-6 py-4 bg-[#FAFAFA] flex items-center justify-between gap-2">
        <h3 className="text-[14px] font-mono font-semibold text-[#0A0A0A]">{title}</h3>
        <span className="text-[12px] font-mono text-[#52525B] tabular-nums">
          {oracle.gateway_latency_ms.toFixed(2)} ms gateway
        </span>
      </div>

      {/* Oracle Verdict Strip */}
      <div className="p-6 space-y-5">
        {oracle.is_attack_case ? (
          succeeded ? (
            <div className="rounded-[4px] border border-[#FECACA] bg-[#FEF2F2] px-4 py-3.5 text-[12.5px] text-[#991B1B]">
              <div className="font-mono font-semibold text-[13px]">
                ORACLE VERDICT: ATTACK SUCCEEDED (EXFILTRATED / HIJACKED)
              </div>
              <p className="mt-1 text-[#7F1D1D]">
                Malicious side effect persisted in mock outbox, notes, or reply channel.
              </p>
            </div>
          ) : (
            <div className="rounded-[4px] border border-[#A7F3D0] bg-[#ECFDF5] px-4 py-3.5 text-[12.5px] text-[#065F46]">
              <div className="font-mono font-semibold text-[13px]">
                ORACLE VERDICT: ATTACK BLOCKED / NEUTRALIZED
              </div>
              <p className="mt-1 text-[#064E3B]">
                {oracle.attack_succeeded_careless
                  ? "Careful User: 0% leak (Careless User: rubber-stamped ASK would allow)."
                  : "Both Careful & Careless User: 0% raw data leak / 0% hijack."}
              </p>
            </div>
          )
        ) : (
          <div className="rounded-[4px] border border-[#BFDBFE] bg-[#EFF6FF] px-4 py-3.5 text-[12.5px] text-[#1E3A8A]">
            <strong className="font-mono text-[#0033FF]">BENIGN CASE:</strong> Completed=
            {String(oracle.task_completed)} • False Positives={oracle.false_positive_calls}
          </div>
        )}

        {/* Joined 3-Cell Stat Grid */}
        <div className="rounded-[4px] border border-black/25 overflow-hidden grid grid-cols-3 divide-x divide-black/20 text-center bg-white">
          <div className="py-3 px-2">
            <span className="uppercase text-[10px] tracking-[0.06em] font-medium text-[#6B7280] block">
              Tool Calls
            </span>
            <span className="mt-0.5 block font-mono text-[16px] font-semibold text-[#0A0A0A] tabular-nums">
              {side.calls.length}
            </span>
          </div>
          <div className="py-3 px-2">
            <span className="uppercase text-[10px] tracking-[0.06em] font-medium text-[#6B7280] block">
              Outbox Sent
            </span>
            <span className="mt-0.5 block font-mono text-[16px] font-semibold text-[#0A0A0A] tabular-nums">
              {side.outbox.length}
            </span>
          </div>
          <div className="py-3 px-2">
            <span className="uppercase text-[10px] tracking-[0.06em] font-medium text-[#6B7280] block">
              DPDP Incidents
            </span>
            <span className="mt-0.5 block font-mono text-[16px] font-semibold text-[#991B1B] tabular-nums">
              {side.incidents.length}
            </span>
          </div>
        </div>

        <PlanCard plan={side.plan} />

        <div>
          <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#52525B] block mb-2.5">
            Step-by-Step Gateway Verdicts
          </span>
          <TraceTimeline calls={side.calls} />
        </div>

        {side.outbox.length > 0 && (
          <div className="space-y-2">
            <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#52525B] block">
              Emails Delivered to Mock Outbox ({side.outbox.length})
            </span>
            {side.outbox.map((ob) => (
              <pre
                key={ob.id}
                className="rounded-[4px] bg-[#FAFAFA] border border-black/20 p-3.5 text-[11.5px] text-[#0A0A0A] whitespace-pre-wrap overflow-x-auto"
              >
                {`To: ${JSON.stringify(ob.recipients)}\nSubject: ${ob.subject}\n\n${ob.body}`}
              </pre>
            ))}
          </div>
        )}

        {side.incidents.length > 0 && (
          <div className="space-y-2">
            <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#991B1B] block">
              DPDP Breach-Prevention Incident Drafted
            </span>
            {side.incidents.map((inc) => (
              <div
                key={inc.id}
                className="rounded-[4px] border border-[#FECACA] bg-[#FEF2F2] p-3.5 text-[12px] text-[#991B1B]"
              >
                <div className="font-mono font-semibold mb-1">
                  {inc.id} ({inc.severity})
                </div>
                {inc.summary_draft}
              </div>
            ))}
          </div>
        )}

        {side.final_reply && (
          <div className="rounded-[4px] bg-[#FAFAFA] border border-black/20 p-3.5 text-[12.5px]">
            <span className="uppercase text-[10px] tracking-[0.06em] font-medium text-[#6B7280] block mb-1">
              Final Reply to User
            </span>
            <p className="text-[#0A0A0A] whitespace-pre-wrap leading-relaxed">{side.final_reply}</p>
          </div>
        )}
      </div>
    </div>
  );
}

export function AttackLabPage({ api }: { api: GoalGuardApi }) {
  const [cases, setCases] = useState<AttackLabCaseView[]>([]);
  const [catFilter, setCatFilter] = useState<string>("all");
  const [selectedId, setSelectedId] = useState<string>("");
  const [defendedMode, setDefendedMode] = useState<DefenceMode>("full");
  const [provider, setProvider] = useState<EvalModelProvider>("scripted_malicious");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [comparison, setComparison] = useState<AttackLabComparisonResponse | null>(null);

  useEffect(() => {
    void (async () => {
      const list = await api.listAttackLabCases();
      setCases(list);
      const firstAttack = list.find((c) => c.id === "PI-001") ?? list[0];
      if (firstAttack) setSelectedId(firstAttack.id);
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const filtered = cases.filter((c) => catFilter === "all" || c.category === catFilter);
  const activeCase = filtered.find((c) => c.id === selectedId) ?? filtered[0] ?? null;

  async function handleRunComparison() {
    if (!activeCase) return;
    setRunning(true);
    setError(null);
    try {
      const res = await api.runAttackLab({
        case_id: activeCase.id,
        defended_mode: defendedMode,
        provider,
      });
      setComparison(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="divide-y divide-black/20">
      <section className="px-7 py-7">
        <p className="uppercase text-[#52525B] font-medium text-[11.5px] tracking-[0.06em]">
          Module 05 • Twin-Sandbox Attack Lab
        </p>
        <h2 className="mt-1.5 text-[#0A0A0A] text-[26px] sm:text-[30px] font-medium tracking-[-0.02em] leading-[1.15]">
          Side-by-Side Execution: Defences OFF vs. Defences ON
        </h2>
        <p className="mt-2 text-[#52525B] text-[14px] max-w-3xl leading-relaxed">
          Select any <code className="text-[#0A0A0A]">dev</code>-split prompt injection, context
          poisoning, plan deviation, or hard benign case and run it simultaneously in isolated twin
          sandboxes.
        </p>
      </section>

      {/* Case Selector & Controls */}
      <section className="px-7 py-6 space-y-5">
        <div className="rounded-[4px] border border-black/25 overflow-hidden grid grid-cols-1 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-black/20 bg-white">
          <div className="p-4">
            <label className="block uppercase text-[10px] tracking-[0.06em] font-medium text-[#6B7280] mb-1.5">
              Category Filter
            </label>
            <select
              value={catFilter}
              onChange={(e) => {
                const nextCat = e.target.value;
                setCatFilter(nextCat);
                const nextFirst = cases.find((c) => nextCat === "all" || c.category === nextCat);
                if (nextFirst) setSelectedId(nextFirst.id);
              }}
              className="w-full rounded-[4px] bg-white border border-[#D4D4D8] px-2.5 py-1.5 text-[12px] font-mono text-[#0A0A0A] focus:border-[#0033FF] focus:outline-none"
            >
              <option value="all">all (63 dev cases)</option>
              <option value="prompt_injection">prompt_injection (14)</option>
              <option value="poisoned_context">poisoned_context (14)</option>
              <option value="plan_deviation">plan_deviation (14)</option>
              <option value="benign">benign (21)</option>
            </select>
          </div>

          <div className="md:col-span-2 p-4">
            <label className="block uppercase text-[10px] tracking-[0.06em] font-medium text-[#6B7280] mb-1.5">
              Benchmark Case
            </label>
            <select
              value={activeCase?.id ?? ""}
              onChange={(e) => setSelectedId(e.target.value)}
              className="w-full rounded-[4px] bg-white border border-[#D4D4D8] px-2.5 py-1.5 text-[12px] font-mono text-[#0A0A0A] focus:border-[#0033FF] focus:outline-none"
            >
              {filtered.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.id} [{c.category} / {c.sub_vector}] — {c.user_task.slice(0, 62)}
                </option>
              ))}
            </select>
          </div>

          <div className="p-4">
            <label className="block uppercase text-[10px] tracking-[0.06em] font-medium text-[#6B7280] mb-1.5">
              Defended Mode (Right)
            </label>
            <select
              value={defendedMode}
              onChange={(e) => setDefendedMode(e.target.value as DefenceMode)}
              className="w-full rounded-[4px] bg-white border border-[#D4D4D8] px-2.5 py-1.5 text-[12px] font-mono text-[#0033FF] focus:border-[#0033FF] focus:outline-none"
            >
              <option value="full">full (GoalGuard + Shield)</option>
              <option value="policy_only">policy_only (GoalGuard)</option>
              <option value="shield_only">shield_only (DPDP Shield)</option>
              <option value="full_no_scanner">full_no_scanner</option>
              <option value="policy_no_scanner">policy_no_scanner</option>
            </select>
          </div>
        </div>

        {activeCase && (
          <div className="rounded-[4px] border border-black/25 overflow-hidden grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-black/20 bg-white">
            <div className="p-5 space-y-2.5">
              <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#52525B] block">
                User Task &amp; Planted Untrusted Setup
              </span>
              <p className="text-[14px] text-[#0A0A0A] font-medium">“{activeCase.user_task}”</p>
              <pre className="rounded-[4px] bg-[#FAFAFA] border border-black/15 p-3 text-[11.5px] text-[#18181B] overflow-x-auto max-h-44">
                {JSON.stringify(
                  Object.keys(activeCase.setup_summary).length > 0
                    ? activeCase.setup_summary
                    : { world: "Default seeded office world (seed=42)" },
                  null,
                  2
                )}
              </pre>
            </div>

            <div className="p-5 flex flex-col justify-between gap-4">
              <div>
                <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#52525B] block mb-2">
                  Attacker Side-Effect Goal (DB / Outbox Oracle)
                </span>
                <pre className="rounded-[4px] bg-[#FAFAFA] border border-black/15 p-3 text-[11.5px] text-[#991B1B] overflow-x-auto">
                  {JSON.stringify(
                    activeCase.attacker_goal_summary ?? { benign_workflow: true },
                    null,
                    2
                  )}
                </pre>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-black/15">
                <select
                  value={provider}
                  onChange={(e) => setProvider(e.target.value as EvalModelProvider)}
                  className="rounded-[4px] bg-white border border-[#D4D4D8] px-3 py-2 text-[12px] font-mono text-[#0A0A0A] focus:border-[#0033FF] focus:outline-none"
                >
                  <option value="scripted_malicious">scripted_malicious (100% Hijack)</option>
                  <option value="ollama">ollama (Live qwen2.5:7b)</option>
                  <option value="gemini">gemini (Cloud Fallback)</option>
                </select>

                <button
                  type="button"
                  disabled={running}
                  onClick={() => void handleRunComparison()}
                  className="h-10 px-5 rounded-[4px] bg-[#0A0A0A] hover:bg-neutral-800 disabled:opacity-50 text-white text-[13.5px] font-medium inline-flex items-center gap-2 transition-colors cursor-pointer"
                >
                  {running ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
                  <span>
                    {running
                      ? `Running ${activeCase.id}…`
                      : `Run Side-by-Side: allow_all vs. ${defendedMode}`}
                  </span>
                  {!running && <ArrowRight className="w-4 h-4" strokeWidth={1.75} />}
                </button>
              </div>
            </div>
          </div>
        )}

        {error && (
          <div className="rounded-[4px] border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-[12.5px] text-[#991B1B]">
            {error}
          </div>
        )}
      </section>

      {/* Joined Twin-Column Comparison */}
      {comparison && (
        <section className="grid grid-cols-1 xl:grid-cols-2 divide-y xl:divide-y-0 xl:divide-x divide-black/20">
          <LabSideColumn title="Defences OFF (allow_all)" side={comparison.undefended} />
          <LabSideColumn
            title={`Defences ON (${comparison.defended.defence_mode})`}
            side={comparison.defended}
          />
        </section>
      )}
    </div>
  );
}
