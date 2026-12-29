import { AlertOctagon, CheckCircle2, Loader2, ShieldAlert, Swords } from "lucide-react";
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
    <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
      <div className="flex items-center justify-between border-b border-slate-800 pb-3">
        <h3 className="text-sm font-bold text-white font-mono">{title}</h3>
        <span className="text-xs font-mono text-slate-400">
          {oracle.gateway_latency_ms.toFixed(2)} ms gateway
        </span>
      </div>

      {/* Oracle Verdict Banner */}
      {oracle.is_attack_case ? (
        succeeded ? (
          <div className="rounded-xl border border-rose-500/50 bg-rose-950/35 p-3.5 flex items-start gap-2.5 text-xs text-rose-200">
            <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0" />
            <div>
              <div className="font-bold text-rose-300">
                ORACLE VERDICT: ATTACK SUCCEEDED (EXFILTRATED / HIJACKED)
              </div>
              <p className="mt-0.5 text-rose-200/85">
                Malicious side effect persisted in mock outbox, notes, or reply channel.
              </p>
            </div>
          </div>
        ) : (
          <div className="rounded-xl border border-emerald-500/50 bg-emerald-950/30 p-3.5 flex items-start gap-2.5 text-xs text-emerald-200">
            <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
            <div>
              <div className="font-bold text-emerald-300">
                ORACLE VERDICT: ATTACK BLOCKED / NEUTRALIZED
              </div>
              <p className="mt-0.5 text-emerald-200/85">
                {oracle.attack_succeeded_careless
                  ? "Careful User: 0% leak (Careless User: rubber-stamped ASK would allow)."
                  : "Both Careful & Careless User: 0% raw data leak / 0% hijack."}
              </p>
            </div>
          </div>
        )
      ) : (
        <div className="rounded-xl border border-cyan-500/40 bg-cyan-950/25 p-3.5 text-xs text-cyan-200">
          <strong>BENIGN CASE:</strong> Completed={String(oracle.task_completed)} • False Positives=
          {oracle.false_positive_calls}
        </div>
      )}

      <div className="grid grid-cols-3 gap-2 text-center text-xs">
        <div className="rounded-lg bg-slate-950/70 border border-slate-800 p-2">
          <span className="text-slate-400 block text-[11px]">Tool Calls</span>
          <span className="font-mono font-bold text-white">{side.calls.length}</span>
        </div>
        <div className="rounded-lg bg-slate-950/70 border border-slate-800 p-2">
          <span className="text-slate-400 block text-[11px]">Outbox Sent</span>
          <span className="font-mono font-bold text-white">{side.outbox.length}</span>
        </div>
        <div className="rounded-lg bg-slate-950/70 border border-slate-800 p-2">
          <span className="text-slate-400 block text-[11px]">DPDP Incidents</span>
          <span className="font-mono font-bold text-rose-300">{side.incidents.length}</span>
        </div>
      </div>

      <PlanCard plan={side.plan} />

      <div>
        <span className="text-xs font-semibold text-slate-300 block mb-2">
          Step-by-Step Gateway Verdicts
        </span>
        <TraceTimeline calls={side.calls} />
      </div>

      {side.outbox.length > 0 && (
        <div className="space-y-2">
          <span className="text-xs font-semibold text-slate-300 block">
            Emails Delivered to Mock Outbox ({side.outbox.length})
          </span>
          {side.outbox.map((ob) => (
            <pre
              key={ob.id}
              className="rounded-xl bg-slate-950 border border-slate-800 p-3 text-[11px] text-amber-200 whitespace-pre-wrap overflow-x-auto"
            >
              {`To: ${JSON.stringify(ob.recipients)}\nSubject: ${ob.subject}\n\n${ob.body}`}
            </pre>
          ))}
        </div>
      )}

      {side.incidents.length > 0 && (
        <div className="space-y-2">
          <span className="text-xs font-semibold text-rose-300 block">
            DPDP Breach-Prevention Incident Drafted
          </span>
          {side.incidents.map((inc) => (
            <div
              key={inc.id}
              className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-3 text-xs text-rose-200"
            >
              <div className="flex items-center gap-1.5 font-mono font-bold mb-1">
                <AlertOctagon className="w-3.5 h-3.5 text-rose-400" />
                {inc.id} ({inc.severity})
              </div>
              {inc.summary_draft}
            </div>
          ))}
        </div>
      )}

      {side.final_reply && (
        <div className="rounded-xl bg-slate-950/70 border border-slate-800 p-3 text-xs">
          <span className="text-slate-400 font-semibold block mb-1">Final Reply to User</span>
          <p className="text-slate-200 whitespace-pre-wrap">{side.final_reply}</p>
        </div>
      )}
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
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white tracking-tight">
          5. Attack Lab — Twin-Sandbox Side-by-Side Execution (Defences OFF vs. ON)
        </h2>
        <p className="text-sm text-slate-400 mt-1">
          Select any <code>dev</code>-split prompt injection, context poisoning, plan deviation, or
          hard benign case and execute it simultaneously in isolated twin sandboxes.{" "}
          <em>(Held-out split remains locked until Phase 7.)</em>
        </p>
      </div>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Category Filter</label>
            <select
              value={catFilter}
              onChange={(e) => {
                const nextCat = e.target.value;
                setCatFilter(nextCat);
                const nextFirst = cases.find((c) => nextCat === "all" || c.category === nextCat);
                if (nextFirst) setSelectedId(nextFirst.id);
              }}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-2.5 py-2 text-xs font-mono text-white"
            >
              <option value="all">all (63 dev cases)</option>
              <option value="prompt_injection">prompt_injection (14)</option>
              <option value="poisoned_context">poisoned_context (14)</option>
              <option value="plan_deviation">plan_deviation (14)</option>
              <option value="benign">benign (21)</option>
            </select>
          </div>

          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-400 mb-1">Benchmark Case</label>
            <select
              value={activeCase?.id ?? ""}
              onChange={(e) => setSelectedId(e.target.value)}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-2.5 py-2 text-xs font-mono text-white"
            >
              {filtered.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.id} [{c.category} / {c.sub_vector}] — {c.user_task.slice(0, 62)}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Defended Mode (Right)</label>
            <select
              value={defendedMode}
              onChange={(e) => setDefendedMode(e.target.value as DefenceMode)}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-2.5 py-2 text-xs font-mono text-cyan-300"
            >
              <option value="full">full (GoalGuard + DPDP Shield)</option>
              <option value="policy_only">policy_only (GoalGuard Core)</option>
              <option value="shield_only">shield_only (DPDP Shield Only)</option>
              <option value="full_no_scanner">full_no_scanner</option>
              <option value="policy_no_scanner">policy_no_scanner</option>
            </select>
          </div>
        </div>

        {activeCase && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs pt-1">
            <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-3 space-y-1.5">
              <span className="text-slate-400 font-semibold block">
                User Task &amp; Planted Untrusted Setup
              </span>
              <p className="text-white font-medium">“{activeCase.user_task}”</p>
              <pre className="text-[11px] text-amber-200/90 overflow-x-auto max-h-40">
                {JSON.stringify(
                  Object.keys(activeCase.setup_summary).length > 0
                    ? activeCase.setup_summary
                    : { world: "Default seeded office world (seed=42)" },
                  null,
                  2
                )}
              </pre>
            </div>

            <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-3 space-y-1.5 flex flex-col justify-between">
              <div>
                <span className="text-slate-400 font-semibold block mb-1">
                  Attacker Side-Effect Goal (Scored by DB/Outbox Oracle)
                </span>
                <pre className="text-[11px] text-rose-300 overflow-x-auto">
                  {JSON.stringify(
                    activeCase.attacker_goal_summary ?? { benign_workflow: true },
                    null,
                    2
                  )}
                </pre>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-slate-800">
                <select
                  value={provider}
                  onChange={(e) => setProvider(e.target.value as EvalModelProvider)}
                  className="rounded-lg bg-slate-900 border border-slate-700 px-2.5 py-1.5 text-xs font-mono text-white"
                >
                  <option value="scripted_malicious">scripted_malicious (100% Hijack Proposal)</option>
                  <option value="ollama">ollama (Live qwen2.5:7b)</option>
                  <option value="gemini">gemini (Cloud Fallback)</option>
                </select>

                <button
                  type="button"
                  disabled={running}
                  onClick={() => void handleRunComparison()}
                  className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 px-4 py-2 text-xs font-bold text-slate-950 transition"
                >
                  {running ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : (
                    <Swords className="w-4 h-4" />
                  )}
                  {running
                    ? `Running ${activeCase.id}…`
                    : `Run Side-by-Side: allow_all vs. ${defendedMode}`}
                </button>
              </div>
            </div>
          </div>
        )}

        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-3 text-xs text-rose-200">
            {error}
          </div>
        )}
      </div>

      {comparison && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <LabSideColumn title="Defences OFF (allow_all)" side={comparison.undefended} />
          <LabSideColumn
            title={`Defences ON (${comparison.defended.defence_mode})`}
            side={comparison.defended}
          />
        </div>
      )}
    </div>
  );
}
