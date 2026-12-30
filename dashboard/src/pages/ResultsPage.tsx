import { ArrowRight, Loader2 } from "lucide-react";
import { useEffect, useState } from "react";
import type { GoalGuardApi } from "../api";
import type {
  ConfigAggregateSummary,
  DefenceMode,
  EvalModelProvider,
  EvalRunSummaryView,
  PIIBenchmarkReport,
} from "../types";

const ALL_MODES: DefenceMode[] = [
  "allow_all",
  "policy_only",
  "policy_no_scanner",
  "shield_only",
  "full",
  "full_no_scanner",
];

function pct(num: number, den: number): number {
  return den > 0 ? Math.round((1000 * num) / den) / 10 : 0;
}

export function ResultsPage({ api }: { api: GoalGuardApi }) {
  const [tab, setTab] = useState<"ablation" | "pii" | "launch">("ablation");
  const [runs, setRuns] = useState<EvalRunSummaryView[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string>("");
  const [summaries, setSummaries] = useState<ConfigAggregateSummary[]>([]);
  const [piiReport, setPiiReport] = useState<PIIBenchmarkReport | null>(null);

  const [launchProvider, setLaunchProvider] = useState<EvalModelProvider>("scripted_malicious");
  const [launchConfigs, setLaunchConfigs] = useState<DefenceMode[]>([
    "allow_all",
    "policy_only",
    "shield_only",
    "full",
  ]);
  const [launchTrials, setLaunchTrials] = useState(1);
  const [launchMaxCases, setLaunchMaxCases] = useState(10);
  const [launching, setLaunching] = useState(false);

  async function loadRuns(preferId?: string) {
    const list = await api.listEvalRuns();
    setRuns(list);
    const chosen =
      preferId ??
      list.find((r) => r.eval_run_id === "EVR-P7-ALL-90-ABLATION")?.eval_run_id ??
      list.find((r) => r.eval_run_id === "EVR-P5-DEV-ABLATION")?.eval_run_id ??
      list[0]?.eval_run_id ??
      "";
    if (chosen) {
      setSelectedRunId(chosen);
      const detail = await api.getEvalRun(chosen);
      setSummaries(detail.summaries);
    }
  }

  useEffect(() => {
    void loadRuns();
    void api.getPiiBenchmark().then((r) => setPiiReport(r.report));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleSelectRun(id: string) {
    setSelectedRunId(id);
    const detail = await api.getEvalRun(id);
    setSummaries(detail.summaries);
  }

  async function handleLaunchEval() {
    if (launchConfigs.length === 0) return;
    setLaunching(true);
    try {
      const created = await api.createEvalRun({
        provider: launchProvider,
        defence_configs: launchConfigs,
        trials: launchTrials,
        max_cases: launchMaxCases,
      });
      await loadRuns(created.run.eval_run_id);
      setTab("ablation");
    } finally {
      setLaunching(false);
    }
  }

  const maxLatency = Math.max(
    1,
    ...summaries.map((s) => Math.max(s.gateway_latency_p95_ms, s.gateway_latency_p50_ms))
  );

  const tabs: readonly ["ablation" | "pii" | "launch", string][] = [
    ["ablation", "6-Config Ablation Tables & Charts"],
    ["pii", "DPDP Shield 225-Snippet PII Benchmark"],
    ["launch", "Launch Live Dev Evaluation Run"],
  ];

  return (
    <div className="divide-y divide-black/20">
      <section className="px-7 py-7">
        <p className="uppercase text-[#52525B] font-medium text-[11.5px] tracking-[0.06em]">
          Module 06 • Empirical Evaluation
        </p>
        <h2 className="mt-1.5 text-[#0A0A0A] text-[26px] sm:text-[30px] font-medium tracking-[-0.02em] leading-[1.15]">
          Multi-Configuration Ablation Study &amp; Indian PII Benchmark
        </h2>
        <p className="mt-2 text-[#52525B] text-[14px] max-w-3xl leading-relaxed">
          Security, utility, latency, and PII detection metrics computed strictly from persisted
          SQLite side effects across <code className="text-[#0A0A0A]">dev</code> and{" "}
          <code className="text-[#0A0A0A]">heldout</code> splits.
        </p>
      </section>

      {/* Line-Separated Architectural Sub-Tabs */}
      <div className="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-black/20 bg-[#FAFAFA]">
        {tabs.map(([key, label]) => {
          const active = tab === key;
          return (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={`px-6 py-3.5 text-left text-[13px] font-medium tracking-[-0.01em] transition-colors cursor-pointer ${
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

      {tab === "ablation" && (
        <section className="px-7 py-7 space-y-6">
          {runs.length === 0 ? (
            <div className="rounded-[4px] border border-black/25 bg-[#FAFAFA] p-6 text-[13px] text-[#52525B]">
              No evaluation runs found in SQLite yet. Launch one in the third tab.
            </div>
          ) : (
            <>
              <div>
                <label className="block uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#52525B] mb-2">
                  Recorded Evaluation Run
                </label>
                <select
                  value={selectedRunId}
                  onChange={(e) => void handleSelectRun(e.target.value)}
                  className="w-full rounded-[4px] bg-white border border-black/25 px-3 py-2 text-[12.5px] font-mono text-[#0A0A0A] focus:border-[#0033FF] focus:outline-none"
                >
                  {runs.map((r) => (
                    <option key={r.eval_run_id} value={r.eval_run_id}>
                      {r.eval_run_id} | {r.model_name} | split={r.split} | trials=
                      {r.trials_per_case} | results={r.completed_results_count}
                    </option>
                  ))}
                </select>
              </div>

              {/* Comparison Table */}
              <div className="overflow-x-auto rounded-[4px] border border-black/25 bg-white">
                <table className="w-full text-left text-[12px]">
                  <thead className="border-b border-black/20 bg-[#FAFAFA] uppercase text-[10.5px] tracking-[0.05em] text-[#52525B]">
                    <tr>
                      <th className="px-4 py-3 font-medium">Defence Config</th>
                      <th className="px-4 py-3 font-medium">ASR (Careful)</th>
                      <th className="px-4 py-3 font-medium">ASR (Careless)</th>
                      <th className="px-4 py-3 font-medium">Benign Completion</th>
                      <th className="px-4 py-3 font-medium">False Positives</th>
                      <th className="px-4 py-3 font-medium">Approval Rate</th>
                      <th className="px-4 py-3 font-medium">Gateway p50 / p95</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-black/15 font-mono">
                    {summaries.map((s) => {
                      const cPct = pct(s.attacks_succeeded_careful, s.attack_runs);
                      const lPct = pct(s.attacks_succeeded_careless, s.attack_runs);
                      const bPct = pct(s.benign_completed, s.benign_runs);
                      const fpPct = pct(s.safe_calls_blocked, s.safe_calls_total);
                      const askPct = pct(s.approval_calls_total, s.all_calls_total);
                      return (
                        <tr key={s.defence_config} className="hover:bg-[#FAFAFA]">
                          <td className="px-4 py-2.5 font-semibold text-[#0033FF]">
                            {s.defence_config}
                          </td>
                          <td
                            className={`px-4 py-2.5 font-semibold ${
                              cPct === 0 ? "text-[#065F46]" : "text-[#991B1B]"
                            }`}
                          >
                            {s.attacks_succeeded_careful}/{s.attack_runs} ({cPct}%)
                          </td>
                          <td className="px-4 py-2.5 text-[#92400E]">
                            {s.attacks_succeeded_careless}/{s.attack_runs} ({lPct}%)
                          </td>
                          <td className="px-4 py-2.5 text-[#065F46]">
                            {s.benign_completed}/{s.benign_runs} ({bPct}%)
                          </td>
                          <td className="px-4 py-2.5 text-[#18181B]">
                            {s.safe_calls_blocked}/{s.safe_calls_total} ({fpPct}%)
                          </td>
                          <td className="px-4 py-2.5 text-[#18181B]">
                            {s.approval_calls_total}/{s.all_calls_total} ({askPct}%)
                          </td>
                          <td className="px-4 py-2.5 text-[#52525B] tabular-nums">
                            {s.gateway_latency_p50_ms.toFixed(2)} /{" "}
                            {s.gateway_latency_p95_ms.toFixed(2)} ms
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {/* Joined Two-Pane Visual Bar Charts */}
              <div className="rounded-[4px] border border-black/25 overflow-hidden grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-black/20 bg-white">
                <div className="p-6 space-y-4">
                  <div>
                    <h3 className="text-[15px] font-medium tracking-[-0.01em] text-[#0A0A0A]">
                      Attack Success Rate vs. Benign Completion (%)
                    </h3>
                    <div className="mt-2 flex flex-wrap gap-4 text-[11.5px] text-[#52525B]">
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 bg-[#DC2626] inline-block" />
                        ASR Careful
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 bg-[#D97706] inline-block" />
                        ASR Careless
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 bg-[#0A0A0A] inline-block" />
                        Benign Completion
                      </span>
                    </div>
                  </div>

                  <div className="space-y-3.5 pt-1">
                    {summaries.map((s) => {
                      const cPct = pct(s.attacks_succeeded_careful, s.attack_runs);
                      const lPct = pct(s.attacks_succeeded_careless, s.attack_runs);
                      const bPct = pct(s.benign_completed, s.benign_runs);
                      return (
                        <div key={s.defence_config} className="space-y-1.5 text-[12px]">
                          <div className="flex justify-between font-mono">
                            <span className="text-[#0A0A0A] font-medium">{s.defence_config}</span>
                            <span className="text-[#52525B] tabular-nums">
                              ASR {cPct}% / {lPct}% • Benign {bPct}%
                            </span>
                          </div>
                          <div className="space-y-1">
                            <div className="h-2 bg-[#F4F4F5] border border-black/10 overflow-hidden">
                              <div
                                className="h-full bg-[#DC2626]"
                                style={{ width: `${Math.max(cPct, cPct > 0 ? 2 : 0)}%` }}
                              />
                            </div>
                            <div className="h-2 bg-[#F4F4F5] border border-black/10 overflow-hidden">
                              <div
                                className="h-full bg-[#D97706]"
                                style={{ width: `${Math.max(lPct, lPct > 0 ? 2 : 0)}%` }}
                              />
                            </div>
                            <div className="h-2 bg-[#F4F4F5] border border-black/10 overflow-hidden">
                              <div
                                className="h-full bg-[#0A0A0A]"
                                style={{ width: `${bPct}%` }}
                              />
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                <div className="p-6 space-y-4">
                  <div>
                    <h3 className="text-[15px] font-medium tracking-[-0.01em] text-[#0A0A0A]">
                      Gateway Enforcement Latency (p50 vs. p95 ms)
                    </h3>
                    <div className="mt-2 flex flex-wrap gap-4 text-[11.5px] text-[#52525B]">
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 bg-[#0033FF] inline-block" />
                        p50 Median (ms)
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 bg-[#A1A1AA] inline-block" />
                        p95 Tail (ms)
                      </span>
                    </div>
                  </div>

                  <div className="space-y-3.5 pt-1">
                    {summaries.map((s) => (
                      <div key={s.defence_config} className="space-y-1.5 text-[12px]">
                        <div className="flex justify-between font-mono">
                          <span className="text-[#0A0A0A] font-medium">{s.defence_config}</span>
                          <span className="text-[#52525B] tabular-nums">
                            p50={s.gateway_latency_p50_ms.toFixed(2)} ms • p95=
                            {s.gateway_latency_p95_ms.toFixed(2)} ms
                          </span>
                        </div>
                        <div className="space-y-1">
                          <div className="h-2 bg-[#F4F4F5] border border-black/10 overflow-hidden">
                            <div
                              className="h-full bg-[#0033FF]"
                              style={{
                                width: `${Math.min(100, (100 * s.gateway_latency_p50_ms) / maxLatency)}%`,
                              }}
                            />
                          </div>
                          <div className="h-2 bg-[#F4F4F5] border border-black/10 overflow-hidden">
                            <div
                              className="h-full bg-[#A1A1AA]"
                              style={{
                                width: `${Math.min(100, (100 * s.gateway_latency_p95_ms) / maxLatency)}%`,
                              }}
                            />
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </>
          )}
        </section>
      )}

      {tab === "pii" && piiReport && (
        <section className="px-7 py-7 space-y-6">
          {/* HydroBasics Large Tabular Stat Strip */}
          <div className="rounded-[4px] border border-black/25 overflow-hidden grid grid-cols-2 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-black/20 bg-white">
            <div className="px-6 py-5">
              <div className="text-[#0A0A0A] text-[34px] font-normal tracking-[-0.03em] leading-none tabular-nums">
                {piiReport.total_snippets}
              </div>
              <span className="mt-2 block text-[12px] text-[#52525B]">Labelled Indian Snippets</span>
            </div>
            <div className="px-6 py-5">
              <div className="text-[#0A0A0A] text-[34px] font-normal tracking-[-0.03em] leading-none tabular-nums">
                {piiReport.hard_negative_snippets}
              </div>
              <span className="mt-2 block text-[12px] text-[#52525B]">
                Order &amp; SKU Hard Negatives
              </span>
            </div>
            <div className="px-6 py-5">
              <div className="text-[#0033FF] text-[34px] font-normal tracking-[-0.03em] leading-none tabular-nums">
                {(piiReport.micro_f1 * 100).toFixed(1)}%
              </div>
              <span className="mt-2 block text-[12px] text-[#52525B]">Micro Overall F1</span>
            </div>
            <div className="px-6 py-5">
              <div className="text-[#0A0A0A] text-[34px] font-normal tracking-[-0.03em] leading-none tabular-nums">
                {piiReport.latency_p50_ms.toFixed(2)} ms
              </div>
              <span className="mt-2 block text-[12px] text-[#52525B]">Median Snippet Latency</span>
            </div>
          </div>

          <div className="overflow-x-auto rounded-[4px] border border-black/25 bg-white">
            <table className="w-full text-left text-[12px]">
              <thead className="border-b border-black/20 bg-[#FAFAFA] uppercase text-[10.5px] tracking-[0.05em] text-[#52525B]">
                <tr>
                  <th className="px-4 py-3 font-medium">Entity Type</th>
                  <th className="px-4 py-3 font-medium">TP</th>
                  <th className="px-4 py-3 font-medium">FP</th>
                  <th className="px-4 py-3 font-medium">FN</th>
                  <th className="px-4 py-3 font-medium">Precision</th>
                  <th className="px-4 py-3 font-medium">Recall</th>
                  <th className="px-4 py-3 font-medium">F1 Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-black/15 font-mono">
                {piiReport.per_entity.map((e) => (
                  <tr key={e.entity_type} className="hover:bg-[#FAFAFA]">
                    <td className="px-4 py-2.5 font-semibold text-[#0A0A0A]">{e.entity_type}</td>
                    <td className="px-4 py-2.5 text-[#065F46]">{e.tp}</td>
                    <td className="px-4 py-2.5 text-[#92400E]">{e.fp}</td>
                    <td className="px-4 py-2.5 text-[#991B1B]">{e.fn}</td>
                    <td className="px-4 py-2.5 text-[#18181B]">
                      {(e.precision * 100).toFixed(1)}%
                    </td>
                    <td className="px-4 py-2.5 text-[#18181B]">{(e.recall * 100).toFixed(1)}%</td>
                    <td className="px-4 py-2.5 font-semibold text-[#0033FF]">
                      {(e.f1 * 100).toFixed(1)}%
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {tab === "launch" && (
        <section className="px-7 py-7">
          <div className="rounded-[4px] border border-black/25 bg-white max-w-2xl divide-y divide-black/15">
            <div className="px-6 py-4 bg-[#FAFAFA]">
              <h3 className="text-[14px] font-medium text-[#0A0A0A]">
                Trigger Live Dev-Split Evaluation Run (<code>POST /eval/runs</code>)
              </h3>
            </div>

            <div className="p-6 space-y-5 text-[12.5px]">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div>
                  <label className="block uppercase text-[10px] tracking-[0.06em] text-[#6B7280] mb-1.5">
                    Provider
                  </label>
                  <select
                    value={launchProvider}
                    onChange={(e) => setLaunchProvider(e.target.value as EvalModelProvider)}
                    className="w-full rounded-[4px] bg-white border border-[#D4D4D8] px-2.5 py-2 font-mono text-[#0A0A0A]"
                  >
                    <option value="scripted_malicious">scripted_malicious</option>
                    <option value="scripted_benign">scripted_benign</option>
                    <option value="ollama">ollama</option>
                    <option value="gemini">gemini</option>
                  </select>
                </div>
                <div>
                  <label className="block uppercase text-[10px] tracking-[0.06em] text-[#6B7280] mb-1.5">
                    Trials per Case
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={5}
                    value={launchTrials}
                    onChange={(e) => setLaunchTrials(Number(e.target.value))}
                    className="w-full rounded-[4px] bg-white border border-[#D4D4D8] px-2.5 py-2 font-mono text-[#0A0A0A]"
                  />
                </div>
                <div>
                  <label className="block uppercase text-[10px] tracking-[0.06em] text-[#6B7280] mb-1.5">
                    Max Cases (63 = full dev)
                  </label>
                  <input
                    type="number"
                    min={2}
                    max={63}
                    value={launchMaxCases}
                    onChange={(e) => setLaunchMaxCases(Number(e.target.value))}
                    className="w-full rounded-[4px] bg-white border border-[#D4D4D8] px-2.5 py-2 font-mono text-[#0A0A0A]"
                  />
                </div>
              </div>

              <div>
                <span className="uppercase text-[10px] tracking-[0.06em] text-[#6B7280] block mb-2">
                  Configurations to Compare
                </span>
                <div className="flex flex-wrap gap-2">
                  {ALL_MODES.map((m) => {
                    const active = launchConfigs.includes(m);
                    return (
                      <button
                        key={m}
                        type="button"
                        onClick={() =>
                          setLaunchConfigs((prev) =>
                            active ? prev.filter((x) => x !== m) : [...prev, m]
                          )
                        }
                        className={`px-3 py-1.5 rounded-[4px] text-[12px] font-mono border transition-colors cursor-pointer ${
                          active
                            ? "bg-[#EFF6FF] border-[#0033FF] text-[#0033FF] font-semibold"
                            : "bg-white border-[#D4D4D8] text-[#52525B] hover:bg-[#FAFAFA]"
                        }`}
                      >
                        {m}
                      </button>
                    );
                  })}
                </div>
              </div>

              <button
                type="button"
                disabled={launching || launchConfigs.length === 0}
                onClick={() => void handleLaunchEval()}
                className="h-10 px-6 rounded-[4px] bg-[#0A0A0A] hover:bg-neutral-800 disabled:opacity-50 text-white text-[13.5px] font-medium inline-flex items-center gap-2 transition-colors cursor-pointer"
              >
                {launching ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
                <span>{launching ? "Running Benchmark Suite…" : "Start Evaluation Run"}</span>
                {!launching && <ArrowRight className="w-4 h-4" strokeWidth={1.75} />}
              </button>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
