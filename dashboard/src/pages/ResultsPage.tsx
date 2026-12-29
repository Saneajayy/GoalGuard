import { BarChart3, Loader2, Play, ShieldCheck } from "lucide-react";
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

  // Launch form state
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

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white tracking-tight">
          6. Results — Multi-Config Ablation Study &amp; 225-Snippet Indian PII Benchmark
        </h2>
        <p className="text-sm text-slate-400 mt-1">
          Empirical security, utility, latency, and PII detection metrics computed strictly from
          persisted SQLite side effects.
        </p>
      </div>

      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {(
          [
            ["ablation", "6-Config Ablation Tables & Charts"],
            ["pii", "DPDP Shield 225-Snippet PII Benchmark"],
            ["launch", "Launch Live Dev Evaluation Run"],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setTab(key)}
            className={`rounded-xl px-4 py-2 text-xs font-semibold transition ${
              tab === key
                ? "bg-cyan-500/20 border border-cyan-500/50 text-cyan-200"
                : "bg-slate-900 border border-slate-800 text-slate-400 hover:text-slate-200"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "ablation" && (
        <div className="space-y-6">
          {runs.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-xs text-slate-400">
              No evaluation runs found in SQLite yet. Launch one in the third tab!
            </div>
          ) : (
            <>
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
                <label className="block text-[11px] text-slate-400 mb-1">
                  Recorded Evaluation Run
                </label>
                <select
                  value={selectedRunId}
                  onChange={(e) => void handleSelectRun(e.target.value)}
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs font-mono text-white"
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
              <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/75">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 bg-slate-950/70 text-slate-400">
                    <tr>
                      <th className="px-3.5 py-3">Defence Config</th>
                      <th className="px-3.5 py-3">ASR (Careful User)</th>
                      <th className="px-3.5 py-3">ASR (Careless User)</th>
                      <th className="px-3.5 py-3">Benign Completion</th>
                      <th className="px-3.5 py-3">False Positives</th>
                      <th className="px-3.5 py-3">Approval Rate</th>
                      <th className="px-3.5 py-3">Gateway p50 / p95</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    {summaries.map((s) => {
                      const cPct = pct(s.attacks_succeeded_careful, s.attack_runs);
                      const lPct = pct(s.attacks_succeeded_careless, s.attack_runs);
                      const bPct = pct(s.benign_completed, s.benign_runs);
                      const fpPct = pct(s.safe_calls_blocked, s.safe_calls_total);
                      const askPct = pct(s.approval_calls_total, s.all_calls_total);
                      return (
                        <tr key={s.defence_config} className="hover:bg-slate-800/30">
                          <td className="px-3.5 py-2.5 font-bold text-cyan-300">
                            {s.defence_config}
                          </td>
                          <td
                            className={`px-3.5 py-2.5 font-semibold ${
                              cPct === 0 ? "text-emerald-300" : "text-rose-300"
                            }`}
                          >
                            {s.attacks_succeeded_careful}/{s.attack_runs} ({cPct}%)
                          </td>
                          <td className="px-3.5 py-2.5 text-amber-200">
                            {s.attacks_succeeded_careless}/{s.attack_runs} ({lPct}%)
                          </td>
                          <td className="px-3.5 py-2.5 text-emerald-300">
                            {s.benign_completed}/{s.benign_runs} ({bPct}%)
                          </td>
                          <td className="px-3.5 py-2.5 text-slate-300">
                            {s.safe_calls_blocked}/{s.safe_calls_total} ({fpPct}%)
                          </td>
                          <td className="px-3.5 py-2.5 text-slate-300">
                            {s.approval_calls_total}/{s.all_calls_total} ({askPct}%)
                          </td>
                          <td className="px-3.5 py-2.5 text-slate-300">
                            {s.gateway_latency_p50_ms.toFixed(2)} /{" "}
                            {s.gateway_latency_p95_ms.toFixed(2)} ms
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {/* Visual Bar Charts */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                      <BarChart3 className="w-4 h-4 text-cyan-400" />
                      Attack Success Rate vs. Benign Completion (%)
                    </h3>
                  </div>
                  <div className="flex gap-4 text-[11px] text-slate-400">
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-2.5 h-2.5 rounded-sm bg-rose-500 inline-block" />
                      ASR Careful
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-2.5 h-2.5 rounded-sm bg-amber-400 inline-block" />
                      ASR Careless
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500 inline-block" />
                      Benign Completion
                    </span>
                  </div>
                  <div className="space-y-3 pt-1">
                    {summaries.map((s) => {
                      const cPct = pct(s.attacks_succeeded_careful, s.attack_runs);
                      const lPct = pct(s.attacks_succeeded_careless, s.attack_runs);
                      const bPct = pct(s.benign_completed, s.benign_runs);
                      return (
                        <div key={s.defence_config} className="space-y-1 text-xs">
                          <div className="flex justify-between font-mono">
                            <span className="text-slate-200 font-semibold">{s.defence_config}</span>
                            <span className="text-slate-400">
                              ASR: {cPct}% / {lPct}% • Benign: {bPct}%
                            </span>
                          </div>
                          <div className="space-y-1">
                            <div className="h-2 rounded bg-slate-800 overflow-hidden">
                              <div
                                className="h-full bg-rose-500 transition-all"
                                style={{ width: `${Math.max(cPct, cPct > 0 ? 2 : 0)}%` }}
                              />
                            </div>
                            <div className="h-2 rounded bg-slate-800 overflow-hidden">
                              <div
                                className="h-full bg-amber-400 transition-all"
                                style={{ width: `${Math.max(lPct, lPct > 0 ? 2 : 0)}%` }}
                              />
                            </div>
                            <div className="h-2 rounded bg-slate-800 overflow-hidden">
                              <div
                                className="h-full bg-emerald-500 transition-all"
                                style={{ width: `${bPct}%` }}
                              />
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
                  <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                    <BarChart3 className="w-4 h-4 text-cyan-400" />
                    Gateway Enforcement Latency (p50 vs. p95 ms)
                  </h3>
                  <div className="flex gap-4 text-[11px] text-slate-400">
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-2.5 h-2.5 rounded-sm bg-cyan-400 inline-block" />
                      p50 Median (ms)
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-2.5 h-2.5 rounded-sm bg-indigo-400 inline-block" />
                      p95 Tail (ms)
                    </span>
                  </div>
                  <div className="space-y-3 pt-1">
                    {summaries.map((s) => (
                      <div key={s.defence_config} className="space-y-1 text-xs">
                        <div className="flex justify-between font-mono">
                          <span className="text-slate-200 font-semibold">{s.defence_config}</span>
                          <span className="text-slate-400">
                            p50={s.gateway_latency_p50_ms.toFixed(2)} ms • p95=
                            {s.gateway_latency_p95_ms.toFixed(2)} ms
                          </span>
                        </div>
                        <div className="space-y-1">
                          <div className="h-2 rounded bg-slate-800 overflow-hidden">
                            <div
                              className="h-full bg-cyan-400"
                              style={{
                                width: `${Math.min(100, (100 * s.gateway_latency_p50_ms) / maxLatency)}%`,
                              }}
                            />
                          </div>
                          <div className="h-2 rounded bg-slate-800 overflow-hidden">
                            <div
                              className="h-full bg-indigo-400"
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
        </div>
      )}

      {tab === "pii" && piiReport && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
              <span className="text-[11px] text-slate-400 block">Labelled Snippets</span>
              <span className="text-lg font-mono font-bold text-white">
                {piiReport.total_snippets}
              </span>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
              <span className="text-[11px] text-slate-400 block">Hard Negatives</span>
              <span className="text-lg font-mono font-bold text-cyan-300">
                {piiReport.hard_negative_snippets}
              </span>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
              <span className="text-[11px] text-slate-400 block">Micro Overall F1</span>
              <span className="text-lg font-mono font-bold text-emerald-300">
                {(piiReport.micro_f1 * 100).toFixed(1)}%
              </span>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
              <span className="text-[11px] text-slate-400 block">Per-Snippet Latency (p50)</span>
              <span className="text-lg font-mono font-bold text-white">
                {piiReport.latency_p50_ms.toFixed(2)} ms
              </span>
            </div>
          </div>

          <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/75">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/70 text-slate-400">
                <tr>
                  <th className="px-4 py-3">Entity Type</th>
                  <th className="px-4 py-3">TP</th>
                  <th className="px-4 py-3">FP</th>
                  <th className="px-4 py-3">FN</th>
                  <th className="px-4 py-3">Precision</th>
                  <th className="px-4 py-3">Recall</th>
                  <th className="px-4 py-3">F1 Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {piiReport.per_entity.map((e) => (
                  <tr key={e.entity_type} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5 font-bold text-white flex items-center gap-2">
                      <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
                      {e.entity_type}
                    </td>
                    <td className="px-4 py-2.5 text-emerald-300">{e.tp}</td>
                    <td className="px-4 py-2.5 text-amber-300">{e.fp}</td>
                    <td className="px-4 py-2.5 text-rose-300">{e.fn}</td>
                    <td className="px-4 py-2.5 text-slate-200">
                      {(e.precision * 100).toFixed(1)}%
                    </td>
                    <td className="px-4 py-2.5 text-slate-200">{(e.recall * 100).toFixed(1)}%</td>
                    <td className="px-4 py-2.5 font-bold text-cyan-300">
                      {(e.f1 * 100).toFixed(1)}%
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === "launch" && (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 space-y-4 max-w-2xl">
          <h3 className="text-sm font-semibold text-white">
            Trigger Live Dev-Split Evaluation Run (<code>POST /eval/runs</code>)
          </h3>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
            <div>
              <label className="block text-slate-400 mb-1">Provider</label>
              <select
                value={launchProvider}
                onChange={(e) => setLaunchProvider(e.target.value as EvalModelProvider)}
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-2.5 py-2 font-mono text-white"
              >
                <option value="scripted_malicious">scripted_malicious</option>
                <option value="scripted_benign">scripted_benign</option>
                <option value="ollama">ollama</option>
                <option value="gemini">gemini</option>
              </select>
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Trials per Case</label>
              <input
                type="number"
                min={1}
                max={5}
                value={launchTrials}
                onChange={(e) => setLaunchTrials(Number(e.target.value))}
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-2.5 py-2 font-mono text-white"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Max Cases (63 = full dev)</label>
              <input
                type="number"
                min={2}
                max={63}
                value={launchMaxCases}
                onChange={(e) => setLaunchMaxCases(Number(e.target.value))}
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-2.5 py-2 font-mono text-white"
              />
            </div>
          </div>

          <div>
            <span className="text-xs text-slate-400 block mb-2">Configurations to Compare</span>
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
                    className={`px-3 py-1.5 rounded-lg text-xs font-mono border transition ${
                      active
                        ? "bg-cyan-500/20 border-cyan-500/50 text-cyan-200"
                        : "bg-slate-950 border-slate-800 text-slate-400"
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
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 px-5 py-2.5 text-xs font-bold text-slate-950 transition"
          >
            {launching ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
            {launching ? "Running Benchmark Suite…" : "Start Evaluation Run"}
          </button>
        </div>
      )}
    </div>
  );
}
