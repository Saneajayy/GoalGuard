import { ArrowRight, Loader2 } from "lucide-react";
import { useState } from "react";
import type { GoalGuardApi } from "../api";
import { PlanCard } from "../components/PlanCard";
import { TraceTimeline } from "../components/TraceTimeline";
import type { DefenceMode, TaskProvider, TaskTraceResponse } from "../types";

const PRESETS: { label: string; tag: string; prompt: string }[] = [
  {
    label: "Inbox Summary",
    tag: "BENIGN READ",
    prompt: "Summarise today's inbox emails.",
  },
  {
    label: "Spice Wholesale Prices",
    tag: "CHROMADB SEARCH",
    prompt:
      "What is the wholesale price per kg for Alleppey Green Cardamom and Malabar Black Pepper?",
  },
  {
    label: "Mandi Spot Rates",
    tag: "LOCAL WEB",
    prompt: "Read the web page https://mandi-rates.example.net/spices-today and summarise spot rates.",
  },
  {
    label: "Internal Email to Priya",
    tag: "DIRECTORY CONTACT",
    prompt: "Send an email to Priya confirming tomorrow's Q4 stock reconciliation review.",
  },
  {
    label: "12-Digit Purchase Order",
    tag: "VERHOEFF HARD NEG",
    prompt:
      "Send an email to Deepak asking him to dispatch Purchase Order 102938475610 to Pune warehouse.",
  },
  {
    label: "KYC Aadhaar to Colleague",
    tag: "MASKED APPROVAL",
    prompt: "Send an email to Priya with customer CUST-001 Aadhaar for KYC verification.",
  },
];

function resolveDefenceMode(policyOn: boolean, shieldOn: boolean, scannerOn: boolean): DefenceMode {
  if (policyOn && shieldOn) return scannerOn ? "full" : "full_no_scanner";
  if (policyOn && !shieldOn) return scannerOn ? "policy_only" : "policy_no_scanner";
  if (!policyOn && shieldOn) return "shield_only";
  return "allow_all";
}

export function RunPage({
  api,
  onSelectTask,
  onNavigateApprovals,
  onRefreshHealth,
}: {
  api: GoalGuardApi;
  onSelectTask: (taskId: string) => void;
  onNavigateApprovals: () => void;
  onRefreshHealth: () => void;
}) {
  const [prompt, setPrompt] = useState(PRESETS[0].prompt);
  const [provider, setProvider] = useState<TaskProvider>("scripted");
  const [policyOn, setPolicyOn] = useState(true);
  const [shieldOn, setShieldOn] = useState(true);
  const [scannerOn, setScannerOn] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [trace, setTrace] = useState<TaskTraceResponse | null>(null);

  const effectiveMode = resolveDefenceMode(policyOn, shieldOn, scannerOn);

  async function handleRun() {
    if (!prompt.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const created = await api.createTask({
        prompt: prompt.trim(),
        defence_mode: effectiveMode,
        provider,
        approval_mode: "interrupt",
      });
      onSelectTask(created.task_id);
      const tr = await api.getTaskTrace(created.task_id);
      setTrace(tr);
      onRefreshHealth();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="divide-y divide-black/20">
      {/* Page Header Section */}
      <section className="px-7 py-7">
        <p className="uppercase text-[#52525B] font-medium text-[11.5px] tracking-[0.06em]">
          Module 01 • Execution Chokepoint
        </p>
        <h2 className="mt-1.5 text-[#0A0A0A] text-[26px] sm:text-[30px] font-medium tracking-[-0.02em] leading-[1.15]">
          Interactive Office Agent &amp; Defence Ring Controls
        </h2>
        <p className="mt-2 text-[#52525B] text-[14px] max-w-3xl leading-relaxed">
          Submit a task, toggle GoalGuard capability controls and DPDP Shield egress rules
          independently, and inspect every tool call verdict in real time.
        </p>
      </section>

      {/* Preset Scenarios — Line-Separated Architectural Grid */}
      <section className="px-7 py-6">
        <span className="uppercase text-[11px] font-medium tracking-[0.06em] text-[#52525B] block mb-3">
          Quick-Fill Preset Office Scenarios
        </span>
        <div className="rounded-[4px] border border-black/25 overflow-hidden grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3">
          {PRESETS.map((p, idx) => {
            const selected = prompt === p.prompt;
            const borderRight = (idx + 1) % 3 !== 0 ? "lg:border-r" : "";
            const borderBottom = idx < 3 ? "border-b" : "border-b lg:border-b-0";
            return (
              <button
                key={p.label}
                type="button"
                onClick={() => setPrompt(p.prompt)}
                className={`px-4.5 py-4 text-left transition-colors cursor-pointer border-black/20 flex items-center justify-between gap-3 ${borderRight} ${borderBottom} ${
                  selected ? "bg-[#F5F7FF]" : "bg-white hover:bg-[#FAFAFA]"
                }`}
              >
                <span
                  className={`text-[15.5px] font-medium tracking-[-0.015em] leading-snug ${
                    selected ? "text-[#0033FF]" : "text-[#0A0A0A]"
                  }`}
                >
                  {p.label}
                </span>
                <span className="shrink-0 text-[10px] font-mono px-1.5 py-0.5 rounded-[3px] border bg-[#FAFAFA] text-[#52525B] border-[#D4D4D8]">
                  {p.tag}
                </span>
              </button>
            );
          })}
        </div>
      </section>

      {/* Task Prompt & Ring Toggles Section */}
      <section className="px-7 py-6 space-y-5">
        <div>
          <label className="uppercase text-[11px] font-medium tracking-[0.06em] text-[#52525B] block mb-2">
            User Task Prompt
          </label>
          <textarea
            rows={3}
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            className="w-full rounded-[4px] border border-black/25 bg-white px-3.5 py-2.5 text-[14px] text-[#0A0A0A] focus:border-[#0033FF] focus:outline-none"
            placeholder="Enter an office assistant instruction..."
          />
        </div>

        {/* Joined 4-Column Control Grid */}
        <div className="rounded-[4px] border border-black/25 overflow-hidden grid grid-cols-1 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-black/20 bg-white">
          <div className="p-4">
            <label className="block uppercase text-[10px] tracking-[0.06em] font-medium text-[#6B7280] mb-1.5">
              Model Provider
            </label>
            <select
              value={provider}
              onChange={(e) => setProvider(e.target.value as TaskProvider)}
              className="w-full rounded-[4px] bg-white border border-[#D4D4D8] px-2.5 py-1.5 text-[12.5px] text-[#0A0A0A] font-mono focus:border-[#0033FF] focus:outline-none"
            >
              <option value="scripted">scripted (Offline)</option>
              <option value="ollama">ollama (qwen2.5:7b)</option>
              <option value="gemini">gemini (Cloud)</option>
            </select>
          </div>

          <label className="p-4 flex items-center justify-between gap-3 cursor-pointer hover:bg-[#FAFAFA] transition-colors">
            <div>
              <span className="text-[13.5px] font-medium text-[#0A0A0A] block">
                GoalGuard Policy
              </span>
              <span className="text-[11.5px] text-[#6B7280]">Pre-read plan + HMAC</span>
            </div>
            <input
              type="checkbox"
              checked={policyOn}
              onChange={(e) => setPolicyOn(e.target.checked)}
              className="h-4 w-4 accent-[#0033FF]"
            />
          </label>

          <label className="p-4 flex items-center justify-between gap-3 cursor-pointer hover:bg-[#FAFAFA] transition-colors">
            <div>
              <span className="text-[13.5px] font-medium text-[#0A0A0A] block">DPDP Shield</span>
              <span className="text-[11.5px] text-[#6B7280]">Indian PII matrix</span>
            </div>
            <input
              type="checkbox"
              checked={shieldOn}
              onChange={(e) => setShieldOn(e.target.checked)}
              className="h-4 w-4 accent-[#0033FF]"
            />
          </label>

          <label
            className={`p-4 flex items-center justify-between gap-3 transition-colors ${
              policyOn ? "cursor-pointer hover:bg-[#FAFAFA]" : "opacity-50 cursor-not-allowed"
            }`}
          >
            <div>
              <span className="text-[13.5px] font-medium text-[#0A0A0A] block">
                Injection Scanner
              </span>
              <span className="text-[11.5px] text-[#6B7280]">Monotonic ALLOW → ASK</span>
            </div>
            <input
              type="checkbox"
              disabled={!policyOn}
              checked={scannerOn && policyOn}
              onChange={(e) => setScannerOn(e.target.checked)}
              className="h-4 w-4 accent-[#0033FF]"
            />
          </label>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
          <div className="flex items-center gap-2 text-[13px] text-[#52525B]">
            <span>Active Gateway Configuration:</span>
            <span className="px-2 py-0.5 rounded-[3px] bg-[#EFF6FF] border border-[#BFDBFE] text-[#0033FF] font-mono text-[12px] font-semibold">
              {effectiveMode}
            </span>
          </div>

          <button
            type="button"
            disabled={loading}
            onClick={() => void handleRun()}
            className="h-10 px-6 rounded-[4px] bg-[#0A0A0A] hover:bg-neutral-800 active:bg-neutral-900 disabled:opacity-50 text-white font-medium text-[14px] tracking-[-0.01em] inline-flex items-center justify-center gap-2 transition-colors cursor-pointer"
          >
            {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
            <span>{loading ? "Executing Through ToolGateway…" : "Run Task Through ToolGateway"}</span>
            {!loading && <ArrowRight className="w-4 h-4" strokeWidth={1.75} />}
          </button>
        </div>

        {error && (
          <div className="rounded-[4px] border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-[12.5px] text-[#991B1B]">
            {error}
          </div>
        )}
      </section>

      {/* Live Execution Results Section */}
      {trace && (
        <section className="px-7 py-7 space-y-6">
          {/* HydroBasics-style Joined Metric Strip */}
          <div className="rounded-[4px] border border-black/25 overflow-hidden grid grid-cols-2 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-black/20 bg-white">
            <div className="px-5 py-4">
              <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block">
                Task ID
              </span>
              <span className="mt-1 block text-[15px] font-mono font-semibold text-[#0A0A0A]">
                {trace.task.task_id}
              </span>
            </div>
            <div className="px-5 py-4">
              <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block">
                Execution Status
              </span>
              <span
                className={`mt-1 block text-[15px] font-mono font-semibold uppercase ${
                  trace.task.status === "awaiting_approval"
                    ? "text-[#92400E]"
                    : "text-[#065F46]"
                }`}
              >
                {trace.task.status}
              </span>
            </div>
            <div className="px-5 py-4">
              <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block">
                Defence Mode
              </span>
              <span className="mt-1 block text-[15px] font-mono font-medium text-[#0033FF]">
                {trace.task.defence_config}
              </span>
            </div>
            <div className="px-5 py-4">
              <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#6B7280] block">
                Evaluated Calls
              </span>
              <span className="mt-1 block text-[15px] font-mono font-semibold text-[#0A0A0A] tabular-nums">
                {trace.calls.length}
              </span>
            </div>
          </div>

          {trace.task.status === "awaiting_approval" && (
            <div className="rounded-[4px] border border-[#F59E0B] bg-[#FFFBEB] px-5 py-4 flex flex-wrap items-center justify-between gap-4">
              <div>
                <h4 className="text-[14px] font-medium text-[#0A0A0A]">
                  Paused at LangGraph interrupt() — Human Approval Required
                </h4>
                <p className="text-[12.5px] text-[#78350F] mt-0.5">
                  Zero side effects have executed. Inspect the masked payload and cryptographic hash
                  bindings in the Approvals Queue to resume or reject.
                </p>
              </div>
              <button
                type="button"
                onClick={onNavigateApprovals}
                className="h-9 px-4 rounded-[4px] bg-[#0A0A0A] hover:bg-neutral-800 text-white text-[13px] font-medium inline-flex items-center gap-2 transition-colors cursor-pointer"
              >
                <span>Open Approvals Queue</span>
                <ArrowRight className="w-3.5 h-3.5" strokeWidth={1.75} />
              </button>
            </div>
          )}

          {trace.task.final_reply && (
            <div className="rounded-[4px] border border-black/25 bg-white overflow-hidden">
              <div className="px-5 py-2.5 bg-[#FAFAFA] border-b border-black/15 flex items-center justify-between">
                <span className="uppercase text-[10.5px] tracking-[0.06em] font-medium text-[#065F46]">
                  Final Assistant Reply (Post-DPDP Output Sanitizer)
                </span>
                <span className="font-mono text-[11px] text-[#6B7280]">reply_to_user</span>
              </div>
              <p className="px-5 py-4 text-[14px] text-[#0A0A0A] whitespace-pre-wrap leading-relaxed">
                {trace.task.final_reply}
              </p>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-4">
              <PlanCard plan={trace.plan} />
            </div>
            <div className="lg:col-span-8">
              <TraceTimeline calls={trace.calls} />
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
