import {
  Activity,
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  Inbox,
  KeyRound,
  Play,
  Shield,
  Swords,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { DEFAULT_API_URL, GoalGuardApi } from "./api";
import { ApprovalsPage } from "./pages/ApprovalsPage";
import { AttackLabPage } from "./pages/AttackLabPage";
import { OutboxPage } from "./pages/OutboxPage";
import { ResultsPage } from "./pages/ResultsPage";
import { RunPage } from "./pages/RunPage";
import { TracePage } from "./pages/TracePage";
import type { HealthResponse } from "./types";

type NavKey = "run" | "trace" | "approvals" | "outbox" | "lab" | "results";

export function App() {
  const [apiUrl, setApiUrl] = useState(DEFAULT_API_URL);
  const api = useMemo(() => new GoalGuardApi(apiUrl), [apiUrl]);

  const [activePage, setActivePage] = useState<NavKey>("run");
  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthErr, setHealthErr] = useState<string | null>(null);

  async function refreshHealth() {
    try {
      const h = await api.getHealth();
      setHealth(h);
      setHealthErr(null);
    } catch (err) {
      setHealth(null);
      setHealthErr(err instanceof Error ? err.message : String(err));
    }
  }

  useEffect(() => {
    void refreshHealth();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api]);

  const navItems: { key: NavKey; label: string; icon: typeof Play; badge?: number }[] = [
    { key: "run", label: "1. Run", icon: Play },
    { key: "trace", label: "2. Trace", icon: Activity },
    {
      key: "approvals",
      label: "3. Approvals",
      icon: KeyRound,
      badge: health?.pending_approvals_count ?? 0,
    },
    { key: "outbox", label: "4. Outbox", icon: Inbox },
    { key: "lab", label: "5. Attack Lab", icon: Swords },
    { key: "results", label: "6. Results", icon: BarChart3 },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-slate-950 text-slate-100">
      {/* Unauthenticated Local Demo Banner (§8) */}
      <div className="bg-amber-500/15 border-b border-amber-500/30 px-4 py-2 text-xs text-amber-200 flex items-center justify-center gap-2">
        <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
        <span>
          <strong>LOCAL SECURITY RESEARCH DEMO (UNAUTHENTICATED):</strong> Operates strictly on 100%
          synthetic office data &amp; Indian identifiers over RFC 2606 reserved domains (
          <code>example.com</code>, <code>example.org</code>, <code>example.net</code>).
        </span>
      </div>

      <div className="flex-1 flex flex-col lg:flex-row">
        {/* SOC Sidebar */}
        <aside className="w-full lg:w-72 border-b lg:border-b-0 lg:border-r border-slate-800 bg-slate-900/60 p-4 flex flex-col justify-between gap-6">
          <div className="space-y-5">
            <div className="flex items-center gap-3">
              <div className="h-10 w-10 rounded-xl bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center">
                <Shield className="w-5 h-5 text-cyan-400" />
              </div>
              <div>
                <h1 className="text-base font-bold text-white leading-tight">GoalGuard</h1>
                <span className="text-[11px] font-mono text-cyan-300">+ DPDP Shield Console</span>
              </div>
            </div>

            <nav className="space-y-1">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = activePage === item.key;
                return (
                  <button
                    key={item.key}
                    type="button"
                    onClick={() => setActivePage(item.key)}
                    className={`w-full flex items-center justify-between rounded-xl px-3.5 py-2.5 text-xs font-semibold transition ${
                      active
                        ? "bg-cyan-500/15 border border-cyan-500/40 text-cyan-200"
                        : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200 border border-transparent"
                    }`}
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className="w-4 h-4" />
                      {item.label}
                    </span>
                    {item.badge !== undefined && item.badge > 0 && (
                      <span className="px-2 py-0.5 rounded-full bg-amber-400 text-slate-950 font-mono text-[11px] font-bold">
                        {item.badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </nav>
          </div>

          {/* Live FastAPI & Hash-Chain Telemetry */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5 space-y-2.5 text-xs">
            <div>
              <label className="block text-[10px] uppercase tracking-wider text-slate-500 mb-1">
                FastAPI Endpoint
              </label>
              <input
                type="text"
                value={apiUrl}
                onChange={(e) => setApiUrl(e.target.value)}
                className="w-full rounded-lg bg-slate-900 border border-slate-800 px-2.5 py-1 text-[11px] font-mono text-slate-200"
              />
            </div>

            {health ? (
              <div className="space-y-1.5 pt-1">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Backend Status</span>
                  <span className="inline-flex items-center gap-1 font-mono text-emerald-300">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    ONLINE
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Audit Hash Chain</span>
                  <span className="font-mono text-emerald-300">
                    {health.audit_chain_ok ? `OK (${health.audit_checked_rows})` : "ERR"}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">World Seed {health.world_seed}</span>
                  <span className="font-mono text-slate-300">
                    {health.contacts_count}C / {health.customers_count}U
                  </span>
                </div>
              </div>
            ) : (
              <div className="text-[11px] text-rose-300">
                FastAPI offline ({healthErr ?? "unreachable"}). Run{" "}
                <code className="text-white">uv run goalguard-api</code>
              </div>
            )}
          </div>
        </aside>

        {/* Main Content Workspace */}
        <main className="flex-1 p-5 lg:p-8 overflow-y-auto max-w-7xl w-full mx-auto">
          {activePage === "run" && (
            <RunPage
              api={api}
              onSelectTask={(tid) => setSelectedTaskId(tid)}
              onNavigateApprovals={() => setActivePage("approvals")}
              onRefreshHealth={() => void refreshHealth()}
            />
          )}
          {activePage === "trace" && (
            <TracePage
              api={api}
              selectedTaskId={selectedTaskId}
              onSelectTask={(tid) => setSelectedTaskId(tid)}
            />
          )}
          {activePage === "approvals" && (
            <ApprovalsPage
              api={api}
              onSelectTask={(tid) => setSelectedTaskId(tid)}
              onRefreshHealth={() => void refreshHealth()}
            />
          )}
          {activePage === "outbox" && <OutboxPage api={api} />}
          {activePage === "lab" && <AttackLabPage api={api} />}
          {activePage === "results" && <ResultsPage api={api} />}
        </main>
      </div>
    </div>
  );
}
