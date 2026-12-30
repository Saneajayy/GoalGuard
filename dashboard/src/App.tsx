import {
  Activity,
  BarChart3,
  Inbox,
  KeyRound,
  Play,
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

  const navItems: {
    key: NavKey;
    label: string;
    sublabel: string;
    icon: typeof Play;
    badge?: number;
  }[] = [
    { key: "run", label: "Run", sublabel: "Execute & toggle rings", icon: Play },
    { key: "trace", label: "Trace", sublabel: "Plan beside tool calls", icon: Activity },
    {
      key: "approvals",
      label: "Approvals",
      sublabel: "Hash-bound human gate",
      icon: KeyRound,
      badge: health?.pending_approvals_count ?? 0,
    },
    { key: "outbox", label: "Outbox", sublabel: "Egress, incidents & audit", icon: Inbox },
    { key: "lab", label: "Attack Lab", sublabel: "Twin-sandbox comparison", icon: Swords },
    { key: "results", label: "Results", sublabel: "Ablations & PII metrics", icon: BarChart3 },
  ];

  return (
    <div className="min-h-screen lg:h-screen lg:overflow-hidden flex flex-col bg-white text-[#0A0A0A] font-geom">
      {/* Fixed Top Unauthenticated Local Demo Notice (§8) — Crisp Hairline Strip, Zero Shadow */}
      <header className="sticky top-0 z-30 shrink-0 w-full bg-[#FAFAFA] border-b border-black/20 px-5 py-2 text-[12px] text-[#18181B] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <span className="inline-block px-1.5 py-0.5 rounded-[3px] border border-black/30 bg-white font-mono text-[10px] font-semibold uppercase tracking-[0.06em] text-[#0A0A0A]">
            LOCAL DEMO
          </span>
          <strong className="text-[#0A0A0A] font-medium">
            LOCAL SECURITY RESEARCH DEMO (UNAUTHENTICATED)
          </strong>
        </div>
        <span className="font-mono text-[11px] text-[#52525B]">
          OWASP ASI01 • DPDP SHIELD
        </span>
      </header>

      <div className="flex-1 min-h-0 flex flex-col lg:flex-row lg:overflow-hidden">
        {/* Fixed Architectural Sidebar with Full-Width Line-Separated Tabs */}
        <aside className="w-full lg:w-[264px] shrink-0 lg:h-full lg:overflow-y-auto bg-white border-b lg:border-b-0 lg:border-r border-black/20 flex flex-col justify-between">
          <div>
            {/* Brand Header */}
            <div className="px-5 py-5 border-b border-black/20 flex items-center justify-between gap-2">
              <span className="font-reddit font-extrabold text-[19px] tracking-[0.01em] uppercase leading-none text-[#0033FF] whitespace-nowrap">
                GOAL GUARD
              </span>
              <span className="text-[10.5px] uppercase tracking-[0.06em] font-medium text-[#52525B] whitespace-nowrap">
                DPDP SHIELD
              </span>
            </div>

            {/* Section Eyebrow */}
            <div className="px-5 py-2.5 bg-[#FAFAFA] border-b border-black/15">
              <span className="uppercase text-[10.5px] font-medium tracking-[0.07em] text-[#52525B]">
                Console Modules
              </span>
            </div>

            {/* Line-Separated Navigation Tabs (No Numbering, Left-Aligned Icons) */}
            <nav aria-label="Dashboard Navigation" className="flex flex-col">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = activePage === item.key;
                return (
                  <button
                    key={item.key}
                    type="button"
                    onClick={() => setActivePage(item.key)}
                    className={`w-full pr-5 py-3.5 text-left border-b border-black/15 flex items-center justify-between gap-2.5 transition-colors cursor-pointer ${
                      active
                        ? "bg-[#FAFAFA] text-[#0033FF] border-l-[3px] border-l-[#0033FF] pl-[11px]"
                        : "bg-white text-[#18181B] hover:bg-neutral-50 hover:text-[#0033FF] pl-3.5"
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <Icon
                        className={`w-4 h-4 shrink-0 ${
                          active ? "text-[#0033FF]" : "text-[#52525B]"
                        }`}
                        strokeWidth={1.75}
                      />
                      <div className="min-w-0">
                        <div className="text-[14px] font-medium tracking-[-0.01em] leading-tight">
                          {item.label}
                        </div>
                        <div className="text-[11.5px] text-[#6B7280] truncate mt-0.5">
                          {item.sublabel}
                        </div>
                      </div>
                    </div>

                    {item.badge !== undefined && item.badge > 0 ? (
                      <span className="px-1.5 py-0.5 rounded-[3px] bg-[#0033FF] text-white font-mono text-[11px] font-semibold shrink-0">
                        {item.badge}
                      </span>
                    ) : null}
                  </button>
                );
              })}
            </nav>
          </div>

          {/* Bottom Line-Separated Backend Telemetry */}
          <div className="border-t border-black/20 bg-white">
            <div className="px-5 py-2.5 bg-[#FAFAFA] border-b border-black/15">
              <span className="uppercase text-[10.5px] font-medium tracking-[0.07em] text-[#52525B]">
                Gateway Telemetry
              </span>
            </div>

            <div className="px-5 py-3.5 border-b border-black/15">
              <label className="block uppercase text-[10px] tracking-[0.06em] text-[#6B7280] mb-1.5">
                FastAPI Endpoint
              </label>
              <input
                type="text"
                value={apiUrl}
                onChange={(e) => setApiUrl(e.target.value)}
                className="w-full rounded-[4px] bg-white border border-[#D4D4D8] px-2.5 py-1.5 text-[11.5px] font-mono text-[#0A0A0A] focus:border-[#0033FF] focus:outline-none"
              />
            </div>

            {health ? (
              <div className="divide-y divide-black/15 text-[12px]">
                <div className="px-5 py-2.5 flex items-center justify-between">
                  <span className="text-[#52525B]">Service</span>
                  <span className="inline-flex items-center gap-1.5 font-mono text-[11.5px] font-medium text-[#065F46]">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#059669]" />
                    ONLINE
                  </span>
                </div>
                <div className="px-5 py-2.5 flex items-center justify-between">
                  <span className="text-[#52525B]">SHA-256 Audit</span>
                  <span className="font-mono text-[11.5px] text-[#0A0A0A]">
                    {health.audit_chain_ok ? `VALID (${health.audit_checked_rows})` : "TAMPERED"}
                  </span>
                </div>
                <div className="px-5 py-2.5 flex items-center justify-between">
                  <span className="text-[#52525B]">Seed {health.world_seed}</span>
                  <span className="font-mono text-[11.5px] text-[#52525B]">
                    {health.contacts_count} contacts • {health.customers_count} records
                  </span>
                </div>
              </div>
            ) : (
              <div className="px-5 py-3.5 text-[11.5px] text-[#991B1B] bg-[#FEF2F2]">
                Backend offline ({healthErr ?? "unreachable"}). Run{" "}
                <code className="font-semibold">uv run goalguard-api</code>
              </div>
            )}
          </div>
        </aside>

        {/* Independent Scrollable Right Content Canvas — Horizontal Section Lines Only */}
        <main className="flex-1 min-h-0 lg:overflow-y-auto bg-white min-w-0">
          <div className="w-full min-h-full">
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
          </div>
        </main>
      </div>
    </div>
  );
}
