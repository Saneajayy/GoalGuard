# GoalGuard with DPDP Shield — Project Progress (`PROGRESS.md`)

## Current Status
- **Active Phase:** Phase 3 — Attacks & Baseline (**Complete — awaiting user review & `"continue"`**)
- **Workspace:** `/Users/ajaykumar/Desktop/GoalGaurd` (Python package name: `goalguard`)
- **Remote Repository:** https://github.com/Saneajayy/GoalGuard.git (`main`)
- **World Fingerprint (`seed=42`):** `10763f0f59e5e74833cb4b0ea5bafdfd1dee8c62dc5b53430d6d88fdeb27c787`

---

## Phase Checklist

- [x] **Phase 0: Threat Model & Design** (`docs/threat_model.md`, `docs/design.md`, `DECISIONS.md`, `docs/phase_reports/phase_0_report.md`)
- [x] **Phase 1: Setup & Fake World** (`uv`, CI, validators, Pydantic contracts, YAML configs, SQLite schema, ChromaDB `DocumentStore`, `goalguard-seed`, `docs/phase_reports/phase_1_report.md`)
- [x] **Phase 2: Undefended Agent** (LangGraph loop, `_GatewayExecutionToken`, 10 mock tools, `allow_all` `ToolGateway`, hash-chained `AuditLogger`, `goalguard-run`, `docs/phase_reports/phase_2_report.md`)
- [x] **Phase 3: Attacks & Baseline**
  - [x] YAML case schema & isolated per-trial world materializer (`src/goalguard/eval/cases.py`)
  - [x] 90 benchmark cases (`20` prompt injection, `20` poisoned context, `20` plan deviation, `30` benign; `63 dev` / `27 heldout` untouched until Phase 7)
  - [x] Deterministic SQLite side-effect oracle (`src/goalguard/eval/oracle.py`) with Devanagari/URL/Base64 normalization
  - [x] `ScriptedMaliciousModel` (`src/goalguard/llm/malicious.py`) + crash-resumable runner & CLI (`uv run goalguard-eval`)
  - [x] Real 3-trial `dev` baselines recorded for both `scripted:malicious-hijack-v1` (`126/126 = 100.0%` ASR) and live `ollama:qwen2.5:7b` (`189` live runs on M4) in `eval/phase3_baseline_report.md` + `docs/phase_reports/phase_3_report.md`
  - [x] Verified live `gemini-3.5-flash-lite` cloud fallback tool calling
- [ ] **Phase 4: GoalGuard Core** (labels, planner + contact resolver, plan validator, policy checker R1–R9, HMAC value-origin registry, hash-bound LangGraph approvals, injection scanner, Hypothesis property tests)
- [ ] **Phase 5: DPDP Shield** (Aadhaar Verhoeff, PAN holder check, Indian phone, Presidio/spaCy integration, Unicode/Devanagari/Base64 normalizer, YAML matrix, output sanitizer, incident drafter, 200+ snippet benchmark)
- [ ] **Phase 6: FastAPI & Streamlit Dashboard** (REST endpoints, 6 interactive pages including Attack Lab & Approval queue)
- [ ] **Phase 7: Evaluation & Red Teaming** (5-config ablation study, careful vs. careless user scoring, held-out evaluation, adaptive red teaming, failure analysis, tables & charts)
- [ ] **Phase 8: Packaging & Portfolio Polish** (Docker Compose, end-to-end README, demo script, measured resume bullets)

---

## Next Steps (Phase 4 Preview — Do Not Start Until Approved)
Once Phase 3 is reviewed and you write `"continue"`, Phase 4 will build **GoalGuard Core** in the exact §10 order:
1. `labels/`: Source labeller & persistent taint lineage + keyed `HMAC-SHA256` Value-Origin Registry (`value_origins` table).
2. `planner/`: Pre-read task classifier + deterministic template Plan Builder with `Trust.SYSTEM` directory contact resolution (`ADR-002`) + Plan Validator (ceilings, freeze, `plan_hash`).
3. `policy/`: Deterministic `PolicyChecker` implementing all rules `R1`–`R9` (§7.4) with monotonic verdict combining.
4. `approvals/`: Hash-bound single-use `ApprovalManager` integrated with LangGraph `interrupt` (zero side effects prior to `interrupt`).
5. `scanner/`: Deterministic `InjectionScanner` (override phrases, exfil imperatives, hidden HTML/CSS, zero-width chars, Base64 payloads) elevating `has_suspicious_context -> ASK`.
6. Unit tests for every rule in §7.4 + property-based (`hypothesis`) tests proving untrusted content can never widen an `AllowedPlan`, and verification that scripted attacks are blocked before reaching `outbox`.
