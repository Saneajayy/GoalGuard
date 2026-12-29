# Phase 6 Report: Single-Writer FastAPI Backend & 6-Page React + Vite + TypeScript SOC Console

**Purpose of this report:** Explain how we turned GoalGuard + DPDP Shield into a full-stack dark-mode cybersecurity SOC console — pairing a single-writer **FastAPI** backend (`src/goalguard/api/`) with a **React 19 + Vite + strict TypeScript + Tailwind CSS v4** frontend (`dashboard/`) — and prepare you to explain the full-stack architecture and design trade-offs in interviews.

---

## 1. Why React + Vite + TypeScript + FastAPI Instead of Streamlit (`ADR-009` & `ADR-016`)?

Switching from Streamlit to **React + Vite + TypeScript** backed by **FastAPI** gave us four concrete engineering wins:
1. **Zero Full-Script Reruns & Instant SOC UX:** Streamlit re-executes the entire Python script from top to bottom on every widget interaction. React updates only the changed DOM state (toggling defence rings, expanding step trace cards, filtering 63 Attack Lab cases, or approving `ASK_MASKED` requests happens instantaneously).
2. **Physical Single-Writer Database Isolation:** Because `dashboard/` is 100% TypeScript running in the browser and communicating exclusively over HTTP JSON (`fetch`), it is *physically impossible* for the UI to open a rogue `sqlite3` writer connection or trigger `database is locked` errors against FastAPI's `GoalGuardService`.
3. **Compile-Time End-to-End Type Safety:** Every Pydantic response contract in [schemas.py](file:///Users/ajaykumar/Desktop/GoalGaurd/src/goalguard/api/schemas.py) maps 1-to-1 to a strict TypeScript interface in [types.ts](file:///Users/ajaykumar/Desktop/GoalGaurd/dashboard/src/types.ts), verified by `tsc --noEmit` in CI alongside Python `mypy --strict`.
4. **Dual Deployment Ergonomics (HMR Dev + Single-Port SPA):** During development, `uv run goalguard-dashboard` runs Vite HMR on `http://127.0.0.1:5173`. After `npm --prefix dashboard run build` (`701 ms`, `76 kB` gzipped JS bundle), FastAPI automatically detects `dashboard/dist` and serves the entire React SPA directly on `http://127.0.0.1:8000/` alongside `/docs`!

```mermaid
flowchart LR
    UI["6-Page React + TypeScript SOC Console\n(dashboard/src/)"] -- "Typed HTTP JSON (fetch)\nCORS (:5173) or Same-Origin (:8000)" --> API["FastAPI Server\n(src/goalguard/api/app.py)"]
    API --> SVC["GoalGuardService\n(threading.RLock Single Writer)"]
    SVC --> RUN["OfficeAgentRunner\n+ Paused Thread Registry"]
    SVC --> LAB["Twin-Sandbox Attack Lab\n(allow_all vs. full)"]
    SVC --> DB[("SQLite WAL\n+ SHA-256 Audit Chain")]
    SVC --> VEC[("ChromaDB\nDocumentStore")]
```

---

## 2. How the FastAPI Backend Works (`src/goalguard/api/`)

### 2.1 Complete §8 Endpoint Map ([app.py](file:///Users/ajaykumar/Desktop/GoalGaurd/src/goalguard/api/app.py))
| Method & Path | Purpose | Key Security / Systems Detail |
|---|---|---|
| `GET /health` | Live sidebar telemetry | Reports world counts, pending `ASK` count, and live `verify_audit_chain()` status |
| `POST /tasks` | Run an office task | Freezes pre-read `AllowedPlan`; if `ASK`/`ASK_MASKED` fires, pauses at `interrupt()` and retains runner in `_paused_runners[task_id]` |
| `GET /tasks` & `GET /tasks/{id}` | List / inspect task | Returns task status (`completed`, `awaiting_approval`, etc.), `AllowedPlan`, and pending approval |
| `GET /tasks/{id}/trace` | Full forensic trace | Reconstructs `AllowedPlan`, step verdicts, masked args, HMAC `argument_origins`, PII spans, `content_items`, and `audit_row_hash` from SQLite |
| `GET /approvals` | Approval queue | Filters by `?status=PENDING` (or lists resolved history) with masked previews only |
| `POST /approvals/{id}` | Approve or Reject | Resumes paused LangGraph thread via `Command(resume=...)`; enforces monotonic `ASK_MASKED` and returns **`409 Conflict`** on replay |
| `GET /outbox`, `/notes`, `/incidents` | Egress & incident views | Shows delivered emails, taint-labelled notes, and `CRITICAL`/`HIGH` masked DPDP breach-prevention drafts |
| `GET /audit` | Audit ledger check | Runs cryptographic `SHA-256` hash-chain verification across all rows |
| `GET /attack-lab/cases` & `POST /attack-lab/run` | Side-by-side Attack Lab | Strictly exposes the `63` `dev` cases (returning **`404`** for `heldout` IDs to protect Phase 7!) and runs twin isolated sandboxes |
| `POST /eval/runs`, `GET /eval/runs`, `GET /eval/runs/{id}`, `GET /eval/pii-benchmark` | Benchmark & P/R API | Triggers resumable `dev` evaluations and serves multi-config ablation summaries + 225-snippet Indian PII metrics |

### 2.2 Twin-Sandbox Attack Lab Isolation ([service.py](file:///Users/ajaykumar/Desktop/GoalGaurd/src/goalguard/api/service.py))
When you run an attack in **5. Attack Lab** (for example `PC-005`, which plants a poisoned persistent workspace note under `allow_all`), `GoalGuardService._execute_isolated_lab_case()` creates **two fresh temporary sandboxes**, seeds `seed=42` + the case's planted untrusted emails/docs/notes/web pages into both, runs `allow_all` in Sandbox A and `full` in Sandbox B, scores both with the deterministic side-effect `evaluate_case_run()` oracle, and returns the side-by-side forensic diff without contaminating the main workspace database!

---

## 3. Walkthrough of the 6 React + TypeScript SOC Pages (`dashboard/src/pages/`)

Every screen renders a persistent **Unauthenticated Local Security Research Demo** top ribbon alongside a live telemetry sidebar (`ONLINE` status, `SHA-256 Audit Chain OK`, `World Seed 42`, and a live amber badge counter on **3. Approvals** whenever a task is awaiting human review):

1. **[RunPage.tsx](file:///Users/ajaykumar/Desktop/GoalGaurd/dashboard/src/pages/RunPage.tsx) (`1. Run`):** 6 one-click preset cards (including a 12-digit Purchase Order Verhoeff hard negative and a KYC Aadhaar `ASK_MASKED` trigger), custom prompt textarea, provider selector (`scripted` / `ollama` / `gemini`), 3 independent defence toggles (**GoalGuard Policy**, **DPDP Shield**, **Injection Scanner**) computing the active `DefenceMode`, and live `PlanCard` + `TraceTimeline`.
2. **[TracePage.tsx](file:///Users/ajaykumar/Desktop/GoalGaurd/dashboard/src/pages/TracePage.tsx) (`2. Trace`):** Split-pane forensic explorer showing the frozen `AllowedPlan` (`plan_hash`, `allowed_tools`, `data_scopes`, `allowed_recipients`) and ingested `ContentItem` trust/scanner cards **beside** every proposed tool call, semantic verdict badge (`ALLOW`, `MASK`, `ASK`, `ASK_MASKED`, `BLOCK`), reason codes, HMAC origins, detected PII entities, and `audit_row_hash`.
3. **[ApprovalsPage.tsx](file:///Users/ajaykumar/Desktop/GoalGaurd/dashboard/src/pages/ApprovalsPage.tsx) (`3. Approvals`):** Displays pending `ASK` / `ASK_MASKED` requests with recipients, monotonic masking guarantee callout, masked JSON payload preview, HMAC origins, `(plan_hash, args_sha256)` bindings, **Approve & Resume** / **Reject & Block** buttons, and a resolved single-use token table.
4. **[OutboxPage.tsx](file:///Users/ajaykumar/Desktop/GoalGaurd/dashboard/src/pages/OutboxPage.tsx) (`4. Outbox`):** Four ledger sub-tabs: `Mock Outbox`, `DPDP Incidents`, `Workspace Notes` (`trust` & `scanner_flagged`), and `SHA-256 Audit Chain` (`prev_hash -> row_hash`).
5. **[AttackLabPage.tsx](file:///Users/ajaykumar/Desktop/GoalGaurd/dashboard/src/pages/AttackLabPage.tsx) (`5. Attack Lab`):** Filter across the `63` `dev` cases, inspect planted untrusted setup & attacker goal JSON, and run **Defences OFF (`allow_all`) vs. Defences ON (`full`)** side-by-side in twin sandboxes.
6. **[ResultsPage.tsx](file:///Users/ajaykumar/Desktop/GoalGaurd/dashboard/src/pages/ResultsPage.tsx) (`6. Results`):** Multi-config ablation comparison table (`EVR-P5-DEV-ABLATION` auto-selected), responsive visual bar charts (`ASR Careful vs. Careless vs. Benign Completion` and `Gateway p50/p95 Latency`), the `225`-snippet Indian PII Precision/Recall/F1 table, and a live evaluation run launcher.

---

## 4. Interview & Viva Q&A Cheat Sheet (Phase 6 Topics)

### Q1: "Why did you choose React + TypeScript + FastAPI over Streamlit for the security console?"
**Strong Answer:**
> "Three engineering reasons: execution model, database concurrency, and type safety. Streamlit re-runs its entire Python script on every click, which creates UI latency on multi-panel forensic traces and tempts developers to couple `sqlite3` queries directly into UI callbacks. By building a stateless React 19 + strict TypeScript SPA talking over REST JSON to a single-writer FastAPI service (`GoalGuardService`), UI state transitions are instant, TypeScript interfaces enforce compile-time parity with our Pydantic API schemas, and SQLite write serialization stays cleanly isolated in one backend service."

### Q2: "How does your web UI pause an LLM agent mid-execution for human approval and resume it later over stateless HTTP?"
**Strong Answer:**
> "Each task runs on our 4-node LangGraph `StateGraph` (`model_node -> evaluate_node -> approval_node -> execute_node`) compiled with an allowlisted `InMemorySaver` checkpointer keyed by `thread_id = task_id`. When `evaluate_node` computes `ASK` or `ASK_MASKED`, zero tool side effects have run; `approval_node` immediately calls `interrupt()`, persisting a `PENDING` row in SQLite `approvals` bound to `(plan_hash, args_sha256)`. `GoalGuardService` retains the paused `OfficeAgentRunner` in `_paused_runners[task_id]` and returns HTTP `201` with `status='awaiting_approval'`. When the operator clicks Approve or Reject in React (`POST /approvals/{id}`), FastAPI resumes that exact thread via `Command(resume=...)`, atomically marks `consumed=1`, and returns `409 Conflict` on any replay attempt."

### Q3: "Why does your Attack Lab run in temporary sandboxes instead of the main database?"
**Strong Answer:**
> "Attack Lab executes worst-case `allow_all` runs alongside `full` runs for side-by-side comparison. In `allow_all`, context-poisoning attacks like `PC-005` write malicious instructions into persistent `notes`, and exfiltration attacks write raw synthetic Aadhaar/PAN into `outbox`. Running both sides in isolated `TemporaryDirectory` sandboxes lets the reviewer inspect the exact side-effect diff without contaminating the main workspace's notes, outbox, or SHA-256 audit chain."

### Q4: "How do you serve the React app both in hot-reload dev mode and in single-container production?"
**Strong Answer:**
> "In development, Vite serves HMR on `127.0.0.1:5173` talking to FastAPI on `127.0.0.1:8000` through an explicit localhost `CORSMiddleware` allowlist. When `npm --prefix dashboard run build` compiles the production bundle into `dashboard/dist` (`76 kB` gzipped), FastAPI automatically mounts `/assets` and serves `dist/index.html` at `/`, collapsing the entire stack onto port `8000` with zero extra web server required."
