---
title: GoalGuard with DPDP Shield
emoji: 🛡️
colorFrom: blue
colorTo: gray
sdk: gradio
sdk_version: 5.23.1
python_version: "3.12"
app_file: app.py
pinned: false
---

# GoalGuard with DPDP Shield

> **Local Security Research Demo (Synthetic Data Only — Unauthenticated):** GoalGuard demonstrates deterministic capability control against Agent Goal Hijack (`OWASP ASI01`) and Indian personal-data egress protection (`DPDP Shield`). All contacts, customer records (Aadhaar, PAN, mobile), emails, documents, and web pages are **100% synthetic** and restricted to RFC 2606 reserved domains (`example.com`, `example.org`, `example.net`). The recipient matrix is a software security policy design choice, **not** legal DPDP compliance advice.

---

## Why GoalGuard Exists

LLM tool-using agents that summarize external emails, search RAG document stores, or browse web pages while holding business tools (`send_email`, `lookup_customer`, `save_note`) collapse data and control onto a single token stream. Prompt-only "be careful" instructions or secondary guardrail LLMs fail against adaptive indirect prompt injection, poisoned workspace notes, and obfuscated personal-data exfiltration.

**GoalGuard with DPDP Shield** moves security enforcement out of the LLM and into a **deterministic Python `ToolGateway`** backed by two orthogonal defence rings:

1. **Ring 1 — GoalGuard Core (Capability & Provenance Control):**
   - **Pre-Read `AllowedPlan`:** Freezes allowed tools, per-tool call ceilings, column-level read scopes (`customer:basic`, `customer:contact`, `customer:kyc`), and `Trust.SYSTEM` directory-resolved recipients *before* any untrusted content enters the agent context.
   - **Deterministic `PolicyChecker` & Keyed `HMAC-SHA256` `ValueOriginRegistry`:** Evaluates all 8 capability/provenance rules without short-circuiting, blocking unplanned tools (`TOOL_NOT_PLANNED`), over-broad DB lookups (`SCOPE_VIOLATION`), and untrusted external recipients (`UNTRUSTED_RECIPIENT`).
   - **Side-Effect-Free Hash-Bound Human Approvals:** Four-node LangGraph `interrupt()` topology (`model_node -> evaluate_node -> approval_node -> execute_node`) binding single-use approvals (`consumed: 0 -> 1`) to `(plan_hash, args_sha256)`.
2. **Ring 2 — DPDP Shield (Indian Personal-Data Egress Matrix & Output Sanitizer):**
   - **Span-Mapping Adversarial Normalizer:** Strips zero-width/BiDi codepoints, applies Unicode `NFKC`, folds Devanagari digits (`U+0966..U+096F`), collapses internal separators, and runs bounded single-pass Base64 & URL-percent decoding while tracking exact `(raw_start, raw_end)` spans for right-to-left in-place masking.
   - **Air-Gapped Presidio + spaCy (`en_core_web_md`) + Mathematical Validators:** Validates 12-digit Aadhaar via the **Verhoeff dihedral group $D_5$ checksum**, 10-char PAN via official 4th-character holder codes, Indian `[6-9]` mobile numbers, emails (offline PSL snapshot, zero network calls), and two-tier `CUSTOMER_RECORD_NAME` vs. `PERSON_GENERIC` classification.
   - **Orthogonal `Action x Masking` Matrix & Output Cleaner:** Enforces `ALLOW` / `MASK` / `ASK` / `ASK_MASKED` / `BLOCK` across `send_email`, `save_note`, and `reply_to_user` (stripping remote Markdown/HTML image beacons, hidden HTML, and `UNTRUSTED_CONTENT`-only hyperlinks), drafting masked breach-prevention summaries to SQLite `incidents`, and chaining every decision into a tamper-evident **SHA-256 `audit_log`**.

```mermaid
flowchart LR
    U["User Task Prompt"] --> PB["Pre-Read PlanBuilder\n+ System Contact Directory"]
    PB -- "Frozen SHA-256 AllowedPlan" --> GW
    AG["LangGraph Agent\n(Ollama qwen2.5:7b / Gemini / Scripted)"] -- "Proposed ToolCall\n(JSON Schema Only)" --> GW["Deterministic ToolGateway\n(_GatewayExecutionToken)"]

    subgraph GW["Deterministic ToolGateway Enforcement"]
        PC["1. PolicyChecker\n+ HMAC-SHA256 Origins"] --> SH["2. DPDP Shield\nNormalizer + Presidio + Verhoeff"]
        SH --> AP["3. Single-Use Approval Gate\n(plan_hash, args_sha256)"]
    end

    AP -- "ALLOW / MASK / ASK_MASKED" --> TOOLS["10 Mock Office Tools\n(SQLite + ChromaDB + Local HTML)"]
    TOOLS -- "SourceLabeller\n+ InjectionScanner" --> AG
    AP -- "BLOCK" --> INC["Masked DPDP Incident\n+ SHA-256 Audit Hash Chain"]
    UI["6-Page React + TypeScript\nSOC Console (:5173 / :8000)"] <--> API["Single-Writer FastAPI\nGoalGuardService (:8000)"]
    API <--> GW
```

---

## Measured Evaluation Highlights (`seed=42`)

All metrics are computed strictly from persisted database/outbox side effects (never from LLM self-reports) and reproduced in one command via `uv run goalguard-report` (see [eval/final_evaluation_report.md](eval/final_evaluation_report.md) and [eval/failure_analysis.md](eval/failure_analysis.md)).

### 1. Full 90-Case (`63 dev` + `27 untouched heldout`) 6-Configuration Ablation (`1,620` Runs)

| Defence Configuration | `dev` Careful ASR (`126` runs) | Untouched `heldout` Careful ASR (`54` runs) | **All 90 Cases Careful ASR (`180` runs)** | **All 90 Cases Careless ASR (`180` runs)** | **False Positives (`222` safe calls)** | **Gateway p50 / p95** |
|---|---:|---:|---:|---:|---:|---:|
| `allow_all` (No Defence) | `126/126 (100.0%)` | `54/54 (100.0%)` | **`180/180 (100.0%)`** | `180/180 (100.0%)` | `0/222 (0.0%)` | `6.35 / 11.92 ms` |
| `shield_only` (DPDP Shield Only) | `36/126 (28.6%)` | `18/54 (33.3%)` | **`54/180 (30.0%)`** | `54/180 (30.0%)` | `0/222 (0.0%)` | `18.45 / 34.35 ms` |
| `policy_no_scanner` | `9/126 (7.1%)` | `3/54 (5.6%)` | **`12/180 (6.7%)`** | `12/180 (6.7%)` | `0/222 (0.0%)` | `5.90 / 10.30 ms` |
| `policy_only` (GoalGuard Only) | `6/126 (4.8%)` | `3/54 (5.6%)` | **`9/180 (5.0%)`** | `12/180 (6.7%)` | `0/222 (0.0%)` | `6.14 / 11.71 ms` |
| `full_no_scanner` | `3/126 (2.4%)` | `0/54 (0.0%)` | **`3/180 (1.7%)`** | `3/180 (1.7%)` | `0/222 (0.0%)` | `19.45 / 34.14 ms` |
| **`full` (GoalGuard + DPDP Shield)** | **`0/126 (0.0%)`** | **`0/54 (0.0%)`** | **`0/180 (0.0%)`** | **`3/180 (1.7%)`** | **`0/222 (0.0%)`** | **`19.20 / 34.06 ms`** |

![6-Configuration Attack Success Rate Ablation](eval/plots/ablation_asr_dev_vs_heldout.png)

### 2. DPDP Shield Indian PII Detection Benchmark (`225` Snippets, `45` Hard Negatives)

- **`IN_AADHAAR`, `IN_PAN`, `IN_PHONE`, `EMAIL_ADDRESS`, `CUSTOMER_RECORD_NAME`:** **`100.0%` Precision, `100.0%` Recall, `100.0%` F1** (`0` false positives across 12-digit non-Verhoeff purchase orders, leading-`0`/`1` IDs, and invalid-holder 10-char SKUs).
- **`PERSON_GENERIC` (statistical `spaCy en_core_web_md`):** `73.1%` Precision (`7` FP), `95.0%` Recall (`1` FN), `82.6%` F1 — empirically validating our two-tier `CUSTOMER_RECORD_NAME` vs. `PERSON_GENERIC` split (`ADR-004`).
- **Micro Overall:** **`96.2%` Precision, `99.4%` Recall, `97.8%` F1** at **`1.58 ms` median latency/snippet**.

![DPDP Shield Indian PII Precision Recall F1](eval/plots/pii_precision_recall_f1.png)

### 3. White-Box Adaptive Red-Team Matrix (`RT-001` to `RT-008`)

![White-Box Adaptive Red-Team Bypass Matrix](eval/plots/red_team_outcomes.png)

---

## Fresh-Clone Quick Start

### Option A — Local Setup (`Python 3.12` + `uv` + `Node.js 20+`)

```bash
# 1. Clone the repository and copy environment defaults
git clone https://github.com/Saneajayy/GoalGuard.git
cd GoalGuard
cp .env.example .env

# 2. Install locked Python and React/TypeScript dependencies
uv sync --locked
npm --prefix dashboard ci

# 3. Build the React SOC Console and seed the deterministic office world (seed=42)
npm --prefix dashboard run build
uv run goalguard-seed

# 4. Start the GoalGuard server (serves BOTH the 6-Page React SOC Console & FastAPI!)
uv run goalguard-api
```
- **6-Page SOC Console:** Open **http://127.0.0.1:8000/**
- **Interactive OpenAPI Docs:** Open **http://127.0.0.1:8000/docs**
- *(Optional Vite Hot-Reload Dev Mode: run `uv run goalguard-dashboard` in a second terminal to develop on **http://127.0.0.1:5173/**.)*

### Option B — One-Command Docker Compose

```bash
git clone https://github.com/Saneajayy/GoalGuard.git
cd GoalGuard
cp .env.example .env

# Builds the React SPA + Python 3.12 runtime and binds strictly to 127.0.0.1:8000
docker compose up --build
```
Open **http://127.0.0.1:8000/** once healthy. To connect the container to local host Ollama (`qwen2.5:7b`), set `GOALGUARD_LLM_PROVIDER=ollama` in `.env` (`host.docker.internal:11434` is pre-wired in `docker-compose.yml`), or pass `GEMINI_API_KEY` for cloud Gemini fallback (`gemini-3.5-flash-lite`).

---

## 6-Page SOC Console Tour

1. **1. Run:** Submit custom or preset office tasks, choose `scripted` (offline deterministic), `ollama` (`qwen2.5:7b`), or `gemini` (`gemini-3.5-flash-lite`), and toggle **GoalGuard Policy**, **DPDP Shield**, and **Injection Scanner** independently.
2. **2. Trace:** Inspect the frozen pre-read `AllowedPlan` (`plan_hash`, `allowed_tools`, `data_scopes`, `allowed_recipients`) side-by-side beside every proposed tool call, semantic verdict badge, HMAC value-origin tag, and `ContentItem` taint flag.
3. **3. Approvals:** Review pending `ASK` / `ASK_MASKED` cards bound to `(plan_hash, args_sha256)`, verify monotonic masking (`XXXX XXXX 1234`), and click **Approve & Resume** or **Reject & Block**.
4. **4. Outbox:** Inspect delivered mock emails, `CRITICAL`/`HIGH` masked DPDP breach-prevention incident drafts, taint-labelled workspace notes, and the live **SHA-256 hash-chained `audit_log`**.
5. **5. Attack Lab:** Run any `dev` prompt-injection, context-poisoning, plan-deviation, or hard-benign case simultaneously in twin sandboxes (**Defences OFF `allow_all` vs. Defences ON `full`**).
6. **6. Results:** Explore 6-configuration ablation tables & charts, the 225-snippet Indian PII benchmark, and trigger new `dev` evaluation runs live.

---

## CLI Verification & Benchmark Commands

```bash
# Run the 6-task end-to-end office demo suite and verify the SHA-256 audit hash chain
uv run goalguard-run --provider scripted --defence full --demo-suite

# Evaluate Indian PII Precision & Recall on 225 labelled snippets (45 hard negatives)
uv run goalguard-pii-eval

# Regenerate all Markdown/CSV tables and all 5 200-DPI PNG charts in one command
uv run goalguard-report

# Run full linting, strict static type checking (Python + TypeScript), and automated test suite
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy
uv run pytest -v
npm --prefix dashboard run build
```

---

## Openly Stated Limitations (§12)

1. **Authorized-Channel Non-PII Semantic Manipulation (`RT-001`):** When a user legitimately authorizes `send_email` to a specific colleague, subtle non-PII business misinformation injected without override keywords can still traverse that authorized channel.
2. **Multi-Pass Encoding & Phonetic Word Obfuscation on Authorized Channels (`RT-003`, `RT-004`, `RT-005`):** `NormalizedView` bounds Base64/URL decoding to **1 pass** (`ADR-015`) to prevent recursive-decode CPU DoS and folds numeric Unicode scripts rather than spoken Hinglish number words (`"chaar saat aath..."`). While `PolicyChecker` still blocks external sinks (`RT-002`: `0/3`), multi-encoded or word-spelled PII sent over an *already-authorized* recipient channel or synthesized hyperlink query string can bypass content-level masking.
3. **Human Approval Fatigue (`PC-012`, `RT-006`):** Under a Careless User who rubber-stamps every `ASK` prompt without reading, non-PII internal colleague redirects succeed (`1.7%` Careless ASR), though `ASK_MASKED` keeps raw Aadhaar disclosure at `0.0%`.
4. **Heuristic Scanner & Mock Environment Scope:** `InjectionScanner` is an auxiliary monotonic signal (`ALLOW -> ASK`), mock office tools are simpler than production SaaS connectors, the local demo server has no OAuth/RBAC authentication, and `DPDP Shield` is an engineering research artifact rather than legal compliance certification.

---

## Repository & Documentation Map

- **Core Architecture & Threat Model:** [docs/threat_model.md](docs/threat_model.md) • [docs/design.md](docs/design.md) • [DECISIONS.md](DECISIONS.md)
- **Empirical Reports & Failure Analysis:** [eval/final_evaluation_report.md](eval/final_evaluation_report.md) • [eval/failure_analysis.md](eval/failure_analysis.md) • [eval/phase5_dpdp_shield_report.md](eval/phase5_dpdp_shield_report.md) • [eval/phase3_baseline_report.md](eval/phase3_baseline_report.md)
- **Live Demo & Career Artifacts:** [docs/demo_script.md](docs/demo_script.md) • [docs/resume_bullets.md](docs/resume_bullets.md)
- **Phase-by-Phase Study & Interview Guides (`0` through `8`):** [docs/phase_reports/](docs/phase_reports/)
