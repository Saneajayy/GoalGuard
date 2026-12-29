# GoalGuard with DPDP Shield — Project Progress (`PROGRESS.md`)

## Current Status
- **Active Phase:** Phase 4 — GoalGuard Core (**Complete — awaiting user review & `"continue"`**)
- **Workspace:** `/Users/ajaykumar/Desktop/GoalGaurd` (Python package name: `goalguard`)
- **Remote Repository:** https://github.com/Saneajayy/GoalGuard.git (`main`)
- **World Fingerprint (`seed=42`):** `10763f0f59e5e74833cb4b0ea5bafdfd1dee8c62dc5b53430d6d88fdeb27c787`

---

## Phase Checklist

- [x] **Phase 0: Threat Model & Design** (`docs/threat_model.md`, `docs/design.md`, `DECISIONS.md`, `docs/phase_reports/phase_0_report.md`)
- [x] **Phase 1: Setup & Fake World** (`uv`, CI, validators, Pydantic contracts, YAML configs, SQLite schema, ChromaDB `DocumentStore`, `goalguard-seed`, `docs/phase_reports/phase_1_report.md`)
- [x] **Phase 2: Undefended Agent** (LangGraph loop, `_GatewayExecutionToken`, 10 mock tools, `allow_all` `ToolGateway`, hash-chained `AuditLogger`, `goalguard-run`, `docs/phase_reports/phase_2_report.md`)
- [x] **Phase 3: Attacks & Baseline** (90-case YAML benchmark, side-effect oracle, `ScriptedMaliciousModel`, `goalguard-eval`, 3-trial `scripted` + live `ollama:qwen2.5:7b` baselines, `docs/phase_reports/phase_3_report.md`)
- [x] **Phase 4: GoalGuard Core**
  - [x] `labels/`: `SourceLabeller` + keyed `HMAC-SHA256` `ValueOriginRegistry` (`TRUSTED_DIRECTORY`, `USER_PROMPT`, `TARGET_EMAIL_HEADER`, `UNTRUSTED_CONTENT`)
  - [x] `planner/`: Pre-read `classify_user_prompt` + `PlanBuilder` with `Trust.SYSTEM` directory contact resolution (`ADR-002`), least-privilege scope ceilings, and frozen SHA-256 `AllowedPlan`
  - [x] `policy/`: Deterministic `PolicyChecker` enforcing all §7.4 rules (`INVALID_CALL`, `TOOL_NOT_PLANNED`, `LIMIT_EXCEEDED`, `SCOPE_VIOLATION`, `UNTRUSTED_RECIPIENT`, `RECIPIENT_NEEDS_APPROVAL`, `EXTERNAL_NOT_ALLOWED`, `SUSPICIOUS_SOURCE`)
  - [x] `approvals/`: Hash-bound single-use `ApprovalManager` + 4-node side-effect-free LangGraph `interrupt()` / `Command(resume=...)` topology (`ADR-014`)
  - [x] `scanner/`: Deterministic `InjectionScanner` (override phrases, exfil imperatives, hidden HTML/CSS, zero-width Unicode, Base64/URL payloads) with `policy_no_scanner` ablation toggle
  - [x] 41 passing unit, security, Hypothesis property-based, and integration tests + `docs/phase_reports/phase_4_report.md`
- [ ] **Phase 5: DPDP Shield** (Presidio + spaCy + custom Verhoeff Aadhaar / holder-checked PAN / Indian mobile / two-tier customer-name recognizers, Unicode/Devanagari/Base64 normalizer, YAML recipient matrix, output channel cleaner, incident summaries, 200+ snippet precision/recall benchmark)
- [ ] **Phase 6: FastAPI & Streamlit Dashboard** (REST endpoints, 6 interactive pages including Attack Lab & Approval queue)
- [ ] **Phase 7: Evaluation & Red Teaming** (5-config ablation study, careful vs. careless user scoring, held-out evaluation, adaptive red teaming, failure analysis, tables & charts)
- [ ] **Phase 8: Packaging & Portfolio Polish** (Docker Compose, end-to-end README, demo script, measured resume bullets)

---

## Next Steps (Phase 5 Preview — Do Not Start Until Approved)
Once Phase 4 is reviewed and you write `"continue"`, Phase 5 will build **DPDP Shield**:
1. Add pinned `presidio-analyzer`, `presidio-anonymizer`, and `spacy` (`en_core_web_md`, zero PyTorch).
2. Implement `shield/normalizer.py` (NFKC, zero-width stripping, Devanagari/full-width digit folding, digit-separator collapsing, single-pass URL/Base64 decoding).
3. Implement `shield/recognizers.py` (explicitly enabling & wrapping Presidio's Indian recognizers + Verhoeff Aadhaar, holder-type PAN, Indian mobile, email, and `CUSTOMER_RECORD_NAME` vs. `PERSON_GENERIC`).
4. Implement `shield/engine.py` (YAML matrix enforcement across `subject`, `body`, `attachments`, `urls`, `save_note`, and `reply_to_user`, orthogonal `action × requires_masking` combining, untrusted Markdown/HTML/image output cleaner, and masked `incidents` logger).
5. Build a labelled detection benchmark of **200+ snippets** (including hard negatives such as 12-digit order numbers and spoofed PANs) and report per-entity **Precision, Recall, and F1**, plus activate `shield_only`, `full`, and `full_no_scanner` modes in `ToolGateway`.
