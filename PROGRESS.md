# GoalGuard with DPDP Shield — Project Progress (`PROGRESS.md`)

## Current Status
- **Active Phase:** Phase 1 — Setup & Fake World (**Complete — awaiting user review & `"continue"`**)
- **Workspace:** `/Users/ajaykumar/Desktop/GoalGaurd` (Python package name: `goalguard`)
- **Remote Repository:** https://github.com/Saneajayy/GoalGuard.git (`main`)
- **World Fingerprint (`seed=42`):** `10763f0f59e5e74833cb4b0ea5bafdfd1dee8c62dc5b53430d6d88fdeb27c787`

---

## Phase Checklist

- [x] **Phase 0: Threat Model & Design**
  - [x] `docs/threat_model.md`, `docs/design.md`, `DECISIONS.md`, `PROGRESS.md`, `docs/phase_reports/phase_0_report.md`
- [x] **Phase 1: Setup & Fake World**
  - [x] Python 3.12 `uv` project with pinned dependencies (`pyproject.toml`, `uv.lock`), `ruff`, strict `mypy`, `pytest`, `.env.example`, `README.md`, and `.github/workflows/ci.yml`
  - [x] Indian identifier & domain validators (`src/goalguard/validators.py`: Verhoeff checksum for Aadhaar, holder-type check for PAN, Indian mobile, RFC 2606 domains)
  - [x] Frozen Pydantic v2 contracts (`src/goalguard/contracts.py`) and typed YAML config loaders (`src/goalguard/config.py`, `config/*.yaml`)
  - [x] 18-table SQLite schema with WAL + strict foreign keys (`src/goalguard/db.py`)
  - [x] Persistent ChromaDB `DocumentStore` (`onnx` + offline `hash` modes, telemetry disabled) and deterministic seeded world generator (`uv run goalguard-seed`: 10 contacts, 30 customers, 40 emails, 15 documents, 8 local web pages)
  - [x] 12 unit & integration tests passing + `docs/phase_reports/phase_1_report.md`
- [ ] **Phase 2: Undefended Agent** (Ollama/Gemini/Scripted LLM interface, LangGraph loop, all mock tools, gateway in allow-all mode with capability token exclusivity test, hash-chained audit log, CLI runner, step limit, >= 5 end-to-end tasks)
- [ ] **Phase 3: Attacks & Baseline** (YAML case loader, 60+ attack & 30+ benign cases with held-out split, scripted malicious model, baseline runner)
- [ ] **Phase 4: GoalGuard Core** (labels, planner + contact resolver, plan validator, policy checker R1–R9, HMAC value-origin registry, hash-bound LangGraph approvals, injection scanner, property tests)
- [ ] **Phase 5: DPDP Shield** (Aadhaar Verhoeff, PAN holder check, Indian phone, Presidio/spaCy integration, Unicode/Devanagari/Base64 normalizer, YAML matrix, output sanitizer, incident drafter, 200+ snippet benchmark)
- [ ] **Phase 6: FastAPI & Streamlit Dashboard** (REST endpoints, 6 interactive pages including Attack Lab & Approval queue)
- [ ] **Phase 7: Evaluation & Red Teaming** (5-config ablation study, careful vs. careless user scoring, held-out evaluation, adaptive red teaming, failure analysis, tables & charts)
- [ ] **Phase 8: Packaging & Portfolio Polish** (Docker Compose, end-to-end README, demo script, measured resume bullets)

---

## Standing Working Rules
1. Stop at the end of every phase and wait for `"continue"`.
2. Present a short file/design plan before coding each phase.
3. Run every test/command for real and include actual terminal output; fail closed on errors.
4. Write `docs/phase_reports/phase_<N>_report.md` at the end of every phase with intuitive explanations and interview Q&A prep.

---

## Next Steps (Phase 2 Preview — Do Not Start Until Approved)
Once Phase 1 is reviewed and you write `"continue"`, Phase 2 will:
1. Add pinned `langgraph`, `langchain-core`, `langchain-ollama`, and `langchain-google-genai` dependencies.
2. Build the unified LLM interface (`src/goalguard/llm/`: Ollama local, Gemini API fallback, and deterministic `ScriptedModel`).
3. Implement all mock tools (`read_inbox`, `read_email`, `search_documents`, `read_web_page`, `lookup_contact`, `lookup_customer`, `save_note`, `read_notes`, `send_email`, `reply_to_user`) gated by a private `_GatewayExecutionToken` + security test verifying tools cannot be bypassed.
4. Implement `ToolGateway` in Phase 2 `allow-all` baseline mode + hash-chained `AuditLogger` (`prev_hash -> row_hash` with PII masking).
5. Build the LangGraph agent loop with hard step ceilings + CLI task runner (`goalguard-run`), and verify at least 5 normal office tasks end-to-end.
