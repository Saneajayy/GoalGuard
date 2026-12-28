# GoalGuard with DPDP Shield — Project Progress (`PROGRESS.md`)

## Current Status
- **Active Phase:** Phase 0 — Threat Model & System Design (**Complete — awaiting user review & `"continue"`**)
- **Workspace:** `/Users/ajaykumar/Desktop/GoalGaurd` (Python package name: `goalguard`)
- **Hardware Target:** Apple M4, 16 GB RAM, macOS (`uv` & `docker` installed; `ollama` to be installed before live local-LLM runs in Phase 2/3; Gemini API configured as cloud fallback)

---

## Phase Checklist

- [x] **Phase 0: Threat Model & Design**
  - [x] Verify prior art (OWASP ASI01/ASI06, AgentDojo, InjecAgent, CaMeL, Spotlighting) and DPDP Act 2023 / Rules 2025 references
  - [x] Write `docs/threat_model.md` (assets, trust lattice, boundary diagram, T1–T3 threat taxonomy, residual risks)
  - [x] Write `docs/design.md` (prior-art comparison, architecture & sequence diagrams, finalized Pydantic contracts, policy rules, DPDP Shield matrix, 13-table SQLite schema)
  - [x] Write `DECISIONS.md` (ADR-001 through ADR-010)
  - [x] Write `docs/phase_reports/phase_0_report.md` (plain-language deep dive + interview prep)
- [ ] **Phase 1: Setup & Fake World** (skeleton, `uv` setup, ruff/mypy/pytest/CI, YAML configs, deterministic seeded generator for Indian SME dataset, SQLite schema & ChromaDB indexer)
- [ ] **Phase 2: Undefended Agent** (Ollama/Gemini/Scripted LLM interface, LangGraph loop, 10 mock tools, allow-all gateway, hash-chained audit log, CLI runner, step limits)
- [ ] **Phase 3: Attacks & Baseline** (YAML case loader, 60+ attack & 30+ benign cases with 30% held-out split planning, scripted malicious model, baseline runner)
- [ ] **Phase 4: GoalGuard Core** (labels, planner + contact resolver, plan validator, policy checker R1–R9, HMAC value-origin registry, hash-bound LangGraph approvals, injection scanner, Hypothesis property tests)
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

## Next Steps (Phase 1 Preview — Do Not Start Until Approved)
Once Phase 0 is approved and you write `"continue"`, Phase 1 will:
1. Initialize `pyproject.toml` via `uv` (Python 3.12), pin core dependencies, configure `ruff`, type checking (`mypy` or `pyright`), `pytest`, `.env.example`, and `.github/workflows/ci.yml`.
2. Implement `src/goalguard/contracts.py`, `src/goalguard/config.py` (+ `config/*.yaml`), and `src/goalguard/db.py` (SQLite schema initialization).
3. Build the deterministic seeded world generator (`data/generate_world.py`): 10 contacts, 30 Indian customer records (Verhoeff-valid synthetic Aadhaar, valid-format synthetic PAN, Indian mobile numbers, `@example.{com,org,net}` emails), 40 emails, 15 ChromaDB documents, and 8 local HTML pages.
4. Verify determinism (same seed -> byte-identical data) and identifier validity in `tests/unit/test_world_generator.py`.
