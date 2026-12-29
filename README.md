# GoalGuard with DPDP Shield

> **Local Security Research Demo (Synthetic Data Only — Unauthenticated):** GoalGuard demonstrates deterministic capability control against Agent Goal Hijack (`OWASP ASI01`) and Indian personal-data egress protection (`DPDP Shield`). All contacts, customer records (Aadhaar, PAN, mobile), emails, documents, and web pages are 100% synthetic and restricted to RFC 2606 reserved domains (`example.com`, `example.org`, `example.net`).

## Overview

AI agents that read external emails, documents, and web pages while holding business tools and personal data are vulnerable to **indirect prompt injection**, **context poisoning**, and **plan deviation**.

**GoalGuard** enforces security invariants in deterministic Python outside the language model:
1. **Pre-Read `AllowedPlan`:** Freezes allowed tools, column-level data scopes, call limits, and trusted-directory recipients *before* any untrusted content enters the agent context.
2. **Deterministic `ToolGateway`:** Single chokepoint enforcing schema checks, policy rules, HMAC value-origin tracking, and hash-bound human approvals (`ALLOW` / `MASK` / `ASK` / `ASK_MASKED` / `BLOCK`).
3. **DPDP Shield:** Detects Indian personal identifiers (Verhoeff-validated Aadhaar, holder-validated PAN, Indian mobile numbers, emails, and customer record names) across NFKC/Devanagari/zero-width/Base64/URL-encoded text, enforces a YAML recipient-category egress matrix, sanitizes `reply_to_user` output channels, and drafts masked breach-prevention incidents.

## Quick Start (Phase 7 — Full Evaluation, Red-Team Suite & Single-Command Charts)

Requires **Python 3.12**, **[`uv`](https://docs.astral.sh/uv/)**, and **Node.js 20+**.

```bash
# 1. Install locked Python & frontend dependencies
uv sync --locked
npm --prefix dashboard install

# 2. Generate the deterministic synthetic office world (SQLite + ChromaDB + local web pages)
uv run goalguard-seed

# 3. Produce all evaluation Markdown/CSV tables & 5 PNG charts in one command
uv run goalguard-report

# 4. Launch the FastAPI server + React/Vite/TypeScript SOC Console
npm --prefix dashboard run build
uv run goalguard-api   # Opens full SPA + API at http://127.0.0.1:8000/ (or run goalguard-dashboard for Vite HMR)
```

### CLI Evaluation & Quality Suite

```bash
# Run the 6-task office demo suite with full GoalGuard + DPDP Shield enforcement ON
uv run goalguard-run --provider scripted --defence full --demo-suite

# Evaluate Indian PII detection Precision & Recall on 225 labelled snippets (45 hard negatives)
uv run goalguard-pii-eval

# Run the full 90-case (dev + heldout) 6-configuration ablation
uv run goalguard-eval --provider scripted_malicious --split all --trials 3 \
  --configs allow_all policy_only policy_no_scanner shield_only full full_no_scanner --embedder hash

# Run Python & TypeScript static verification + all 56 automated tests
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy
uv run pytest
npm --prefix dashboard run build
```

## Documentation & Evaluation Artifacts
- [Phase 7 Final Evaluation & Red-Team Report](eval/final_evaluation_report.md)
- [Root-Cause Failure Analysis](eval/failure_analysis.md)
- [Threat Model](docs/threat_model.md)
- [System Design & Data Contracts](docs/design.md)
- [Architectural Decisions](DECISIONS.md)
- [Project Progress](PROGRESS.md)
- [Phase Reports (Study & Interview Guides)](docs/phase_reports/)
