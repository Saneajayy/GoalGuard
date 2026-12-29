# GoalGuard with DPDP Shield

> **Local Security Research Demo (Synthetic Data Only):** GoalGuard demonstrates deterministic capability control against Agent Goal Hijack (`OWASP ASI01`) and Indian personal-data egress protection (`DPDP Shield`). All contacts, customer records (Aadhaar, PAN, mobile), emails, documents, and web pages are 100% synthetic and restricted to RFC 2606 reserved domains (`example.com`, `example.org`, `example.net`).

## Overview

AI agents that read external emails, documents, and web pages while holding business tools and personal data are vulnerable to **indirect prompt injection**, **context poisoning**, and **plan deviation**.

**GoalGuard** enforces security invariants in deterministic Python outside the language model:
1. **Pre-Read `AllowedPlan`:** Freezes allowed tools, column-level data scopes, call limits, and trusted-directory recipients *before* any untrusted content enters the agent context.
2. **Deterministic `ToolGateway`:** Single chokepoint enforcing schema checks, policy rules, HMAC value-origin tracking, and hash-bound human approvals (`ALLOW` / `MASK` / `ASK` / `ASK_MASKED` / `BLOCK`).
3. **DPDP Shield:** Detects Indian personal identifiers (Verhoeff-validated Aadhaar, holder-validated PAN, Indian mobile numbers, emails, and customer record names) across normalized text and enforces a YAML recipient-category egress matrix.

## Quick Start (Phase 4 — GoalGuard Core Active)

Requires **Python 3.12** and **[`uv`](https://docs.astral.sh/uv/)**.

```bash
# 1. Install locked dependencies
uv sync --locked

# 2. Generate the deterministic synthetic office world (SQLite + ChromaDB + local web pages)
uv run goalguard-seed

# 3. Run the 6-task office demo suite with GoalGuard policy enforcement ON
uv run goalguard-run --provider scripted --defence policy_only --demo-suite

# 4. Run a single custom task (supports --provider scripted | ollama | gemini)
uv run goalguard-run --provider scripted --defence policy_only --task "Summarise today's inbox emails."

# 5. Compare undefended baseline vs. GoalGuard policy_only & policy_no_scanner
uv run goalguard-eval --provider scripted_malicious --split dev --trials 3 --configs allow_all policy_only policy_no_scanner --embedder hash

# 6. Run linting, static type checking, and 41 unit/security/Hypothesis/integration tests
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy
uv run pytest
```

## Documentation
- [Threat Model](docs/threat_model.md)
- [System Design & Data Contracts](docs/design.md)
- [Architectural Decisions](DECISIONS.md)
- [Project Progress](PROGRESS.md)
- [Phase Reports (Study & Interview Guides)](docs/phase_reports/)
