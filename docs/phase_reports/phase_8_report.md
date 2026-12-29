# Phase 8 Capstone Report: Multi-Stage Docker Packaging, Fresh-Clone Reproducibility & Complete Interview Master Guide

**Purpose of this report:** Wrap up **Phase 8 (Final Phase)** of **GoalGuard with DPDP Shield**, explain our multi-stage Docker & Compose security packaging (`Dockerfile`, `.dockerignore`, `docker-compose.yml`), and give you a **one-page end-to-end Capstone Cheat Sheet** connecting Phases 0 through 8 so you can walk into any SDE, AI Engineer, or Security Engineer interview completely ready.

---

## 1. What We Built in Phase 8

1. **Multi-Stage Production Container (`Dockerfile` & `.dockerignore`):**
   - **Stage 1 (`node:22-bookworm-slim`):** Runs `npm ci` and `npm run build` (`tsc --noEmit && vite build`), compiling the 6-page React + TypeScript SOC console into static assets (`76 kB` gzipped). Node.js and `node_modules/` are discarded after Stage 1, shrinking the final runtime image and eliminating frontend build tool attack surface.
   - **Stage 2 (`ghcr.io/astral-sh/uv:python3.12-bookworm-slim`):** Installs locked Python dependencies (`uv sync --locked --no-dev`), copies the compiled React SPA into `/app/dashboard/dist`, creates a **non-root `goalguard` user (`UID 1001`)**, defines a built-in HTTP `HEALTHCHECK` against `/health`, and serves both FastAPI and the React SPA on port `8000`.
   - **`.dockerignore` Secret & State Hygiene:** Explicitly excludes `.env`, `.venv/`, `data/generated/`, `*.db*`, and `.git/` so local API keys or stale SQLite files can never be baked into a container layer.
2. **Loopback-Safe `docker-compose.yml` (`ADR-018`):**
   - Binds port `127.0.0.1:8000:8000` (rather than `0.0.0.0:8000:8000`!) by default — because an unauthenticated local research console should never accidentally listen on public Wi-Fi / LAN interfaces.
   - Wires `host.docker.internal:host-gateway` so containerized GoalGuard talks seamlessly to native Apple Silicon Metal `ollama` (`qwen2.5:7b`), while providing an optional `--profile ollama` service for Linux/cloud machines without host Ollama.
3. **Portfolio & Career Deliverables:**
   - Self-contained fresh-clone [README.md](file:///Users/ajaykumar/Desktop/GoalGaurd/README.md) with architecture diagram, embedded Phase 7 charts, and §12 limitations.
   - 3-to-5 minute live walkthrough script: [demo_script.md](file:///Users/ajaykumar/Desktop/GoalGaurd/docs/demo_script.md).
   - Strictly measured resume bullets: [resume_bullets.md](file:///Users/ajaykumar/Desktop/GoalGaurd/docs/resume_bullets.md).
   - Automated packaging & documentation integrity tests: [test_packaging_and_docs.py](file:///Users/ajaykumar/Desktop/GoalGaurd/tests/unit/test_packaging_and_docs.py).

---

## 2. The End-to-End GoalGuard Story (Your 90-Second "Tell Me About Your Best Project" Pitch)

> *"I built **GoalGuard with DPDP Shield**, a deterministic security gateway for tool-using AI agents that defends against **OWASP ASI01 Agent Goal Hijack** and **Indian personal-data exfiltration** (Aadhaar, PAN, mobile).*
>
> *When an LLM agent reads external emails, RAG documents, or web pages while holding business tools like `send_email` and `lookup_customer`, prompt-only guardrails fail because untrusted data and instructions share one context window. I solved this in deterministic Python outside the LLM using two orthogonal defence rings:*
> 1. ***GoalGuard Core:*** *Before any untrusted data is read, a `PlanBuilder` freezes a SHA-256-hashed `AllowedPlan` restricting tools, column-level DB read scopes, call limits, and `Trust.SYSTEM` directory contacts. Every proposed tool call must pass through a single `ToolGateway` (enforced via stack-verified `_GatewayExecutionToken`s), which tracks external identifiers with keyed `HMAC-SHA256` hashes and pauses risky actions at a side-effect-free 4-node LangGraph `interrupt()` gate using single-use `(plan_hash, args_sha256)`-bound human approvals.*
> 2. ***DPDP Shield:*** *An air-gapped egress engine combining Microsoft Presidio, `spaCy`, mathematical **Verhoeff $D_5$ Aadhaar** and **4th-char PAN holder** validators, and an index-tracking normalizer (folding Devanagari digits, Unicode NFKC, zero-width chars, and single-pass Base64/URL encoding) to enforce an orthogonal `ALLOW / MASK / ASK / ASK_MASKED / BLOCK` matrix, sanitize `reply_to_user` Markdown beacons, and append zero-raw-PII records to a tamper-evident **SHA-256 hash-chained audit log**.*
>
> *Across a 90-case (`1,620`-run) benchmark — including a locked 30% held-out split evaluated with zero rule tuning — GoalGuard reduced worst-case Attack Success Rate from **`100.0%` to `0.0%`** (`1.7%` under a careless rubber-stamping operator) with **`0.0%` deterministic false positives** at **`19.2 ms`** median latency, achieved **`97.8%` micro-F1** (`100.0%` P/R across all 5 structured/customer Indian PII classes) on 225 snippets, and includes a full-stack **FastAPI + 6-page React/TypeScript SOC Attack Lab** plus an 8-case white-box red-team failure analysis."*

---

## 3. Master Architectural Numbers at a Glance (Phases 0 -> 8)

| Milestone | Key Engineering Artifact | Measured Verification |
|---|---|---|
| **Phase 0** | Threat model (`ASI01`), 18-table schema, 10 ADRs | Approved two-ring `Action x Masking` design |
| **Phase 1** | Deterministic `seed=42` world (`SQLite` + `ChromaDB` + local HTML) | SHA-256 world fingerprint `10763f0f...`; Verhoeff & PAN validators |
| **Phase 2** | `_GatewayExecutionToken` + 10 office tools + SHA-256 `AuditLogger` | 100% of tool calls & plain-text replies forced through `ToolGateway` |
| **Phase 3** | 90 YAML cases (`63 dev` / `27 heldout`) + DB side-effect oracle | `100.0%` (`126/126`) `allow_all` ASR on `ScriptedMaliciousModel`; live `qwen2.5:7b` deviations documented |
| **Phase 4** | Pre-read `AllowedPlan`, `PolicyChecker`, `HMAC` origins, 4-node `interrupt()` | `dev` Careful ASR dropped `100.0% -> 4.8%` (`0.0%` FP, `+1.5 ms` overhead) + Hypothesis proofs |
| **Phase 5** | Air-gapped Presidio + `NormalizedView.span_map` + `DPDPShieldEngine` | **`100.0%` P/R** on 5 structured/customer Indian PII types (`97.8%` micro-F1 on 225 snippets); `dev` Careful ASR -> **`0.0%`** |
| **Phase 6** | Single-writer **FastAPI** + **6-page React 19 / Vite / TypeScript** SOC Console | `tsc --noEmit` + `vite build` (`701 ms`, `76 kB` gzip); twin-sandbox Attack Lab |
| **Phase 7** | Untouched `heldout` (`486` runs) + `all` (`1,620` runs) + live `qwen2.5:7b` + 8 Red-Team vectors | **`0 / 54 (0.0%)` `heldout` ASR**; **`0 / 180 (0.0%)` full Careful ASR**; 4 white-box bypasses documented; single-command `goalguard-report` |
| **Phase 8** | Multi-stage non-root `Dockerfile`, loopback `docker-compose.yml`, demo & resume docs | **60 automated tests passing**; fresh-clone & Docker Compose ready |

---

## 4. Final Interview Q&A (Packaging & Production Deployment)

### Q1: "Why did you bind Docker Compose to `127.0.0.1:8000:8000` instead of `8000:8000`?"
**Strong Answer:**
> "In Docker, writing `ports: ['8000:8000']` binds `0.0.0.0:8000` on the host machine — exposing the container to every device on the same café, campus, or office Wi-Fi network, often bypassing `ufw`/host firewall rules via `iptables`. Because GoalGuard's local research console intentionally omits user authentication (`§8`), binding explicitly to `127.0.0.1:8000:8000` ensures only local browser requests on the host loopback interface can reach the API."

### Q2: "What would it take to move GoalGuard from a local research demo to a multi-tenant production deployment?"
**Strong Answer:**
> "Four concrete upgrades: (1) Replace SQLite + `InMemorySaver` with PostgreSQL + `AsyncPostgresSaver` so paused `awaiting_approval` threads survive pod restarts and scale horizontally across workers; (2) Add OIDC/JWT authentication with strict RBAC separating the *agent user* from the *security/compliance approver* on `POST /approvals/{id}`; (3) Wrap real enterprise connectors (Microsoft Graph / Gmail / Postgres read-replicas) inside an isolated **MCP tool-server container** holding the `_GatewayExecutionToken` secret out-of-process; and (4) Ship the SHA-256 hash-chained `audit_log` stream to an append-only external WORM sink so even a compromised application container cannot rewrite historical audit entries."
