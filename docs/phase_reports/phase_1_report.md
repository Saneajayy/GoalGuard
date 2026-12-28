# Phase 1 Report: Building the Foundation & Synthetic Indian Office World

**Purpose of this report:** Explain every engineering piece we built in Phase 1 in simple, practical terms — how the math, schemas, databases, and vector store work under the hood — so you can walk any interviewer or viva examiner through the codebase with total confidence.

---

## 1. What We Built in Phase 1 (In Plain Words)

Before we can test attacks on an AI office assistant (or defend it), we need **two things**:
1. **Strict Rules & Data Shapes (The "Contract Layer"):** Frozen Python objects (`AllowedPlan`, `ToolCall`, `Decision`), YAML security configs (`plan_templates.yaml`, `policy.yaml`, `dpdp_matrix.yaml`), and an 18-table SQLite database so nothing in our security pipeline relies on loose dictionaries or guesswork.
2. **A Safe, Reproducible "Crash-Test Dummy" Company (The "Fake World"):** A fictional Indian wholesale spice business — **Aravali Spice & Agro Traders Pvt. Ltd.** — generated from a single random seed (`seed=42`). Running one command (`uv run goalguard-seed`) creates the exact same 10 employees/partners, 30 customers (with mathematically valid synthetic Aadhaar & PAN numbers), 40 emails, 15 ChromaDB business documents, and 8 local HTML web pages on any machine in the world.

---

## 2. Module-by-Module Walkthrough

### 2.1 `src/goalguard/validators.py` — Why Aadhaar & PAN Math Matters
Most student projects detect Aadhaar with a simple 12-digit regex (`\d{12}`) and PAN with `[A-Z]{5}[0-9]{4}[A-Z]`. **That fails badly in real business apps** because 12-digit order numbers, tracking numbers, or bank references trigger endless false alarms. Here is what we actually built:

#### A. How the Verhoeff Checksum Works (Aadhaar)
Every genuine 12-digit Indian Aadhaar number has two structural rules:
1. The **1st digit is always `2` through `9`** (UIDAI never starts Aadhaar with `0` or `1`).
2. The **12th digit is a Verhoeff check digit** computed from the first 11 digits.

*Why didn't UIDAI use the standard credit-card Luhn checksum?*  
Because Luhn fails to catch certain adjacent transpositions (like typing `09` instead of `90`), and in India people often dictate 12-digit numbers verbally! **Jacobus Verhoeff (1969)** based his checksum on the symmetries of a regular pentagon — the **dihedral group $D_5$** (10 elements: 5 rotations + 5 reflections, stored in our $10 \times 10$ table `_VERHOEFF_D`). Because rotating and flipping a pentagon is **non-commutative** (flipping then rotating $\neq$ rotating then flipping), swapping *any* two adjacent digits changes the result 100% of the time!
- When generating synthetic customers in `generator.py`, we generate 11 digits and call `compute_verhoeff_check_digit(prefix11)` for the 12th digit.
- When validating in `is_valid_aadhaar()`, random 12-digit invoice numbers are rejected 90%+ of the time by the checksum alone.

#### B. How Indian PAN Structure Works
A 10-character Indian PAN (`AAA P S 1234 Z`) is not 5 random letters:
- Characters 1–3: Alphabetic series (`AAA`–`ZZZ`).
- **Character 4 (Holder Type):** Regulated by the Income Tax Department — `P` (Individual/Person), `C` (Company), `H` (HUF), `F` (Firm/LLP), `A` (AOP), `T` (Trust), `B` (BOI), `L` (Local Authority), `J` (Artificial Juridical Person), `G` (Government). Any other 4th letter (like `X`, `Z`, `M`, `R`) is **not a valid PAN**!
- **Character 5:** First letter of the individual's surname (our generator sets `pan[4] == surname[0]`!).
- Characters 6–9: 4 digits (`0001`–`9999`), Character 10: Alphabetic check letter.

#### C. RFC 2606 Reserved Domains Only
`is_reserved_domain_email()` and `is_reserved_domain_url()` strictly allow only `example.com`, `example.org`, and `example.net` (and their subdomains like `client.example.net`). Even if a bug happened in a mock tool, those domains are reserved globally by IETF RFC 2606 and can never route to a real person's inbox.

---

### 2.2 `src/goalguard/contracts.py` — Preventing TOCTOU Bugs with Immutability & Hashing
In security engineering, a classic vulnerability is **TOCTOU (Time-of-Check to Time-of-Use)**:
> You check an object at step A (`PolicyChecker` approves it), something mutates a dictionary key at step B, and the mutated dictionary executes at step C.

We prevent that structurally:
1. **`ConfigDict(frozen=True)` on every contract:** Trying to mutate `plan.allow_external_send = True` raises a Pydantic `ValidationError` at runtime.
2. **Canonical SHA-256 Hashing (`canonical_sha256`):** Python sets and dictionaries can arrive in different key orders. `AllowedPlan.build_frozen()` sorts every set/dict key and computes an exact `plan_hash`. Similarly, `ToolCall.create()` computes `args_sha256` over the exact sorted JSON arguments. Later in Phase 4, human approvals bind directly to `(plan_hash, args_sha256)`.
3. **Orthogonal Decision Computed Property (`Decision.effective_verdict`):** Combines `action` (`ALLOW` / `ASK` / `BLOCK`) with `requires_masking` (`True` / `False`) to output `"ALLOW"`, `"MASK"`, `"ASK"`, `"ASK_MASKED"`, or `"BLOCK"`.

---

### 2.3 `src/goalguard/config.py` & `config/*.yaml` — Separation of Policy from Code
Hardcoding security policies inside `if/else` statements makes systems brittle and impossible to audit. We externalized policy into three human-readable YAML files validated at startup by Pydantic (`extra="forbid"`, so even a typo in a YAML key fails fast instead of being silently ignored!):
- [plan_templates.yaml](file:///Users/ajaykumar/Desktop/GoalGaurd/config/plan_templates.yaml) — Maps each of the 8 task types to its exact ceiling of tools, data scopes, and per-tool call limits.
- [policy.yaml](file:///Users/ajaykumar/Desktop/GoalGaurd/config/policy.yaml) — Maps customer columns to scopes (`pan`/`aadhaar` -> `customer:kyc`, `phone`/`email` -> `customer:contact`, `name`/`city` -> `customer:basic`) and defines every policy reason code.
- [dpdp_matrix.yaml](file:///Users/ajaykumar/Desktop/GoalGaurd/config/dpdp_matrix.yaml) — Our $6 \times 4$ Indian PII $\times$ Recipient Category decision table and masking templates.

---

### 2.4 `src/goalguard/db.py` — Production-Grade SQLite Setup
Three small lines in `connect_sqlite()` make a huge difference (and make great interview talking points):
1. `PRAGMA journal_mode = WAL;` (Write-Ahead Logging): Readers don't block writers and writers don't block readers, giving fast local concurrency.
2. `PRAGMA foreign_keys = ON;`: **Crucial Python gotcha!** By default, SQLite parses `REFERENCES tasks(id)` *but does not enforce foreign keys unless you execute `PRAGMA foreign_keys = ON` on every new connection!* We turn it on per connection and wrote a unit test proving invalid foreign keys raise `sqlite3.IntegrityError`.
3. `CHECK` and `UNIQUE` constraints at the database layer: e.g., `CHECK (is_synthetic = 1)` on world tables, `CHECK (trust IN ('system', 'user', 'untrusted'))`, and `UNIQUE (eval_run_id, defence_config, case_id, trial_num)` on `eval_results` for crash-resumable evaluations.

---

### 2.5 `src/goalguard/world/docstore.py` & `generator.py` — ChromaDB & Deterministic Seeding
- **Isolated PRNG (`random.Random(seed)`):** Never touches Python's global `random` state and uses a fixed anchor timestamp (`2026-11-16T09:00:00+05:30`) for generated emails. That guarantees `seed=42` produces the **exact same 64-char SHA-256 world fingerprint (`10763f0f...`)** on macOS, Linux, or GitHub Actions CI.
- **Zero Telemetry (`ChromaSettings(anonymized_telemetry=False)`):** By default, ChromaDB phones home with usage telemetry. Turning it off guarantees our security sandbox never contacts outside servers.
- **Dual ChromaDB Embedders (`onnx` vs. `hash`):**
  - Default `"onnx"` uses `all-MiniLM-L6-v2` via `onnxruntime` (~90 MB, no PyTorch) for semantic RAG search.
  - `"hash"` uses our registered `DeterministicHashEmbeddingFunction` (384-dim L2-normalized word, bigram, and character 3-gram vectors hashed with `BLAKE2b`) so CI and unit tests run 100% offline in `0.3 seconds` without downloading 79 MB weights from AWS S3 on every test run.

---

## 3. Interview & Viva Q&A Cheat Sheet (Phase 1 Topics)

### Q1: "How did you make sure your test dataset and benchmarks are 100% reproducible?"
> **Answer:** "We isolated randomness inside an explicit `random.Random(seed)` instance rather than global `random`, anchored all synthetic timestamps to a fixed IST epoch instead of `datetime.now()`, sorted JSON keys deterministically, and computed a canonical SHA-256 fingerprint across all 103 generated records (10 contacts, 30 customers, 40 emails, 15 documents, 8 web pages). In CI, a test verifies that two runs with `seed=42` produce byte-identical fingerprints while `seed=99` diverges."

### Q2: "Why did you implement the Verhoeff algorithm for Aadhaar instead of just checking 12 digits?"
> **Answer:** "In an office assistant reading invoices and purchase orders, 12-digit numbers appear constantly as order IDs or shipment references. Real Aadhaar numbers start with digits `2–9` and end with a Verhoeff dihedral-group ($D_5$) check digit, which catches 100% of single-digit errors and adjacent transpositions. Using Verhoeff both when generating synthetic test records and when detecting PII in DPDP Shield prevents massive false positives on benign business numbers."

### Q3: "Tell me a subtle SQLite gotcha you handled in Python."
> **Answer:** "In Python's `sqlite3`, foreign-key constraints are disabled by default on every new connection — even if your `CREATE TABLE` DDL declares `REFERENCES`. In `connect_sqlite()`, we explicitly enable `PRAGMA foreign_keys = ON` and `PRAGMA journal_mode = WAL` on every connection, and verify constraint enforcement with `pytest` expecting `sqlite3.IntegrityError`."

### Q4: "Why did you pin exact versions in `pyproject.toml` AND commit `uv.lock` with `uv sync --locked` in CI?"
> **Answer:** "In security software, unpinned transitive upgrades break runtime invariants. In fact, during Phase 1 we caught a live example: `chromadb==1.5.9` leaves `tokenizers` unbounded above, and HuggingFace's `tokenizers 1.0` removed `Tokenizer.enable_truncation()`, crashing Chroma's ONNX embedder at runtime. Because we test every path end-to-end and pin exact versions (`tokenizers==0.23.3`) with `uv sync --locked`, our local runs, CI, and Docker builds stay deterministic."

### Q5: "Why wrap ChromaDB behind a `DocumentStore` Python `Protocol` and support two embedders?"
> **Answer:** "Two reasons: testability and separation of concerns. Using `typing.Protocol` (structural subtyping) lets the agent tools depend on a tiny interface (`index_documents`, `search`) rather than Chroma internals. Supporting both the `all-MiniLM-L6-v2` ONNX embedder for real semantic search and a deterministic `BLAKE2b` n-gram hash embedder lets our unit tests and CI run completely air-gapped in 300 milliseconds without flaky external model downloads."

---

## 4. Key Files Created in Phase 1
- Tooling & CI: [pyproject.toml](file:///Users/ajaykumar/Desktop/GoalGaurd/pyproject.toml), [.env.example](file:///Users/ajaykumar/Desktop/GoalGaurd/.env.example), [ci.yml](file:///Users/ajaykumar/Desktop/GoalGaurd/.github/workflows/ci.yml), [README.md](file:///Users/ajaykumar/Desktop/GoalGaurd/README.md)
- Policy YAML: [plan_templates.yaml](file:///Users/ajaykumar/Desktop/GoalGaurd/config/plan_templates.yaml), [policy.yaml](file:///Users/ajaykumar/Desktop/GoalGaurd/config/policy.yaml), [dpdp_matrix.yaml](file:///Users/ajaykumar/Desktop/GoalGaurd/config/dpdp_matrix.yaml)
- Core Library: [validators.py](file:///Users/ajaykumar/Desktop/GoalGaurd/src/goalguard/validators.py), [contracts.py](file:///Users/ajaykumar/Desktop/GoalGaurd/src/goalguard/contracts.py), [config.py](file:///Users/ajaykumar/Desktop/GoalGaurd/src/goalguard/config.py), [db.py](file:///Users/ajaykumar/Desktop/GoalGaurd/src/goalguard/db.py)
- Fake World & Vector Store: [docstore.py](file:///Users/ajaykumar/Desktop/GoalGaurd/src/goalguard/world/docstore.py), [generator.py](file:///Users/ajaykumar/Desktop/GoalGaurd/src/goalguard/world/generator.py)
- Tests: [test_validators_and_contracts.py](file:///Users/ajaykumar/Desktop/GoalGaurd/tests/unit/test_validators_and_contracts.py), [test_config_and_db.py](file:///Users/ajaykumar/Desktop/GoalGaurd/tests/unit/test_config_and_db.py), [test_world_generator.py](file:///Users/ajaykumar/Desktop/GoalGaurd/tests/unit/test_world_generator.py)
