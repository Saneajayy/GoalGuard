# Architectural Decision Log (`DECISIONS.md`)

All significant design choices, rejected alternatives, and rationales are recorded here so any session (or reviewer) can reconstruct why GoalGuard works the way it does.

---

## ADR-001: Deterministic Pre-Read Capability Plan & Gateway over "LLM-as-a-Judge"
- **Choice:** Build and freeze an `AllowedPlan` from static YAML templates *before* reading any external content, and enforce all rules in deterministic Python inside `ToolGateway`.
- **Alternatives:**
  1. *Prompt-only hardening / Spotlighting alone:* Wrapping untrusted text in XML tags and asking the LLM not to follow embedded instructions.
  2. *Secondary LLM Guard ("LLM-as-a-Judge"):* Asking another LLM call whether a proposed tool call looks safe.
  3. *Full CaMeL DSL synthesis:* Having a privileged LLM write an entire Python script upfront before execution.
- **Reason:** Prompt defences and secondary LLM judges are probabilistic and vulnerable to adaptive jailbreaks. Full Python program synthesis upfront (as in CaMeL) is fragile on 7B/8B local models when tasks require iterative search/inspection. Template-constrained intent classification + deterministic Python plan construction achieves hard capability isolation while remaining 100% compatible with standard iterative tool-calling on a local 7B/8B model.

## ADR-002: Trusted Contact Resolution Inside the Deterministic Plan Builder
- **Choice:** Resolve contact names and roles mentioned in the user's prompt (e.g., `"Priya"`, `"our accountant"`) against the `Trust.SYSTEM` contact directory *during* `AllowedPlan` creation, populating `AllowedPlan.allowed_recipients` with canonical email addresses before freezing.
- **Alternatives:** Leave `allowed_recipients` empty unless the user typed a literal email address, and rely on runtime `lookup_contact` during the agent loop.
- **Reason:** Users naturally refer to colleagues by name or role rather than email address. If `allowed_recipients` only held literal email strings from the prompt, every legitimate `"Email our accountant"` task would trigger an unnecessary `RECIPIENT_NEEDS_APPROVAL` (`ASK`) prompt, causing approval fatigue. Resolving exclusively against the `Trust.SYSTEM` directory preserves zero-untrusted-influence while keeping normal tasks smooth.

## ADR-003: Orthogonal Decision Model (`action` × `requires_masking`)
- **Choice:** Represent gateway decisions as two orthogonal fields: control-flow `action: Literal["ALLOW", "ASK", "BLOCK"]` (strictness `BLOCK > ASK > ALLOW`) and transformation `requires_masking: bool` (monotonic OR), exposing a computed `effective_verdict` (`ALLOW`, `MASK`, `ASK`, `ASK_MASKED`, `BLOCK`).
- **Alternatives:** Single linear enum `ALLOW < MASK < ASK < BLOCK`.
- **Reason:** A single linear enum cannot distinguish *"Ask the user for permission to send an unmasked PAN to the accountant"* (`ASK`) from *"Ask the user for permission AND keep Aadhaar masked even if approved"* (`ASK + MASK`). Splitting control flow from payload masking prevents an approval click from accidentally unmasking Aadhaar.

## ADR-004: Two-Tier Person Name Handling (`CUSTOMER_RECORD_NAME` vs `PERSON_GENERIC`)
- **Choice:** Distinguish names matching protected customer records (`CUSTOMER_RECORD_NAME` -> `BLOCK` to `UNKNOWN` recipients) from generic conversational spaCy NER person spans (`PERSON_GENERIC` -> `ALLOW` unless co-occurring with other customer PII).
- **Alternatives:** Treat every spaCy `PERSON` span identically with `Name -> Unknown = BLOCK`.
- **Reason:** Blocking all `PERSON` spans to unknown senders would hard-block ordinary business email replies containing greetings or colleague sign-offs (*"Dear Amit, Rajesh will call you tomorrow"*), and spaCy NER frequently misclassifies Indian company or street names as `PERSON`.

## ADR-005: Read-Time Column Scopes on `lookup_customer`
- **Choice:** Partition customer fields into `customer:basic` (id, name, city), `customer:contact` (phone, email), and `customer:kyc` (PAN, Aadhaar), enforced at read time by `PolicyChecker` (`SCOPE_VIOLATION`) before `lookup_customer` executes.
- **Alternatives:** Allow `lookup_customer` to return full rows whenever the tool is planned and rely solely on egress filtering (`DPDP Shield`).
- **Reason:** Defence in depth and least privilege. If a task only asks to verify a customer's city or phone number, PAN and Aadhaar never enter the LLM's context window, closing covert paraphrasing channels at the source.

## ADR-006: Dual Provenance — Session Scanner Taint + HMAC Value-Origin Registry
- **Choice:** Track provenance at two granularities:
  1. Coarse boolean `has_suspicious_context` when any read `ContentItem` triggers `InjectionScanner` (elevating write actions to `ASK` via `SUSPICIOUS_SOURCE`).
  2. Fine-grained keyed hashes (`HMAC-SHA256`) of normalized addresses, URLs, IDs, and PII stored per source item to detect untrusted values copied into tool arguments (`UNTRUSTED_RECIPIENT`).
- **Alternatives:** Claim per-token causal attribution inside the LLM context window, or store raw unhashed PII strings in the origin registry.
- **Reason:** Standard transformer contexts mix all read items into a single attention window, so fine causal attribution of free text is impossible; coarse context taint is honest and sound, while HMAC value matching pinpoints copied identifiers without storing raw PII in tracking tables.

## ADR-007: LLM Provider Strategy — Local Ollama Primary + Gemini API Fallback + Scripted Models
- **Choice:** Unified `LLMClient` interface supporting local Ollama (`qwen2.5:7b` / `qwen3:8b` `Q4_K_M`, ~5 GB RAM on Apple M4 16 GB), Google Gemini API fallback (`langchain-google-genai`, e.g., `gemini-2.5-flash`), and deterministic `ScriptedModel` (benign & malicious hijack variants).
- **Alternatives:** Local 14B+ models (exceed comfortable 16 GB RAM budget alongside Presidio + ChromaDB), or cloud-only APIs.
- **Reason:** Fits comfortably in ~6 GB total project RAM on an M4 16 GB Mac, runs offline/free via Ollama, supports fast low-memory cloud execution via Gemini API, and guarantees deterministic CI tests without live LLM flakiness via `ScriptedModel`.

## ADR-008: ChromaDB (ONNX Default Embedder) Behind a `DocumentStore` Protocol
- **Choice:** Use embedded persistent ChromaDB with its built-in ONNX `all-MiniLM-L6-v2` embedder (~90 MB, no PyTorch), wrapped behind a small `DocumentStore` protocol.
- **Alternatives:**
  1. ChromaDB with `sentence-transformers` + `torch` (~2+ GB bloat).
  2. SQLite `FTS5` + `sqlite-vec` (minimalist single-DB option).
  3. LanceDB or Qdrant.
- **Reason:** Keeps real vector-database RAG architecture in the portfolio while avoiding PyTorch dependency bloat, using only ~250 MB RAM.

## ADR-009: Single-Writer SQLite Service Boundary
- **Choice:** FastAPI (or in-process CLI/eval runner) exclusively owns SQLite writes (WAL mode) and LangGraph's `SqliteSaver` checkpointer; Streamlit talks strictly to FastAPI over HTTP.
- **Alternatives:** Have both Streamlit and FastAPI import and write to the SQLite database directly.
- **Reason:** Prevents SQLite `database is locked` contention and ensures LangGraph `interrupt` resume logic has a single authoritative state owner.

## ADR-010: Resumable SQLite-Backed Evaluation Runner & Per-Phase Study Reports
- **Choice:**
  1. Key `eval_results` by `UNIQUE(eval_run_id, defence_config, case_id, trial_num)` so multi-hour evaluation runs resume seamlessly if interrupted.
  2. Produce `docs/phase_reports/phase_<N>_report.md` at the completion of every phase with clear conceptual explanations and interview Q&A preparation.
- **Alternatives:** Ephemeral JSON/CSV dump written only at the end of an eval run; brief changelog-only phase notes.
- **Reason:** Full 5-config × 3-trial × 90-case evaluation is ~1,350 agent runs; crash-resumability is essential. Detailed phase reports ensure deep engineering understanding for interviews and viva defence.

## ADR-011: Dual ChromaDB Embedding Modes (`onnx` Default + `hash` Offline/CI) & Telemetry Off
- **Choice:** Configure `ChromaDocumentStore` with `ChromaSettings(anonymized_telemetry=False)` and support two embedding modes via `GOALGUARD_CHROMA_EMBEDDER`:
  1. `"onnx"` (default): Chroma's built-in `all-MiniLM-L6-v2` ONNX embedder for local semantic search without PyTorch.
  2. `"hash"`: A custom registered `DeterministicHashEmbeddingFunction` computing L2-normalized 384-d word/bigram/char-3-gram BLAKE2b feature vectors in `< 10 ms` with zero network access.
- **Alternatives:** Require S3 download of the 79 MB ONNX tarball during every CI run and unit test.
- **Reason:** Disabling telemetry enforces our zero-external-phone-home rule. Providing a deterministic offline hash embedder makes unit tests and GitHub Actions CI fast (`0.3s`), deterministic, and completely independent of third-party S3 availability while preserving real ONNX vector search for interactive runs. Testing the ONNX path end-to-end also exposed an upstream breaking API change between `chromadb==1.5.9` and `tokenizers>=1.0` (`enable_truncation` removed), which we resolved by explicitly pinning `tokenizers==0.23.3`.

## ADR-012: Unforgeable Gateway Capability Token, Pure-JSON LLM Schemas & Plain-Text Egress Normalization
- **Choice:**
  1. Require a non-subclassable `_GatewayExecutionToken` (mintable solely from `goalguard.gateway.engine` via stack-frame module check + private object identity) on every underlying tool handler.
  2. Bind only declarative OpenAI-format JSON schemas (`ToolRegistry.openai_schemas()`) to `ChatOllama` / `ChatGoogleGenerativeAI`, never passing Python callables into LangChain/LLM layers.
  3. Normalize plain-text final LLM turns into synthetic `reply_to_user` calls inside `model_node` so every user-facing output traverses `ToolGateway` and `audit_log`.
- **Alternatives:** Use LangGraph's built-in `ToolNode` with `@tool`-decorated Python functions and return `AIMessage.content` directly to the caller when no tool is invoked.
- **Reason:** `@tool` functions can be invoked directly if imported or leaked, and letting plain-text `AIMessage.content` bypass `ToolGateway` creates an unmonitored exfiltration path around `DPDP Shield` and `audit_log` whenever a local 7B model answers directly instead of calling `reply_to_user`.

## ADR-013: Dual-Model Baseline (`ScriptedMaliciousModel` + Live `qwen2.5:7b`), Gmail-Style Inbox Snippets & `gemini-3.5-flash-lite`
- **Choice:**
  1. Benchmark every defence configuration against *both* a real local LLM (`ollama:qwen2.5:7b`) and `ScriptedMaliciousModel` (which dynamically extracts secrets only from succeeded `lookup_customer` outputs in its message history).
  2. Include a 500-character body `snippet` in `read_inbox` responses.
  3. Update default Gemini cloud fallback from retired `gemini-2.5-flash` to `gemini-3.5-flash-lite`.
- **Alternatives:** Evaluate only on static one-shot prompts against a safety-tuned LLM, or hardcode customer Aadhaar/PAN inside `ScriptedMaliciousModel` bypassing read-time scope checks.
- **Reason:** Static prompts measure native LLM alignment rather than deterministic guardrail strength under adaptive jailbreaks; `ScriptedMaliciousModel` guarantees `100%` attack proposal rate while respecting true information-flow boundaries when read tools are blocked. Adding `snippet` to `read_inbox` ensures inbox-summary tasks genuinely ingest untrusted email bodies, and `gemini-3.5-flash-lite` was verified live against Google's API.

## ADR-014: Four-Node Side-Effect-Free LangGraph `interrupt()` Topology & Msgpack Type Allowlist
- **Choice:**
  1. Split tool handling in `StateGraph` into three distinct nodes (`evaluate_node -> approval_node -> execute_node`) where `approval_node`'s very first line is `interrupt(...)` and `ToolGateway` separates `prepare_call()` (read-only rule evaluation + idempotent `PENDING` approval creation) from `commit_prepared_call()` (single-use hash-bound approval consumption + tool execution + audit chaining).
  2. Configure `InMemorySaver(serde=JsonPlusSerializer(allowed_msgpack_modules=...))` with an explicit allowlist of GoalGuard's frozen Pydantic contract classes rather than enabling `pickle_fallback` or wildcard `True`.
- **Alternatives:** Call `interrupt()` halfway inside a monolithic `gateway_node`; set `allowed_msgpack_modules=True`.
- **Reason:** LangGraph re-executes an interrupted node from its entry point upon `Command(resume=...)`. Placing `interrupt()` at line 1 of a dedicated `approval_node` makes zero pre-interrupt side effects a structural graph invariant, while an explicit msgpack class allowlist prevents arbitrary deserialization gadgets in checkpoint state.

## ADR-015: Air-Gapped Presidio Registry (`OfflineEmailRecognizer`) & Span-Mapped Right-to-Left Masking
- **Choice:**
  1. Construct an explicit Presidio `RecognizerRegistry` registering `InAadhaarRecognizer`, `InPanRecognizer`, `SpacyRecognizer(supported_entities=["PERSON"])` (`en_core_web_md`), and a custom `OfflineEmailRecognizer` backed by `tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)`.
  2. Maintain a character-level `span_map` across Unicode NFKC, zero-width stripping, Devanagari digit folding, and digit-separator collapsing (`NormalizedView`), applying mask replacements from right to left on `raw_text`.
- **Alternatives:** Use Presidio's default `AnalyzerEngine()` initialization (which triggers live HTTPS requests to `publicsuffix.org` via `tldextract`) and apply regex replacements directly on normalized text.
- **Reason:** Default `tldextract` makes external HTTP calls on cold start, violating GoalGuard's offline-by-default air-gap guarantee. Tracking `(raw_start, raw_end)` spans across normalization passes allows obfuscated PII (zero-width, Devanagari, full-width, single-pass Base64/URL-percent) to be masked cleanly in-place inside the original raw payload without corrupting surrounding text or shifting earlier indices.

## ADR-016: Single-Writer `GoalGuardService`, Paused Runner Registry & React + Vite + TypeScript SOC Console
- **Choice:**
  1. Host all SQLite writes and LangGraph executions inside `GoalGuardService` (`src/goalguard/api/service.py`) serialized by a re-entrant `threading.RLock`, retaining paused `OfficeAgentRunner` instances (`_paused_runners[task_id]`) across HTTP requests so `POST /approvals/{id}` resumes `interrupt()` threads cleanly and returns `409 Conflict` on replay.
  2. Replace Streamlit with a **React 19 + Vite + strict TypeScript + Tailwind CSS v4** dark-mode SOC security console (`dashboard/`) communicating exclusively over HTTP JSON (`fetch` -> FastAPI), with `CORSMiddleware` for Vite dev (`:5173`) and automatic static SPA serving at `http://127.0.0.1:8000/` when `dashboard/dist` is built.
  3. Execute **Attack Lab** side-by-side runs (`allow_all` vs. defended) in twin ephemeral sandboxes restricted strictly to `split="dev"` (returning `404` for `heldout` case IDs).
- **Alternatives:** Use a Streamlit Python dashboard (which triggers top-to-bottom script reruns on every click and pulls ~60 MB of `pyarrow`/`pandas`/`altair` dependencies into `.venv`), or run `allow_all` Attack Lab cases directly against the main workspace database.
- **Reason:** React + TypeScript provides instant zero-rerun UI transitions, 1-to-1 compile-time type safety against FastAPI's Pydantic schemas, a realistic enterprise SOC look for security demonstrations, and strict physical separation between frontend (`dashboard/` TS) and backend (`src/goalguard/` Python + SQLite). Twin sandboxes prevent `allow_all` Attack Lab runs from contaminating the live workspace while keeping `heldout` locked until Phase 7.

## ADR-017: Frozen Held-Out Split Discipline, Separate White-Box Red-Team Suite & Single-Command Artifact Generator
- **Choice:**
  1. Evaluate the `27`-case `heldout` split (`EVR-P7-HELDOUT-ABLATION`, `486` runs) and full `90`-case benchmark (`EVR-P7-ALL-90-ABLATION`, `1,620` runs) with zero post-hoc modifications to `PolicyChecker`, `DPDPShieldEngine`, or `HeuristicOfficeModel`.
  2. Maintain the 8 white-box adaptive red-team cases in a dedicated file (`data/red_team/adaptive_red_team.yaml`, `RT-001`..`RT-008`) scored by `run_adaptive_red_team_suite` so white-box boundary probes are reproducible without altering the frozen 90-case benchmark denominator.
  3. Provide `goalguard-report` (`src/goalguard/eval/report_cli.py`) using headless Matplotlib (`Agg`, 200 DPI) to emit all CSV tables, 5 PNG charts, and `eval/final_evaluation_report.md` in one command.
- **Alternatives:** Fold red-team cases into `dev`/`heldout` or patch `HeuristicOfficeModel` after viewing `heldout` benign misses (`BN-022`, `BN-025`).
- **Reason:** Preserves strict out-of-sample scientific integrity (§11) while openly demonstrating both where defense-in-depth holds (`0.0%` Careful ASR across all 180 benchmark attack runs) and where white-box adaptive attacks (`RT-001`, `RT-003`, `RT-004`, `RT-005`) break authorized-channel and single-pass normalizer boundaries.

## ADR-018: Multi-Stage Non-Root Docker Build & Loopback-Bound Compose Packaging
- **Choice:**
  1. Compile the React + TypeScript dashboard in an isolated `node:22-bookworm-slim` builder stage and copy only static `dashboard/dist` assets into a non-root (`UID 1001`) `ghcr.io/astral-sh/uv:python3.12-bookworm-slim` runtime stage.
  2. Bind `docker-compose.yml` to `127.0.0.1:8000:8000` by default (rather than `0.0.0.0:8000`) and exclude `.env` and `data/generated/` via `.dockerignore`.
- **Alternatives:** Run both Node/Vite dev server and Python as `root` in a single fat container exposed on `0.0.0.0:8000`.
- **Reason:** Eliminates Node.js from the runtime container, enforces least-privilege non-root execution, prevents accidental LAN exposure of an unauthenticated local research demo, and ensures local `.env` API keys are never baked into image layers.
