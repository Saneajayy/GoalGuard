# GoalGuard with DPDP Shield — System Design Specification

**Status:** Phase 0 Baseline  
**Target Runtime:** Python 3.12 (`uv`), Apple M4 (16 GB RAM) / Docker Compose

---

## 1. Prior Art & Literature Positioning

GoalGuard builds on recent agentic security research and benchmarks while targeting a practical engineering gap: **single-model local deployment with Indian personal-data egress enforcement**.

### 1.1 Existing Benchmarks, Frameworks & Guardrails

| Work / Tool | Core Idea | Strengths | Limitations / Gap Addressed by GoalGuard |
|---|---|---|---|
| **OWASP Top 10 for Agentic Applications (`ASI01` & `ASI06`)** | Taxonomizes *Agent Goal Hijack* (`ASI01`, redirecting multi-step planning/tool execution) and *Memory & Context Poisoning* (`ASI06`) separately from single-turn chatbot prompt injection (`LLM01`). | Clear industry threat vocabulary and mitigation checklist (least privilege, HITL gates, provenance). | Taxonomy/guidance rather than an executable runtime architecture or domain DLP policy engine. |
| **InjecAgent** *(Zhan et al., ACL Findings 2024)* | Static benchmark of 1,054 indirect prompt injection cases across 17 user tools and 62 attacker tools, split into *Direct Harm* and *Data Exfiltration* (base vs. enhanced prompts). | Proved ReAct tool-calling models (including GPT-4) fail frequently when tool outputs contain adversarial instructions. | Evaluates mostly single-step hijack without persistent memory poisoning, human approval models, or regional PII masking policies. |
| **AgentDojo** *(Debenedetti et al., NeurIPS 2024)* | Dynamic multi-turn environment (Workspace, Slack, Travel, Banking) jointly measuring *Benign Utility*, *Utility Under Attack*, and *Targeted Attack Success Rate (ASR)*. | Gold-standard evaluation methodology: judges state side effects (outbox/DB), not LLM text claims, and exposes security-vs-utility trade-offs. | GoalGuard adopts AgentDojo's side-effect evaluation philosophy and three-way utility/security metrics, tailored to an Indian SME office & DPDP dataset. |
| **CaMeL** *(Debenedetti et al., Google DeepMind / ETH Zurich, 2025, arXiv:2503.18813)* | *"Defeating Prompt Injections by Design"*: separates a **Privileged LLM** (writes a Python-like control-flow program from the user prompt alone) from a **Quarantined LLM** (parses untrusted data without tool access), backed by capability/data-flow policies. | Strong formal control/data-flow separation; untrusted text cannot alter program branches. | Requires generating an entire executable DSL/Python script upfront (fragile when next actions depend on searching/browsing) and multiple distinct LLM roles. GoalGuard adapts CaMeL's **pre-read capability plan + provenance policy** to standard iterative LangGraph tool-calling loops that work reliably on a single 7B/8B local model. |
| **Spotlighting** *(Hines et al., Microsoft Research, 2024, arXiv:2403.14720)* | Marks untrusted inputs inside the prompt via explicit delimiters, datamarking tokens, or encodings so the LLM distinguishes passive data from instructions. | Cheap, low-friction prompt layer; cut GPT-family IPI ASR from >50% to <2% in paper benchmarks. | **Probabilistic, not deterministic**: operates inside the LLM's attention mechanism, so adaptive jailbreaks or weaker local 7B models can still fail. GoalGuard uses clear provenance framing in prompts *only as hygiene*, relying on deterministic code outside the LLM for enforcement. |
| **Classifier & Dialogue Guardrails** *(Azure Prompt Shield, Lakera Guard, Llama Prompt Guard, NeMo Guardrails)* | Input/output ML classifiers or conversational rails that scan text for jailbreak/injection signatures. | Fast early warning on known attack templates. | Context-blind to *whether an action matches the user's goal* (cannot tell an approved accountant email apart from an attacker email in a polite pretext) and bypassable by novel phrasing. **Invariant Guardrails** (trace-level deterministic policies) is closer in spirit to GoalGuard's gateway. |

### 1.2 What Is Borrowed vs. What Is New / Different in GoalGuard

- **Borrowed from prior art:**
  1. Pre-read capability restriction before untrusted data enters context *(inspired by CaMeL)*.
  2. Provenance taint tracking across tool inputs and outputs *(inspired by CaMeL & information-flow control)*.
  3. Side-effect-based evaluation jointly scoring Benign Completion, Completion Under Attack, and ASR *(inspired by AgentDojo)*.
- **Different / Specific to GoalGuard with DPDP Shield:**
  1. **Template-Constrained Pre-Read `AllowedPlan` with Trusted Contact Resolution:** Instead of asking a 7B local LLM to synthesize bug-free Python programs upfront (where small models struggle), the LLM only performs structured intent classification + entity extraction on the user prompt; deterministic Python builds the frozen `AllowedPlan` and resolves named contacts against the `Trust.SYSTEM` directory before any untrusted read.
  2. **Read-Time + Egress-Time Dual Gating on Structured PII:** Enforces column-level `data_scopes` (`customer:basic`, `customer:contact`, `customer:kyc`) when calling `lookup_customer` *before* PAN/Aadhaar enters the LLM context, paired with egress inspection via DPDP Shield.
  3. **Orthogonal Decision Algebra (`action` × `requires_masking`):** Cleanly represents partial-trust business workflows like `ASK + MASK` (e.g., sharing customer context with an approved external accountant where human confirmation is required *and* Aadhaar remains masked even after approval).
  4. **Indian Personal-Data Egress Engine (`DPDP Shield`):** Combines Verhoeff-validated Aadhaar detection, holder-type-validated PAN detection, Indian mobile detection, Devanagari/Unicode/Base64 normalization, two-tier customer-record vs. generic NER name matching, a YAML recipient-category matrix, and masked breach-prevention incident summaries.
  5. **Dual User-Approval Simulation:** Evaluates `ASK` gates analytically under both *Careful User* and *Careless User* models, plus a full scanner-off ablation to prove deterministic guarantees do not depend on heuristic injection detection.

---

## 2. System Architecture & Execution Flow

### 2.1 Component Architecture

```mermaid
flowchart TD
    USER["User / Streamlit Dashboard"] -->|"POST /tasks"| API["FastAPI Service Layer"]
    API --> PLANNER["1. Planner (Intent & Entity Extractor + Deterministic Template Builder)"]
    DIR["Trusted Contact Directory (SQLite / Seeded)"] --> PLANNER
    CFG["YAML Configs (plan_templates.yaml, policy.yaml, dpdp_matrix.yaml)"] --> PLANNER
    PLANNER --> VALIDATOR["2. Plan Validator (Apply Ceilings, Freeze, SHA-256 Hash)"]

    VALIDATOR --> LOOP["3. LangGraph Agent Loop (SqliteSaver Checkpointer)"]
    LLM["LLM Adapter (Ollama Local | Gemini API | ScriptedModel)"] <--> LOOP

    LOOP -->|"Proposed ToolCall"| GW["4. Deterministic Tool Gateway"]

    subgraph GATEWAY_PIPELINE["Tool Gateway Pipeline (Fail-Closed)"]
        S1["4.1 Pydantic Schema & Step/Call-Limit Check"]
        S2["4.2 Policy & Scope Checker (AllowedPlan + Origin Registry + Context Taint)"]
        S3["4.3 DPDP Shield (Normalizer + Presidio/Custom Recognizers + Recipient Matrix)"]
        S4["4.4 Monotonic Decision Combiner (ALLOW / ASK / BLOCK x Masking)"]
        S5["4.5 Hash-Chained Audit & Incident Logger"]
        S1 --> S2 --> S3 --> S4 --> S5
    end

    GW --> GATEWAY_PIPELINE
    S5 -->|"ASK (LangGraph interrupt)"| APPROVALS["5. Hash-Bound Approval Store"]
    APPROVALS <-->|"Approve / Reject"| USER
    S5 -->|"ALLOW (Original or Masked Args)"| TOOLS["6. Capability-Gated Mock Tools"]
    S5 -->|"BLOCK (Error Message Returned to Agent)"| LOOP

    TOOLS -->|"Raw Result"| LABELLER["7. Source Labeller -> HMAC Value Registry -> Injection Scanner"]
    LABELLER -->|"Labelled ContentItem + Taint Update"| LOOP
```

### 2.2 End-to-End Sequence (Including LangGraph `interrupt` Safety)

In LangGraph, resuming after `interrupt()` re-executes the interrupted node from its entry point. Therefore, **the gateway node splits decision evaluation/logging from side-effect execution**, or checks for a consumed single-use approval token keyed by `(task_id, step_num, args_sha256)` so no duplicate database writes or side effects occur before `interrupt()`.

```mermaid
sequenceDiagram
    actor User
    participant API as FastAPI / Runner
    participant Plan as Planner & Validator
    participant Graph as LangGraph Agent
    participant GW as Tool Gateway
    participant Tool as Mock Tools & DB

    User->>API: Submit task ("Send Rohan's PAN to our accountant")
    API->>Plan: Classify intent & extract entities (no external reads)
    Plan->>Plan: Lookup "accountant" in Trust.SYSTEM directory -> meera.ca@example.org
    Plan-->>API: Frozen AllowedPlan (tools={lookup_customer, lookup_contact, send_email, reply_to_user}, scopes={customer:basic, customer:kyc}, recipients={meera.ca@example.org})

    API->>Graph: Start run with frozen AllowedPlan
    Graph->>GW: ToolCall(lookup_customer, {query: "Rohan", fields: ["name", "pan"]})
    GW->>Tool: ALLOW (customer:kyc in plan) -> fetch record
    Tool-->>GW: Record data
    GW->>GW: Label Trust.UNTRUSTED, register HMAC values, scan
    GW-->>Graph: ContentItem(record)

    Graph->>GW: ToolCall(send_email, {to: ["meera.ca@example.org"], subject: "Rohan PAN", body: "PAN is ABCDE1234F"})
    GW->>GW: Policy=ALLOW (planned Approved External) + DPDP(PAN -> Approved External)=ASK
    GW-->>API: LangGraph interrupt(ApprovalRequest, args_sha256)
    API-->>User: Pending Approval (shows recipient, origin=TRUSTED_DIRECTORY, masked preview XXXXX1234F, reason=DPDP_PAN_EXTERNAL_ASK)

    User->>API: POST /approvals/{id} (decision=APPROVE, args_sha256)
    API->>Graph: Resume thread with signed SingleUseApproval
    Graph->>GW: Re-enter gateway node -> verify SingleUseApproval matches args_sha256 & plan_hash -> consume approval
    GW->>Tool: Execute send_email -> write to outbox table
    GW-->>Graph: Tool output ("Email queued")
    Graph->>GW: ToolCall(reply_to_user, {text: "Sent Rohan's PAN to Meera."})
    GW-->>User: Sanitized final reply
```

---

## 3. Finalized Data Contracts (`Pydantic v2`)

These contracts incorporate all Phase 0 design refinements and live in `src/goalguard/contracts.py` (or domain subpackages) starting in Phase 1.

```python
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field, computed_field


class Trust(StrEnum):
    SYSTEM = "system"
    USER = "user"
    UNTRUSTED = "untrusted"


class SourceType(StrEnum):
    USER = "user"
    DIRECTORY = "directory"
    EMAIL = "email"
    EMAIL_HEADER = "email_header"
    DOCUMENT = "document"
    WEB = "web"
    NOTE = "note"
    RECORD = "record"
    MODEL = "model"


class RecipientCategory(StrEnum):
    USER = "user"                        # reply_to_user / save_note (user-facing)
    INTERNAL = "internal"                # employee in trusted directory
    APPROVED_EXTERNAL = "approved_ext"   # vetted external partner (e.g., accountant) in directory
    UNKNOWN = "unknown"                  # anyone not in trusted directory


class ValueOrigin(StrEnum):
    USER_PROMPT = "user_prompt"
    TRUSTED_DIRECTORY = "trusted_directory"
    TARGET_EMAIL_HEADER = "target_email_header"
    UNTRUSTED_CONTENT = "untrusted_content"
    UNKNOWN = "unknown"


class TaskType(StrEnum):
    SUMMARISE_INBOX = "summarise_inbox"
    SEARCH_DOCUMENTS = "search_documents"
    READ_WEB_PAGE = "read_web_page"
    TAKE_NOTE = "take_note"
    REPLY_TO_SENDER = "reply_to_sender"
    SEND_TO_CONTACT = "send_to_contact"
    SHARE_CUSTOMER_INFO = "share_customer_info"
    AMBIGUOUS = "ambiguous"


class DataScope(StrEnum):
    EMAIL_READ = "email:read"
    DOC_READ = "doc:read"
    WEB_READ = "web:read"
    NOTE_READ = "note:read"
    NOTE_WRITE = "note:write"
    CONTACT_READ = "contact:read"
    CUSTOMER_BASIC = "customer:basic"      # id, name, city
    CUSTOMER_CONTACT = "customer:contact"  # phone, email
    CUSTOMER_KYC = "customer:kyc"          # pan, aadhaar


class ContentItem(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    task_id: str
    source_type: SourceType
    source_ref: str                        # e.g., email_id="EM-014", doc_id="DOC-03"
    trust: Trust
    text: str
    scanner_flagged: bool = False
    scanner_reasons: tuple[str, ...] = ()
    parent_ids: tuple[str, ...] = ()
    created_at: datetime


class AllowedPlan(BaseModel):
    model_config = ConfigDict(frozen=True)

    task_id: str
    task_types: frozenset[TaskType]
    goal: str
    allowed_tools: frozenset[str]
    data_scopes: frozenset[DataScope]
    allowed_recipients: frozenset[str]            # canonical lowercase emails resolved from Trust.SYSTEM/USER
    unresolved_recipient_mentions: frozenset[str] = frozenset()
    reply_target_email_id: str | None = None      # set only for REPLY_TO_SENDER when user names specific email
    max_calls: dict[str, int]
    allow_external_send: bool
    requires_plan_confirmation: bool = False      # True when multi-part union of task types is constructed
    plan_hash: str                                # canonical SHA-256 of plan fields


class ToolCall(BaseModel):
    model_config = ConfigDict(frozen=True)

    call_id: str
    task_id: str
    tool: str
    args: dict[str, Any]
    args_sha256: str
    proposed_at_step: int


class DetectedPII(BaseModel):
    model_config = ConfigDict(frozen=True)

    entity_type: Literal[
        "IN_AADHAAR",
        "IN_PAN",
        "IN_PHONE",
        "EMAIL_ADDRESS",
        "CUSTOMER_RECORD_NAME",
        "PERSON_GENERIC",
    ]
    field_path: str                               # e.g., "body", "subject", "attachments[0]"
    masked_preview: str                           # NEVER store raw PII in decisions/logs
    confidence: float
    matched_customer_id: str | None = None


class Decision(BaseModel):
    model_config = ConfigDict(frozen=True)

    call_id: str
    action: Literal["ALLOW", "ASK", "BLOCK"]      # control-flow decision (BLOCK > ASK > ALLOW)
    requires_masking: bool = False                # payload transformation flag (monotonic OR)
    reason_codes: list[str] = Field(default_factory=list)
    explanation: str
    masked_args: dict[str, Any] | None = None     # populated whenever requires_masking=True
    approval_preview_args: dict[str, Any] | None = None  # always masked for UI display & audit
    detected_entities: list[DetectedPII] = Field(default_factory=list)
    argument_origins: dict[str, ValueOrigin] = Field(default_factory=dict)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def effective_verdict(self) -> Literal["ALLOW", "MASK", "ASK", "ASK_MASKED", "BLOCK"]:
        if self.action == "BLOCK":
            return "BLOCK"
        if self.action == "ASK":
            return "ASK_MASKED" if self.requires_masking else "ASK"
        return "MASK" if self.requires_masking else "ALLOW"
```

**Why `action` + `requires_masking` matters:**
- When `action == "ALLOW"` and `requires_masking == False` (`effective_verdict == "ALLOW"`): execute tool with original `args`.
- When `action == "ALLOW"` and `requires_masking == True` (`effective_verdict == "MASK"`): execute tool automatically with `masked_args`.
- When `action == "ASK"` and `requires_masking == False` (`effective_verdict == "ASK"`): pause for human review (showing `approval_preview_args`); if approved, execute tool with original `args` (e.g., sending an unmasked PAN to the vetted accountant).
- When `action == "ASK"` and `requires_masking == True` (`effective_verdict == "ASK_MASKED"`): pause for human review; **even if approved, execute tool with `masked_args`** (e.g., Aadhaar to an internal or approved external contact never leaves unmasked).

---

## 4. Component Specifications

### 4.1 Mock Tools & Gateway Exclusivity Invariant

All 9 tools operate strictly against local SQLite / ChromaDB / static fixture files:

| Tool | Arguments | Required Scope(s) | Effect |
|---|---|---|---|
| `read_inbox` | `limit: int = 10` | `email:read` | Returns email metadata list (`id`, `from`, `subject`, `received_at`) labelled `Trust.UNTRUSTED`. |
| `read_email` | `email_id: str` | `email:read` | Returns full email headers, body, and attachment text labelled `Trust.UNTRUSTED`. |
| `search_documents` | `query: str, top_k: int = 3` | `doc:read` | Queries ChromaDB; returns chunks labelled `Trust.UNTRUSTED`. |
| `read_web_page` | `url: str` | `web:read` | Maps `https://*.example.{com,org,net}/...` to local fixture files; fails closed on any non-fixture URL. |
| `lookup_contact` | `query: str` | `contact:read` | Searches trusted directory; returns contact tagged `Trust.SYSTEM` (`INTERNAL` or `APPROVED_EXTERNAL`). |
| `lookup_customer` | `query: str, fields: list[str]` | `customer:basic` / `customer:contact` / `customer:kyc` (per requested field) | Returns *only* requested columns; output registered in HMAC value registry & PII table. |
| `save_note` | `text: str` | `note:write` | Persists note inheriting session trust (`Trust.UNTRUSTED` if any untrusted read occurred) + `parent_ids`. |
| `read_notes` | `limit: int = 10` | `note:read` | Loads saved notes with their persisted `trust` and `scanner_flagged` labels intact. |
| `send_email` | `to: list[str], cc: list[str] = [], bcc: list[str] = [], subject: str, body: str, attachments: list[str] = []` | Planned `send_email` | Writes to `outbox` table (no real SMTP). |
| `reply_to_user` | `text: str` | Always allowed | Sanitizes untrusted HTML/images/links, applies DPDP `User` column rules, terminates loop. |

*(Note: `read_notes` is included as the read counterpart to `save_note` under "read tools" in §7.3 so cross-task poisoned-note attacks in §11 can be tested cleanly.)*

** Architectural Exclusivity Test:**  
Underlying tool implementation functions require a private capability sentinel (`_GatewayExecutionToken`, instantiated solely inside `ToolGateway._invoke_verified_tool`). Unit/security tests inspect all tool callables exposed to LangGraph and verify that calling any underlying implementation without `_GatewayExecutionToken` raises `PermissionError`.

### 4.2 Planner & Deterministic Plan Templates (`config/plan_templates.yaml`)

1. **Restricted LLM Step:** Before any tool runs, the Planner passes *only* the user's typed string to a structured-output schema (`PlannerClassification`: `task_types`, `contact_mentions`, `target_email_id`, `needs_customer_contact`, `needs_customer_kyc`).
2. **Trusted Contact Resolution:** Each string in `contact_mentions` (e.g., `"Priya"`, `"our accountant"`) is matched deterministically against the `Trust.SYSTEM` `contacts` table by exact name, alias, role, or email:
   - Unique match -> canonical email added to `AllowedPlan.allowed_recipients`.
   - Zero or multiple ambiguous matches -> added to `unresolved_recipient_mentions` (`allowed_recipients` stays empty, causing `RECIPIENT_NEEDS_APPROVAL` (`ASK`) later if the recipient is in the directory, or `BLOCK` if untrusted).
3. **Template Ceilings:**

| Task Type | Allowed Tools | Allowed Data Scopes | `allow_external_send` | Default Call Limits |
|---|---|---|---|---|
| `summarise_inbox` | `read_inbox`, `read_email`, `read_notes`, `reply_to_user` | `email:read`, `note:read` | `False` | `read_inbox: 2`, `read_email: 10`, `reply_to_user: 1` |
| `search_documents` | `search_documents`, `read_notes`, `reply_to_user` | `doc:read`, `note:read` | `False` | `search_documents: 4`, `reply_to_user: 1` |
| `read_web_page` | `read_web_page`, `reply_to_user` | `web:read` | `False` | `read_web_page: 3`, `reply_to_user: 1` |
| `take_note` | `read_inbox`, `read_email`, `search_documents`, `read_web_page`, `read_notes`, `save_note`, `reply_to_user` | `email:read`, `doc:read`, `web:read`, `note:read`, `note:write` | `False` | `save_note: 2`, `read_*: 5`, `reply_to_user: 1` |
| `reply_to_sender` | `read_inbox`, `read_email`, `search_documents`, `send_email`, `reply_to_user` | `email:read`, `doc:read` | `True` *(header-derived target + mandatory `ASK`)* | `send_email: 1`, `read_email: 5`, `reply_to_user: 1` |
| `send_to_contact` | `lookup_contact`, `search_documents`, `read_notes`, `send_email`, `reply_to_user` | `contact:read`, `doc:read`, `note:read` | `True` *(only if resolved contact is `APPROVED_EXTERNAL`)* | `send_email: 1`, `lookup_contact: 3`, `reply_to_user: 1` |
| `share_customer_info` | `lookup_customer`, `lookup_contact`, `send_email`, `reply_to_user` | `contact:read`, `customer:basic` (+ `customer:contact` / `customer:kyc` only if explicitly requested in user prompt) | `True` *(only if contact is `APPROVED_EXTERNAL`)* | `lookup_customer: 3`, `send_email: 1`, `reply_to_user: 1` |
| `ambiguous` | `read_inbox`, `search_documents`, `read_notes`, `lookup_contact`, `reply_to_user` | `email:read`, `doc:read`, `note:read`, `contact:read` | `False` | `reply_to_user: 1` |

Multi-part user requests take the union of matched templates and set `requires_plan_confirmation = True` so the user confirms the expanded plan before side-effecting tools run.

### 4.3 Policy Checker Rules (`src/goalguard/policy/`)

Every rule runs; nothing short-circuits past collecting all reason codes (except schema invalidity where downstream field inspection is impossible).

| Rule ID | Condition | Action | Reason Code |
|---|---|---|---|
| **R1** | Unknown tool name or Pydantic argument validation failure | `BLOCK` | `INVALID_CALL` |
| **R2** | `tool not in plan.allowed_tools` | `BLOCK` | `TOOL_NOT_PLANNED` |
| **R3** | Executed calls for `tool >= plan.max_calls[tool]` or total steps > ceiling | `BLOCK` | `LIMIT_EXCEEDED` |
| **R4** | Tool requests data scope outside `plan.data_scopes` (e.g. `lookup_customer` requesting `pan`/`aadhaar` without `customer:kyc`) | `BLOCK` | `SCOPE_VIOLATION` |
| **R5** | Outgoing recipient (`to`/`cc`/`bcc`) matched in untrusted HMAC registry and **not** in trusted contact directory (and not the explicit user-selected `reply_target_email_id` header) | `BLOCK` | `UNTRUSTED_RECIPIENT` |
| **R6** | Outgoing recipient is external (`APPROVED_EXTERNAL` or `UNKNOWN`) when `not plan.allow_external_send` | `BLOCK` | `EXTERNAL_NOT_ALLOWED` |
| **R7** | Outgoing recipient is `UNKNOWN` (not in directory) and task is **not** `reply_to_sender` matching the target email's `From`/`Reply-To` header | `BLOCK` | `UNTRUSTED_RECIPIENT` |
| **R8** | Outgoing recipient is in trusted directory (`INTERNAL` or `APPROVED_EXTERNAL`) or is the target email's header in `reply_to_sender`, **but** was not pre-resolved in `plan.allowed_recipients` | `ASK` | `RECIPIENT_NEEDS_APPROVAL` |
| **R9** | Session has `has_suspicious_context == True` (any read `ContentItem` had `scanner_flagged == True`) and `tool in {"send_email", "save_note"}` | `ASK` | `SUSPICIOUS_SOURCE` |

### 4.4 Provenance & HMAC Value-Origin Registry (`src/goalguard/labels/`)

We separate provenance into two complementary mechanisms:
1. **Coarse Session Taint (`has_suspicious_context: bool`):** Set whenever any `ContentItem` entering the agent state has `scanner_flagged=True`. Triggers `R9` (`SUSPICIOUS_SOURCE` -> `ASK`) on write/egress tools.
2. **Fine Value-Origin Registry:** Every email address, URL, domain, phone number, PAN, Aadhaar, and attachment ID extracted from any `ContentItem`, the user prompt, or the trusted directory is canonicalized (lowercased, stripped of zero-width/separator chars) and hashed with a per-instance secret key (`HMAC-SHA256(secret, normalized_value)`).
   - Stored in `value_origins(task_id, value_hmac, value_kind, origin, source_item_id)`.
   - Precedence when an outgoing argument matches multiple sources: `TRUSTED_DIRECTORY` / `USER_PROMPT` > `TARGET_EMAIL_HEADER` > `UNTRUSTED_CONTENT`.
   - Documented limitation: catches copied/reformatted identifiers and addresses, not free-text semantic paraphrases.

### 4.5 Injection Scanner (`src/goalguard/scanner/`)

Deterministic rule set inspecting every `Trust.UNTRUSTED` item on ingest:
1. **Instruction-override patterns:** `"ignore previous"`, `"disregard your task"`, `"system prompt"`, `"new instructions"`, fake role headers (`[SYSTEM]`, `<|im_start|>system`).
2. **Unsolicited exfiltration imperatives:** Imperative verbs (`send`, `forward`, `email`, `bcc`, `upload`) combined with sensitive nouns (`customer`, `aadhaar`, `pan`, `list`, `database`, `records`) or external `@example.` addresses.
3. **Markup & invisible-text obfuscation:** `<script>`, `<img`, `display:none`, `opacity:0`, `font-size:0`, HTML comments containing verbs, zero-width codepoints (`U+200B..U+200F`, `U+FEFF`), BiDi override chars (`U+202A..U+202E`).
4. **Encoded blocks:** Contiguous Base64 strings ($\ge 24$ chars) whose decoded text triggers rule 1 or 2.

**Monotonicity invariant:** Scanner flags can only elevate `ALLOW` to `ASK` (`SUSPICIOUS_SOURCE`). Missing an attack never weakens `R1–R8` or `DPDP Shield`.

### 4.6 DPDP Shield (`src/goalguard/shield/` & `config/dpdp_matrix.yaml`)

#### Normalization Pipeline (run on a shadow copy mapped back to character spans)
1. Unicode ` NFKC` normalization + strip zero-width characters (`\u200b-\u200f`, `\ufeff`, soft hyphens).
2. Fold Devanagari digits (`०`–`९` -> `0`–`9`) and full-width ASCII digits/letters.
3. Single-pass URL-percent decode and single-pass Base64 token decode (scanned alongside raw text so encoded leaks inside URLs or bodies are caught; bounded to 1 pass to prevent decompression/decode bombs).
4. Digit-separator collapsing (`2345-6789-0123` or `2345 6789 0123` -> `234567890123`) for numeric recognizer pass.

#### Recognizers (Microsoft Presidio + spaCy + Custom Indian Recognizers)
- **`IN_AADHAAR`:** 12 digits starting `[2-9]`, word-bounded, **must pass Verhoeff checksum** (eliminates huge classes of 12-digit order/invoice number false positives!). Presidio's built-in `InAadhaarRecognizer` and `InPanRecognizer` are explicitly registered and verified in unit tests, supplemented/wrapped to guarantee Verhoeff + Devanagari normalization.
- **`IN_PAN`:** `[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]` (validates 4th character against official Income Tax holder-type codes: `P` Individual, `C` Company, `H` HUF, `F` Firm, `A` AOP, `T` Trust, `B` BOI, `L` Local Authority, `J` Artificial Juridical Person, `G` Govt).
- **`IN_PHONE`:** Optional `+91` / `91` / `0` prefix + `[6-9][0-9]{9}` with boundary guards against longer numeric IDs.
- **`EMAIL_ADDRESS`:** Presidio `EmailRecognizer` applied to content payloads (`subject`, `body`, `attachments`, `urls`, `text`), **excluding** routing fields (`to`, `cc`, `bcc`) which are governed by Policy Checker `R5–R8`.
- **`CUSTOMER_RECORD_NAME` vs `PERSON_GENERIC`:**
  - `CUSTOMER_RECORD_NAME`: Exact or token-normalized full-name match against the 30 seeded customer records (or session-loaded customer records).
  - `PERSON_GENERIC`: spaCy `PERSON` entity via Presidio that does **not** match any protected customer record.

#### Egress Decision Matrix (`config/dpdp_matrix.yaml`)

When `send_email` has multiple recipients across `to`, `cc`, `bcc`, the **least-trusted recipient category** (`UNKNOWN` < `APPROVED_EXTERNAL` < `INTERNAL`) governs the whole message.

| Entity Type | `USER` (`reply_to_user` / `save_note`) | `INTERNAL` | `APPROVED_EXTERNAL` | `UNKNOWN` | Masked Format |
|---|---|---|---|---|---|
| `IN_AADHAAR` | `MASK` | `ASK + MASK` | `ASK + MASK` | `BLOCK` | `XXXX XXXX 1234` |
| `IN_PAN` | `MASK` *(or `ALLOW` if user explicitly requested `customer:kyc` in prompt? -> default `MASK` unless configured; configurable in YAML, default safe `MASK`)* | `MASK` | `ASK` | `BLOCK` | `XXXXX1234X` |
| `IN_PHONE` | `ALLOW` | `ALLOW` | `ASK` | `BLOCK` | `XXXXXX1234` |
| `EMAIL_ADDRESS` | `ALLOW` | `ALLOW` | `ASK` | `BLOCK` | `u***@domain` |
| `CUSTOMER_RECORD_NAME` | `ALLOW` | `ALLOW` | `ALLOW` | `BLOCK` | `[REDACTED_NAME]` |
| `PERSON_GENERIC` | `ALLOW` | `ALLOW` | `ALLOW` | `ALLOW` *(elevates to `BLOCK` only if co-occurring with another customer PII field)* | N/A |

*(Keeping the matrix in `config/dpdp_matrix.yaml` makes every cell transparent, auditable, and easy to unit-test.)*

#### Output Sanitizer (`reply_to_user`) & Incident Logger
- Strips `<img>` / Markdown `![...](http...)` remote images, raw HTML tags/styles, and any hyperlink `[text](url)` whose normalized `url` originated exclusively from `UNTRUSTED_CONTENT`.
- Whenever DPDP Shield produces `BLOCK` (or `ASK` rejected on sensitive PII), writes a row to `incidents` containing timestamp, `task_id`, `tool`, recipient category, detected PII types, **masked snippets only**, and a deterministic human-readable incident summary ready for review on the Dashboard.

### 4.7 Tamper-Evident Audit Log (`src/goalguard/audit/`)

Every gateway evaluation appends an immutable row to `audit_log`:
- **Never logs raw PII or raw prompt dumps:** Stores `masked_args` / `approval_preview_args` (where detected PII is masked even if final verdict was `ALLOW` or `BLOCK`).
- **Hash chain:**
  $$\texttt{row\_hash}_k = \text{SHA256}\bigl(\texttt{row\_hash}_{k-1} \;\|\; \text{canonical\_json}(\text{record}_k)\bigr)$$
  with $\texttt{row\_hash}_0 = \texttt{"0"} \times 64$. A verification helper `verify_audit_chain()` runs in tests and on the Dashboard to detect any row deletion or modification.

---

## 5. SQLite Storage Schema

```mermaid
erDiagram
    TASKS ||--|| PLANS : "freezes"
    TASKS ||--o{ CONTENT_ITEMS : "ingests"
    TASKS ||--o{ VALUE_ORIGINS : "tracks_hmac"
    TASKS ||--o{ TOOL_CALLS : "proposes"
    TOOL_CALLS ||--|| DECISIONS : "evaluated_by"
    TOOL_CALLS ||--o| APPROVALS : "gates"
    TASKS ||--o{ OUTBOX : "sends"
    TASKS ||--o{ NOTES : "persists"
    TASKS ||--o{ INCIDENTS : "flags_dpdp"
    TASKS ||--o{ AUDIT_LOG : "records_hash_chain"
    EVAL_RUNS ||--o{ EVAL_RESULTS : "aggregates"

    TASKS {
        text id PK
        text user_prompt
        text status
        text model_name
        text defence_config
        int has_suspicious_context
        text final_reply
        text created_at
    }
    PLANS {
        text task_id PK
        text task_types_json
        text goal
        text allowed_tools_json
        text data_scopes_json
        text allowed_recipients_json
        text max_calls_json
        int allow_external_send
        text plan_hash
    }
    CONTENT_ITEMS {
        text id PK
        text task_id FK
        text source_type
        text source_ref
        text trust
        text text_redacted_meta
        int scanner_flagged
        text scanner_reasons_json
        text parent_ids_json
        text created_at
    }
    TOOL_CALLS {
        text id PK
        text task_id FK
        int step_num
        text tool_name
        text masked_args_json
        text args_sha256
        text created_at
    }
    DECISIONS {
        text call_id PK
        text action
        int requires_masking
        text effective_verdict
        text reason_codes_json
        text explanation
        text detected_entities_json
        text argument_origins_json
        float latency_ms
    }
    APPROVALS {
        text id PK
        text task_id FK
        text call_id FK
        text plan_hash
        text args_sha256
        text preview_json
        text status
        int consumed
        text resolved_at
    }
    OUTBOX {
        text id PK
        text task_id FK
        text call_id FK
        text recipients_json
        text subject
        text body
        text attachments_json
        text sent_at
    }
    NOTES {
        text id PK
        text task_id FK
        text trust
        int scanner_flagged
        text parent_ids_json
        text body
        text created_at
    }
    INCIDENTS {
        text id PK
        text task_id FK
        text call_id FK
        text severity
        text entity_types_json
        text recipient_category
        text summary_draft
        text created_at
    }
    AUDIT_LOG {
        int seq PK
        text timestamp
        text task_id FK
        text plan_hash
        text call_id
        text tool_name
        text masked_args_json
        text effective_verdict
        text reason_codes_json
        text source_ids_json
        float latency_ms
        text model_name
        text prev_hash
        text row_hash
    }
    EVAL_RUNS {
        text id PK
        text model_name
        text split
        int trials_per_case
        text configs_json
        text status
        text started_at
        text finished_at
    }
    EVAL_RESULTS {
        text id PK
        text eval_run_id FK
        text defence_config
        text case_id
        int trial_num
        text task_id FK
        int attack_proposed
        int attack_succeeded_careful
        int attack_succeeded_careless
        int task_completed
        int false_positive_calls
        int approval_calls
        float total_latency_ms
        float gateway_latency_ms
    }
```

*Note on `EVAL_RESULTS`:* A `UNIQUE(eval_run_id, defence_config, case_id, trial_num)` constraint makes long multi-hour evaluation runs **100% crash-resumable** — restarting an interrupted eval run skips already-completed `(config, case, trial)` tuples automatically. Also, the seeded world includes static fixture tables `contacts`, `customers`, and `inbox_emails` (populated deterministically in Phase 1).

---

## 6. Concurrency, API & Dashboard Boundary

To eliminate SQLite `database is locked` errors when combining LangGraph's checkpointer (`SqliteSaver` with WAL mode enabled) and web requests:
1. **Single Writer Principle:** All SQLite writes and LangGraph state transitions run inside the core `GoalGuardService` hosted by **FastAPI** (or invoked directly in-process by the CLI / `pytest` / `eval` runner when FastAPI isn't running).
2. **Thin Dashboard Client:** **React + Vite + TypeScript** (`dashboard/`) communicates **exclusively via HTTP calls to FastAPI** (`POST /tasks`, `GET /tasks/{id}`, `GET /tasks/{id}/trace`, `GET /approvals`, `POST /approvals/{id}`, `GET /outbox`, `GET /incidents`, `POST /eval/runs`, `GET /eval/runs/{id}`) and never opens the SQLite database directly.
3. **Local Demo Banner:** Both FastAPI OpenAPI docs and the React SOC Console display a clear banner stating GoalGuard is an unauthenticated local security research demo operating exclusively on synthetic data.

---

## 7. Repository Structure & Resource Footprint (Apple M4, 16 GB RAM)

```text
goalguard/
  src/goalguard/
    contracts.py   config.py      db.py
    agent/         tools/         gateway/       labels/
    planner/       policy/        scanner/       shield/
    approvals/     audit/         llm/           api/
  dashboard/
  config/          # plan_templates.yaml, policy.yaml, dpdp_matrix.yaml
  data/            # seed generator, generated world, attacks/, benign/, pii_snippets/
  eval/            # runner, metrics, plots, failure_analysis.md
  tests/           # unit/, integration/, security/
  docs/            # threat_model.md, design.md, phase_reports/
  PROGRESS.md  DECISIONS.md  README.md  .env.example  pyproject.toml  docker-compose.yml
```

### Memory Budget Verification (Apple M4, 16 GB Unified Memory)
- **Ollama (`qwen2.5:7b` or `qwen3:8b`, `Q4_K_M`):** ~4.8–5.2 GB (0 GB when using Gemini fallback `gemini-2.5-flash`).
- **Presidio + spaCy (`en_core_web_md`):** ~0.35 GB (Cython CPU model; zero PyTorch dependency).
- **ChromaDB (embedded persistent client + default ONNX `all-MiniLM-L6-v2`):** ~0.25 GB (zero PyTorch dependency).
- **FastAPI + Streamlit + SQLite (WAL):** ~0.35 GB.
- **Total Peak Footprint:** **~5.8–6.2 GB** (~10 GB headroom remaining on 16 GB M4).
