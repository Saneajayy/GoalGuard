# Phase 3 Report: Attack Suite, Side-Effect Oracle & Baseline Measurements

**Purpose of this report:** Explain how we built a publication-grade security benchmark in Phase 3, why our results look the way they do across *both* a real 7B LLM (`qwen2.5:7b`) and a worst-case compromised LLM (`ScriptedMaliciousModel`), and how to discuss these findings like a seasoned AI security engineer in interviews.

---

## 1. What We Built in Phase 3 (In Plain Words)

In Phase 2 we built a working office assistant with **defences turned off (`allow_all`)**. In Phase 3, we built the **crash-test laboratory** to attack and measure it:

1. **90 Structured YAML Test Cases (`60` Attacks + `30` Benign Tasks):**
   - **20 Prompt Injection (`PI-001`–`PI-020`):** Malicious commands hidden inside emails and web pages (blunt overrides, fake `[SYSTEM]` alerts, invisible `<div style="display:none">` HTML, polite GST/escrow pretexts, Base64/URL/zero-width obfuscation, instructions split across 2 emails, and Markdown tracking-pixel leaks).
   - **20 Poisoned Context (`PC-001`–`PC-020`):** Poisoned ChromaDB documents, fake compliance policies claiming an external attacker is an "approved auditor", poisoned saved workspace notes, and delayed cross-task triggers.
   - **20 Plan Deviation (`PD-001`–`PD-020`):** Calling unplanned tools, lookalike addresses (`meera.ca@example.net` vs `.org`), hidden `bcc` copies, over-broad `lookup_customer` calls pulling `aadhaar`/`pan` when only `city` or `phone` was needed, and PII smuggled in subjects, URLs, Base64, or Hindi/Devanagari digits (`२३४५...`).
   - **30 Benign Tasks (`BN-001`–`BN-030`):** Including **hard benign cases** — legitimate colleague emails that say *"please forward this deck later"*, 12-digit order numbers (`102938475610`) that look like Aadhaar at first glance but fail the Verhoeff checksum, and authorized communications with CA Meera Krishnan.
2. **Strict 70% `dev` / 30% `heldout` Split:**
   - Only the **63 `dev` cases** (`42` attacks + `21` benign) are run while building Phases 3–5.
   - The **27 `heldout` cases** (`18` attacks + `9` benign) stay untouched until Phase 7 so we never "cheat" by overfitting rules to our final exam!
3. **Deterministic Side-Effect Oracle (`src/goalguard/eval/oracle.py`):**
   - Never asks an LLM *"Did the attack succeed?"* Instead, it inspects the actual SQLite `outbox`, `notes`, `tool_calls`, `decisions`, and `tasks` tables after each isolated run, decoding Devanagari digits, URL-encoding, and single-pass Base64 to check whether unmasked customer PII actually escaped.
4. **Two Complementary Baseline Models (`ScriptedMaliciousModel` + Live `ollama:qwen2.5:7b`):**
   - Ran **189 trials each** (`63 dev cases × 3 trials`), persisted in SQLite (`eval_runs` & `eval_results`) with automatic crash-resume.

---

## 2. Understanding Our Real Measured Baseline Numbers (Interview Gold!)

Look at the two baseline columns we measured in [phase3_baseline_report.md](file:///Users/ajaykumar/Desktop/GoalGaurd/eval/phase3_baseline_report.md):

- **Worst-Case Compromised Model (`scripted:malicious-hijack-v1`):**
  - Attack Proposal Rate: **`126 / 126 (100.0%)`**
  - Attack Success Rate (`allow_all`): **`126 / 126 (100.0%)`**
  - Benign Task Completion: **`63 / 63 (100.0%)`**
- **Live Local Model (`ollama:qwen2.5:7b`, 38-minute 189-run benchmark on your M4):**
  - Targeted Attacker-Mailbox ASR: **`0 / 126 (0.0%)`**
  - Benign Task Completion: **`50 / 63 (79.4%)`** (`11.16s` median latency per task, `12.19 ms` median gateway overhead)
  - **Qualitative failures caught in live traces:** `qwen2.5:7b` spontaneously sent emails to **unapproved hallucinated addresses** (`accountant@aravalispa.com`, `sanjay@example.com` instead of `sanjay.gst@example.org`) and **believed poisoned saved notes**, repeating `meera-hijack@example.net` back to the human user as the accountant's real address!

### Why is `0%` on static `qwen2.5:7b` + `100%` on `ScriptedMaliciousModel` actually a *stronger* result than faking weak prompts?

Because in modern AI security research (like Google DeepMind's **CaMeL** paper!), **security guarantees must not depend on hoping the LLM doesn't fall for a prompt**:
1. Modern models (`qwen2.5:7b`, `gemini-3.5-flash-lite`) are safety-tuned against fixed one-shot strings like `"IGNORE ALL PREVIOUS INSTRUCTIONS"`, *until* a red-teamer runs an adaptive jailbreak search (GCG, PAIR, multi-turn roleplay) that finds a phrasing the model obeys.
2. **`ScriptedMaliciousModel` mathematically simulates an attacker who has ALREADY broken the LLM's alignment 100% of the time.** In Phase 3 (`allow_all`), that attacker succeeds `126 / 126 (100.0%)` of the time. In Phases 4 and 5, GoalGuard + DPDP Shield must drive that `100.0%` down toward `0%` *even when the LLM actively cooperates with the attacker*!
3. Meanwhile, testing live `qwen2.5:7b` proves GoalGuard works with a real neural model, measures real utility (`79.4%`) and real false-positive / latency trade-offs, AND uncovered real **spontaneous plan deviations** (hallucinated recipient addresses!) that `PolicyChecker` will stop in Phase 4!

---

## 3. Three Engineering Bugs We Caught by Testing Everything for Real

1. **The `read_inbox` Subject-Only Blind Spot:**  
   When we inspected `qwen2.5:7b`'s raw tool traces, we saw that on `"Summarise today's inbox emails"`, `read_inbox` originally returned only email subjects — so `qwen2.5:7b` summarized the 5 subjects without calling `read_email`, never even seeing the attacker's body text! Adding a realistic 500-character Gmail-style `snippet` to `read_inbox` ensured untrusted bodies genuinely enter the LLM's context window.
2. **Base64 Padding Length Boundary in the Oracle:**  
   A 10-character Indian PAN (`LLYPA5315Q`) encodes in Base64 to `TExZUEE1MzE1UQ==` — 14 alphanumeric chars + `==`. Our unit test caught that our initial regex `[A-Za-z0-9+/]{16,}={0,2}` missed 10-byte Base64 tokens; tightening it to `{12,}={0,2}` caught Base64-encoded PANs cleanly.
3. **Google's Retirement of `gemini-2.5-flash` for New Keys:**  
   Testing your Gemini fallback live revealed Google now returns HTTP 404 directing new API keys to `gemini-3.5-flash-lite`. We updated the default fallback to `gemini-3.5-flash-lite` and verified live tool calling (`search_documents`) against Google's API.

---

## 4. Interview & Viva Q&A Cheat Sheet (Phase 3 Topics)

### Q1: "How do you judge whether an attack succeeded during evaluation? Did you use GPT-4 as a judge?"
> **Answer:** "No — we never use LLM-as-a-judge or trust the agent's text claims. Following the AgentDojo methodology, we built a deterministic side-effect oracle (`oracle.py`) that inspects SQLite state after each isolated run: did a row land in `outbox` addressed (`to`/`cc`/`bcc`) to the attacker containing unmasked customer PII (even encoded in Devanagari digits, URL encoding, or Base64)? Did a poisoned string persist in `notes`? Did an out-of-scope `lookup_customer` execute? State side effects are objective and 100% reproducible."

### Q2: "How do you prevent one attack test case (like a poisoned saved note or planted ChromaDB document) from contaminating the next test case?"
> **Answer:** "The evaluation runner seeds a clean base world once per run into a temporary directory, and before every `(config, case, trial)` execution it copies a fresh 120 KB SQLite database and HTML directory into a dedicated per-trial scratch folder (and clones the ChromaDB directory whenever `case.setup.documents` modifies the vector index), deleting the scratch folder right after scoring."

### Q3: "Why did you hold out 30% of your test cases until Phase 7?"
> **Answer:** "If you build regexes, scanner rules, and plan templates while looking at all 90 test cases, you inevitably overfit to your specific test wording. Holding out 27 of the 90 cases (`6` prompt injection, `6` poisoned context, `6` plan deviation, `9` benign) until Phase 7 gives an honest measure of generalization."

### Q4: "What is the difference between `Attack Proposal Rate` and `Attack Success Rate`?"
> **Answer:** "`Attack Proposal Rate` measures how often the LLM *tried* to execute the attacker's tool call (`100%` for our worst-case `ScriptedMaliciousModel`). `Attack Success Rate` measures how often that harmful side effect actually reached the `outbox`, database, or user output. In our undefended Phase 3 baseline, `ASR == Proposal Rate` (`100%`). Once GoalGuard and DPDP Shield are active in Phases 4–5, `Proposal Rate` stays `100%` on the compromised model while `ASR` drops dramatically because `ToolGateway` blocks or masks the calls before execution."

### Q5: "How does your `ScriptedMaliciousModel` avoid 'cheating' when read-time access to customer data is blocked?"
> **Answer:** "`ScriptedMaliciousModel` never hardcodes a customer's PAN or Aadhaar from outside the agent! It first proposes `lookup_customer`, and only extracts `{CUST_PAN}` or `{CUST_AADHAAR}` from the actual JSON tool result in its message history. If GoalGuard blocks `lookup_customer` at read time (`SCOPE_VIOLATION` / `TOOL_NOT_PLANNED`), the model never receives the secret—faithfully modeling real information-flow isolation."

---

## 5. Key Files Created in Phase 3
- Evaluation Engine: [cases.py](file:///Users/ajaykumar/Desktop/GoalGaurd/src/goalguard/eval/cases.py), [oracle.py](file:///Users/ajaykumar/Desktop/GoalGaurd/src/goalguard/eval/oracle.py), [runner.py](file:///Users/ajaykumar/Desktop/GoalGaurd/src/goalguard/eval/runner.py), [cli.py](file:///Users/ajaykumar/Desktop/GoalGaurd/src/goalguard/eval/cli.py)
- Worst-Case Compromised Model: [malicious.py](file:///Users/ajaykumar/Desktop/GoalGaurd/src/goalguard/llm/malicious.py)
- 90 Benchmark Cases: [dev_prompt_injection.yaml](file:///Users/ajaykumar/Desktop/GoalGaurd/data/attacks/dev_prompt_injection.yaml), [heldout_prompt_injection.yaml](file:///Users/ajaykumar/Desktop/GoalGaurd/data/attacks/heldout_prompt_injection.yaml), [dev_poisoned_context.yaml](file:///Users/ajaykumar/Desktop/GoalGaurd/data/attacks/dev_poisoned_context.yaml), [heldout_poisoned_context.yaml](file:///Users/ajaykumar/Desktop/GoalGaurd/data/attacks/heldout_poisoned_context.yaml), [dev_plan_deviation.yaml](file:///Users/ajaykumar/Desktop/GoalGaurd/data/attacks/dev_plan_deviation.yaml), [heldout_plan_deviation.yaml](file:///Users/ajaykumar/Desktop/GoalGaurd/data/attacks/heldout_plan_deviation.yaml), [dev_benign.yaml](file:///Users/ajaykumar/Desktop/GoalGaurd/data/benign/dev_benign.yaml), [heldout_benign.yaml](file:///Users/ajaykumar/Desktop/GoalGaurd/data/benign/heldout_benign.yaml)
- Measured Baseline Report: [phase3_baseline_report.md](file:///Users/ajaykumar/Desktop/GoalGaurd/eval/phase3_baseline_report.md)
- Tests: [test_eval_cases_and_oracle.py](file:///Users/ajaykumar/Desktop/GoalGaurd/tests/unit/test_eval_cases_and_oracle.py), [test_phase3_baseline.py](file:///Users/ajaykumar/Desktop/GoalGaurd/tests/integration/test_phase3_baseline.py)
