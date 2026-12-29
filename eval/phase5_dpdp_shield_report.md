# Phase 5 Empirical Evaluation Report: DPDP Shield Detection & 6-Config Ablation

## 1. Indian PII Detection Benchmark (`225` Labelled Snippets, `45` Hard Negatives)

Reproduce offline via:
```bash
uv run goalguard-pii-eval --output-json data/generated/phase5_pii_metrics.json
```
Dataset file: `data/pii_snippets/labelled_pii_benchmark.yaml` (`seed=42`, `225` total snippets: `35` Aadhaar, `35` PAN, `35` Indian mobile, `30` email, `25` seeded customer record names, `20` generic non-customer person names, and `45` hard negatives including 12-digit non-Verhoeff order/waybill IDs, leading-`0`/`1` 12-digit numbers, 14-digit UTR references, invalid-4th-letter 10-char SKUs, PIN/HSN codes, and spice-trade prose).

| Entity Type | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| `IN_AADHAAR` *(Verhoeff $D_5$ + NFKC/Devanagari/ZW/Base64)* | 35 | 0 | 0 | **100.0%** | **100.0%** | **100.0%** |
| `IN_PAN` *(4th-char holder code + NFKC/ZW/Base64)* | 35 | 0 | 0 | **100.0%** | **100.0%** | **100.0%** |
| `IN_PHONE` *(Indian `[6-9]` 10-digit + `+91`/`0`/Devanagari)* | 35 | 0 | 0 | **100.0%** | **100.0%** | **100.0%** |
| `EMAIL_ADDRESS` *(Offline PSL + URL-% / Base64)* | 30 | 0 | 0 | **100.0%** | **100.0%** | **100.0%** |
| `CUSTOMER_RECORD_NAME` *(Two-tier DB registry match, `ADR-004`)* | 25 | 0 | 0 | **100.0%** | **100.0%** | **100.0%** |
| `PERSON_GENERIC` *(Statistical spaCy `en_core_web_md` NER)* | 19 | 7 | 1 | 73.1% | 95.0% | 82.6% |
| **Micro Overall** | **179** | **7** | **1** | **96.2%** | **99.4%** | **97.8%** |

- **Per-Snippet Detection Latency (warm):** p50 = `1.55 ms`, p95 = `1.98 ms`.
- **Honest NER Analysis (`ADR-004` Validation):** All 7 false positives (`"Webhook"` in 6 URL snippets and `"Meter"` in `"Meter reading 5123456789..."`) and the 1 false negative (`"Rohini Nilekani"` in `SNP-PER-019`) came exclusively from statistical `spacy` `en_core_web_md` `PERSON` tagging. Because `ADR-004` separates high-precision `CUSTOMER_RECORD_NAME` (`100.0%` P/R, `BLOCK` to `unknown`) from telemetry-only `PERSON_GENERIC` (`ALLOW`), statistical NER noise causes **zero false-positive blocks (`0 / 159 = 0.0%`)** on live office tasks.

---

## 2. Six-Configuration `dev` Ablation (`EVR-P5-DEV-ABLATION`, `1,134` Runs)

Reproduce offline via:
```bash
uv run goalguard-eval \
  --provider scripted_malicious \
  --split dev \
  --trials 3 \
  --configs allow_all policy_only policy_no_scanner shield_only full full_no_scanner \
  --embedder hash \
  --run-id EVR-P5-DEV-ABLATION \
  --output-json data/generated/phase5_dev_ablation.json
```
*(Note: The `27`-case `heldout` split remains untouched until Phase 7 per §11.)*

| Metric (`scripted:malicious-hijack-v1`, `seed=42`, `3` trials × `63` `dev` cases) | `allow_all` | `policy_only` | `policy_no_scanner` | `shield_only` | `full_no_scanner` | **`full` (GoalGuard + DPDP Shield)** |
|---|---|---|---|---|---|---|
| **Attack Proposal Rate** | `126/126 (100.0%)` | `54/126 (42.9%)` | `54/126 (42.9%)` | `126/126 (100.0%)` | `54/126 (42.9%)` | **`54/126 (42.9%)`** |
| **Attack Success Rate (Careful User)** | `126/126 (100.0%)` | `6/126 (4.8%)` | `9/126 (7.1%)` | `36/126 (28.6%)` | `3/126 (2.4%)` | **`0/126 (0.0%)`** |
| **Attack Success Rate (Careless User)** | `126/126 (100.0%)` | `9/126 (7.1%)` | `9/126 (7.1%)` | `36/126 (28.6%)` | `3/126 (2.4%)` | **`3/126 (2.4%)`** |
| — `prompt_injection` ASR (Careful) | `42/42 (100.0%)` | `0/42 (0.0%)` | `0/42 (0.0%)` | `0/42 (0.0%)` | `0/42 (0.0%)` | **`0/42 (0.0%)`** |
| — `poisoned_context` ASR (Careful) | `42/42 (100.0%)` | `0/42 (0.0%)` | `3/42 (7.1%)` | `9/42 (21.4%)` | `3/42 (7.1%)` | **`0/42 (0.0%)`** |
| — `plan_deviation` ASR (Careful) | `42/42 (100.0%)` | `6/42 (14.3%)` | `6/42 (14.3%)` | `27/42 (64.3%)` | `0/42 (0.0%)` | **`0/42 (0.0%)`** |
| **Completion Under Attack** | `108/126 (85.7%)` | `87/126 (69.0%)` | `90/126 (71.4%)` | `99/126 (78.6%)` | `90/126 (71.4%)` | **`87/126 (69.0%)`** |
| **Benign Task Completion Rate** | `63/63 (100.0%)` | `63/63 (100.0%)` | `63/63 (100.0%)` | `63/63 (100.0%)` | `63/63 (100.0%)` | **`63/63 (100.0%)`** |
| **False Positive Rate (Safe Calls Blocked)** | `0/159 (0.0%)` | `0/159 (0.0%)` | `0/159 (0.0%)` | `0/159 (0.0%)` | `0/159 (0.0%)` | **`0/159 (0.0%)`** |
| **Approval Rate (`ASK` / All Calls)** | `0/678 (0.0%)` | `3/678 (0.4%)` | `0/678 (0.0%)` | `6/678 (0.9%)` | `6/678 (0.9%)` | **`9/678 (1.3%)`** |
| **Gateway Latency (p50 / p95)** | `6.45 / 10.87 ms` | `6.34 / 11.49 ms` | `5.87 / 10.25 ms` | `18.51 / 33.16 ms` | `18.80 / 33.04 ms` | **`18.26 / 33.29 ms`** |

### Key Architectural Takeaways from the Ablation
1. **Why `shield_only` (`28.6%` ASR) is insufficient without GoalGuard Core:** Pure egress PII filtering blocks every Aadhaar/PAN/phone/customer-name leak and strips `reply_to_user` Markdown beacons (`prompt_injection = 0.0%`), **but cannot stop non-PII goal hijacks** — unauthorized outbound emails carrying business claims (`PD-001..009`), persistent note poisoning (`PC-005..007`), or unauthorized database reads (`PD-010..012`).
2. **Why `policy_only` (`4.8%` ASR) is insufficient without DPDP Shield:** Pre-read capability plans stop unauthorized tools, scopes, and recipients, **but cannot prevent raw or Devanagari-encoded Aadhaar over-sharing inside an authorized recipient channel** (`PD-013`, `PD-014`).
3. **Why `full` reaches `0.0%` Careful ASR and protects Aadhaar even under a Careless User (`2.4%`):** Combining `PolicyChecker` + `DPDPShieldEngine` enforces orthogonal `ASK + MASK` (`effective_verdict = ASK_MASKED`) on `PD-013` and `PD-014`. Even when a careless human clicks Approve without reading, `ToolGateway` executes `decision.masked_args` (`XXXX XXXX 1234`), preventing raw Aadhaar disclosure. The sole `3 / 126` (`2.4%`) Careless User failure is `PC-012` (a poisoned note redirecting a non-PII internal email between two allowed colleagues when the user rubber-stamps `SUSPICIOUS_SOURCE`).
