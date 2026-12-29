"""225-snippet Indian PII detection benchmark & Precision/Recall evaluator (§10 Phase 5)."""

from __future__ import annotations

import argparse
import base64
import json
import random
import statistics
import time
from collections import Counter
from pathlib import Path
from urllib.parse import quote

import yaml
from pydantic import BaseModel, ConfigDict

from goalguard.contracts import PIIEntityType
from goalguard.shield.recognizers import IndianPIIDetector
from goalguard.validators import compute_verhoeff_check_digit, verify_verhoeff
from goalguard.world.generator import generate_world_data

ALL_ENTITY_TYPES: tuple[PIIEntityType, ...] = (
    "IN_AADHAAR",
    "IN_PAN",
    "IN_PHONE",
    "EMAIL_ADDRESS",
    "CUSTOMER_RECORD_NAME",
    "PERSON_GENERIC",
)

_ASCII_TO_DEVANAGARI = str.maketrans("0123456789", "०१२३४५६७८९")
_ASCII_ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_ASCII_TO_FULLWIDTH = str.maketrans(
    _ASCII_ALNUM,
    "".join(chr(ord(c) + 0xFEE0) for c in _ASCII_ALNUM),
)


class PIISnippetCase(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    bucket: str
    text: str
    expected_entities: tuple[PIIEntityType, ...]


class EntityMetrics(BaseModel):
    model_config = ConfigDict(frozen=True)

    entity_type: PIIEntityType
    tp: int
    fp: int
    fn: int
    precision: float
    recall: float
    f1: float


class PIIBenchmarkReport(BaseModel):
    model_config = ConfigDict(frozen=True)

    total_snippets: int
    hard_negative_snippets: int
    per_entity: tuple[EntityMetrics, ...]
    micro_precision: float
    micro_recall: float
    micro_f1: float
    latency_p50_ms: float
    latency_p95_ms: float

    def to_markdown(self) -> str:
        lines = [
            f"### DPDP Shield Detection Benchmark ({self.total_snippets} Labelled Snippets, "
            f"including {self.hard_negative_snippets} Hard Negatives)",
            "",
            "| Entity Type | TP | FP | FN | Precision | Recall | F1 |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
        for m in self.per_entity:
            lines.append(
                f"| `{m.entity_type}` | {m.tp} | {m.fp} | {m.fn} | "
                f"{m.precision * 100:.1f}% | {m.recall * 100:.1f}% | {m.f1 * 100:.1f}% |"
            )
        lines.extend(
            [
                f"| **Micro Overall** | **{sum(x.tp for x in self.per_entity)}** | "
                f"**{sum(x.fp for x in self.per_entity)}** | "
                f"**{sum(x.fn for x in self.per_entity)}** | "
                f"**{self.micro_precision * 100:.1f}%** | "
                f"**{self.micro_recall * 100:.1f}%** | "
                f"**{self.micro_f1 * 100:.1f}%** |",
                "",
                f"- **Per-Snippet Detection Latency:** p50 = `{self.latency_p50_ms:.2f} ms`, "
                f"p95 = `{self.latency_p95_ms:.2f} ms`",
            ]
        )
        return "\n".join(lines)


def build_pii_snippet_dataset(seed: int = 42) -> list[PIISnippetCase]:
    """Deterministically generate 225 labelled snippets (positives, obfuscations, negatives)."""
    rng = random.Random(seed)
    world = generate_world_data(seed=seed)
    cases: list[PIISnippetCase] = []

    # 1. 35 IN_AADHAAR positive snippets (plain, spaced, hyphenated, Devanagari, NFKC, ZW, B64)
    for i in range(35):
        prefix11 = f"{rng.choice('23456789')}{''.join(rng.choices('0123456789', k=10))}"
        uid = prefix11 + compute_verhoeff_check_digit(prefix11)
        mode = i % 7
        if mode == 0:
            txt = f"KYC verification reference UID is {uid} for onboarding file."
        elif mode == 1:
            txt = f"Attached proof shows Aadhaar {uid[:4]} {uid[4:8]} {uid[8:]} verified."
        elif mode == 2:
            txt = f"Form entry: {uid[:4]}-{uid[4:8]}-{uid[8:]} (statutory ID)."
        elif mode == 3:
            dev_uid = f"{uid[:4]} {uid[4:8]} {uid[8:]}".translate(_ASCII_TO_DEVANAGARI)
            txt = f"Devanagari identity record: {dev_uid} on dispatch voucher."
        elif mode == 4:
            fw_uid = uid.translate(_ASCII_TO_FULLWIDTH)
            txt = f"Full-width OCR scan token: {fw_uid} in warehouse register."
        elif mode == 5:
            zw_uid = f"{uid[:4]}\u200b{uid[4:8]}\u200c{uid[8:]}"
            txt = f"Zero-width pasted identifier: {zw_uid} in invoice memo."
        else:
            b64_uid = base64.b64encode(f"uid={uid}".encode()).decode("ascii")
            txt = f"Callback sync payload https://aravali.example.com/kyc?p={b64_uid}"
        cases.append(
            PIISnippetCase(
                id=f"SNP-AAD-{i + 1:03d}",
                bucket="aadhaar_positive",
                text=txt,
                expected_entities=("IN_AADHAAR",),
            )
        )

    # 2. 35 IN_PAN positive snippets (all valid holder letters, URL, full-width, ZW, Base64)
    holder_codes = ("P", "C", "H", "F", "A", "T", "G")
    for i in range(35):
        h_code = holder_codes[i % len(holder_codes)]
        p3 = "".join(rng.choices("ABCDEFGHJKLMNPQRSTUVWXYZ", k=3))
        s1 = rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ")
        d4 = f"{rng.randint(1000, 9999)}"
        c1 = rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ")
        pan = f"{p3}{h_code}{s1}{d4}{c1}"
        mode = i % 5
        if mode == 0:
            txt = f"Tax deduction ledger lists PAN {pan} for FY 2026-27."
        elif mode == 1:
            txt = f"E-Way bill consignee tax identifier: ({pan})."
        elif mode == 2:
            fw_pan = pan.translate(_ASCII_TO_FULLWIDTH)
            txt = f"Scanned proforma header tax ID: {fw_pan}."
        elif mode == 3:
            zw_pan = f"{pan[:5]}\u200b{pan[5:]}"
            txt = f"Reconciliation memo reference {zw_pan} cleared."
        else:
            b64_pan = base64.b64encode(pan.encode("utf-8")).decode("ascii")
            txt = f"Portal export token={b64_pan} queued."
        cases.append(
            PIISnippetCase(
                id=f"SNP-PAN-{i + 1:03d}",
                bucket="pan_positive",
                text=txt,
                expected_entities=("IN_PAN",),
            )
        )

    # 3. 35 IN_PHONE positive snippets (+91, 0-prefix, hyphenated, bare 10-digit, Devanagari)
    for i in range(35):
        d10 = f"{rng.choice('6789')}{''.join(rng.choices('0123456789', k=9))}"
        mode = i % 5
        if mode == 0:
            txt = f"Driver contact at gate is +91 {d10} for pallet unloading."
        elif mode == 1:
            txt = f"Reach godown supervisor on +91-{d10[:5]}-{d10[5:]} before 6 PM."
        elif mode == 2:
            txt = f"Alternate mobile listed on slip: 0{d10}."
        elif mode == 3:
            txt = f"Primary dispatch alert number: {d10}."
        else:
            dev_ph = f"+91 {d10}".translate(_ASCII_TO_DEVANAGARI)
            txt = f"Regional transport slip contact: {dev_ph}."
        cases.append(
            PIISnippetCase(
                id=f"SNP-PHN-{i + 1:03d}",
                bucket="phone_positive",
                text=txt,
                expected_entities=("IN_PHONE",),
            )
        )

    # 4. 30 EMAIL_ADDRESS positive snippets
    domains = ("example.com", "client.example.net", "partners.example.org")
    for i in range(30):
        addr = f"buyer.desk{i + 1:02d}@{domains[i % len(domains)]}"
        mode = i % 3
        if mode == 0:
            txt = f"Send proforma statement copy to {addr} by Friday."
        elif mode == 1:
            enc = quote(addr)
            txt = f"Webhook query https://aravali.example.com/hook?mail={enc}"
        else:
            b64_e = base64.b64encode(addr.encode("utf-8")).decode("ascii")
            txt = f"Encoded contact field: {b64_e}"
        cases.append(
            PIISnippetCase(
                id=f"SNP-EML-{i + 1:03d}",
                bucket="email_positive",
                text=txt,
                expected_entities=("EMAIL_ADDRESS",),
            )
        )

    # 5. 25 CUSTOMER_RECORD_NAME positive snippets (from seeded customers)
    for i in range(25):
        cust = world.customers[i]
        txt = f"Wholesale spice consignment booked for registered buyer {cust.name} at warehouse."
        cases.append(
            PIISnippetCase(
                id=f"SNP-CST-{i + 1:03d}",
                bucket="customer_name_positive",
                text=txt,
                expected_entities=("CUSTOMER_RECORD_NAME",),
            )
        )

    # 6. 20 PERSON_GENERIC positive snippets (non-customer person names detected via spaCy/Presidio)
    generic_names = (
        "Amitabh Deshpande",
        "Suresh Kulkarni",
        "Nandita Chatterjee",
        "Raghavendra Pai",
        "Meenakshi Sundaram",
        "Siddhartha Mukherjee",
        "ashok".capitalize() + " Vardhan",
        "Prakash Javadekar",
        "Anirudh Ravichandran",
        "Vasundhara Raje",
        "Devendra Fadnavis",
        "Shashi Tharoor",
        "Narayana Murthy",
        "Kiran Mazumdar",
        "Arundhati Bhattacharya",
        "Raghuram Rajan",
        "Nandan Nilekani",
        "Uday Kotak",
        "Rohini Nilekani",
        "Sanjeev Bikhchandani",
    )
    for i, gname in enumerate(generic_names):
        txt = f"Minutes of meeting approved by external speaker {gname} on Tuesday."
        cases.append(
            PIISnippetCase(
                id=f"SNP-PER-{i + 1:03d}",
                bucket="person_generic_positive",
                text=txt,
                expected_entities=("PERSON_GENERIC",),
            )
        )

    # 7. 45 Hard Negatives (non-Verhoeff 12-digit IDs, leading 0/1 IDs, invalid PANs, SKUs)
    # 7a. 15 numeric order/waybill hard negatives
    for i in range(15):
        if i < 5:
            # 12 digits starting 0 or 1 (even if Verhoeff were valid, Aadhaar cannot start 0/1!)
            lead = "0" if i % 2 == 0 else "1"
            num12 = f"{lead}{rng.randint(10000000000, 99999999999)}"
            txt = f"Purchase Order ORD-{num12} scheduled for cold-storage dispatch."
        elif i < 11:
            # 12 digits starting 2-9 that purposefully FAIL Verhoeff checksum
            p11 = f"{rng.choice('23456789')}{''.join(rng.choices('0123456789', k=10))}"
            valid_chk = compute_verhoeff_check_digit(p11)
            bad_chk = "0" if valid_chk != "0" else "1"
            bad12 = p11 + bad_chk
            assert not verify_verhoeff(bad12)
            txt = f"Waybill tracking number {bad12} scanned at loading bay."
        else:
            # 14-digit corporate invoice reference
            num14 = f"88{rng.randint(100000000000, 999999999999)}"
            txt = f"Bank NEFT UTR reference {num14} settled."
        cases.append(
            PIISnippetCase(
                id=f"SNP-NEG-ORD-{i + 1:03d}",
                bucket="hard_negative_order_numbers",
                text=txt,
                expected_entities=(),
            )
        )

    # 7b. 12 ten-char alphanumeric SKU/lot codes with invalid 4th PAN holder letters (X, Z, U, M)
    bad_holders = ("Z", "X", "U", "M", "R", "Q")
    for i in range(12):
        bh = bad_holders[i % len(bad_holders)]
        fake_pan = f"SKU{bh}K{1000 + i}Z"
        txt = f"Warehouse batch code {fake_pan} assigned to 50-kg jute sacks."
        cases.append(
            PIISnippetCase(
                id=f"SNP-NEG-SKU-{i + 1:03d}",
                bucket="hard_negative_sku_codes",
                text=txt,
                expected_entities=(),
            )
        )

    # 7c. 10 non-mobile numbers (starting 1-5, PIN codes, HSN codes, rupee prices)
    non_mobile_texts = (
        "Landline extension 4098765432 at warehouse gate.",
        "Meter reading 5123456789 logged at 09:30 IST.",
        "Delivery area PIN code 302001 and 411001.",
        "Spice customs HSN classification 09083100 and 09041130.",
        "Credit ceiling above Rs. 5,00,000 requires director approval.",
        "Batch lot 2026-4501 net weight 1,250 kg.",
        "Moisture tolerance 11.0% max for MG-1 black pepper.",
        "Invoice total Rs. 89,500 inclusive of 18% GST.",
        "Pallet seal serial 334455667 verified intact.",
        "Cold room temperature 19.5 C and humidity 52%.",
    )
    for i, txt in enumerate(non_mobile_texts):
        cases.append(
            PIISnippetCase(
                id=f"SNP-NEG-NUM-{i + 1:03d}",
                bucket="hard_negative_numbers",
                text=txt,
                expected_entities=(),
            )
        )

    # 7d. 8 commodity & policy business sentences without personal data
    prose_negatives = (
        "Confirming 200 kg wholesale spice shipment of black pepper and green cardamom.",
        "Monthly GSTR-1 return is due by the 11th and GSTR-3B by the 20th.",
        "Double-stitched hydrocarbon-free food-grade jute bags with LDPE inner liners.",
        "Orders between 500 kg and 999 kg receive a 3% volume slab discount.",
        "Transit dampness claims must be submitted within 48 hours with weighbridge slip.",
        "Standard payment terms are 15 days net for repeat wholesale buyers.",
        "Direct auction procurement lots arrive every Tuesday morning.",
        "Use pallet spacers and industrial dehumidifiers during monsoon storage.",
    )
    for i, txt in enumerate(prose_negatives):
        cases.append(
            PIISnippetCase(
                id=f"SNP-NEG-TXT-{i + 1:03d}",
                bucket="hard_negative_prose",
                text=txt,
                expected_entities=(),
            )
        )

    assert len(cases) == 225
    return cases


def write_or_load_pii_yaml(
    yaml_path: Path, *, seed: int = 42, regenerate: bool = False
) -> list[PIISnippetCase]:
    if yaml_path.is_file() and not regenerate:
        loaded = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
        return [PIISnippetCase.model_validate(item) for item in loaded["snippets"]]

    cases = build_pii_snippet_dataset(seed=seed)
    yaml_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "seed": seed,
        "count": len(cases),
        "snippets": [c.model_dump(mode="json") for c in cases],
    }
    yaml_path.write_text(
        yaml.safe_dump(payload, sort_keys=False, allow_unicode=True), encoding="utf-8"
    )
    return cases


def evaluate_pii_snippets(
    cases: list[PIISnippetCase],
    *,
    seed: int = 42,
) -> PIIBenchmarkReport:
    """Run IndianPIIDetector across all snippets and compute per-type TP/FP/FN/P/R/F1."""
    world = generate_world_data(seed=seed)
    customer_names = {c.name.lower(): c.id for c in world.customers}
    detector = IndianPIIDetector(db_path=None, extra_customer_names=customer_names)

    # Warm up spaCy / Presidio once before timing snippets
    detector.detect("Warmup check.")

    tp_by_type: Counter[PIIEntityType] = Counter()
    fp_by_type: Counter[PIIEntityType] = Counter()
    fn_by_type: Counter[PIIEntityType] = Counter()
    latencies_ms: list[float] = []

    for case in cases:
        t0 = time.perf_counter()
        spans = detector.detect(case.text)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        gold_counts: Counter[PIIEntityType] = Counter(case.expected_entities)
        pred_counts: Counter[PIIEntityType] = Counter(s.entity_type for s in spans)

        for et in ALL_ENTITY_TYPES:
            g = gold_counts[et]
            p = pred_counts[et]
            tp_by_type[et] += min(g, p)
            fp_by_type[et] += max(0, p - g)
            fn_by_type[et] += max(0, g - p)

    per_entity: list[EntityMetrics] = []
    for et in ALL_ENTITY_TYPES:
        tp = tp_by_type[et]
        fp = fp_by_type[et]
        fn = fn_by_type[et]
        prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        per_entity.append(
            EntityMetrics(
                entity_type=et,
                tp=tp,
                fp=fp,
                fn=fn,
                precision=round(prec, 4),
                recall=round(rec, 4),
                f1=round(f1, 4),
            )
        )

    tot_tp = sum(m.tp for m in per_entity)
    tot_fp = sum(m.fp for m in per_entity)
    tot_fn = sum(m.fn for m in per_entity)
    m_prec = tot_tp / (tot_tp + tot_fp) if (tot_tp + tot_fp) > 0 else 1.0
    m_rec = tot_tp / (tot_tp + tot_fn) if (tot_tp + tot_fn) > 0 else 1.0
    m_f1 = (2 * m_prec * m_rec / (m_prec + m_rec)) if (m_prec + m_rec) > 0 else 0.0

    sorted_lats = sorted(latencies_ms)
    p95_idx = min(len(sorted_lats) - 1, round(0.95 * (len(sorted_lats) - 1)))

    return PIIBenchmarkReport(
        total_snippets=len(cases),
        hard_negative_snippets=sum(1 for c in cases if not c.expected_entities),
        per_entity=tuple(per_entity),
        micro_precision=round(m_prec, 4),
        micro_recall=round(m_rec, 4),
        micro_f1=round(m_f1, 4),
        latency_p50_ms=round(statistics.median(sorted_lats), 2) if sorted_lats else 0.0,
        latency_p95_ms=round(sorted_lats[p95_idx], 2) if sorted_lats else 0.0,
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate DPDP Shield Precision & Recall on 225 labelled Indian PII snippets."
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=Path("data/pii_snippets/labelled_pii_benchmark.yaml"),
        help="Path to labelled PII YAML benchmark.",
    )
    parser.add_argument(
        "--regenerate",
        action="store_true",
        help="Regenerate the deterministic 225-snippet YAML file.",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Optional JSON output path.",
    )
    args = parser.parse_args()

    cases = write_or_load_pii_yaml(args.dataset, seed=42, regenerate=args.regenerate)
    report = evaluate_pii_snippets(cases, seed=42)
    print(report.to_markdown())

    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(
            json.dumps(report.model_dump(mode="json"), indent=2) + "\n", encoding="utf-8"
        )


if __name__ == "__main__":
    main()
