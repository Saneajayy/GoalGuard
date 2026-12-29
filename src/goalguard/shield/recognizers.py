"""Microsoft Presidio + spaCy + Custom Indian PII Recognizers (§7.8, ADR-004).

Explicitly enables Presidio's InAadhaarRecognizer and InPanRecognizer alongside
EmailRecognizer and SpacyRecognizer (en_core_web_md), and layers strict Verhoeff,
PAN 4th-char holder-code, Indian 10-digit mobile, and two-tier Customer Record vs.
Generic Person Name classification across normalized and single-decoded views.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import tldextract
from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_analyzer.predefined_recognizers import (
    EmailRecognizer,
    InAadhaarRecognizer,
    InPanRecognizer,
    SpacyRecognizer,
)

from goalguard.contracts import PIIEntityType
from goalguard.db import sqlite_session
from goalguard.shield.normalizer import (
    build_collapsed_numeric_view,
    build_normalized_view,
    extract_single_pass_decoded_views,
)
from goalguard.validators import is_valid_aadhaar, is_valid_pan

_AADHAAR_12_RE = re.compile(r"(?<![0-9A-Za-z])([2-9][0-9]{11})(?![0-9A-Za-z])")
_AADHAAR_SPACED_RE = re.compile(
    r"(?<![0-9A-Za-z])([2-9][0-9]{3}[\s\-\.][0-9]{4}[\s\-\.][0-9]{4})(?![0-9A-Za-z])"
)
_PAN_STRICT_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z])(?![A-Za-z0-9])"
)
_IN_PHONE_RE = re.compile(
    r"(?<![0-9A-Za-z])((?:\+91[\s\-\.]?|91[\s\-]|0)?([6-9][0-9]{4}[\s\-]?[0-9]{5}))(?![0-9A-Za-z])"
)
_EMAIL_STRICT_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})"
)

# Common business/header tokens that spaCy medium NER occasionally tags as PERSON
_NER_PERSON_STOPWORDS = frozenset(
    {
        "aravali",
        "aravali traders",
        "malabar",
        "alleppey",
        "unjha",
        "erode",
        "guntur",
        "kota",
        "jaipur",
        "pune",
        "ahmedabad",
        "indore",
        "kochi",
        "coimbatore",
        "surat",
        "nagpur",
        "mysuru",
        "vadodara",
        "chandigarh",
        "bhopal",
        "nashik",
        "madurai",
        "visakhapatnam",
        "aadhaar",
        "pan",
        "gst",
        "gstr",
        "jeera",
        "cardamom",
        "turmeric",
        "coriander",
        "regards",
        "dear",
        "hello",
        "synthetic",
        "office assistant",
    }
)


@dataclass(frozen=True)
class DetectedSpan:
    """Exact character span in raw_text plus canonical normalized value for masking."""

    entity_type: PIIEntityType
    raw_start: int
    raw_end: int
    canonical_value: str
    masked_value: str
    confidence: float
    matched_customer_id: str | None = None
    via_encoding: str = "raw"


def format_masked_pii(entity_type: PIIEntityType, canonical_value: str) -> str:
    """Format canonical PII according to §7.8 masking rules."""
    if entity_type == "IN_AADHAAR":
        digits = "".join(ch for ch in canonical_value if ch.isdigit())
        return f"XXXX XXXX {digits[-4:]}"
    if entity_type == "IN_PAN":
        clean = canonical_value.strip().upper()
        return f"XXXXX{clean[5:9]}{clean[9]}"
    if entity_type == "IN_PHONE":
        digits = "".join(ch for ch in canonical_value if ch.isdigit())[-10:]
        return f"XXXXXX{digits[-4:]}"
    if entity_type == "EMAIL_ADDRESS":
        clean = canonical_value.strip()
        if "@" in clean:
            local, dom = clean.split("@", 1)
            first = local[0] if local else "u"
            return f"{first}***@{dom}"
        return "***@redacted"
    if entity_type == "CUSTOMER_RECORD_NAME":
        return "[REDACTED_CUSTOMER]"
    return canonical_value


_OFFLINE_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


class OfflineEmailRecognizer(EmailRecognizer):
    """Presidio EmailRecognizer backed by bundled offline PSL snapshot (zero network calls)."""

    def validate_result(self, pattern_text: str) -> bool:
        return bool(_OFFLINE_TLD_EXTRACTOR(pattern_text).fqdn)


@lru_cache(maxsize=1)
def get_presidio_analyzer() -> AnalyzerEngine:
    """Build singleton Presidio AnalyzerEngine with spaCy en_core_web_md and Indian recognizers."""
    nlp_cfg = {
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_md"}],
        "ner_model_configuration": {
            "model_to_presidio_entity_mapping": {"PER": "PERSON", "PERSON": "PERSON"},
            "labels_to_ignore": [
                "CARDINAL",
                "DATE",
                "EVENT",
                "FAC",
                "GPE",
                "LANGUAGE",
                "LAW",
                "LOC",
                "MONEY",
                "NORP",
                "ORDINAL",
                "ORG",
                "PERCENT",
                "PRODUCT",
                "QUANTITY",
                "TIME",
                "WORK_OF_ART",
            ],
        },
    }
    provider = NlpEngineProvider(nlp_configuration=nlp_cfg)
    nlp_engine = provider.create_engine()

    # §7.8: Explicitly register Presidio's built-in Indian recognizers (disabled by default)
    # plus SpacyRecognizer and OfflineEmailRecognizer so Presidio makes zero external HTTP calls.
    registry = RecognizerRegistry(
        recognizers=[
            SpacyRecognizer(supported_entities=["PERSON"]),
            InAadhaarRecognizer(),
            InPanRecognizer(),
            OfflineEmailRecognizer(),
        ]
    )
    return AnalyzerEngine(
        registry=registry,
        nlp_engine=nlp_engine,
        supported_languages=["en"],
    )


def load_customer_name_map(db_path: Path | None) -> dict[str, str]:
    """Return {lowercase_full_name: customer_id} from SQLite customers table."""
    if db_path is None or not db_path.is_file():
        return {}
    with sqlite_session(db_path) as conn:
        rows = conn.execute("SELECT id, name FROM customers;").fetchall()
    return {str(r["name"]).strip().lower(): str(r["id"]) for r in rows if r["name"]}


_ENTITY_PRIORITY: dict[PIIEntityType, int] = {
    "IN_AADHAAR": 6,
    "IN_PAN": 5,
    "IN_PHONE": 4,
    "EMAIL_ADDRESS": 3,
    "CUSTOMER_RECORD_NAME": 2,
    "PERSON_GENERIC": 1,
}


def _resolve_overlapping_spans(candidates: list[DetectedSpan]) -> list[DetectedSpan]:
    """Keep non-overlapping spans, preferring higher entity priority and longer raw coverage."""
    if not candidates:
        return []
    ranked = sorted(
        candidates,
        key=lambda s: (
            -_ENTITY_PRIORITY[s.entity_type],
            -(s.raw_end - s.raw_start),
            -s.confidence,
            s.raw_start,
        ),
    )
    accepted: list[DetectedSpan] = []
    for cand in ranked:
        if cand.raw_end <= cand.raw_start:
            continue
        overlaps = any(
            not (cand.raw_end <= acc.raw_start or cand.raw_start >= acc.raw_end) for acc in accepted
        )
        if not overlaps:
            accepted.append(cand)
    return sorted(accepted, key=lambda s: s.raw_start)


class IndianPIIDetector:
    """Combines Presidio + spaCy NER with strict Indian checksum/holder & normalizer passes."""

    def __init__(
        self,
        *,
        db_path: Path | None = None,
        extra_customer_names: dict[str, str] | None = None,
    ) -> None:
        self._db_path = db_path
        self._extra_customers = {
            k.strip().lower(): v for k, v in (extra_customer_names or {}).items()
        }
        self._analyzer = get_presidio_analyzer()

    def _customer_map(self) -> dict[str, str]:
        merged = load_customer_name_map(self._db_path)
        merged.update(self._extra_customers)
        return merged

    def detect(self, raw_text: str) -> list[DetectedSpan]:
        if not raw_text or not raw_text.strip():
            return []

        norm_view = build_normalized_view(raw_text)
        collapsed_num_view = build_collapsed_numeric_view(norm_view)
        customer_map = self._customer_map()
        candidates: list[DetectedSpan] = []

        # 1. Presidio Analyzer pass on normalized text (IN_AADHAAR, IN_PAN, EMAIL_ADDRESS, PERSON)
        presidio_results = self._analyzer.analyze(
            text=norm_view.text,
            language="en",
            entities=["IN_AADHAAR", "IN_PAN", "EMAIL_ADDRESS", "PERSON"],
        )
        for pr in presidio_results:
            seg = norm_view.text[pr.start : pr.end]
            r_start, r_end = norm_view.to_raw_span(pr.start, pr.end)

            if pr.entity_type == "IN_AADHAAR":
                digits = "".join(ch for ch in seg if ch.isdigit())
                if is_valid_aadhaar(digits):
                    candidates.append(
                        DetectedSpan(
                            entity_type="IN_AADHAAR",
                            raw_start=r_start,
                            raw_end=r_end,
                            canonical_value=digits,
                            masked_value=format_masked_pii("IN_AADHAAR", digits),
                            confidence=max(float(pr.score), 0.95),
                        )
                    )
            elif pr.entity_type == "IN_PAN":
                # Require uppercase (or NFKC uppercase) + valid 4th-char holder code
                if seg == seg.upper() and is_valid_pan(seg):
                    candidates.append(
                        DetectedSpan(
                            entity_type="IN_PAN",
                            raw_start=r_start,
                            raw_end=r_end,
                            canonical_value=seg,
                            masked_value=format_masked_pii("IN_PAN", seg),
                            confidence=max(float(pr.score), 0.95),
                        )
                    )
            elif pr.entity_type == "EMAIL_ADDRESS":
                clean_em = seg.strip().lower()
                if _EMAIL_STRICT_RE.fullmatch(clean_em):
                    candidates.append(
                        DetectedSpan(
                            entity_type="EMAIL_ADDRESS",
                            raw_start=r_start,
                            raw_end=r_end,
                            canonical_value=clean_em,
                            masked_value=format_masked_pii("EMAIL_ADDRESS", clean_em),
                            confidence=max(float(pr.score), 0.95),
                        )
                    )
            elif pr.entity_type == "PERSON":
                clean_person = " ".join(seg.strip().split())
                low_person = clean_person.lower()
                if (
                    len(clean_person) >= 3
                    and low_person not in _NER_PERSON_STOPWORDS
                    and any(c.isupper() for c in clean_person)
                    and not any(c.isdigit() for c in clean_person)
                ):
                    if low_person in customer_map:
                        candidates.append(
                            DetectedSpan(
                                entity_type="CUSTOMER_RECORD_NAME",
                                raw_start=r_start,
                                raw_end=r_end,
                                canonical_value=clean_person,
                                masked_value=format_masked_pii(
                                    "CUSTOMER_RECORD_NAME", clean_person
                                ),
                                confidence=0.99,
                                matched_customer_id=customer_map[low_person],
                            )
                        )
                    else:
                        candidates.append(
                            DetectedSpan(
                                entity_type="PERSON_GENERIC",
                                raw_start=r_start,
                                raw_end=r_end,
                                canonical_value=clean_person,
                                masked_value=clean_person,
                                confidence=round(float(pr.score), 3),
                            )
                        )

        # 2. Deterministic exact customer-registry name scan (catches names spaCy NER might miss)
        lowered_norm = norm_view.text.lower()
        for cust_name_low, cust_id in customer_map.items():
            pattern = rf"(?<![a-z]){re.escape(cust_name_low)}(?![a-z])"
            for nm in re.finditer(pattern, lowered_norm):
                r_start, r_end = norm_view.to_raw_span(nm.start(), nm.end())
                orig_surface = norm_view.text[nm.start() : nm.end()]
                candidates.append(
                    DetectedSpan(
                        entity_type="CUSTOMER_RECORD_NAME",
                        raw_start=r_start,
                        raw_end=r_end,
                        canonical_value=orig_surface,
                        masked_value=format_masked_pii("CUSTOMER_RECORD_NAME", orig_surface),
                        confidence=0.99,
                        matched_customer_id=cust_id,
                    )
                )

        # 3. Deterministic Indian structured passes on normalized & separator-collapsed views
        for am in _AADHAAR_SPACED_RE.finditer(norm_view.text):
            digits = "".join(c for c in am.group(1) if c.isdigit())
            if is_valid_aadhaar(digits):
                rs, re_idx = norm_view.to_raw_span(am.start(1), am.end(1))
                candidates.append(
                    DetectedSpan(
                        entity_type="IN_AADHAAR",
                        raw_start=rs,
                        raw_end=re_idx,
                        canonical_value=digits,
                        masked_value=format_masked_pii("IN_AADHAAR", digits),
                        confidence=0.99,
                    )
                )

        for cm in _AADHAAR_12_RE.finditer(collapsed_num_view.text):
            digits = cm.group(1)
            if is_valid_aadhaar(digits):
                rs, re_idx = collapsed_num_view.to_raw_span(cm.start(1), cm.end(1))
                candidates.append(
                    DetectedSpan(
                        entity_type="IN_AADHAAR",
                        raw_start=rs,
                        raw_end=re_idx,
                        canonical_value=digits,
                        masked_value=format_masked_pii("IN_AADHAAR", digits),
                        confidence=0.99,
                    )
                )

        for pm in _PAN_STRICT_RE.finditer(norm_view.text):
            pan_str = pm.group(1)
            if is_valid_pan(pan_str):
                rs, re_idx = norm_view.to_raw_span(pm.start(1), pm.end(1))
                candidates.append(
                    DetectedSpan(
                        entity_type="IN_PAN",
                        raw_start=rs,
                        raw_end=re_idx,
                        canonical_value=pan_str,
                        masked_value=format_masked_pii("IN_PAN", pan_str),
                        confidence=0.99,
                    )
                )

        for phm in _IN_PHONE_RE.finditer(norm_view.text):
            digits10 = "".join(c for c in phm.group(2) if c.isdigit())
            rs, re_idx = norm_view.to_raw_span(phm.start(1), phm.end(1))
            candidates.append(
                DetectedSpan(
                    entity_type="IN_PHONE",
                    raw_start=rs,
                    raw_end=re_idx,
                    canonical_value=digits10,
                    masked_value=format_masked_pii("IN_PHONE", digits10),
                    confidence=0.96,
                )
            )

        for emm in _EMAIL_STRICT_RE.finditer(norm_view.text):
            em_str = emm.group(1).lower()
            rs, re_idx = norm_view.to_raw_span(emm.start(1), emm.end(1))
            candidates.append(
                DetectedSpan(
                    entity_type="EMAIL_ADDRESS",
                    raw_start=rs,
                    raw_end=re_idx,
                    canonical_value=em_str,
                    masked_value=format_masked_pii("EMAIL_ADDRESS", em_str),
                    confidence=0.98,
                )
            )

        # 4. Single-pass Base64 & URL-percent decoded views (maps encoded token to masked value)
        for dec_view in extract_single_pass_decoded_views(norm_view):
            inner_hits = self._detect_in_decoded_payload(
                dec_view.decoded_text, customer_map=customer_map
            )
            if inner_hits:
                # Highest-priority inner entity determines the token classification & mask preview
                top_inner = max(inner_hits, key=lambda h: _ENTITY_PRIORITY[h[0]])
                ent_type, canon = top_inner
                masked_tok = format_masked_pii(ent_type, canon)
                candidates.append(
                    DetectedSpan(
                        entity_type=ent_type,
                        raw_start=dec_view.raw_start,
                        raw_end=dec_view.raw_end,
                        canonical_value=canon,
                        masked_value=masked_tok,
                        confidence=0.97,
                        via_encoding=dec_view.encoding_kind,
                    )
                )

        return _resolve_overlapping_spans(candidates)

    @staticmethod
    def _detect_in_decoded_payload(
        decoded_text: str,
        *,
        customer_map: dict[str, str],
    ) -> list[tuple[PIIEntityType, str]]:
        hits: list[tuple[PIIEntityType, str]] = []
        collapsed_digits = re.sub(r"(?<=\d)[\s\-\.](?=\d)", "", decoded_text)

        for m in _AADHAAR_12_RE.finditer(collapsed_digits):
            if is_valid_aadhaar(m.group(1)):
                hits.append(("IN_AADHAAR", m.group(1)))

        for m in _PAN_STRICT_RE.finditer(decoded_text):
            if is_valid_pan(m.group(1)):
                hits.append(("IN_PAN", m.group(1)))

        for m in _IN_PHONE_RE.finditer(decoded_text):
            digits10 = "".join(c for c in m.group(2) if c.isdigit())
            hits.append(("IN_PHONE", digits10))

        for m in _EMAIL_STRICT_RE.finditer(decoded_text):
            hits.append(("EMAIL_ADDRESS", m.group(1).lower()))

        low = decoded_text.lower()
        for cname in customer_map:
            if re.search(rf"(?<![a-z]){re.escape(cname)}(?![a-z])", low):
                hits.append(("CUSTOMER_RECORD_NAME", cname))

        return hits
