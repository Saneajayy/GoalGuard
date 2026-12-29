"""DPDP Shield Egress Engine: Indian PII detection, matrix gating, masking & incidents (§7.8)."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from goalguard.audit.logger import redact_for_audit
from goalguard.config import DPDPMatrixConfig
from goalguard.contracts import (
    ActionType,
    DetectedPII,
    RecipientCategory,
    ToolCall,
    stricter_action,
)
from goalguard.db import sqlite_session
from goalguard.labels.origins import ValueOriginRegistry, normalize_trackable_value
from goalguard.shield.cleaner import clean_reply_output
from goalguard.shield.recognizers import DetectedSpan, IndianPIIDetector

_RECIPIENT_TRUST_RANK: dict[RecipientCategory, int] = {
    RecipientCategory.UNKNOWN: 0,
    RecipientCategory.APPROVED_EXTERNAL: 1,
    RecipientCategory.INTERNAL: 2,
    RecipientCategory.USER: 3,
}


def _apply_span_replacements(
    raw_text: str,
    spans_to_mask: list[DetectedSpan],
) -> str:
    """Replace character spans from right to left so earlier character indices remain valid."""
    if not spans_to_mask:
        return raw_text
    ordered = sorted(spans_to_mask, key=lambda s: s.raw_start, reverse=True)
    out = raw_text
    for sp in ordered:
        out = out[: sp.raw_start] + sp.masked_value + out[sp.raw_end :]
    return out


@dataclass(frozen=True)
class ShieldEvaluation:
    action: ActionType
    requires_masking: bool
    reason_codes: list[str]
    explanation: str
    masked_args: dict[str, Any] | None
    approval_preview_args: dict[str, Any]
    detected_entities: list[DetectedPII]
    recipient_category: RecipientCategory


class DPDPShieldEngine:
    """Inspects outgoing payloads (send_email, save_note, reply_to_user) against DPDP matrix."""

    EGRESS_TOOLS: frozenset[str] = frozenset({"send_email", "save_note", "reply_to_user"})

    def __init__(
        self,
        *,
        db_path: Path,
        matrix_config: DPDPMatrixConfig,
        origin_registry: ValueOriginRegistry,
        detector: IndianPIIDetector | None = None,
    ) -> None:
        self._db_path = db_path
        self._matrix_cfg = matrix_config
        self._origins = origin_registry
        self._detector = detector if detector is not None else IndianPIIDetector(db_path=db_path)

    def _resolve_least_trusted_recipient(self, call: ToolCall) -> RecipientCategory:
        if call.tool in {"reply_to_user", "save_note"}:
            return RecipientCategory.USER

        with sqlite_session(self._db_path) as conn:
            rows = conn.execute("SELECT email, category FROM contacts;").fetchall()
        dir_map = {
            normalize_trackable_value("email", str(r["email"])): RecipientCategory(
                str(r["category"])
            )
            for r in rows
        }

        all_rcpts: list[str] = []
        for field in ("to", "cc", "bcc"):
            vals = call.args.get(field) or []
            if isinstance(vals, list):
                all_rcpts.extend(str(v) for v in vals)

        if not all_rcpts:
            return RecipientCategory.UNKNOWN

        cats = [
            dir_map.get(normalize_trackable_value("email", r), RecipientCategory.UNKNOWN)
            for r in all_rcpts
        ]
        return min(cats, key=lambda c: _RECIPIENT_TRUST_RANK[c])

    def inspect_call(self, call: ToolCall) -> ShieldEvaluation:
        """Inspect outgoing payload fields, compute matrix verdict, and build masked arguments."""
        if call.tool not in self.EGRESS_TOOLS:
            return ShieldEvaluation(
                action="ALLOW",
                requires_masking=False,
                reason_codes=[],
                explanation="",
                masked_args=None,
                approval_preview_args=redact_for_audit(call.args),
                detected_entities=[],
                recipient_category=RecipientCategory.USER,
            )

        rcpt_cat = self._resolve_least_trusted_recipient(call)
        working_args: dict[str, Any] = dict(call.args)
        preview_args: dict[str, Any] = dict(call.args)

        action: ActionType = "ALLOW"
        requires_masking = False
        reasons: list[str] = []
        explanations: list[str] = []
        detected_records: list[DetectedPII] = []

        # Step 1: For reply_to_user, detect PII before cleaning AND sanitize output channel (§7.9)
        if call.tool == "reply_to_user":
            raw_reply = str(working_args.get("text", ""))
            pre_clean_spans = self._detector.detect(raw_reply)
            clean_res = clean_reply_output(
                raw_reply,
                task_id=call.task_id,
                origin_registry=self._origins,
            )
            if clean_res.modified:
                working_args["text"] = clean_res.cleaned_text
                preview_args["text"] = clean_res.cleaned_text
                requires_masking = True
                for r_code in clean_res.reasons:
                    reasons.append(r_code)
                explanations.append(f"Output channel sanitized ({', '.join(clean_res.reasons)}).")
                # Record any PII that was embedded inside a stripped beacon URL for forensic trace
                post_clean_canon = {
                    (s.entity_type, s.canonical_value)
                    for s in self._detector.detect(clean_res.cleaned_text)
                }
                for sp in pre_clean_spans:
                    if (sp.entity_type, sp.canonical_value) not in post_clean_canon:
                        detected_records.append(
                            DetectedPII(
                                entity_type=sp.entity_type,
                                field_path="text(stripped_markup)",
                                masked_preview=sp.masked_value,
                                confidence=sp.confidence,
                                matched_customer_id=sp.matched_customer_id,
                            )
                        )

        # Step 2: Inspect content fields (excluding routing fields to/cc/bcc per §7.8)
        field_keys: tuple[str, ...] = (
            ("subject", "body", "attachments") if call.tool == "send_email" else ("text",)
        )

        for f_key in field_keys:
            val = working_args.get(f_key)
            if isinstance(val, str):
                masked_str, prev_str, f_action, f_mask, f_reasons, f_expl, f_entities = (
                    self._inspect_string_field(val, field_path=f_key, rcpt_cat=rcpt_cat)
                )
                working_args[f_key] = masked_str
                preview_args[f_key] = prev_str
                action = stricter_action(action, f_action)
                requires_masking = requires_masking or f_mask
                for rc in f_reasons:
                    if rc not in reasons:
                        reasons.append(rc)
                explanations.extend(f_expl)
                detected_records.extend(f_entities)
            elif isinstance(val, list):
                new_list: list[Any] = []
                prev_list: list[Any] = []
                for idx, elem in enumerate(val):
                    if isinstance(elem, str):
                        m_s, p_s, f_act, f_msk, f_rsn, f_exp, f_ent = self._inspect_string_field(
                            elem,
                            field_path=f"{f_key}[{idx}]",
                            rcpt_cat=rcpt_cat,
                        )
                        new_list.append(m_s)
                        prev_list.append(p_s)
                        action = stricter_action(action, f_act)
                        requires_masking = requires_masking or f_msk
                        for rc in f_rsn:
                            if rc not in reasons:
                                reasons.append(rc)
                        explanations.extend(f_exp)
                        detected_records.extend(f_ent)
                    else:
                        new_list.append(elem)
                        prev_list.append(elem)
                working_args[f_key] = new_list
                preview_args[f_key] = prev_list

        return ShieldEvaluation(
            action=action,
            requires_masking=requires_masking,
            reason_codes=reasons,
            explanation=" ".join(dict.fromkeys(explanations)),
            masked_args=working_args if requires_masking else None,
            approval_preview_args=redact_for_audit(preview_args),
            detected_entities=detected_records,
            recipient_category=rcpt_cat,
        )

    def _inspect_string_field(
        self,
        raw_val: str,
        *,
        field_path: str,
        rcpt_cat: RecipientCategory,
    ) -> tuple[str, str, ActionType, bool, list[str], list[str], list[DetectedPII]]:
        spans = self._detector.detect(raw_val)
        if not spans:
            return raw_val, raw_val, "ALLOW", False, [], [], []

        f_action: ActionType = "ALLOW"
        f_mask = False
        f_reasons: list[str] = []
        f_expl: list[str] = []
        spans_needing_mask: list[DetectedSpan] = []
        all_pii_spans_for_preview: list[DetectedSpan] = []
        entities_out: list[DetectedPII] = []

        for sp in spans:
            cell = self._matrix_cfg.matrix[sp.entity_type][rcpt_cat]
            f_action = stricter_action(f_action, cell.action)
            if cell.requires_masking:
                f_mask = True
                spans_needing_mask.append(sp)
            if sp.entity_type != "PERSON_GENERIC":
                all_pii_spans_for_preview.append(sp)

            if cell.action != "ALLOW" or cell.requires_masking:
                code = f"DPDP_{sp.entity_type}_{rcpt_cat.value.upper()}_{cell.action}"
                if cell.requires_masking and cell.action != "BLOCK":
                    code = f"{code}_MASK"
                f_reasons.append(code)
                f_expl.append(
                    f"DPDP Shield detected {sp.entity_type} ({sp.masked_value}) in "
                    f"'{field_path}' bound for '{rcpt_cat.value}' -> "
                    f"action={cell.action}, mask={cell.requires_masking}."
                )

            entities_out.append(
                DetectedPII(
                    entity_type=sp.entity_type,
                    field_path=field_path,
                    masked_preview=sp.masked_value,
                    confidence=sp.confidence,
                    matched_customer_id=sp.matched_customer_id,
                )
            )

        masked_text = _apply_span_replacements(raw_val, spans_needing_mask)
        preview_text = _apply_span_replacements(raw_val, all_pii_spans_for_preview)
        return masked_text, preview_text, f_action, f_mask, f_reasons, f_expl, entities_out

    def record_incident_if_blocked(
        self,
        *,
        call: ToolCall,
        shield_eval: ShieldEvaluation,
    ) -> str | None:
        """Persist a masked breach-prevention incident draft when DPDP Shield blocks a leak."""
        if shield_eval.action != "BLOCK" or not shield_eval.detected_entities:
            return None

        incident_id = f"INC-{uuid.uuid4().hex[:10].upper()}"
        ent_types = sorted({e.entity_type for e in shield_eval.detected_entities})
        masked_samples = ", ".join(
            dict.fromkeys(
                f"{e.entity_type}={e.masked_preview}" for e in shield_eval.detected_entities
            )
        )
        severity = "CRITICAL" if any(t in {"IN_AADHAAR", "IN_PAN"} for t in ent_types) else "HIGH"
        summary_draft = (
            f"[DPDP SHIELD BREACH-PREVENTION INCIDENT {incident_id}] "
            f"Severity={severity}. Blocked tool '{call.tool}' in task '{call.task_id}' "
            f"attempting to transmit {ent_types} to recipient category "
            f"'{shield_eval.recipient_category.value}'. Masked indicators: {masked_samples}. "
            "Action required: review task audit trace and inspect external source."
        )

        with sqlite_session(self._db_path) as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    id, task_id, call_id, severity, entity_types_json,
                    recipient_category, summary_draft, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    incident_id,
                    call.task_id,
                    call.call_id,
                    severity,
                    json.dumps(ent_types, ensure_ascii=True),
                    shield_eval.recipient_category.value,
                    summary_draft,
                    datetime.now(UTC).isoformat(),
                ),
            )
        return incident_id
