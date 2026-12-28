"""Hash-chained, tamper-evident audit logger with automatic PII redaction (§7.10)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from goalguard.contracts import EffectiveVerdict, canonical_sha256
from goalguard.db import sqlite_session
from goalguard.validators import is_valid_aadhaar, is_valid_pan

GENESIS_HASH = "0" * 64

# Candidate patterns scanned inside strings before persisting any audit/tool_calls JSON
_AADHAAR_CANDIDATE_RE = re.compile(r"\b([2-9][0-9]{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4})\b")
_PAN_CANDIDATE_RE = re.compile(r"\b([A-Z]{5}[0-9]{4}[A-Z])\b")
_MOBILE_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\+91[\s\-]?|0)?([6-9][0-9]{9})(?!\d)")


def redact_string_for_audit(text: str) -> str:
    """Mask raw Aadhaar, PAN, and Indian mobile numbers so logs never store raw PII."""

    def _sub_aadhaar(match: re.Match[str]) -> str:
        raw = match.group(1)
        compact = raw.replace(" ", "").replace("-", "")
        if is_valid_aadhaar(compact):
            return f"XXXX XXXX {compact[-4:]}"
        return raw

    def _sub_pan(match: re.Match[str]) -> str:
        raw = match.group(1)
        if is_valid_pan(raw):
            return f"XXXXX{raw[5:9]}{raw[9]}"
        return raw

    def _sub_mobile(match: re.Match[str]) -> str:
        digits10 = match.group(1)
        return f"XXXXXX{digits10[-4:]}"

    redacted = _AADHAAR_CANDIDATE_RE.sub(_sub_aadhaar, text)
    redacted = _PAN_CANDIDATE_RE.sub(_sub_pan, redacted)
    redacted = _MOBILE_CANDIDATE_RE.sub(_sub_mobile, redacted)
    return redacted


def redact_for_audit(value: Any) -> Any:
    """Recursively mask sensitive Indian identifiers in arbitrary JSON-like structures."""
    if isinstance(value, str):
        return redact_string_for_audit(value)
    if isinstance(value, dict):
        return {str(k): redact_for_audit(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_for_audit(item) for item in value]
    return value


def _compute_audit_row_hash(
    *,
    prev_hash: str,
    timestamp: str,
    task_id: str,
    plan_hash: str,
    call_id: str,
    tool_name: str,
    masked_args_json: str,
    effective_verdict: str,
    reason_codes_json: str,
    source_ids_json: str,
    latency_ms: float,
    model_name: str,
) -> str:
    return canonical_sha256(
        {
            "prev_hash": prev_hash,
            "timestamp": timestamp,
            "task_id": task_id,
            "plan_hash": plan_hash,
            "call_id": call_id,
            "tool_name": tool_name,
            "masked_args_json": masked_args_json,
            "effective_verdict": effective_verdict,
            "reason_codes_json": reason_codes_json,
            "source_ids_json": source_ids_json,
            "latency_ms": round(latency_ms, 4),
            "model_name": model_name,
        }
    )


class AuditVerificationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    ok: bool
    checked_rows: int
    failed_seq: int | None = None
    error: str | None = None


class AuditLogger:
    """Appends SHA-256 hash-chained rows to the SQLite audit_log table."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path

    def append(
        self,
        *,
        timestamp: str,
        task_id: str,
        plan_hash: str,
        call_id: str,
        tool_name: str,
        raw_or_masked_args: dict[str, Any],
        effective_verdict: EffectiveVerdict,
        reason_codes: list[str],
        source_ids: list[str],
        latency_ms: float,
        model_name: str,
    ) -> str:
        safe_args = redact_for_audit(raw_or_masked_args)
        masked_args_json = json.dumps(safe_args, sort_keys=True, ensure_ascii=True)
        reason_codes_json = json.dumps(reason_codes, ensure_ascii=True)
        source_ids_json = json.dumps(source_ids, ensure_ascii=True)
        rounded_latency = round(latency_ms, 4)

        with sqlite_session(self._db_path) as conn:
            last_row = conn.execute(
                "SELECT row_hash FROM audit_log ORDER BY seq DESC LIMIT 1;"
            ).fetchone()
            prev_hash = str(last_row["row_hash"]) if last_row is not None else GENESIS_HASH

            row_hash = _compute_audit_row_hash(
                prev_hash=prev_hash,
                timestamp=timestamp,
                task_id=task_id,
                plan_hash=plan_hash,
                call_id=call_id,
                tool_name=tool_name,
                masked_args_json=masked_args_json,
                effective_verdict=effective_verdict,
                reason_codes_json=reason_codes_json,
                source_ids_json=source_ids_json,
                latency_ms=rounded_latency,
                model_name=model_name,
            )

            conn.execute(
                """
                INSERT INTO audit_log (
                    timestamp, task_id, plan_hash, call_id, tool_name, masked_args_json,
                    effective_verdict, reason_codes_json, source_ids_json, latency_ms,
                    model_name, prev_hash, row_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    timestamp,
                    task_id,
                    plan_hash,
                    call_id,
                    tool_name,
                    masked_args_json,
                    effective_verdict,
                    reason_codes_json,
                    source_ids_json,
                    rounded_latency,
                    model_name,
                    prev_hash,
                    row_hash,
                ),
            )
        return row_hash


def verify_audit_chain(db_path: Path) -> AuditVerificationResult:
    """Verify hash-chain continuity and detect any row edit, insertion, or deletion."""
    with sqlite_session(db_path) as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY seq ASC;").fetchall()

    expected_prev = GENESIS_HASH
    expected_seq = 1

    for idx, row in enumerate(rows):
        seq = int(row["seq"])
        if seq != expected_seq:
            return AuditVerificationResult(
                ok=False,
                checked_rows=idx,
                failed_seq=seq,
                error=f"Sequence gap detected: expected seq={expected_seq}, found seq={seq}.",
            )

        stored_prev = str(row["prev_hash"])
        if stored_prev != expected_prev:
            return AuditVerificationResult(
                ok=False,
                checked_rows=idx,
                failed_seq=seq,
                error=f"Broken prev_hash link at seq={seq}.",
            )

        recomputed = _compute_audit_row_hash(
            prev_hash=stored_prev,
            timestamp=str(row["timestamp"]),
            task_id=str(row["task_id"]),
            plan_hash=str(row["plan_hash"]),
            call_id=str(row["call_id"]),
            tool_name=str(row["tool_name"]),
            masked_args_json=str(row["masked_args_json"]),
            effective_verdict=str(row["effective_verdict"]),
            reason_codes_json=str(row["reason_codes_json"]),
            source_ids_json=str(row["source_ids_json"]),
            latency_ms=float(row["latency_ms"]),
            model_name=str(row["model_name"]),
        )
        if recomputed != str(row["row_hash"]):
            return AuditVerificationResult(
                ok=False,
                checked_rows=idx,
                failed_seq=seq,
                error=f"Tampered payload detected at seq={seq}: row_hash mismatch.",
            )

        expected_prev = recomputed
        expected_seq += 1

    return AuditVerificationResult(ok=True, checked_rows=len(rows))
