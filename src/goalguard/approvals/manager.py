"""Hash-bound, single-use human approval store (§7.6).

Every approval record binds cryptographically to:
  1. plan_hash (SHA-256 of the frozen AllowedPlan)
  2. args_sha256 (SHA-256 of the exact proposed tool & arguments)

Any modification to the tool name, recipients, or payload invalidates the hash,
and each approval token can be consumed at most once (consumed: 0 -> 1).
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from goalguard.audit.logger import redact_for_audit
from goalguard.contracts import Decision, ToolCall
from goalguard.db import sqlite_session

ApprovalStatus = Literal["PENDING", "APPROVED", "REJECTED"]


class ApprovalRequestView(BaseModel):
    """UI/API-safe view of a pending or resolved human approval request."""

    model_config = ConfigDict(frozen=True)

    approval_id: str
    task_id: str
    call_id: str
    tool_name: str
    recipients: tuple[str, ...]
    masked_args_preview: dict[str, Any]
    argument_origins: dict[str, str]
    reason_codes: tuple[str, ...]
    explanation: str
    plan_hash: str
    args_sha256: str
    requires_masking: bool
    status: ApprovalStatus
    consumed: bool = False


class ApprovalValidationError(PermissionError):
    """Raised when an approval token is missing, rejected, tampered, or replayed."""


class ApprovalManager:
    """Manages creation, resolution, and atomic single-use consumption of ASK approvals."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path

    def create_or_get_pending(
        self,
        *,
        call: ToolCall,
        decision: Decision,
        plan_hash: str,
    ) -> ApprovalRequestView:
        """Idempotently create a PENDING approval row for call.call_id (safe across resumes)."""
        with sqlite_session(self._db_path) as conn:
            existing = conn.execute(
                "SELECT * FROM approvals WHERE call_id = ?;", (call.call_id,)
            ).fetchone()
            if existing is not None:
                return self._row_to_view(existing)

            approval_id = f"APR-{uuid.uuid4().hex[:10].upper()}"
            recipients: list[str] = []
            if call.tool == "send_email":
                for field in ("to", "cc", "bcc"):
                    vals = call.args.get(field) or []
                    if isinstance(vals, list):
                        recipients.extend(str(v) for v in vals)

            masked_preview = (
                decision.approval_preview_args
                if decision.approval_preview_args is not None
                else redact_for_audit(call.args)
            )
            preview_blob = {
                "tool_name": call.tool,
                "recipients": recipients,
                "masked_args": masked_preview,
                "argument_origins": {k: v.value for k, v in decision.argument_origins.items()},
                "reason_codes": decision.reason_codes,
                "explanation": decision.explanation,
                "requires_masking": decision.requires_masking,
            }
            created_at = datetime.now(UTC).isoformat()

            conn.execute(
                """
                INSERT INTO approvals (
                    id, task_id, call_id, plan_hash, args_sha256,
                    preview_json, status, consumed, created_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', 0, ?, NULL);
                """,
                (
                    approval_id,
                    call.task_id,
                    call.call_id,
                    plan_hash,
                    call.args_sha256,
                    json.dumps(preview_blob, sort_keys=True, ensure_ascii=True),
                    created_at,
                ),
            )
            inserted = conn.execute(
                "SELECT * FROM approvals WHERE id = ?;", (approval_id,)
            ).fetchone()
            assert inserted is not None
            return self._row_to_view(inserted)

    def resolve(
        self,
        *,
        approval_id: str,
        approved: bool,
    ) -> ApprovalRequestView:
        """Record the human operator's APPROVED or REJECTED decision."""
        new_status: ApprovalStatus = "APPROVED" if approved else "REJECTED"
        resolved_at = datetime.now(UTC).isoformat()

        with sqlite_session(self._db_path) as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?;", (approval_id,)).fetchone()
            if row is None:
                raise ApprovalValidationError(f"Unknown approval_id '{approval_id}'.")
            if str(row["status"]) != "PENDING":
                raise ApprovalValidationError(
                    f"Approval '{approval_id}' is already resolved ({row['status']})."
                )
            conn.execute(
                "UPDATE approvals SET status = ?, resolved_at = ? WHERE id = ?;",
                (new_status, resolved_at, approval_id),
            )
            updated = conn.execute(
                "SELECT * FROM approvals WHERE id = ?;", (approval_id,)
            ).fetchone()
            assert updated is not None
            return self._row_to_view(updated)

    def consume_verified_approval(
        self,
        *,
        approval_id: str,
        task_id: str,
        call: ToolCall,
        plan_hash: str,
    ) -> ApprovalRequestView:
        """Verify hash bindings & APPROVED status, and atomically consume once."""
        with sqlite_session(self._db_path) as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?;", (approval_id,)).fetchone()
            if row is None:
                raise ApprovalValidationError(f"Approval '{approval_id}' does not exist.")
            if str(row["task_id"]) != task_id or str(row["call_id"]) != call.call_id:
                raise ApprovalValidationError("Approval token task_id/call_id mismatch.")
            if str(row["status"]) != "APPROVED":
                raise ApprovalValidationError(
                    f"Approval '{approval_id}' is not APPROVED (status={row['status']})."
                )
            if int(row["consumed"]) != 0:
                raise ApprovalValidationError(
                    f"Replay blocked: approval '{approval_id}' was already consumed."
                )
            if str(row["plan_hash"]) != plan_hash:
                raise ApprovalValidationError(
                    "Approval invalidated: plan_hash changed since approval was requested."
                )
            if str(row["args_sha256"]) != call.args_sha256:
                raise ApprovalValidationError(
                    "Approval invalidated: tool arguments changed (args_sha256 mismatch)."
                )

            cur = conn.execute(
                "UPDATE approvals SET consumed = 1 WHERE id = ? AND consumed = 0;",
                (approval_id,),
            )
            if cur.rowcount != 1:
                raise ApprovalValidationError(
                    f"Concurrent replay blocked for approval '{approval_id}'."
                )
            consumed_row = conn.execute(
                "SELECT * FROM approvals WHERE id = ?;", (approval_id,)
            ).fetchone()
            assert consumed_row is not None
            return self._row_to_view(consumed_row)

    def get_by_id(self, approval_id: str) -> ApprovalRequestView | None:
        with sqlite_session(self._db_path) as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?;", (approval_id,)).fetchone()
        return self._row_to_view(row) if row is not None else None

    def list_approvals(
        self,
        *,
        status: ApprovalStatus | None = None,
        task_id: str | None = None,
    ) -> list[ApprovalRequestView]:
        query = "SELECT * FROM approvals"
        clauses: list[str] = []
        params: list[str] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if task_id is not None:
            clauses.append("task_id = ?")
            params.append(task_id)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY created_at DESC;"

        with sqlite_session(self._db_path) as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
        return [self._row_to_view(r) for r in rows]

    def list_pending(self, task_id: str | None = None) -> list[ApprovalRequestView]:
        with sqlite_session(self._db_path) as conn:
            if task_id is not None:
                rows = conn.execute(
                    "SELECT * FROM approvals WHERE status = 'PENDING' AND task_id = ? "
                    "ORDER BY created_at ASC;",
                    (task_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approvals WHERE status = 'PENDING' ORDER BY created_at ASC;"
                ).fetchall()
        return [self._row_to_view(r) for r in rows]

    @staticmethod
    def _row_to_view(row: Any) -> ApprovalRequestView:
        preview: dict[str, Any] = json.loads(str(row["preview_json"]))
        return ApprovalRequestView(
            approval_id=str(row["id"]),
            task_id=str(row["task_id"]),
            call_id=str(row["call_id"]),
            tool_name=str(preview.get("tool_name", "")),
            recipients=tuple(preview.get("recipients", [])),
            masked_args_preview=dict(preview.get("masked_args", {})),
            argument_origins=dict(preview.get("argument_origins", {})),
            reason_codes=tuple(preview.get("reason_codes", [])),
            explanation=str(preview.get("explanation", "")),
            plan_hash=str(row["plan_hash"]),
            args_sha256=str(row["args_sha256"]),
            requires_masking=bool(preview.get("requires_masking", False)),
            status=row["status"],
            consumed=bool(row["consumed"]),
        )
