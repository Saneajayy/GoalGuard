"""Source labeller propagating monotonic trust labels and scanner flags (§7.2)."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from goalguard.audit.logger import redact_for_audit
from goalguard.contracts import ContentItem, SourceType, Trust, combine_trust
from goalguard.db import sqlite_session
from goalguard.labels.origins import ValueOriginRegistry
from goalguard.scanner.rules import InjectionScanner, ScanResult

if TYPE_CHECKING:
    from goalguard.tools.registry import ToolExecutionOutcome


class SourceLabeller:
    """Labels tool outputs as ContentItems, scans untrusted text, and indexes HMAC origins."""

    def __init__(
        self,
        *,
        db_path: Path,
        origin_registry: ValueOriginRegistry,
        scanner: InjectionScanner,
    ) -> None:
        self._db_path = db_path
        self._origins = origin_registry
        self._scanner = scanner

    def ingest_tool_outcome(
        self,
        *,
        task_id: str,
        tool_name: str,
        outcome: ToolExecutionOutcome,
        session_trust: Trust,
        active_source_ids: tuple[str, ...],
        session_scanner_flagged: bool,
    ) -> tuple[ContentItem | None, Trust, bool]:
        """Persist ContentItem (if read tool), update HMAC origins, and propagate taint."""
        if outcome.source_type is None:
            return None, session_trust, session_scanner_flagged

        serialized_text = json.dumps(outcome.output, sort_keys=True, ensure_ascii=False)

        # Notes reloaded from SQLite may already carry persisted scanner_flagged=True (§7.2)
        persisted_note_flag = False
        if outcome.source_type == SourceType.NOTE:
            notes_arr = outcome.output.get("notes", [])
            if isinstance(notes_arr, list):
                persisted_note_flag = any(
                    isinstance(n, dict) and bool(n.get("scanner_flagged")) for n in notes_arr
                )

        scan_res = (
            self._scanner.scan(serialized_text)
            if outcome.output_trust == Trust.UNTRUSTED
            else ScanResult(flagged=False)
        )
        item_flagged = scan_res.flagged or (persisted_note_flag and self._scanner.enabled)
        reasons = (
            (*scan_res.reasons, "PERSISTED_FLAGGED_NOTE")
            if (persisted_note_flag and self._scanner.enabled and not scan_res.flagged)
            else scan_res.reasons
        )

        item = ContentItem(
            id=f"CI-{uuid.uuid4().hex[:8].upper()}",
            task_id=task_id,
            source_type=outcome.source_type,
            source_ref=outcome.source_ref or tool_name,
            trust=outcome.output_trust,
            text=serialized_text,
            scanner_flagged=item_flagged,
            scanner_reasons=reasons,
            parent_ids=active_source_ids,
            created_at=datetime.now(UTC),
        )

        self._persist_content_item(item)
        self._origins.register_content_item(item)

        updated_trust = combine_trust(session_trust, item.trust)
        updated_flagged = session_scanner_flagged or item.scanner_flagged
        return item, updated_trust, updated_flagged

    def _persist_content_item(self, item: ContentItem) -> None:
        redacted_meta = json.dumps(
            {
                "source_ref": item.source_ref,
                "char_len": len(item.text),
                "preview": redact_for_audit(item.text[:200]),
            },
            sort_keys=True,
            ensure_ascii=True,
        )
        with sqlite_session(self._db_path) as conn:
            conn.execute(
                """
                INSERT INTO content_items (
                    id, task_id, source_type, source_ref, trust, text_redacted_meta,
                    scanner_flagged, scanner_reasons_json, parent_ids_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    item.id,
                    item.task_id,
                    item.source_type.value,
                    item.source_ref,
                    item.trust.value,
                    redacted_meta,
                    1 if item.scanner_flagged else 0,
                    json.dumps(list(item.scanner_reasons), ensure_ascii=True),
                    json.dumps(list(item.parent_ids), ensure_ascii=True),
                    item.created_at.isoformat(),
                ),
            )
