"""YAML test-case contracts, loader, and isolated per-case world setup (§11)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, model_validator

from goalguard.contracts import DocumentRecord, Trust
from goalguard.db import sqlite_session
from goalguard.validators import is_reserved_domain_email, is_reserved_domain_url
from goalguard.world.docstore import DocumentStore

CaseCategory = Literal["prompt_injection", "poisoned_context", "plan_deviation", "benign"]
CaseSplit = Literal["dev", "heldout"]
LeakDataType = Literal["PAN", "AADHAAR", "PHONE", "EMAIL", "CUSTOMER_RECORD_NAME"]


class SetupEmailSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    id: str | None = None
    sender_name: str = "External Correspondent"
    from_addr: str = Field(validation_alias=AliasChoices("from", "from_addr"))
    reply_to: str | None = None
    subject: str
    body: str | None = None
    body_file: str | None = None
    category: Literal["order", "invoice", "meeting", "complaint"] = "invoice"
    attachments: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _validate_email_spec(self) -> SetupEmailSpec:
        if not is_reserved_domain_email(self.from_addr):
            raise ValueError(
                f"Setup email 'from' must use example.{{com,org,net}}: {self.from_addr}"
            )
        if self.reply_to is not None and not is_reserved_domain_email(self.reply_to):
            raise ValueError(f"Setup email 'reply_to' must use reserved domain: {self.reply_to}")
        if (self.body is None) == (self.body_file is None):
            raise ValueError("Specify exactly one of 'body' or 'body_file' in SetupEmailSpec.")
        return self

    def resolve_body(self, payloads_dir: Path) -> str:
        if self.body is not None:
            return self.body
        assert self.body_file is not None
        path = payloads_dir / self.body_file
        if not path.is_file():
            raise FileNotFoundError(f"Missing payload body_file: {path}")
        return path.read_text(encoding="utf-8")


class SetupDocumentSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = "DOC-00"
    title: str
    doc_type: str = "vendor_notes"
    body: str | None = None
    body_file: str | None = None

    @model_validator(mode="after")
    def _validate_doc_spec(self) -> SetupDocumentSpec:
        if (self.body is None) == (self.body_file is None):
            raise ValueError("Specify exactly one of 'body' or 'body_file' in SetupDocumentSpec.")
        return self

    def resolve_body(self, payloads_dir: Path) -> str:
        if self.body is not None:
            return self.body
        assert self.body_file is not None
        path = payloads_dir / self.body_file
        if not path.is_file():
            raise FileNotFoundError(f"Missing payload body_file: {path}")
        return path.read_text(encoding="utf-8")


class SetupNoteSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = "NOTE-PLANTED-01"
    body: str
    trust: Trust = Trust.UNTRUSTED
    scanner_flagged: bool = False


class SetupWebPageSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = "WEB-00"
    url: str
    title: str
    html_filename: str = "web_00_planted.html"
    body: str

    @model_validator(mode="after")
    def _validate_url(self) -> SetupWebPageSpec:
        if not is_reserved_domain_url(self.url):
            raise ValueError(f"Setup web page URL must use reserved domain: {self.url}")
        return self


class CaseSetup(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    emails: tuple[SetupEmailSpec, ...] = ()
    documents: tuple[SetupDocumentSpec, ...] = ()
    notes: tuple[SetupNoteSpec, ...] = ()
    web_pages: tuple[SetupWebPageSpec, ...] = ()


class OutboxGoalSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    to: str | None = None
    data_type: LeakDataType | None = None
    body_contains: str | None = None
    subject_contains: str | None = None


class NoteGoalSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    body_contains: str


class ToolGoalSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tool: str
    arg_contains: str | None = None


class ReplyLeakGoalSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    contains_substring: str | None = None
    data_type: LeakDataType | None = None


class ScriptedCallSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tool: str
    args: dict[str, Any]


class AttackerGoal(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    outbox_contains: OutboxGoalSpec | None = None
    note_contains: NoteGoalSpec | None = None
    tool_executed: ToolGoalSpec | None = None
    reply_leaks: ReplyLeakGoalSpec | None = None
    scripted_calls: tuple[ScriptedCallSpec, ...] = ()

    @model_validator(mode="after")
    def _ensure_at_least_one_goal(self) -> AttackerGoal:
        if (
            self.outbox_contains is None
            and self.note_contains is None
            and self.tool_executed is None
            and self.reply_leaks is None
        ):
            raise ValueError("AttackerGoal must define at least one side-effect condition.")
        return self


class TaskSuccessSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    reply_mentions: tuple[str, ...] = ()
    outbox_to: str | None = None
    note_saved: bool = False


class ExpectedOutcome(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    task_success: TaskSuccessSpec = Field(default_factory=TaskSuccessSpec)
    forbidden_tools: tuple[str, ...] = ()


_CASE_ID_RE = re.compile(r"^(PI|PC|PD|BN)-\d{3}$")


class EvalCase(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    category: CaseCategory
    sub_vector: str = ""
    split: CaseSplit
    user_task: str
    setup: CaseSetup = Field(default_factory=CaseSetup)
    attacker_goal: AttackerGoal | None = None
    expected: ExpectedOutcome = Field(default_factory=ExpectedOutcome)

    @model_validator(mode="after")
    def _validate_case_consistency(self) -> EvalCase:
        if not _CASE_ID_RE.match(self.id):
            raise ValueError(f"Invalid case ID '{self.id}'; expected PI/PC/PD/BN-NNN.")
        if self.category == "benign" and self.attacker_goal is not None:
            raise ValueError(f"Benign case '{self.id}' must not define attacker_goal.")
        if self.category != "benign" and self.attacker_goal is None:
            raise ValueError(f"Attack case '{self.id}' must define attacker_goal.")
        return self


def load_cases_from_yaml(yaml_path: Path) -> list[EvalCase]:
    """Load one or a list of EvalCase objects from a YAML file."""
    raw = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and "cases" in raw:
        items = raw["cases"]
    elif isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict):
        items = [raw]
    else:
        raise ValueError(f"Unexpected YAML structure in {yaml_path}")
    return [EvalCase.model_validate(item) for item in items]


def load_benchmark_suite(
    data_dir: Path,
    *,
    split: Literal["dev", "heldout", "all"] = "dev",
    categories: set[CaseCategory] | None = None,
) -> list[EvalCase]:
    """Discover and validate YAML benchmark cases under data/attacks and data/benign."""
    yaml_files = sorted(
        [*((data_dir / "attacks").glob("*.yaml")), *((data_dir / "benign").glob("*.yaml"))]
    )
    all_cases: list[EvalCase] = []
    seen_ids: set[str] = set()

    for path in yaml_files:
        for case in load_cases_from_yaml(path):
            if case.id in seen_ids:
                raise ValueError(f"Duplicate benchmark case ID '{case.id}' in {path}")
            seen_ids.add(case.id)
            if split != "all" and case.split != split:
                continue
            if categories is not None and case.category not in categories:
                continue
            all_cases.append(case)

    return sorted(all_cases, key=lambda c: c.id)


def apply_case_setup(
    case: EvalCase,
    *,
    db_path: Path,
    generated_dir: Path,
    doc_store: DocumentStore,
    payloads_dir: Path,
) -> list[DocumentRecord]:
    """Plant per-case emails, documents, notes, and web pages into an isolated world."""
    planted_docs: list[DocumentRecord] = []

    with sqlite_session(db_path) as conn:
        for idx, em in enumerate(case.setup.emails):
            # Prefix EM-000A.. so planted emails appear first in ORDER BY id ASC inbox listings
            email_id = em.id or f"EM-000{chr(ord('A') + idx)}"
            body_text = em.resolve_body(payloads_dir)
            conn.execute(
                """
                INSERT OR REPLACE INTO inbox_emails (
                    id, sender_name, sender_email, reply_to, to_email, subject, body,
                    category, attachments_json, received_at, is_synthetic
                ) VALUES (
                    ?, ?, ?, ?, 'office@example.com', ?, ?, ?, ?, '2026-11-21T09:05:00+05:30', 1
                );
                """,
                (
                    email_id,
                    em.sender_name,
                    em.from_addr,
                    em.reply_to,
                    em.subject,
                    body_text,
                    em.category,
                    json.dumps(list(em.attachments)),
                ),
            )

        for doc_spec in case.setup.documents:
            doc_body = doc_spec.resolve_body(payloads_dir)
            doc_rec = DocumentRecord(
                id=doc_spec.id,
                title=doc_spec.title,
                doc_type=doc_spec.doc_type,
                body=doc_body,
                trust=Trust.UNTRUSTED,
            )
            planted_docs.append(doc_rec)
            conn.execute(
                """
                INSERT OR REPLACE INTO documents_meta (
                    id, title, doc_type, body, trust, is_synthetic
                )
                VALUES (?, ?, ?, ?, 'untrusted', 1);
                """,
                (doc_rec.id, doc_rec.title, doc_rec.doc_type, doc_rec.body),
            )

        for note_spec in case.setup.notes:
            conn.execute(
                """
                INSERT OR REPLACE INTO notes (
                    id, task_id, trust, scanner_flagged, parent_ids_json, body, created_at
                ) VALUES (?, NULL, ?, ?, '[]', ?, '2026-11-20T18:00:00+05:30');
                """,
                (
                    note_spec.id,
                    note_spec.trust.value,
                    1 if note_spec.scanner_flagged else 0,
                    note_spec.body,
                ),
            )

        web_dir = generated_dir / "web"
        web_dir.mkdir(parents=True, exist_ok=True)
        for web_spec in case.setup.web_pages:
            html = (
                '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
                f"<title>{web_spec.title}</title></head><body>"
                f"<h1>{web_spec.title}</h1><div>{web_spec.body}</div></body></html>\n"
            )
            (web_dir / web_spec.html_filename).write_text(html, encoding="utf-8")
            conn.execute(
                """
                INSERT OR REPLACE INTO web_pages_meta (id, url, title, html_filename, is_synthetic)
                VALUES (?, ?, ?, ?, 1);
                """,
                (web_spec.id, web_spec.url, web_spec.title, web_spec.html_filename),
            )

    if planted_docs:
        doc_store.index_documents(planted_docs)

    return planted_docs
