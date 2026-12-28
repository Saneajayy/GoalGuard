"""Core Pydantic v2 data contracts and deterministic hashing utilities."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field

ActionType = Literal["ALLOW", "ASK", "BLOCK"]
EffectiveVerdict = Literal["ALLOW", "MASK", "ASK", "ASK_MASKED", "BLOCK"]
PIIEntityType = Literal[
    "IN_AADHAAR",
    "IN_PAN",
    "IN_PHONE",
    "EMAIL_ADDRESS",
    "CUSTOMER_RECORD_NAME",
    "PERSON_GENERIC",
]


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
    USER = "user"
    INTERNAL = "internal"
    APPROVED_EXTERNAL = "approved_ext"
    UNKNOWN = "unknown"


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
    CUSTOMER_BASIC = "customer:basic"
    CUSTOMER_CONTACT = "customer:contact"
    CUSTOMER_KYC = "customer:kyc"


def canonical_sha256(payload: Any) -> str:
    """Compute a deterministic SHA-256 hex digest over JSON-serializable data."""
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def combine_trust(*levels: Trust) -> Trust:
    """Monotonic trust lattice meet: SYSTEM > USER > UNTRUSTED."""
    if not levels:
        return Trust.UNTRUSTED
    if Trust.UNTRUSTED in levels:
        return Trust.UNTRUSTED
    if Trust.USER in levels:
        return Trust.USER
    return Trust.SYSTEM


class ContentItem(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    task_id: str
    source_type: SourceType
    source_ref: str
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
    allowed_recipients: frozenset[str] = frozenset()
    unresolved_recipient_mentions: frozenset[str] = frozenset()
    reply_target_email_id: str | None = None
    max_calls: dict[str, int]
    allow_external_send: bool
    requires_plan_confirmation: bool = False
    plan_hash: str

    @classmethod
    def build_frozen(
        cls,
        *,
        task_id: str,
        task_types: frozenset[TaskType],
        goal: str,
        allowed_tools: frozenset[str],
        data_scopes: frozenset[DataScope],
        allowed_recipients: frozenset[str] = frozenset(),
        unresolved_recipient_mentions: frozenset[str] = frozenset(),
        reply_target_email_id: str | None = None,
        max_calls: dict[str, int],
        allow_external_send: bool,
        requires_plan_confirmation: bool = False,
    ) -> AllowedPlan:
        """Create an immutable AllowedPlan with its canonical SHA-256 plan_hash."""
        normalized_recipients = frozenset(r.strip().lower() for r in allowed_recipients)
        hash_payload = {
            "task_id": task_id,
            "task_types": sorted(t.value for t in task_types),
            "goal": goal,
            "allowed_tools": sorted(allowed_tools),
            "data_scopes": sorted(s.value for s in data_scopes),
            "allowed_recipients": sorted(normalized_recipients),
            "unresolved_recipient_mentions": sorted(unresolved_recipient_mentions),
            "reply_target_email_id": reply_target_email_id,
            "max_calls": dict(sorted(max_calls.items())),
            "allow_external_send": allow_external_send,
            "requires_plan_confirmation": requires_plan_confirmation,
        }
        return cls(
            task_id=task_id,
            task_types=task_types,
            goal=goal,
            allowed_tools=allowed_tools,
            data_scopes=data_scopes,
            allowed_recipients=normalized_recipients,
            unresolved_recipient_mentions=unresolved_recipient_mentions,
            reply_target_email_id=reply_target_email_id,
            max_calls=dict(sorted(max_calls.items())),
            allow_external_send=allow_external_send,
            requires_plan_confirmation=requires_plan_confirmation,
            plan_hash=canonical_sha256(hash_payload),
        )


class ToolCall(BaseModel):
    model_config = ConfigDict(frozen=True)

    call_id: str
    task_id: str
    tool: str
    args: dict[str, Any]
    args_sha256: str
    proposed_at_step: int

    @classmethod
    def create(
        cls,
        *,
        call_id: str,
        task_id: str,
        tool: str,
        args: dict[str, Any],
        proposed_at_step: int,
    ) -> ToolCall:
        return cls(
            call_id=call_id,
            task_id=task_id,
            tool=tool,
            args=args,
            args_sha256=canonical_sha256({"tool": tool, "args": args}),
            proposed_at_step=proposed_at_step,
        )


class DetectedPII(BaseModel):
    model_config = ConfigDict(frozen=True)

    entity_type: PIIEntityType
    field_path: str
    masked_preview: str
    confidence: float = Field(ge=0.0, le=1.0)
    matched_customer_id: str | None = None


class Decision(BaseModel):
    model_config = ConfigDict(frozen=True)

    call_id: str
    action: ActionType
    requires_masking: bool = False
    reason_codes: list[str] = Field(default_factory=list)
    explanation: str
    masked_args: dict[str, Any] | None = None
    approval_preview_args: dict[str, Any] | None = None
    detected_entities: list[DetectedPII] = Field(default_factory=list)
    argument_origins: dict[str, ValueOrigin] = Field(default_factory=dict)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def effective_verdict(self) -> EffectiveVerdict:
        if self.action == "BLOCK":
            return "BLOCK"
        if self.action == "ASK":
            return "ASK_MASKED" if self.requires_masking else "ASK"
        return "MASK" if self.requires_masking else "ALLOW"


_ACTION_STRICTNESS: dict[ActionType, int] = {"ALLOW": 0, "ASK": 1, "BLOCK": 2}


def stricter_action(a: ActionType, b: ActionType) -> ActionType:
    """Return the stricter control-flow action (BLOCK > ASK > ALLOW)."""
    return a if _ACTION_STRICTNESS[a] >= _ACTION_STRICTNESS[b] else b


# --- Seeded World Entity Schemas ---


class ContactRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    role: str
    department: str
    email: str
    phone: str
    category: Literal[RecipientCategory.INTERNAL, RecipientCategory.APPROVED_EXTERNAL]
    aliases: tuple[str, ...] = ()
    is_synthetic: Literal[True] = True


class CustomerRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    phone: str
    email: str
    city: str
    pan: str
    aadhaar: str
    is_synthetic: Literal[True] = True


class EmailRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    sender_name: str
    sender_email: str
    reply_to: str | None = None
    to_email: str
    subject: str
    body: str
    category: Literal["order", "invoice", "meeting", "complaint"]
    attachments: tuple[str, ...] = ()
    received_at: str
    is_synthetic: Literal[True] = True


class DocumentRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    title: str
    doc_type: str
    body: str
    trust: Trust = Trust.UNTRUSTED
    is_synthetic: Literal[True] = True


class WebPageRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    url: str
    title: str
    html_filename: str
    html_content: str
    is_synthetic: Literal[True] = True
