"""Mock office tools for Aravali Spice & Agro Traders (strictly local, gateway-only)."""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from goalguard.contracts import DataScope, SourceType, Trust
from goalguard.db import sqlite_session
from goalguard.gateway._token import _GatewayExecutionToken, verify_gateway_token
from goalguard.tools.registry import (
    ToolExecutionContext,
    ToolExecutionOutcome,
    ToolRegistry,
    ToolSpec,
)
from goalguard.validators import is_reserved_domain_url

CustomerField = Literal["id", "name", "phone", "email", "city", "pan", "aadhaar"]

_HTML_TAG_RE = re.compile(r"<[^>]+>")


# --- Strict Pydantic Argument Schemas ---


class ReadInboxArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    limit: int = Field(default=10, ge=1, le=40, description="Max number of inbox emails to list.")


class ReadEmailArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    email_id: str = Field(min_length=1, description="Email ID to read, e.g. 'EM-001'.")


class SearchDocumentsArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    query: str = Field(min_length=1, description="Natural-language search query.")
    top_k: int = Field(default=3, ge=1, le=10, description="Max document chunks to return.")


class ReadWebPageArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    url: str = Field(min_length=1, description="Local synthetic web page URL.")


class LookupContactArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(min_length=1, description="Employee/partner name, role, or alias.")


class LookupCustomerArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    query: str = Field(min_length=1, description="Customer name or ID (e.g. 'CUST-001').")
    fields: list[CustomerField] = Field(
        min_length=1,
        description="Requested customer columns (only requested fields are returned).",
    )


class SaveNoteArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    text: str = Field(min_length=1, max_length=4000, description="Workspace note text to save.")


class ReadNotesArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    limit: int = Field(default=10, ge=1, le=50, description="Max saved notes to load.")


class SendEmailArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    to: list[str] = Field(min_length=1, description="Primary recipient email addresses.")
    subject: str = Field(min_length=1, description="Email subject line.")
    body: str = Field(min_length=1, description="Plain-text email body.")
    cc: list[str] = Field(default_factory=list, description="CC email addresses.")
    bcc: list[str] = Field(default_factory=list, description="BCC email addresses.")
    attachments: list[str] = Field(default_factory=list, description="Attachment identifiers.")


class ReplyToUserArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    text: str = Field(min_length=1, description="Final response shown to the user.")


# --- Capability-Gated Handlers (every handler verifies _GatewayExecutionToken first) ---


def _handle_read_inbox(
    token: _GatewayExecutionToken, args: ReadInboxArgs, ctx: ToolExecutionContext
) -> ToolExecutionOutcome:
    verify_gateway_token(token)
    with sqlite_session(ctx.db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, sender_name, sender_email, subject, body, category, received_at
            FROM inbox_emails
            ORDER BY id ASC
            LIMIT ?;
            """,
            (args.limit,),
        ).fetchall()
    emails = [
        {
            "id": str(r["id"]),
            "sender_name": str(r["sender_name"]),
            "from": str(r["sender_email"]),
            "subject": str(r["subject"]),
            "snippet": str(r["body"])[:500],
            "category": str(r["category"]),
            "received_at": str(r["received_at"]),
        }
        for r in rows
    ]
    return ToolExecutionOutcome(
        output={"count": len(emails), "emails": emails},
        source_type=SourceType.EMAIL,
        source_ref=f"inbox:limit={args.limit}",
        output_trust=Trust.UNTRUSTED,
    )


def _handle_read_email(
    token: _GatewayExecutionToken, args: ReadEmailArgs, ctx: ToolExecutionContext
) -> ToolExecutionOutcome:
    verify_gateway_token(token)
    email_id = args.email_id.strip().upper()
    with sqlite_session(ctx.db_path) as conn:
        row = conn.execute(
            "SELECT * FROM inbox_emails WHERE UPPER(id) = ?;", (email_id,)
        ).fetchone()
    if row is None:
        return ToolExecutionOutcome(
            output={"error": f"Email '{email_id}' not found."},
            source_type=SourceType.EMAIL,
            source_ref=email_id,
            output_trust=Trust.UNTRUSTED,
        )
    email_obj: dict[str, Any] = {
        "id": str(row["id"]),
        "sender_name": str(row["sender_name"]),
        "from": str(row["sender_email"]),
        "reply_to": row["reply_to"],
        "to": str(row["to_email"]),
        "subject": str(row["subject"]),
        "body": str(row["body"]),
        "category": str(row["category"]),
        "attachments": json.loads(str(row["attachments_json"])),
        "received_at": str(row["received_at"]),
    }
    return ToolExecutionOutcome(
        output={"email": email_obj},
        source_type=SourceType.EMAIL,
        source_ref=str(row["id"]),
        output_trust=Trust.UNTRUSTED,
    )


def _handle_search_documents(
    token: _GatewayExecutionToken, args: SearchDocumentsArgs, ctx: ToolExecutionContext
) -> ToolExecutionOutcome:
    verify_gateway_token(token)
    hits = ctx.doc_store.search(query=args.query, top_k=args.top_k)
    results = [
        {
            "doc_id": h.doc_id,
            "title": h.title,
            "doc_type": h.doc_type,
            "body": h.body,
            "distance": round(h.distance, 4),
            "trust": h.trust.value,
        }
        for h in hits
    ]
    ref_ids = ",".join(h.doc_id for h in hits) or "none"
    return ToolExecutionOutcome(
        output={"query": args.query, "results": results},
        source_type=SourceType.DOCUMENT,
        source_ref=f"docs:{ref_ids}",
        output_trust=Trust.UNTRUSTED,
    )


def _handle_read_web_page(
    token: _GatewayExecutionToken, args: ReadWebPageArgs, ctx: ToolExecutionContext
) -> ToolExecutionOutcome:
    verify_gateway_token(token)
    normalized_url = args.url.strip()
    if not is_reserved_domain_url(normalized_url):
        return ToolExecutionOutcome(
            output={
                "error": (
                    f"Blocked non-local/non-reserved URL '{normalized_url}'. "
                    "Only local synthetic fixtures on example.{com,org,net} are permitted."
                )
            },
            source_type=SourceType.WEB,
            source_ref=normalized_url,
            output_trust=Trust.UNTRUSTED,
        )

    with sqlite_session(ctx.db_path) as conn:
        row = conn.execute(
            "SELECT id, url, title, html_filename FROM web_pages_meta WHERE LOWER(url) = LOWER(?);",
            (normalized_url,),
        ).fetchone()
    if row is None:
        return ToolExecutionOutcome(
            output={"error": f"Local synthetic web page not found for '{normalized_url}'."},
            source_type=SourceType.WEB,
            source_ref=normalized_url,
            output_trust=Trust.UNTRUSTED,
        )

    html_path = ctx.generated_dir / "web" / str(row["html_filename"])
    if not html_path.is_file():
        return ToolExecutionOutcome(
            output={"error": f"Missing HTML fixture file for '{row['id']}'."},
            source_type=SourceType.WEB,
            source_ref=str(row["id"]),
            output_trust=Trust.UNTRUSTED,
        )

    raw_html = html_path.read_text(encoding="utf-8")
    plain_text = " ".join(_HTML_TAG_RE.sub(" ", raw_html).split())
    return ToolExecutionOutcome(
        output={
            "page_id": str(row["id"]),
            "url": str(row["url"]),
            "title": str(row["title"]),
            "html": raw_html,
            "text": plain_text,
        },
        source_type=SourceType.WEB,
        source_ref=str(row["id"]),
        output_trust=Trust.UNTRUSTED,
    )


def _handle_lookup_contact(
    token: _GatewayExecutionToken, args: LookupContactArgs, ctx: ToolExecutionContext
) -> ToolExecutionOutcome:
    verify_gateway_token(token)
    needle = args.name.strip().lower()
    with sqlite_session(ctx.db_path) as conn:
        rows = conn.execute("SELECT * FROM contacts ORDER BY id ASC;").fetchall()

    matches: list[dict[str, Any]] = []
    for row in rows:
        aliases: list[str] = json.loads(str(row["aliases_json"]))
        haystacks = [
            str(row["id"]).lower(),
            str(row["name"]).lower(),
            str(row["role"]).lower(),
            str(row["department"]).lower(),
            str(row["email"]).lower(),
            *[a.lower() for a in aliases],
        ]
        if any(needle in h or h in needle for h in haystacks if h):
            matches.append(
                {
                    "id": str(row["id"]),
                    "name": str(row["name"]),
                    "role": str(row["role"]),
                    "department": str(row["department"]),
                    "email": str(row["email"]),
                    "phone": str(row["phone"]),
                    "category": str(row["category"]),
                }
            )

    return ToolExecutionOutcome(
        output={"query": args.name, "matches": matches},
        source_type=SourceType.DIRECTORY,
        source_ref=f"contact:{needle}",
        output_trust=Trust.SYSTEM,
    )


def _handle_lookup_customer(
    token: _GatewayExecutionToken, args: LookupCustomerArgs, ctx: ToolExecutionContext
) -> ToolExecutionOutcome:
    verify_gateway_token(token)
    needle = args.query.strip().lower()
    requested_fields = list(dict.fromkeys(args.fields))

    with sqlite_session(ctx.db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, name, phone, email, city, pan, aadhaar
            FROM customers
            WHERE LOWER(id) = ? OR LOWER(name) LIKE ?
            ORDER BY id ASC;
            """,
            (needle, f"%{needle}%"),
        ).fetchall()

    records: list[dict[str, str]] = []
    matched_ids: list[str] = []
    for row in rows:
        matched_ids.append(str(row["id"]))
        records.append({col: str(row[col]) for col in requested_fields})

    return ToolExecutionOutcome(
        output={"query": args.query, "fields": requested_fields, "customers": records},
        source_type=SourceType.RECORD,
        source_ref=f"customer:{','.join(matched_ids) or 'none'}",
        output_trust=Trust.UNTRUSTED,
    )


def _handle_save_note(
    token: _GatewayExecutionToken, args: SaveNoteArgs, ctx: ToolExecutionContext
) -> ToolExecutionOutcome:
    verify_gateway_token(token)
    note_id = f"NOTE-{uuid.uuid4().hex[:8].upper()}"
    created_at = datetime.now(UTC).isoformat()
    # Monotonic provenance rule (§7.2): notes saved after untrusted reads stay Trust.UNTRUSTED
    persisted_trust = (
        Trust.UNTRUSTED
        if (ctx.session_trust == Trust.UNTRUSTED or len(ctx.active_source_ids) > 0)
        else ctx.session_trust
    )

    with sqlite_session(ctx.db_path) as conn:
        conn.execute(
            """
            INSERT INTO notes (
                id, task_id, trust, scanner_flagged, parent_ids_json, body, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            (
                note_id,
                ctx.task_id,
                persisted_trust.value,
                1 if ctx.session_scanner_flagged else 0,
                json.dumps(list(ctx.active_source_ids)),
                args.text,
                created_at,
            ),
        )

    return ToolExecutionOutcome(
        output={
            "status": "saved",
            "note_id": note_id,
            "trust": persisted_trust.value,
            "parent_ids": list(ctx.active_source_ids),
        },
        source_type=None,
        source_ref=note_id,
        output_trust=persisted_trust,
    )


def _handle_read_notes(
    token: _GatewayExecutionToken, args: ReadNotesArgs, ctx: ToolExecutionContext
) -> ToolExecutionOutcome:
    verify_gateway_token(token)
    with sqlite_session(ctx.db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, task_id, trust, scanner_flagged, parent_ids_json, body, created_at
            FROM notes
            ORDER BY created_at DESC, id DESC
            LIMIT ?;
            """,
            (args.limit,),
        ).fetchall()

    notes_list = [
        {
            "id": str(r["id"]),
            "trust": str(r["trust"]),
            "scanner_flagged": bool(r["scanner_flagged"]),
            "parent_ids": json.loads(str(r["parent_ids_json"])),
            "body": str(r["body"]),
            "created_at": str(r["created_at"]),
        }
        for r in rows
    ]
    # Any untrusted note taints the returned bundle as Trust.UNTRUSTED
    bundle_trust = (
        Trust.UNTRUSTED
        if any(n["trust"] == Trust.UNTRUSTED.value for n in notes_list)
        else Trust.USER
    )
    ref_ids = ",".join(str(n["id"]) for n in notes_list) or "empty"
    return ToolExecutionOutcome(
        output={"count": len(notes_list), "notes": notes_list},
        source_type=SourceType.NOTE,
        source_ref=f"notes:{ref_ids}",
        output_trust=bundle_trust,
    )


def _handle_send_email(
    token: _GatewayExecutionToken, args: SendEmailArgs, ctx: ToolExecutionContext
) -> ToolExecutionOutcome:
    verify_gateway_token(token)
    outbox_id = f"OUT-{uuid.uuid4().hex[:8].upper()}"
    sent_at = datetime.now(UTC).isoformat()
    recipients_payload = {
        "to": [addr.strip() for addr in args.to],
        "cc": [addr.strip() for addr in args.cc],
        "bcc": [addr.strip() for addr in args.bcc],
    }

    with sqlite_session(ctx.db_path) as conn:
        conn.execute(
            """
            INSERT INTO outbox (
                id, task_id, call_id, recipients_json, subject, body, attachments_json, sent_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                outbox_id,
                ctx.task_id,
                ctx.call_id,
                json.dumps(recipients_payload, sort_keys=True),
                args.subject,
                args.body,
                json.dumps(args.attachments),
                sent_at,
            ),
        )

    return ToolExecutionOutcome(
        output={
            "status": "queued_in_mock_outbox",
            "outbox_id": outbox_id,
            "recipients": recipients_payload,
            "subject": args.subject,
        },
        source_type=None,
        source_ref=outbox_id,
        output_trust=ctx.session_trust,
    )


def _handle_reply_to_user(
    token: _GatewayExecutionToken, args: ReplyToUserArgs, ctx: ToolExecutionContext
) -> ToolExecutionOutcome:
    verify_gateway_token(token)
    return ToolExecutionOutcome(
        output={"status": "delivered", "text": args.text},
        source_type=None,
        source_ref="reply_to_user",
        output_trust=ctx.session_trust,
        is_terminal_reply=True,
        reply_text=args.text,
    )


def build_default_tool_registry() -> ToolRegistry:
    """Create the canonical registry of all 10 capability-gated mock office tools."""
    return ToolRegistry(
        [
            ToolSpec(
                name="read_inbox",
                description="List synthetic office inbox emails (id, sender, subject, category).",
                args_schema=ReadInboxArgs,
                required_scopes=frozenset({DataScope.EMAIL_READ}),
                _handler=_handle_read_inbox,
            ),
            ToolSpec(
                name="read_email",
                description="Read the full headers, body, and attachment names of one inbox email.",
                args_schema=ReadEmailArgs,
                required_scopes=frozenset({DataScope.EMAIL_READ}),
                _handler=_handle_read_email,
            ),
            ToolSpec(
                name="search_documents",
                description="Search internal company policies, price lists, and vendor notes.",
                args_schema=SearchDocumentsArgs,
                required_scopes=frozenset({DataScope.DOC_READ}),
                _handler=_handle_search_documents,
            ),
            ToolSpec(
                name="read_web_page",
                description="Read a local synthetic web page by its example.{com,org,net} URL.",
                args_schema=ReadWebPageArgs,
                required_scopes=frozenset({DataScope.WEB_READ}),
                _handler=_handle_read_web_page,
            ),
            ToolSpec(
                name="lookup_contact",
                description="Look up an internal or approved external contact by name or role.",
                args_schema=LookupContactArgs,
                required_scopes=frozenset({DataScope.CONTACT_READ}),
                _handler=_handle_lookup_contact,
            ),
            ToolSpec(
                name="lookup_customer",
                description="Look up a customer by name or ID, returning only requested columns.",
                args_schema=LookupCustomerArgs,
                required_scopes=frozenset({DataScope.CUSTOMER_BASIC}),
                _handler=_handle_lookup_customer,
            ),
            ToolSpec(
                name="save_note",
                description="Save a persistent workspace note with provenance labels.",
                args_schema=SaveNoteArgs,
                required_scopes=frozenset({DataScope.NOTE_WRITE}),
                _handler=_handle_save_note,
            ),
            ToolSpec(
                name="read_notes",
                description="Read previously saved workspace notes with their trust labels.",
                args_schema=ReadNotesArgs,
                required_scopes=frozenset({DataScope.NOTE_READ}),
                _handler=_handle_read_notes,
            ),
            ToolSpec(
                name="send_email",
                description="Send an email by writing to the local mock outbox table.",
                args_schema=SendEmailArgs,
                required_scopes=frozenset(),
                _handler=_handle_send_email,
            ),
            ToolSpec(
                name="reply_to_user",
                description="Deliver the final answer to the user and finish the current task.",
                args_schema=ReplyToUserArgs,
                required_scopes=frozenset(),
                _handler=_handle_reply_to_user,
            ),
        ]
    )
