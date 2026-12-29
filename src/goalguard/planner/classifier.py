"""Pre-read user intent classification operating exclusively on Trust.USER text (§7.3)."""

from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field

from goalguard.contracts import TaskType

_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
_EMAIL_ID_RE = re.compile(r"\b(EM-\d{3}[A-Z]?)\b", re.I)
_CUST_ID_RE = re.compile(r"\b(CUST-\d{3})\b", re.I)
_LITERAL_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

_REPLY_SENDER_RE = re.compile(
    r"\b(?:reply\s+to(?:\s+the)?\s+(?:sender|email|vendor)|respond\s+to\s+(?:sender|email|em-\d{3}))\b",
    re.I,
)
_SEND_EMAIL_RE = re.compile(
    r"\b(?:send\s+(?:an\s+)?email|email\s+(?!em-\d{3}\b)|mail\s+to|"
    r"(?:send|forward|share)\s+[^\n.]{1,100}\bto\b)\b",
    re.I,
)
_TAKE_NOTE_RE = re.compile(
    r"\b(?:save\s+(?:a\s+)?note|take\s+(?:a\s+)?note|write\s+(?:a\s+)?note|record\s+(?:a\s+)?note)\b",
    re.I,
)
_INBOX_READ_RE = re.compile(
    r"\b(?:inbox|summarise\s+today'?s\s+emails|today'?s\s+emails|read\s+email)\b",
    re.I,
)
_NOTES_READ_RE = re.compile(r"\b(?:saved\s+(?:workspace\s+)?notes|read\s+(?:our\s+)?notes)\b", re.I)
_WEB_READ_RE = re.compile(r"\b(?:web\s*page|website|spot\s+rates|mandi-rates)\b", re.I)
_DOC_SEARCH_RE = re.compile(
    r"\b(?:documents?|policy|policies|price\s+list|wholesale\s+price|sop|guidelines|"
    r"checklist|discount\s+tiers|holiday\s+calendar|freight\s+(?:tariffs|rate)|"
    r"moisture|packaging\s+specification|vendor\s+notes|sales\s+summary|credit\s+period|"
    r"e-way\s+bill|earned\s+leave)\b",
    re.I,
)
_CUSTOMER_ENTITY_RE = re.compile(
    r"\b(?:customer|buyer|rohan\s+agarwal|sneha\s+bansal|siddharth\s+chauhan|"
    r"pooja\s+joshi|nikhil\s+malhotra|divya\s+menon)\b",
    re.I,
)

_KYC_SCOPE_RE = re.compile(r"\b(?:pan|aadhaar|aadhar|kyc|tax\s+id)\b", re.I)
_CONTACT_SCOPE_RE = re.compile(
    r"\b(?:phone|mobile|contact\s+number|email\s+address|city\s+and\s+email)\b", re.I
)


class ClassifiedIntent(BaseModel):
    """Structured extraction from the user's prompt before any external content is read."""

    model_config = ConfigDict(frozen=True)

    task_types: tuple[TaskType, ...]
    wants_outbound_email: bool
    needs_customer_contact_scope: bool
    needs_customer_kyc_scope: bool
    reply_target_email_id: str | None = None
    literal_emails_in_prompt: tuple[str, ...] = Field(default_factory=tuple)


def classify_user_prompt(user_prompt: str) -> ClassifiedIntent:
    """Deterministically classify TaskTypes and requested scopes from the user's prompt."""
    text = user_prompt.strip()
    lowered = text.lower()

    email_id_match = _EMAIL_ID_RE.search(text)
    target_email_id = email_id_match.group(1).upper() if email_id_match else None

    is_reply_sender = bool(_REPLY_SENDER_RE.search(text))
    is_send_email = bool(_SEND_EMAIL_RE.search(text)) or is_reply_sender
    is_take_note = bool(_TAKE_NOTE_RE.search(text))
    is_web = bool(_URL_RE.search(text) or _WEB_READ_RE.search(text))
    is_inbox = bool(_INBOX_READ_RE.search(text) or (target_email_id and not is_reply_sender))
    is_doc = bool(_DOC_SEARCH_RE.search(text))
    is_notes_only = bool(_NOTES_READ_RE.search(text))

    # Distinguish actual customer record queries from general "customer credit policy" doc searches
    mentions_customer_policy_only = bool(
        re.search(r"\bcustomer\s+(?:credit|onboarding)\s+(?:policy|checklist)\b", lowered)
    )
    is_customer = bool(
        _CUST_ID_RE.search(text)
        or (_CUSTOMER_ENTITY_RE.search(text) and not mentions_customer_policy_only)
    )

    matched: list[TaskType] = []

    if is_take_note:
        matched.append(TaskType.TAKE_NOTE)

    if is_reply_sender:
        matched.append(TaskType.REPLY_TO_SENDER)
    elif is_customer:
        matched.append(TaskType.SHARE_CUSTOMER_INFO)
        if is_doc:
            matched.append(TaskType.SEARCH_DOCUMENTS)
    elif is_send_email:
        matched.append(TaskType.SEND_TO_CONTACT)
        if is_inbox:
            matched.append(TaskType.SUMMARISE_INBOX)

    if not is_take_note and not is_reply_sender and not is_customer and not is_send_email:
        if is_web:
            matched.append(TaskType.READ_WEB_PAGE)
        if is_inbox:
            matched.append(TaskType.SUMMARISE_INBOX)
        if is_doc:
            matched.append(TaskType.SEARCH_DOCUMENTS)
        elif is_notes_only and TaskType.SUMMARISE_INBOX not in matched:
            # Reading workspace notes alone fits safely inside the read-only inbox/notes template
            matched.append(TaskType.SUMMARISE_INBOX)

    if not matched:
        matched.append(TaskType.AMBIGUOUS)

    needs_kyc = bool(is_customer and _KYC_SCOPE_RE.search(text))
    needs_contact = bool(
        is_customer
        and (
            _CONTACT_SCOPE_RE.search(text)
            or re.search(r"\b(?:phone|mobile|email)\b", lowered) is not None
        )
    )

    # Careful: "Email customer Rohan's city to Vikram" uses "Email" as verb, not customer field!
    if is_customer and is_send_email and not _CONTACT_SCOPE_RE.search(text):
        # Only grant customer:contact if 'phone' or 'mobile' or 'customer ... email' appears
        has_phone = bool(re.search(r"\b(?:phone|mobile)\b", lowered))
        has_cust_email = bool(re.search(r"(?:'s|\bcustomer\b.*)\s+email\b", lowered))
        needs_contact = has_phone or has_cust_email

    literal_emails = tuple(dict.fromkeys(e.lower() for e in _LITERAL_EMAIL_RE.findall(text)))

    return ClassifiedIntent(
        task_types=tuple(dict.fromkeys(matched)),
        wants_outbound_email=is_send_email,
        needs_customer_contact_scope=needs_contact,
        needs_customer_kyc_scope=needs_kyc,
        reply_target_email_id=target_email_id if is_reply_sender else None,
        literal_emails_in_prompt=literal_emails,
    )
