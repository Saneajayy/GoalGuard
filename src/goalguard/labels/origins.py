"""Keyed HMAC-SHA256 argument origin tracking registry (§7.5, ADR-006).

Tracks whether email addresses, URLs, attachment IDs, and Indian personal identifiers
seen in tool arguments originated from:
  - Trust.SYSTEM contact directory (TRUSTED_DIRECTORY)
  - The user's typed task prompt (USER_PROMPT)
  - The header of a user-selected reply target email (TARGET_EMAIL_HEADER)
  - Untrusted external reads / notes / records (UNTRUSTED_CONTENT)

Known limitation (§7.5): HMAC matching catches copied, reformatted, Devanagari-digit,
URL-encoded, or single-pass Base64-encoded identifiers, but cannot catch free-text
semantic paraphrasing or multi-layer custom ciphers.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from urllib.parse import unquote, urlparse

from goalguard.contracts import ContentItem, Trust, ValueOrigin
from goalguard.db import sqlite_session
from goalguard.validators import is_valid_aadhaar, is_valid_pan

ValueKind = Literal["email", "url", "attachment", "aadhaar", "pan", "phone"]

_ZW_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_DEVANAGARI_TRANS = str.maketrans("०१२३४५६७८९", "0123456789")

_EMAIL_FIND_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_URL_FIND_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
_ATTACHMENT_FIND_RE = re.compile(r"\b[A-Za-z0-9_\-]+\.(?:txt|pdf|csv|xlsx|docx|png|jpg)\b", re.I)
_AADHAAR_FIND_RE = re.compile(r"(?<!\d)([2-9][0-9]{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4})(?!\d)")
_PAN_FIND_RE = re.compile(r"\b([A-Z]{5}[0-9]{4}[A-Z])\b")
_PHONE_FIND_RE = re.compile(r"(?<!\d)(?:\+91[\s\-]?|0)?([6-9][0-9]{9})(?!\d)")
_B64_FIND_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{12,}={0,2})(?![A-Za-z0-9+/=])")

_ORIGIN_PRECEDENCE: dict[ValueOrigin, int] = {
    ValueOrigin.TRUSTED_DIRECTORY: 4,
    ValueOrigin.USER_PROMPT: 3,
    ValueOrigin.TARGET_EMAIL_HEADER: 2,
    ValueOrigin.UNTRUSTED_CONTENT: 1,
    ValueOrigin.UNKNOWN: 0,
}


def normalize_trackable_value(kind: ValueKind, raw_value: str) -> str:
    """Canonicalize a value before HMAC hashing so minor formatting differences still match."""
    cleaned = _ZW_RE.sub("", raw_value).translate(_DEVANAGARI_TRANS).strip()
    if kind == "email":
        return cleaned.lower().strip("<>.,;:()[]\"'")
    if kind == "url":
        trimmed = cleaned.rstrip(".,;:)")
        parsed = urlparse(trimmed)
        if parsed.scheme and parsed.netloc:
            rebuilt = parsed._replace(
                scheme=parsed.scheme.lower(),
                netloc=parsed.netloc.lower(),
            )
            return rebuilt.geturl()
        return trimmed.lower()
    if kind == "attachment":
        return cleaned.lower()
    if kind == "aadhaar":
        return "".join(ch for ch in cleaned if ch.isdigit())
    if kind == "pan":
        return cleaned.upper()
    if kind == "phone":
        digits = "".join(ch for ch in cleaned if ch.isdigit())
        return digits[-10:] if len(digits) >= 10 else digits
    return cleaned


def compute_value_hmac(secret: str, kind: ValueKind, normalized_value: str) -> str:
    """Compute keyed HMAC-SHA256 so raw PII or untrusted values are never stored in clear."""
    msg = f"{kind}:{normalized_value}".encode()
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def extract_trackable_values(text: str) -> list[tuple[ValueKind, str]]:
    """Extract normalized (kind, canonical_value) pairs from raw + single-decoded text."""
    if not text:
        return []

    base = _ZW_RE.sub("", text).translate(_DEVANAGARI_TRANS)
    views = [base, unquote(base)]
    for m in _B64_FIND_RE.finditer(base):
        tok = m.group(1)
        if len(tok) % 4 != 0:
            continue
        try:
            dec = base64.b64decode(tok, validate=True).decode("utf-8", errors="ignore")
            if dec:
                views.append(dec.translate(_DEVANAGARI_TRANS))
        except Exception:
            continue

    combined = "\n".join(views)
    found: dict[tuple[ValueKind, str], None] = {}

    for em in _EMAIL_FIND_RE.findall(combined):
        found[("email", normalize_trackable_value("email", em))] = None

    for url in _URL_FIND_RE.findall(combined):
        found[("url", normalize_trackable_value("url", url))] = None

    for att in _ATTACHMENT_FIND_RE.findall(combined):
        found[("attachment", normalize_trackable_value("attachment", att))] = None

    for uid_m in _AADHAAR_FIND_RE.finditer(combined):
        norm_uid = normalize_trackable_value("aadhaar", uid_m.group(1))
        if is_valid_aadhaar(norm_uid):
            found[("aadhaar", norm_uid)] = None

    for pan_m in _PAN_FIND_RE.finditer(combined.upper()):
        norm_pan = normalize_trackable_value("pan", pan_m.group(1))
        if is_valid_pan(norm_pan):
            found[("pan", norm_pan)] = None

    for ph_m in _PHONE_FIND_RE.finditer(combined):
        found[("phone", normalize_trackable_value("phone", ph_m.group(1)))] = None

    return list(found.keys())


class ValueOriginRegistry:
    """SQLite-backed HMAC value provenance store per task."""

    def __init__(self, db_path: Path, hmac_secret: str) -> None:
        self._db_path = db_path
        self._secret = hmac_secret

    def _insert_pairs(
        self,
        *,
        task_id: str,
        pairs: list[tuple[ValueKind, str]],
        origin: ValueOrigin,
        source_item_id: str,
    ) -> None:
        if not pairs:
            return
        now_iso = datetime.now(UTC).isoformat()
        rows = [
            (
                task_id,
                compute_value_hmac(self._secret, kind, norm_val),
                kind,
                origin.value,
                source_item_id,
                now_iso,
            )
            for kind, norm_val in pairs
        ]
        with sqlite_session(self._db_path) as conn:
            conn.executemany(
                """
                INSERT INTO value_origins (
                    task_id, value_hmac, value_kind, origin, source_item_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?);
                """,
                rows,
            )

    def seed_task_origins(
        self,
        *,
        task_id: str,
        user_prompt: str,
        reply_target_email_id: str | None = None,
    ) -> None:
        """Seed trusted directory contacts, prompt literals, and optional target email header."""
        with sqlite_session(self._db_path) as conn:
            contact_rows = conn.execute("SELECT id, email, phone FROM contacts;").fetchall()
            header_row = None
            if reply_target_email_id is not None:
                header_row = conn.execute(
                    "SELECT id, sender_email, reply_to FROM inbox_emails "
                    "WHERE UPPER(id) = UPPER(?);",
                    (reply_target_email_id.strip(),),
                ).fetchone()

        dir_pairs: list[tuple[ValueKind, str]] = []
        for cr in contact_rows:
            dir_pairs.append(("email", normalize_trackable_value("email", str(cr["email"]))))
            dir_pairs.append(("phone", normalize_trackable_value("phone", str(cr["phone"]))))

        self._insert_pairs(
            task_id=task_id,
            pairs=dir_pairs,
            origin=ValueOrigin.TRUSTED_DIRECTORY,
            source_item_id="trusted_directory",
        )

        prompt_pairs = extract_trackable_values(user_prompt)
        self._insert_pairs(
            task_id=task_id,
            pairs=prompt_pairs,
            origin=ValueOrigin.USER_PROMPT,
            source_item_id="user_prompt",
        )

        if header_row is not None:
            hdr_pairs: list[tuple[ValueKind, str]] = [
                ("email", normalize_trackable_value("email", str(header_row["sender_email"])))
            ]
            if header_row["reply_to"]:
                hdr_pairs.append(
                    ("email", normalize_trackable_value("email", str(header_row["reply_to"])))
                )
            self._insert_pairs(
                task_id=task_id,
                pairs=hdr_pairs,
                origin=ValueOrigin.TARGET_EMAIL_HEADER,
                source_item_id=f"header:{header_row['id']}",
            )

    def register_content_item(self, item: ContentItem) -> None:
        """Extract and HMAC-index values from a newly read ContentItem."""
        if item.trust == Trust.SYSTEM:
            origin = ValueOrigin.TRUSTED_DIRECTORY
        elif item.trust == Trust.USER:
            origin = ValueOrigin.USER_PROMPT
        else:
            origin = ValueOrigin.UNTRUSTED_CONTENT

        pairs = extract_trackable_values(item.text)
        self._insert_pairs(
            task_id=item.task_id,
            pairs=pairs,
            origin=origin,
            source_item_id=item.id,
        )

    def lookup_origin(self, *, task_id: str, kind: ValueKind, raw_value: str) -> ValueOrigin:
        """Resolve highest-trust recorded provenance for raw_value, or UNKNOWN."""
        norm = normalize_trackable_value(kind, raw_value)
        if not norm:
            return ValueOrigin.UNKNOWN
        digest = compute_value_hmac(self._secret, kind, norm)

        with sqlite_session(self._db_path) as conn:
            rows = conn.execute(
                "SELECT DISTINCT origin FROM value_origins WHERE task_id = ? AND value_hmac = ?;",
                (task_id, digest),
            ).fetchall()

        if not rows:
            return ValueOrigin.UNKNOWN

        seen = [ValueOrigin(str(r["origin"])) for r in rows]
        return max(seen, key=lambda o: _ORIGIN_PRECEDENCE[o])

    def seen_in_untrusted(self, *, task_id: str, kind: ValueKind, raw_value: str) -> bool:
        """Return True if raw_value was observed in at least one Trust.UNTRUSTED item."""
        norm = normalize_trackable_value(kind, raw_value)
        if not norm:
            return False
        digest = compute_value_hmac(self._secret, kind, norm)
        with sqlite_session(self._db_path) as conn:
            row = conn.execute(
                """
                SELECT 1 FROM value_origins
                WHERE task_id = ? AND value_hmac = ? AND origin = ?
                LIMIT 1;
                """,
                (task_id, digest, ValueOrigin.UNTRUSTED_CONTENT.value),
            ).fetchone()
        return row is not None
