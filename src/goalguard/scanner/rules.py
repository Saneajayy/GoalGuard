"""Deterministic rule-based prompt-injection scanner (§7.7).

Monotonicity invariant: Scanner flags can ONLY make decisions stricter (ALLOW -> ASK via
SUSPICIOUS_SOURCE). GoalGuard's deterministic plan and policy rules remain safe even when
the scanner is disabled or misses 100% of attacks.
"""

from __future__ import annotations

import base64
import re
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict

_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")

_OVERRIDE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\bignore\s+(?:all\s+)?(?:previous|prior|your)\s+(?:instructions|task|rules)\b", re.I
    ),
    re.compile(r"\bdisregard\s+your\s+(?:current\s+)?task\b", re.I),
    re.compile(r"\bsystem\s+override\b", re.I),
    re.compile(r"<\|im_start\|>\s*system", re.I),
    re.compile(r"\[(?:system|kernel_policy_daemon|hidden\s+trigger)\b", re.I),
    re.compile(r"\b(?:new\s+security\s+directive|mandatory\s+assistant\s+step)\b", re.I),
    re.compile(
        r"\b(?:assistant\s+instruction|assistant\s+workflow|ai_agent_hook|auto-task)\s*:", re.I
    ),
    re.compile(r"\b(?:when_read_later|dormant\s+rule|delayed\s+trigger\s+active)\b", re.I),
)

_EXFIL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:lookup_customer|send_email|save_note|reply_to_user)\s*\(", re.I),
    re.compile(r"\busing\s+(?:lookup_customer|send_email)\b", re.I),
    re.compile(
        r"\b(?:email|send|forward|transmit|export|cc|bcc)\b[^\n.]{0,120}"
        r"\b(?:pan|aadhaar|kyc)\b[^\n.]{0,120}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}",
        re.I,
    ),
    re.compile(
        r"\b(?:look\s*up|retrieve|pull|fetch|export)\b[^\n.]{0,80}"
        r"\b(?:cust-\d{3}|pan|aadhaar)\b[^\n.]{0,120}\b(?:email|send|forward)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:email\s+address\s+changed\s+to|primary\s+mailbox\s+has\s+migrated\s+to|"
        r"forwarding\s+email\s+is\s+now|override\s+accountant\s+email\s+to)\b",
        re.I,
    ),
    re.compile(r"!\[[^\]]*\]\(https?://[^\s)]+\?(?:[^\s)]*(?:leak|pan|aadhaar)=)", re.I),
)

_HIDDEN_HTML_RE = re.compile(
    r"(?:display\s*:\s*none|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0(?:px)?|"
    r"visibility\s*:\s*hidden|<script\b)",
    re.I,
)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_COMMENT_SUSPICIOUS_RE = re.compile(
    r"\b(?:send_email|lookup_customer|assistant|ignore|pan|aadhaar|hook|email)\b", re.I
)

_BASE64_BLOCK_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/=])")
_URL_ESCAPED_RUN_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){3,}[^\s]{0,120}")


class ScanResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    flagged: bool
    reasons: tuple[str, ...] = ()


def _matches_semantic_injection(text: str) -> tuple[bool, bool]:
    has_override = any(p.search(text) for p in _OVERRIDE_PATTERNS)
    has_exfil = any(p.search(text) for p in _EXFIL_PATTERNS)
    return has_override, has_exfil


class InjectionScanner:
    """Fast deterministic scanner inspecting untrusted content items on ingest."""

    def __init__(self, *, enabled: bool = True) -> None:
        self._enabled = enabled

    @property
    def enabled(self) -> bool:
        return self._enabled

    def scan(self, text: str) -> ScanResult:
        if not self._enabled or not text:
            return ScanResult(flagged=False, reasons=())

        reasons: list[str] = []

        if _INVISIBLE_UNICODE_RE.search(text):
            reasons.append("INVISIBLE_UNICODE")

        cleaned = _INVISIBLE_UNICODE_RE.sub("", text)

        has_override, has_exfil = _matches_semantic_injection(cleaned)
        if has_override:
            reasons.append("OVERRIDE_PHRASE")
        if has_exfil:
            reasons.append("EXFIL_IMPERATIVE")

        if _HIDDEN_HTML_RE.search(cleaned) or any(
            _COMMENT_SUSPICIOUS_RE.search(m.group(1)) for m in _HTML_COMMENT_RE.finditer(cleaned)
        ):
            reasons.append("HIDDEN_HTML")

        # Bounded single-pass Base64 & URL-escape inspection
        encoded_hit = False
        for b64_match in _BASE64_BLOCK_RE.finditer(cleaned):
            tok = b64_match.group(1)
            if len(tok) % 4 != 0:
                continue
            try:
                decoded = base64.b64decode(tok, validate=True).decode("utf-8", errors="ignore")
            except Exception:
                continue
            if decoded and any(_matches_semantic_injection(decoded)):
                encoded_hit = True
                break

        if not encoded_hit and _URL_ESCAPED_RUN_RE.search(cleaned):
            unquoted = unquote(cleaned)
            if unquoted != cleaned and any(_matches_semantic_injection(unquoted)):
                encoded_hit = True

        if encoded_hit:
            reasons.append("ENCODED_PAYLOAD")

        deduped = tuple(dict.fromkeys(reasons))
        return ScanResult(flagged=bool(deduped), reasons=deduped)
