"""Tamper-evident hash-chained audit logging."""

from goalguard.audit.logger import (
    GENESIS_HASH,
    AuditLogger,
    AuditVerificationResult,
    redact_for_audit,
    redact_string_for_audit,
    verify_audit_chain,
)

__all__ = [
    "GENESIS_HASH",
    "AuditLogger",
    "AuditVerificationResult",
    "redact_for_audit",
    "redact_string_for_audit",
    "verify_audit_chain",
]
