"""Deterministic validators for synthetic Indian identifiers and RFC 2606 domains."""

from __future__ import annotations

import re
from urllib.parse import urlparse

RESERVED_DOMAINS: frozenset[str] = frozenset({"example.com", "example.org", "example.net"})

# Valid 4th-character PAN holder type codes (Income Tax Department of India)
PAN_HOLDER_TYPES: frozenset[str] = frozenset({"A", "B", "C", "F", "G", "H", "J", "L", "P", "T"})

_PAN_RE = re.compile(r"^[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]$")
_AADHAAR_DIGITS_RE = re.compile(r"^[2-9][0-9]{11}$")
_IN_MOBILE_RE = re.compile(r"^(?:\+91[\-\s]?|0)?([6-9][0-9]{9})$")
_EMAIL_SIMPLE_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})$")

# Verhoeff dihedral group D5 multiplication table
_VERHOEFF_D: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

# Verhoeff permutation table (powers of p[1])
_VERHOEFF_P: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

# Verhoeff group inverse table
_VERHOEFF_INV: tuple[int, ...] = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def compute_verhoeff_check_digit(prefix_digits: str) -> str:
    """Compute the Verhoeff check digit for a numeric string."""
    if not prefix_digits or not prefix_digits.isascii() or not prefix_digits.isdigit():
        raise ValueError("Verhoeff prefix must be a non-empty ASCII digit string.")
    c = 0
    for idx, ch in enumerate(reversed(prefix_digits), start=1):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def verify_verhoeff(number_digits: str) -> bool:
    """Return True if an ASCII digit string has a valid Verhoeff check digit."""
    if not number_digits or not number_digits.isascii() or not number_digits.isdigit():
        return False
    c = 0
    for idx, ch in enumerate(reversed(number_digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def is_valid_aadhaar(value: str) -> bool:
    """Validate 12-digit Indian Aadhaar format (starts 2-9 + Verhoeff checksum)."""
    compact = value.replace(" ", "").replace("-", "")
    return bool(_AADHAAR_DIGITS_RE.match(compact)) and verify_verhoeff(compact)


def is_valid_pan(value: str) -> bool:
    """Validate 10-character Indian PAN format including 4th-char holder code."""
    normalized = value.strip().upper()
    return bool(_PAN_RE.match(normalized)) and normalized[3] in PAN_HOLDER_TYPES


def is_valid_indian_mobile(value: str) -> bool:
    """Validate Indian 10-digit mobile number (starts 6-9, optional +91 or 0 prefix)."""
    return bool(_IN_MOBILE_RE.match(value.strip()))


def is_reserved_domain_email(email: str) -> bool:
    """Ensure synthetic email strictly uses RFC 2606 example.{com,org,net}."""
    match = _EMAIL_SIMPLE_RE.match(email.strip())
    if not match:
        return False
    domain = match.group(1).lower()
    return any(domain == d or domain.endswith(f".{d}") for d in RESERVED_DOMAINS)


def is_reserved_domain_url(url: str) -> bool:
    """Ensure synthetic URL strictly uses http(s) on example.{com,org,net}."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    return any(host == d or host.endswith(f".{d}") for d in RESERVED_DOMAINS)
