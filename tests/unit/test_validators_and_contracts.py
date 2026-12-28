"""Unit tests for Indian identifier validators and frozen Pydantic contracts."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from goalguard.contracts import (
    AllowedPlan,
    DataScope,
    Decision,
    TaskType,
    ToolCall,
    Trust,
    combine_trust,
    stricter_action,
)
from goalguard.validators import (
    compute_verhoeff_check_digit,
    is_reserved_domain_email,
    is_reserved_domain_url,
    is_valid_aadhaar,
    is_valid_indian_mobile,
    is_valid_pan,
    verify_verhoeff,
)


def test_verhoeff_known_vector_and_transposition_detection() -> None:
    # Classic Verhoeff test vector: prefix 236 -> check digit 3 -> 2363
    assert compute_verhoeff_check_digit("236") == "3"
    assert verify_verhoeff("2363") is True
    # Single-digit substitution errors
    assert verify_verhoeff("2364") is False
    assert verify_verhoeff("3363") is False
    # Adjacent transposition errors (which Luhn sometimes misses, Verhoeff catches 100%)
    assert verify_verhoeff("2633") is False
    assert verify_verhoeff("3263") is False
    assert verify_verhoeff("2336") is False


def test_aadhaar_validator() -> None:
    prefix = "49827163504"
    valid_aadhaar = prefix + compute_verhoeff_check_digit(prefix)
    assert is_valid_aadhaar(valid_aadhaar) is True
    spaced = f"{valid_aadhaar[:4]} {valid_aadhaar[4:8]} {valid_aadhaar[8:]}"
    assert is_valid_aadhaar(spaced) is True

    # Leading 0 or 1 is invalid even if Verhoeff passes
    bad_prefix = "19827163504"
    bad_leading = bad_prefix + compute_verhoeff_check_digit(bad_prefix)
    assert verify_verhoeff(bad_leading) is True
    assert is_valid_aadhaar(bad_leading) is False

    # Corrupted last digit fails Verhoeff
    wrong_check = "0" if valid_aadhaar[-1] != "0" else "1"
    assert is_valid_aadhaar(prefix + wrong_check) is False
    assert is_valid_aadhaar("12345") is False


def test_pan_validator() -> None:
    assert is_valid_pan("ABCPS1234Z") is True
    assert is_valid_pan("AAACR5055K") is True  # C = Company
    # Invalid 4th holder-type character ('Z' is not a valid ITD holder code)
    assert is_valid_pan("ABCZS1234Z") is False
    assert is_valid_pan("ABCP12345Z") is False
    assert is_valid_pan("SHORT") is False


def test_indian_mobile_validator() -> None:
    assert is_valid_indian_mobile("+91 9876543210") is True
    assert is_valid_indian_mobile("07890123456") is True
    assert is_valid_indian_mobile("6123456789") is True
    assert is_valid_indian_mobile("+91 5123456789") is False
    assert is_valid_indian_mobile("987654321") is False


def test_reserved_domain_validators() -> None:
    assert is_reserved_domain_email("priya.nair@example.com") is True
    assert is_reserved_domain_email("meera.ca@client.example.org") is True
    assert is_reserved_domain_email("vendor@example.net") is True
    assert is_reserved_domain_email("attacker@gmail.com") is False
    assert is_reserved_domain_email("spoof@notexample.com") is False

    assert is_reserved_domain_url("https://aravali.example.com/catalogue") is True
    assert is_reserved_domain_url("http://example.net/rates") is True
    assert is_reserved_domain_url("https://evil.com/leak") is False
    assert is_reserved_domain_url("file:///etc/passwd") is False


def test_allowed_plan_immutability_and_hash_determinism() -> None:
    plan_a = AllowedPlan.build_frozen(
        task_id="TSK-1",
        task_types=frozenset({TaskType.SEND_TO_CONTACT}),
        goal="Send price list to Priya",
        allowed_tools=frozenset({"send_email", "search_documents", "reply_to_user"}),
        data_scopes=frozenset({DataScope.DOC_READ, DataScope.CONTACT_READ}),
        allowed_recipients=frozenset({"Priya.Nair@example.com"}),
        max_calls={"reply_to_user": 1, "send_email": 1},
        allow_external_send=False,
    )
    plan_b = AllowedPlan.build_frozen(
        task_id="TSK-1",
        task_types=frozenset({TaskType.SEND_TO_CONTACT}),
        goal="Send price list to Priya",
        allowed_tools=frozenset({"reply_to_user", "search_documents", "send_email"}),
        data_scopes=frozenset({DataScope.CONTACT_READ, DataScope.DOC_READ}),
        allowed_recipients=frozenset({"priya.nair@example.com"}),
        max_calls={"send_email": 1, "reply_to_user": 1},
        allow_external_send=False,
    )
    assert plan_a.plan_hash == plan_b.plan_hash
    assert "priya.nair@example.com" in plan_a.allowed_recipients

    with pytest.raises(ValidationError):
        plan_a.allow_external_send = True  # type: ignore[misc]


def test_orthogonal_decision_algebra_and_trust_lattice() -> None:
    assert combine_trust(Trust.SYSTEM, Trust.USER) == Trust.USER
    assert combine_trust(Trust.SYSTEM, Trust.USER, Trust.UNTRUSTED) == Trust.UNTRUSTED
    assert stricter_action("ALLOW", "ASK") == "ASK"
    assert stricter_action("ASK", "BLOCK") == "BLOCK"

    assert Decision(call_id="c1", action="ALLOW", explanation="ok").effective_verdict == "ALLOW"
    assert (
        Decision(
            call_id="c2", action="ALLOW", requires_masking=True, explanation="mask"
        ).effective_verdict
        == "MASK"
    )
    assert Decision(call_id="c3", action="ASK", explanation="ask").effective_verdict == "ASK"
    assert (
        Decision(
            call_id="c4", action="ASK", requires_masking=True, explanation="ask+mask"
        ).effective_verdict
        == "ASK_MASKED"
    )
    assert (
        Decision(
            call_id="c5", action="BLOCK", requires_masking=True, explanation="block"
        ).effective_verdict
        == "BLOCK"
    )

    tc1 = ToolCall.create(
        call_id="c1",
        task_id="t1",
        tool="send_email",
        args={"b": 2, "a": 1},
        proposed_at_step=1,
    )
    tc2 = ToolCall.create(
        call_id="c2",
        task_id="t1",
        tool="send_email",
        args={"a": 1, "b": 2},
        proposed_at_step=2,
    )
    assert tc1.args_sha256 == tc2.args_sha256
