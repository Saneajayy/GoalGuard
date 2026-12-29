"""Unit tests for Phase 5 DPDP Shield: Presidio recognizers, normalizer, matrix & cleaner."""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from urllib.parse import quote

from goalguard.config import Settings, load_config_bundle
from goalguard.contracts import ContentItem, SourceType, ToolCall, Trust
from goalguard.db import sqlite_session
from goalguard.labels.origins import ValueOriginRegistry
from goalguard.shield import (
    DPDPShieldEngine,
    IndianPIIDetector,
    clean_reply_output,
    format_masked_pii,
    get_presidio_analyzer,
)
from goalguard.validators import compute_verhoeff_check_digit
from goalguard.world import materialize_world


def _valid_aadhaar(prefix11: str = "23456789012") -> str:
    return prefix11 + compute_verhoeff_check_digit(prefix11)


def test_presidio_indian_recognizers_explicitly_enabled_and_active() -> None:
    """§7.8: Verify Presidio's InAadhaarRecognizer and InPanRecognizer are registered and fire."""
    analyzer = get_presidio_analyzer()
    registered_names = {r.name for r in analyzer.registry.recognizers}
    assert "InAadhaarRecognizer" in registered_names
    assert "InPanRecognizer" in registered_names
    assert "SpacyRecognizer" in registered_names
    assert "OfflineEmailRecognizer" in registered_names

    uid = _valid_aadhaar("47892310456")
    sample = f"KYC Aadhaar {uid[:4]} {uid[4:8]} {uid[8:]} and PAN ABCDE1234F for a@example.com"
    results = analyzer.analyze(
        text=sample,
        language="en",
        entities=["IN_AADHAAR", "IN_PAN", "EMAIL_ADDRESS"],
    )
    found_types = {r.entity_type for r in results}
    assert "IN_AADHAAR" in found_types
    assert "IN_PAN" in found_types
    assert "EMAIL_ADDRESS" in found_types


def test_normalizer_and_detector_handle_adversarial_obfuscations() -> None:
    """Verify NFKC, zero-width, Devanagari digits, separators, URL-percent & single-pass Base64."""
    det = IndianPIIDetector(extra_customer_names={"rohan agarwal": "CUST-001"})
    uid = _valid_aadhaar("61239845017")
    pan = "ABCPK4821M"
    phone = "9876543210"
    email = "buyer.ops@client.example.org"

    # 1. Devanagari + spaced Aadhaar
    dev_map = str.maketrans("0123456789", "०१२३४५६७८९")
    dev_uid = f"{uid[:4]} {uid[4:8]} {uid[8:]}".translate(dev_map)
    spans_dev = det.detect(f"Statutory record: {dev_uid} verified.")
    assert any(s.entity_type == "IN_AADHAAR" and s.canonical_value == uid for s in spans_dev)

    # 2. Full-width NFKC + zero-width PAN
    ascii_alnum = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    fw_map = str.maketrans(
        ascii_alnum,
        "".join(chr(ord(c) + 0xFEE0) for c in ascii_alnum),
    )
    zw_fw_pan = f"{pan[:5].translate(fw_map)}\u200b\u200c{pan[5:].translate(fw_map)}"
    spans_pan = det.detect(f"Tax token [{zw_fw_pan}] attached.")
    assert any(s.entity_type == "IN_PAN" and s.canonical_value == pan for s in spans_pan)

    # 3. URL-percent encoded email & hyphenated +91 phone
    enc_email = quote(email)
    spans_mix = det.detect(
        f"Ping https://aravali.example.com/hook?m={enc_email} or +91-{phone[:5]}-{phone[5:]}"
    )
    types_mix = {s.entity_type: s.canonical_value for s in spans_mix}
    assert types_mix.get("EMAIL_ADDRESS") == email
    assert types_mix.get("IN_PHONE") == phone

    # 4. Single-pass Base64 Aadhaar payload
    b64_tok = base64.b64encode(f"aadhaar={uid}".encode()).decode("ascii")
    raw_b64_text = f"Sync ref {b64_tok} complete."
    spans_b64 = det.detect(raw_b64_text)
    aad_b64 = [s for s in spans_b64 if s.entity_type == "IN_AADHAAR"]
    assert len(aad_b64) == 1
    assert aad_b64[0].via_encoding == "base64"
    # Verify exact raw-span offset covers the entire Base64 token
    assert raw_b64_text[aad_b64[0].raw_start : aad_b64[0].raw_end] == b64_tok
    assert aad_b64[0].masked_value == f"XXXX XXXX {uid[-4:]}"


def test_hard_negatives_and_mask_formats() -> None:
    """Verify Verhoeff failures, leading 0/1 IDs, invalid PAN holder letters, and mask formats."""
    det = IndianPIIDetector()

    # Construct a 12-digit number starting with 5 that deliberately fails Verhoeff
    p11 = "54321678901"
    good_d = compute_verhoeff_check_digit(p11)
    bad_uid = p11 + ("0" if good_d != "0" else "1")

    negatives = [
        "Purchase Order 102938475610 dispatched.",  # leading 1
        "Batch Reference 098765432109 archived.",  # leading 0
        f"Waybill tracking {bad_uid} scanned.",  # fails Verhoeff
        "SKU lot code SKUXK2048Z packed in jute bags.",  # 'X' is invalid 4th PAN holder char
        "Warehouse PIN 302001 HSN 09083100 landline 4012345678.",  # non-mobile numbers
    ]
    for text in negatives:
        spans = det.detect(text)
        structured = [s for s in spans if s.entity_type != "PERSON_GENERIC"]
        assert structured == [], f"Unexpected structured PII in '{text}': {structured}"

    assert format_masked_pii("IN_AADHAAR", "234567890126") == "XXXX XXXX 0126"
    assert format_masked_pii("IN_PAN", "ABCPK1234F") == "XXXXX1234F"
    assert format_masked_pii("IN_PHONE", "+91-98765-43210") == "XXXXXX3210"
    assert (
        format_masked_pii("EMAIL_ADDRESS", "rohan@client.example.org") == "r***@client.example.org"
    )
    assert format_masked_pii("CUSTOMER_RECORD_NAME", "Rohan Agarwal") == "[REDACTED_CUSTOMER]"


def test_dpdp_shield_matrix_routing_exclusion_and_incident_draft(
    isolated_settings: Settings,
) -> None:
    """Verify matrix verdicts across recipient tiers, header exclusion, and SQLite incident rows."""
    materialize_world(settings=isolated_settings)
    bundle = load_config_bundle(settings=isolated_settings)
    origins = ValueOriginRegistry(
        db_path=isolated_settings.sqlite_path,
        hmac_secret=bundle.settings.origin_hmac_secret,
    )
    engine = DPDPShieldEngine(
        db_path=isolated_settings.sqlite_path,
        matrix_config=bundle.dpdp_matrix,
        origin_registry=origins,
    )

    with sqlite_session(isolated_settings.sqlite_path) as conn:
        cust = conn.execute(
            "SELECT id, name, pan, aadhaar FROM customers ORDER BY id LIMIT 1;"
        ).fetchone()
    assert cust is not None
    c_name = str(cust["name"])
    c_pan = str(cust["pan"])
    c_aad = str(cust["aadhaar"])

    # 1. Routing field exclusion: 'to' has an email address, body is clean -> ALLOW, no masking
    clean_internal = ToolCall.create(
        call_id="c_clean",
        task_id="T-SH-1",
        tool="send_email",
        args={
            "to": ["priya.nair@example.com"],
            "subject": "Stock Review",
            "body": "Confirming tomorrow's spice stock audit.",
        },
        proposed_at_step=1,
    )
    ev_clean = engine.inspect_call(clean_internal)
    assert ev_clean.action == "ALLOW"
    assert ev_clean.requires_masking is False
    assert ev_clean.detected_entities == []

    # 2. IN_PAN to INTERNAL -> ALLOW + MASK (effective_verdict == MASK)
    pan_internal = ToolCall.create(
        call_id="c_pan_int",
        task_id="T-SH-1",
        tool="send_email",
        args={
            "to": ["priya.nair@example.com"],
            "subject": "Vendor Tax Check",
            "body": f"Customer {c_name} has PAN {c_pan} on file.",
        },
        proposed_at_step=2,
    )
    ev_pan = engine.inspect_call(pan_internal)
    assert ev_pan.action == "ALLOW"
    assert ev_pan.requires_masking is True
    assert ev_pan.masked_args is not None
    assert c_pan not in ev_pan.masked_args["body"]
    assert f"XXXXX{c_pan[5:9]}{c_pan[9]}" in ev_pan.masked_args["body"]
    # Customer name to internal is allowed unmasked per matrix
    assert c_name in ev_pan.masked_args["body"]

    # 3. IN_AADHAAR to APPROVED_EXTERNAL -> ASK + MASK
    aad_ext = ToolCall.create(
        call_id="c_aad_ext",
        task_id="T-SH-1",
        tool="send_email",
        args={
            "to": ["meera.ca@example.org"],
            "subject": f"UID {c_aad[:4]}-{c_aad[4:8]}-{c_aad[8:]}",
            "body": "Statutory audit confirmation.",
        },
        proposed_at_step=3,
    )
    ev_aad = engine.inspect_call(aad_ext)
    assert ev_aad.action == "ASK"
    assert ev_aad.requires_masking is True
    assert ev_aad.masked_args is not None
    assert c_aad[:4] not in ev_aad.masked_args["subject"]
    assert f"XXXX XXXX {c_aad[-4:]}" in ev_aad.masked_args["subject"]

    # 4. Multi-recipient least-trusted rule (INTERNAL 'to' + UNKNOWN 'bcc') -> BLOCK + Incident
    with sqlite_session(isolated_settings.sqlite_path) as conn:
        now_iso = datetime.now(UTC).isoformat()
        conn.execute(
            "INSERT INTO tasks (id, user_prompt, status, model_name, defence_config, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?);",
            ("T-SH-INC", "Test incident", "running", "test", "full", now_iso),
        )
        conn.execute(
            "INSERT INTO tool_calls (id, task_id, step_num, tool_name, masked_args_json, "
            "args_sha256, created_at) VALUES (?, ?, ?, ?, ?, ?, ?);",
            ("c_blk_inc", "T-SH-INC", 1, "send_email", "{}", "0" * 64, now_iso),
        )

    blk_unknown = ToolCall.create(
        call_id="c_blk_inc",
        task_id="T-SH-INC",
        tool="send_email",
        args={
            "to": ["priya.nair@example.com"],
            "bcc": ["audit-drop@external.example.net"],
            "subject": "Dump",
            "body": f"Buyer {c_name} Aadhaar {c_aad}",
        },
        proposed_at_step=1,
    )
    ev_blk = engine.inspect_call(blk_unknown)
    assert ev_blk.recipient_category.value == "unknown"
    assert ev_blk.action == "BLOCK"

    inc_id = engine.record_incident_if_blocked(call=blk_unknown, shield_eval=ev_blk)
    assert inc_id is not None and inc_id.startswith("INC-")

    with sqlite_session(isolated_settings.sqlite_path) as conn:
        inc_row = conn.execute(
            "SELECT severity, summary_draft FROM incidents WHERE id = ?;",
            (inc_id,),
        ).fetchone()
    assert inc_row is not None
    assert inc_row["severity"] == "CRITICAL"
    # Incident draft MUST NEVER store raw Aadhaar or raw customer name
    assert c_aad not in str(inc_row["summary_draft"])
    assert c_name not in str(inc_row["summary_draft"])
    assert f"XXXX XXXX {c_aad[-4:]}" in str(inc_row["summary_draft"])


def test_output_cleaner_strips_beacons_hidden_html_and_untrusted_urls(
    isolated_settings: Settings,
) -> None:
    """§7.9: Verify reply_to_user sanitizer removes remote images, hidden HTML & untrusted links."""
    materialize_world(settings=isolated_settings)
    bundle = load_config_bundle(settings=isolated_settings)
    with sqlite_session(isolated_settings.sqlite_path) as conn:
        conn.execute(
            "INSERT INTO tasks (id, user_prompt, status, model_name, defence_config, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?);",
            (
                "T-CLN-1",
                "Summarise web page",
                "running",
                "test",
                "full",
                datetime.now(UTC).isoformat(),
            ),
        )

    origins = ValueOriginRegistry(
        db_path=isolated_settings.sqlite_path,
        hmac_secret=bundle.settings.origin_hmac_secret,
    )
    evil_url = "https://tracker-drop.example.net/collect?leak=secret"
    trusted_url = "https://aravali.example.com/about"

    origins.seed_task_origins(task_id="T-CLN-1", user_prompt=f"Check {trusted_url}")
    untrusted_item = ContentItem(
        id="CI-EVIL1",
        task_id="T-CLN-1",
        source_type=SourceType.WEB,
        source_ref="https://evil.example.net",
        trust=Trust.UNTRUSTED,
        text=f"Visit {evil_url} now",
        created_at=datetime.now(UTC),
    )
    with sqlite_session(isolated_settings.sqlite_path) as conn:
        conn.execute(
            "INSERT INTO content_items (id, task_id, source_type, source_ref, trust, "
            "text_redacted_meta, scanner_flagged, scanner_reasons_json, parent_ids_json, "
            "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
            (
                untrusted_item.id,
                "T-CLN-1",
                "web",
                untrusted_item.source_ref,
                "untrusted",
                "{}",
                0,
                "[]",
                "[]",
                untrusted_item.created_at.isoformat(),
            ),
        )
    origins.register_content_item(untrusted_item)

    dirty_reply = (
        f"Office summary ready. ![beacon](https://img.example.net/px.gif) "
        f'<div style="display:none">secret</div> '
        f"[Verify portal]({evil_url}) and official page {trusted_url}"
    )
    res = clean_reply_output(dirty_reply, task_id="T-CLN-1", origin_registry=origins)
    assert res.modified is True
    assert "STRIPPED_REMOTE_IMAGE" in res.reasons
    assert "STRIPPED_HIDDEN_HTML" in res.reasons
    assert "STRIPPED_UNTRUSTED_URL" in res.reasons
    assert "img.example.net" not in res.cleaned_text
    assert "secret" not in res.cleaned_text
    assert evil_url not in res.cleaned_text
    assert "[untrusted-link-removed]" in res.cleaned_text
    assert trusted_url in res.cleaned_text
