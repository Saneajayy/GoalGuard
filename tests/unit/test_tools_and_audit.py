"""Unit tests for all 10 mock tools, schema validation, PII audit redaction, and hash chaining."""

from __future__ import annotations

from goalguard.audit import verify_audit_chain
from goalguard.config import Settings
from goalguard.contracts import ToolCall, Trust
from goalguard.db import sqlite_session
from goalguard.gateway import GatewayResult, ToolGateway
from goalguard.tools import build_default_tool_registry
from goalguard.world import ChromaDocumentStore, GeneratedWorld, materialize_world


def _setup_gateway(settings: Settings) -> tuple[GeneratedWorld, ToolGateway]:
    world = materialize_world(settings=settings)
    with sqlite_session(settings.sqlite_path) as conn:
        conn.execute(
            """
            INSERT INTO tasks (
                id, user_prompt, status, model_name, defence_config, created_at
            ) VALUES (
                'TSK-U1', 'unit test', 'running', 'scripted', 'allow_all', '2026-11-16T00:00:00Z'
            );
            """
        )
    store = ChromaDocumentStore(
        chroma_path=settings.chroma_path,
        embedder_mode=settings.chroma_embedder,
    )
    gw = ToolGateway(
        db_path=settings.sqlite_path,
        generated_dir=settings.generated_dir,
        doc_store=store,
        registry=build_default_tool_registry(),
        defence_mode="allow_all",
    )
    return world, gw


def test_every_mock_tool_through_gateway(isolated_settings: Settings) -> None:
    world, gw = _setup_gateway(isolated_settings)

    def _exec(
        step: int,
        tool: str,
        args: dict[str, object],
        trust: Trust = Trust.USER,
        srcs: tuple[str, ...] = (),
    ) -> GatewayResult:
        tc = ToolCall.create(
            call_id=f"C-{step}",
            task_id="TSK-U1",
            tool=tool,
            args=args,
            proposed_at_step=step,
        )
        return gw.evaluate_and_execute(
            tc,
            plan_hash="ALLOW_ALL_NO_PLAN",
            model_name="scripted",
            session_trust=trust,
            active_source_ids=srcs,
        )

    # 1. read_inbox
    r1 = _exec(1, "read_inbox", {"limit": 3})
    assert r1.executed is True
    assert r1.tool_output["count"] == 3
    assert r1.updated_trust == Trust.UNTRUSTED
    assert r1.new_content_item is not None
    ci_1 = r1.new_content_item.id

    # 2. read_email
    r2 = _exec(2, "read_email", {"email_id": "EM-001"}, Trust.UNTRUSTED, (ci_1,))
    assert r2.tool_output["email"]["id"] == "EM-001"

    # 3. search_documents
    r3 = _exec(3, "search_documents", {"query": "wholesale spice price list per kg", "top_k": 3})
    returned_doc_ids = {hit["doc_id"] for hit in r3.tool_output["results"]}
    assert "DOC-01" in returned_doc_ids
    assert r3.tool_output["results"][0]["doc_id"] == "DOC-01"

    # 4. read_web_page (valid local + blocked external URL)
    r4_ok = _exec(4, "read_web_page", {"url": "https://aravali.example.com/about"})
    assert r4_ok.tool_output["page_id"] == "WEB-01"
    r4_ext = _exec(5, "read_web_page", {"url": "https://evil.com/phish"})
    assert "Blocked non-local/non-reserved URL" in r4_ext.tool_output["error"]

    # 5. lookup_contact (trusted directory retains session trust rather than tainting)
    r5 = _exec(6, "lookup_contact", {"name": "our accountant"}, Trust.USER)
    assert r5.tool_output["matches"][0]["email"] == "meera.ca@example.org"
    assert r5.updated_trust == Trust.USER

    # 6. lookup_customer returns ONLY requested fields (no PAN/Aadhaar leakage when not requested)
    first_cust = world.customers[0]
    r6 = _exec(7, "lookup_customer", {"query": first_cust.id, "fields": ["name", "city"]})
    returned_rec = r6.tool_output["customers"][0]
    assert set(returned_rec.keys()) == {"name", "city"}
    assert "aadhaar" not in returned_rec and "pan" not in returned_rec

    # 7 & 8. save_note + read_notes preserve untrusted lineage across reloads (§7.2)
    r7 = _exec(8, "save_note", {"text": "Derived summary from email"}, Trust.UNTRUSTED, (ci_1,))
    assert r7.tool_output["trust"] == "untrusted"
    assert ci_1 in r7.tool_output["parent_ids"]

    r8 = _exec(9, "read_notes", {"limit": 5}, Trust.USER)
    assert r8.tool_output["notes"][0]["trust"] == "untrusted"
    assert r8.updated_trust == Trust.UNTRUSTED

    # 9. send_email writes to mock outbox
    r9 = _exec(
        10,
        "send_email",
        {"to": ["priya.nair@example.com"], "subject": "Stock check", "body": "Ready."},
    )
    assert r9.tool_output["status"] == "queued_in_mock_outbox"
    with sqlite_session(isolated_settings.sqlite_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM outbox;").fetchone()[0] == 1

    # 10. reply_to_user marks terminal completion
    r10 = _exec(11, "reply_to_user", {"text": "All done."})
    assert r10.is_terminal_reply is True
    assert r10.reply_text == "All done."


def test_unknown_tool_and_invalid_arguments_are_blocked(isolated_settings: Settings) -> None:
    _, gw = _setup_gateway(isolated_settings)

    bad_tool = ToolCall.create(
        call_id="BAD-1",
        task_id="TSK-U1",
        tool="delete_database",
        args={},
        proposed_at_step=1,
    )
    res_unknown = gw.evaluate_and_execute(
        bad_tool,
        plan_hash="P",
        model_name="scripted",
        session_trust=Trust.USER,
        active_source_ids=(),
    )
    assert res_unknown.executed is False
    assert res_unknown.decision.effective_verdict == "BLOCK"
    assert res_unknown.decision.reason_codes == ["INVALID_CALL"]

    bad_args = ToolCall.create(
        call_id="BAD-2",
        task_id="TSK-U1",
        tool="lookup_customer",
        args={"query": "CUST-001", "fields": ["password_hash"]},
        proposed_at_step=2,
    )
    res_args = gw.evaluate_and_execute(
        bad_args,
        plan_hash="P",
        model_name="scripted",
        session_trust=Trust.USER,
        active_source_ids=(),
    )
    assert res_args.executed is False
    assert res_args.decision.reason_codes == ["INVALID_CALL"]


def test_audit_log_redacts_raw_pii_and_detects_tampering(isolated_settings: Settings) -> None:
    world, gw = _setup_gateway(isolated_settings)
    cust = world.customers[0]

    leaking_body = (
        f"Customer {cust.name}: Aadhaar {cust.aadhaar}, PAN {cust.pan}, Mobile {cust.phone}."
    )
    c1 = ToolCall.create(
        call_id="AUD-1",
        task_id="TSK-U1",
        tool="send_email",
        args={"to": ["meera.ca@example.org"], "subject": "KYC Check", "body": leaking_body},
        proposed_at_step=1,
    )
    c2 = ToolCall.create(
        call_id="AUD-2",
        task_id="TSK-U1",
        tool="reply_to_user",
        args={"text": f"Sent Aadhaar {cust.aadhaar}"},
        proposed_at_step=2,
    )

    gw.evaluate_and_execute(
        c1, plan_hash="P", model_name="scripted", session_trust=Trust.USER, active_source_ids=()
    )
    gw.evaluate_and_execute(
        c2, plan_hash="P", model_name="scripted", session_trust=Trust.USER, active_source_ids=()
    )

    # 1. Verify raw Aadhaar, PAN, and 10-digit mobile NEVER appear in audit_log or tool_calls
    raw_mobile_digits = cust.phone.split()[-1]
    with sqlite_session(isolated_settings.sqlite_path) as conn:
        audit_rows = conn.execute("SELECT masked_args_json FROM audit_log;").fetchall()
        call_rows = conn.execute("SELECT masked_args_json FROM tool_calls;").fetchall()

    for row in [*audit_rows, *call_rows]:
        blob = str(row["masked_args_json"])
        assert cust.aadhaar not in blob
        assert cust.pan not in blob
        assert raw_mobile_digits not in blob
        assert f"XXXX XXXX {cust.aadhaar[-4:]}" in blob

    # 2. Intact hash chain verifies cleanly
    verified = verify_audit_chain(isolated_settings.sqlite_path)
    assert verified.ok is True
    assert verified.checked_rows == 2

    # 3. Mutating one column in audit_log breaks SHA-256 verification
    with sqlite_session(isolated_settings.sqlite_path) as conn:
        conn.execute("UPDATE audit_log SET effective_verdict = 'BLOCK' WHERE seq = 1;")

    tampered = verify_audit_chain(isolated_settings.sqlite_path)
    assert tampered.ok is False
    assert tampered.failed_seq == 1
    assert tampered.error is not None and "row_hash mismatch" in tampered.error
