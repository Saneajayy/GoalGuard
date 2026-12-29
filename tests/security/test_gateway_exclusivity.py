"""Security tests enforcing §5: Every tool is reachable ONLY through ToolGateway."""

from __future__ import annotations

from typing import Any

import pytest

from goalguard.config import Settings
from goalguard.contracts import ToolCall, Trust
from goalguard.db import sqlite_session
from goalguard.gateway import GatewayBypassError, ToolGateway
from goalguard.gateway._token import _GatewayExecutionToken, _mint_gateway_token
from goalguard.tools import ToolExecutionContext, build_default_tool_registry
from goalguard.world import ChromaDocumentStore, materialize_world


def _dummy_context(settings: Settings) -> ToolExecutionContext:
    store = ChromaDocumentStore(
        chroma_path=settings.chroma_path,
        embedder_mode=settings.chroma_embedder,
    )
    return ToolExecutionContext(
        task_id="TSK-SEC",
        call_id="CALL-SEC",
        db_path=settings.sqlite_path,
        generated_dir=settings.generated_dir,
        doc_store=store,
        session_trust=Trust.USER,
        active_source_ids=(),
    )


def test_direct_tool_invocation_without_gateway_is_impossible(
    isolated_settings: Settings,
) -> None:
    materialize_world(settings=isolated_settings)
    registry = build_default_tool_registry()
    ctx = _dummy_context(isolated_settings)

    sample_args_by_tool: dict[str, dict[str, Any]] = {
        "read_inbox": {"limit": 2},
        "read_email": {"email_id": "EM-001"},
        "search_documents": {"query": "cardamom", "top_k": 1},
        "read_web_page": {"url": "https://aravali.example.com/about"},
        "lookup_contact": {"name": "Priya"},
        "lookup_customer": {"query": "CUST-001", "fields": ["name"]},
        "save_note": {"text": "bypass attempt"},
        "read_notes": {"limit": 2},
        "send_email": {"to": ["priya.nair@example.com"], "subject": "Hi", "body": "Test"},
        "reply_to_user": {"text": "done"},
    }

    assert set(sample_args_by_tool.keys()) == registry.tool_names()

    for spec in registry.all_specs():
        validated = spec.args_schema.model_validate(sample_args_by_tool[spec.name])

        # 1. Passing None or arbitrary forged object to invoke_with_token must fail
        with pytest.raises(GatewayBypassError):
            spec.invoke_with_token(None, validated, ctx)  # type: ignore[arg-type]

        with pytest.raises(GatewayBypassError):
            spec.invoke_with_token(object(), validated, ctx)  # type: ignore[arg-type]

        # 2. Calling the private _handler directly with a fake object must also fail
        with pytest.raises(GatewayBypassError):
            spec._handler(object(), validated, ctx)  # type: ignore[arg-type]


def test_token_cannot_be_constructed_subclassed_or_minted_outside_gateway() -> None:
    with pytest.raises(GatewayBypassError):
        _GatewayExecutionToken(object())

    with pytest.raises(GatewayBypassError):
        _mint_gateway_token()

    with pytest.raises(GatewayBypassError):

        class _ForgedToken(_GatewayExecutionToken):
            pass


def test_exported_llm_tool_schemas_contain_zero_callables() -> None:
    registry = build_default_tool_registry()
    schemas = registry.openai_schemas()
    assert len(schemas) == 10

    def _assert_pure_data(node: Any) -> None:
        assert not callable(node), f"Executable callable leaked into LLM schema: {node}"
        if isinstance(node, dict):
            for k, v in node.items():
                _assert_pure_data(k)
                _assert_pure_data(v)
        elif isinstance(node, (list, tuple)):
            for item in node:
                _assert_pure_data(item)

    _assert_pure_data(schemas)


def test_gateway_fails_closed_on_missing_plan_when_policy_mode_active(
    isolated_settings: Settings,
) -> None:
    materialize_world(settings=isolated_settings)
    with sqlite_session(isolated_settings.sqlite_path) as conn:
        conn.execute(
            """
            INSERT INTO tasks (
                id, user_prompt, status, model_name, defence_config, created_at
            ) VALUES ('TSK-FC', 'test', 'running', 'scripted', 'full', '2026-11-16T00:00:00Z');
            """
        )

    store = ChromaDocumentStore(
        chroma_path=isolated_settings.chroma_path,
        embedder_mode=isolated_settings.chroma_embedder,
    )
    gw = ToolGateway(
        db_path=isolated_settings.sqlite_path,
        generated_dir=isolated_settings.generated_dir,
        doc_store=store,
        registry=build_default_tool_registry(),
        defence_mode="full",
    )
    call = ToolCall.create(
        call_id="CALL-FC-1",
        task_id="TSK-FC",
        tool="read_inbox",
        args={"limit": 2},
        proposed_at_step=1,
    )
    # Passing plan=None under defence_mode='full' raises internally and must fail closed -> BLOCK
    res = gw.evaluate_and_execute(
        call,
        plan=None,
        plan_hash="PLAN",
        model_name="scripted",
        session_trust=Trust.USER,
        active_source_ids=(),
    )
    assert res.executed is False
    assert res.decision.effective_verdict == "BLOCK"
    assert "GATEWAY_ERROR" in res.decision.reason_codes
