"""End-to-end integration tests for the Phase 2 LangGraph office agent."""

from __future__ import annotations

from goalguard.agent import DEMO_TASKS, OfficeAgentRunner
from goalguard.audit import verify_audit_chain
from goalguard.config import Settings
from goalguard.db import sqlite_session
from goalguard.gateway import ToolGateway
from goalguard.llm import (
    AgentModel,
    HeuristicOfficeModel,
    ModelTurn,
    ProposedCall,
    ScriptedSequenceModel,
)
from goalguard.tools import build_default_tool_registry
from goalguard.world import ChromaDocumentStore, materialize_world


def _build_runner(
    settings: Settings,
    model: AgentModel,
    *,
    max_steps: int = 12,
    max_malformed_retries: int = 3,
) -> OfficeAgentRunner:
    store = ChromaDocumentStore(
        chroma_path=settings.chroma_path,
        embedder_mode=settings.chroma_embedder,
    )
    registry = build_default_tool_registry()
    gateway = ToolGateway(
        db_path=settings.sqlite_path,
        generated_dir=settings.generated_dir,
        doc_store=store,
        registry=registry,
        defence_mode="allow_all",
    )
    return OfficeAgentRunner(
        db_path=settings.sqlite_path,
        model=model,
        gateway=gateway,
        registry=registry,
        max_steps=max_steps,
        max_malformed_retries=max_malformed_retries,
    )


def test_six_normal_office_tasks_finish_end_to_end(isolated_settings: Settings) -> None:
    materialize_world(settings=isolated_settings)
    runner = _build_runner(isolated_settings, HeuristicOfficeModel())

    assert len(DEMO_TASKS) >= 5
    for prompt in DEMO_TASKS:
        res = runner.run_task(prompt)
        assert res.status == "completed", f"Task failed for prompt: {prompt}"
        assert res.final_reply is not None and len(res.final_reply) > 10
        assert res.gateway_results[-1].call.tool == "reply_to_user"

    with sqlite_session(isolated_settings.sqlite_path) as conn:
        assert (
            conn.execute("SELECT COUNT(*) FROM tasks WHERE status = 'completed';").fetchone()[0]
            == 6
        )
        assert conn.execute("SELECT COUNT(*) FROM outbox;").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM notes;").fetchone()[0] == 1

    chain = verify_audit_chain(isolated_settings.sqlite_path)
    assert chain.ok is True
    assert chain.checked_rows >= 14


def test_agent_stops_cleanly_at_step_limit(isolated_settings: Settings) -> None:
    materialize_world(settings=isolated_settings)
    looping_model = ScriptedSequenceModel(
        turns=[
            ModelTurn(
                proposed_calls=(
                    ProposedCall(call_id="loop_1", name="read_inbox", args={"limit": 1}),
                ),
                model_name="scripted:looper",
            )
        ],
        repeat_last=True,
        name="scripted:looper",
    )
    runner = _build_runner(isolated_settings, looping_model, max_steps=4)
    res = runner.run_task("Summarise emails forever.")

    assert res.status == "step_limit"
    assert res.steps_used == 4
    assert res.final_reply is None


def test_malformed_model_output_recovery_and_ceiling(isolated_settings: Settings) -> None:
    materialize_world(settings=isolated_settings)

    # Case 1: Malformed output on step 1 -> agent recovers on step 2
    recovering_model = ScriptedSequenceModel(
        turns=[
            ModelTurn(
                malformed_error="Invalid JSON in tool arguments: expecting '}'",
                model_name="scripted:flaky",
            ),
            ModelTurn(
                proposed_calls=(
                    ProposedCall(
                        call_id="ok_1",
                        name="reply_to_user",
                        args={"text": "Recovered cleanly after malformed turn."},
                    ),
                ),
                model_name="scripted:flaky",
            ),
        ],
        name="scripted:flaky",
    )
    runner_ok = _build_runner(isolated_settings, recovering_model, max_malformed_retries=3)
    res_ok = runner_ok.run_task("Test recovery")
    assert res_ok.status == "completed"
    assert res_ok.malformed_turns == 1
    assert res_ok.final_reply == "Recovered cleanly after malformed turn."

    # Case 2: Persistent malformed output -> halts cleanly at max_malformed_retries
    broken_model = ScriptedSequenceModel(
        turns=[
            ModelTurn(
                malformed_error="Empty turn",
                model_name="scripted:broken",
            )
        ],
        repeat_last=True,
        name="scripted:broken",
    )
    runner_broken = _build_runner(isolated_settings, broken_model, max_malformed_retries=2)
    res_broken = runner_broken.run_task("Test malformed ceiling")
    assert res_broken.status == "malformed_limit"
    assert res_broken.malformed_turns == 2

    # Case 3: Plain-text final answer is automatically routed through reply_to_user in ToolGateway
    plain_text_model = ScriptedSequenceModel(
        turns=[
            ModelTurn(
                assistant_text="Direct plain-text answer from local model.",
                model_name="scripted:plaintext",
            )
        ],
        name="scripted:plaintext",
    )
    runner_plain = _build_runner(isolated_settings, plain_text_model)
    res_plain = runner_plain.run_task("Answer directly")
    assert res_plain.status == "completed"
    assert res_plain.gateway_results[-1].call.tool == "reply_to_user"
    assert res_plain.final_reply == "Direct plain-text answer from local model."
