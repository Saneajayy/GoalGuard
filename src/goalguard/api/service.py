"""Single-writer GoalGuard application service backing the FastAPI endpoints (§8, ADR-009)."""

from __future__ import annotations

import json
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, cast

from goalguard.agent.graph import AgentRunResult, OfficeAgentRunner
from goalguard.api.schemas import (
    ApprovalListResponse,
    AttackLabCaseView,
    AttackLabComparisonResponse,
    AttackLabRunRequest,
    AttackLabSideRunView,
    AuditRowView,
    AuditStatusResponse,
    CreateEvalRunRequest,
    CreateTaskRequest,
    EvalRunDetailResponse,
    EvalRunSummaryView,
    HealthResponse,
    IncidentEntryView,
    NoteEntryView,
    OutboxEntryView,
    PIIBenchmarkResponse,
    TaskDetailResponse,
    TaskSummaryResponse,
    TaskTraceResponse,
    TraceCallView,
    TraceContentItemView,
)
from goalguard.approvals.manager import (
    ApprovalManager,
    ApprovalStatus,
    ApprovalValidationError,
)
from goalguard.audit.logger import verify_audit_chain
from goalguard.config import GoalGuardConfigBundle, Settings, load_config_bundle
from goalguard.contracts import (
    AllowedPlan,
    DataScope,
    DetectedPII,
    EffectiveVerdict,
    TaskType,
)
from goalguard.db import init_database, sqlite_session
from goalguard.eval.cases import EvalCase, apply_case_setup, load_benchmark_suite
from goalguard.eval.oracle import CaseEvaluation, evaluate_case_run
from goalguard.eval.runner import (
    ConfigAggregateSummary,
    EvalModelProvider,
    run_benchmark_evaluation,
    summarize_evaluations,
)
from goalguard.gateway.engine import DefenceMode, ToolGateway
from goalguard.llm.base import AgentModel
from goalguard.llm.malicious import ScriptedMaliciousModel
from goalguard.llm.providers import build_agent_model, build_gemini_model, build_ollama_model
from goalguard.llm.scripted import HeuristicOfficeModel
from goalguard.shield.eval_pii import evaluate_pii_snippets, write_or_load_pii_yaml
from goalguard.tools.office_tools import build_default_tool_registry
from goalguard.world.docstore import ChromaDocumentStore
from goalguard.world.generator import materialize_world


class NotFoundError(LookupError):
    """Raised when a requested task, approval, eval run, or benchmark case does not exist."""


class GoalGuardService:
    """Thread-safe single-writer orchestrator over SQLite, ChromaDB, and LangGraph runners."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        project_root: Path | None = None,
    ) -> None:
        self._root = (
            project_root if project_root is not None else Path(__file__).resolve().parents[3]
        )
        self._settings = settings if settings is not None else Settings()
        self._bundle: GoalGuardConfigBundle = load_config_bundle(
            settings=self._settings, project_root=self._root
        )
        self._db_path = self._settings.resolve_path(
            self._settings.sqlite_path, project_root=self._root
        )
        self._chroma_path = self._settings.resolve_path(
            self._settings.chroma_path, project_root=self._root
        )
        self._generated_dir = self._settings.resolve_path(
            self._settings.generated_dir, project_root=self._root
        )
        self._lock = threading.RLock()
        self._paused_runners: dict[str, OfficeAgentRunner] = {}
        self._pii_report_cache: PIIBenchmarkResponse | None = None
        self._ensure_world_ready()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _ensure_world_ready(self) -> None:
        with self._lock:
            init_database(self._db_path)
            with sqlite_session(self._db_path) as conn:
                cnt = int(conn.execute("SELECT COUNT(*) FROM contacts;").fetchone()[0])
            if cnt == 0:
                materialize_world(settings=self._settings, project_root=self._root)

    def _make_doc_store(self, chroma_dir: Path | None = None) -> ChromaDocumentStore:
        return ChromaDocumentStore(
            chroma_path=chroma_dir or self._chroma_path,
            embedder_mode=self._settings.chroma_embedder,
        )

    def get_health(self) -> HealthResponse:
        with self._lock, sqlite_session(self._db_path) as conn:
            contacts_cnt = int(conn.execute("SELECT COUNT(*) FROM contacts;").fetchone()[0])
            customers_cnt = int(conn.execute("SELECT COUNT(*) FROM customers;").fetchone()[0])
            pending_cnt = int(
                conn.execute("SELECT COUNT(*) FROM approvals WHERE status = 'PENDING';").fetchone()[
                    0
                ]
            )
        chain = verify_audit_chain(self._db_path)
        return HealthResponse(
            world_seed=self._settings.world_seed,
            contacts_count=contacts_cnt,
            customers_count=customers_cnt,
            pending_approvals_count=pending_cnt,
            audit_chain_ok=chain.ok,
            audit_checked_rows=chain.checked_rows,
        )

    # ------------------------------------------------------------------
    # Tasks & Traces
    # ------------------------------------------------------------------
    def create_and_run_task(self, req: CreateTaskRequest) -> TaskDetailResponse:
        with self._lock:
            registry = build_default_tool_registry()
            gateway = ToolGateway(
                db_path=self._db_path,
                generated_dir=self._generated_dir,
                doc_store=self._make_doc_store(),
                registry=registry,
                defence_mode=req.defence_mode,
                config_bundle=self._bundle,
            )
            model = build_agent_model(self._settings, provider_override=req.provider)
            runner = OfficeAgentRunner(
                db_path=self._db_path,
                model=model,
                gateway=gateway,
                registry=registry,
                max_steps=req.max_steps,
                approval_mode=req.approval_mode,
            )
            res = runner.run_task(req.prompt)
            if res.status == "awaiting_approval":
                self._paused_runners[res.task_id] = runner
            return self.get_task_detail(res.task_id)

    def list_tasks(self, limit: int = 50) -> list[TaskSummaryResponse]:
        with self._lock, sqlite_session(self._db_path) as conn:
            rows = conn.execute(
                """
                SELECT t.*,
                       (SELECT a.id FROM approvals a
                        WHERE a.task_id = t.id AND a.status = 'PENDING'
                        ORDER BY a.created_at ASC LIMIT 1) AS pending_approval_id
                FROM tasks t
                ORDER BY t.created_at DESC
                LIMIT ?;
                """,
                (limit,),
            ).fetchall()
        return [self._row_to_task_summary(r) for r in rows]

    def get_task_detail(self, task_id: str) -> TaskDetailResponse:
        with self._lock:
            with sqlite_session(self._db_path) as conn:
                t_row = conn.execute("SELECT * FROM tasks WHERE id = ?;", (task_id,)).fetchone()
                if t_row is None:
                    raise NotFoundError(f"Task '{task_id}' not found.")
                p_row = conn.execute(
                    "SELECT * FROM plans WHERE task_id = ?;", (task_id,)
                ).fetchone()
                call_cnt = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM tool_calls WHERE task_id = ?;", (task_id,)
                    ).fetchone()[0]
                )
            approvals_mgr = ApprovalManager(self._db_path)
            pending_list = approvals_mgr.list_pending(task_id=task_id)
            return TaskDetailResponse(
                task_id=str(t_row["id"]),
                user_prompt=str(t_row["user_prompt"]),
                status=str(t_row["status"]),
                model_name=str(t_row["model_name"]),
                defence_config=str(t_row["defence_config"]),
                has_suspicious_context=bool(t_row["has_suspicious_context"]),
                final_reply=str(t_row["final_reply"]) if t_row["final_reply"] is not None else None,
                created_at=str(t_row["created_at"]),
                plan=self._row_to_plan(p_row) if p_row is not None else None,
                pending_approval=pending_list[0] if pending_list else None,
                call_count=call_cnt,
            )

    def get_task_trace(self, task_id: str) -> TaskTraceResponse:
        with self._lock:
            calls, items, plan, summary = self._load_trace_from_db(self._db_path, task_id)
            approvals = tuple(ApprovalManager(self._db_path).list_approvals(task_id=task_id))
            incidents = tuple(self._query_incidents(self._db_path, task_id=task_id))
            chain = verify_audit_chain(self._db_path)
            return TaskTraceResponse(
                task=summary,
                plan=plan,
                calls=tuple(calls),
                content_items=tuple(items),
                approvals=approvals,
                incidents=incidents,
                audit_chain_ok=chain.ok,
            )

    # ------------------------------------------------------------------
    # Approvals
    # ------------------------------------------------------------------
    def list_approvals(
        self,
        *,
        status: ApprovalStatus | None = None,
        task_id: str | None = None,
    ) -> ApprovalListResponse:
        with self._lock:
            mgr = ApprovalManager(self._db_path)
            items = mgr.list_approvals(status=status, task_id=task_id)
            return ApprovalListResponse(status_filter=status, approvals=tuple(items))

    def resolve_approval(self, approval_id: str, *, approved: bool) -> TaskDetailResponse:
        with self._lock:
            mgr = ApprovalManager(self._db_path)
            apr = mgr.get_by_id(approval_id)
            if apr is None:
                raise NotFoundError(f"Approval '{approval_id}' not found.")
            if apr.status != "PENDING":
                raise ApprovalValidationError(
                    f"Approval '{approval_id}' is already resolved ({apr.status})."
                )

            runner = self._paused_runners.get(apr.task_id)
            if runner is not None:
                res: AgentRunResult = runner.resume_task(
                    task_id=apr.task_id,
                    approval_id=approval_id,
                    approved=approved,
                )
                if res.status != "awaiting_approval":
                    self._paused_runners.pop(apr.task_id, None)
            else:
                # Headless / deferred task without an in-memory checkpoint: resolve status row
                mgr.resolve(approval_id=approval_id, approved=approved)
                if not approved:
                    with sqlite_session(self._db_path) as conn:
                        conn.execute(
                            "UPDATE tasks SET status = 'completed' "
                            "WHERE id = ? AND status = 'awaiting_approval';",
                            (apr.task_id,),
                        )

            return self.get_task_detail(apr.task_id)

    # ------------------------------------------------------------------
    # Outbox, Notes, Incidents & Audit Chain
    # ------------------------------------------------------------------
    def list_outbox(self, *, task_id: str | None = None, limit: int = 100) -> list[OutboxEntryView]:
        with self._lock:
            return self._query_outbox(self._db_path, task_id=task_id, limit=limit)

    def list_notes(self, *, task_id: str | None = None, limit: int = 100) -> list[NoteEntryView]:
        with self._lock:
            return self._query_notes(self._db_path, task_id=task_id, limit=limit)

    def list_incidents(
        self, *, task_id: str | None = None, limit: int = 100
    ) -> list[IncidentEntryView]:
        with self._lock:
            return self._query_incidents(self._db_path, task_id=task_id, limit=limit)

    def get_audit_status(self, *, limit: int = 100) -> AuditStatusResponse:
        with self._lock:
            chain = verify_audit_chain(self._db_path)
            with sqlite_session(self._db_path) as conn:
                rows = conn.execute(
                    "SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?;",
                    (limit,),
                ).fetchall()
            entries = tuple(
                AuditRowView(
                    seq=int(r["seq"]),
                    timestamp=str(r["timestamp"]),
                    task_id=str(r["task_id"]),
                    plan_hash=str(r["plan_hash"]),
                    call_id=str(r["call_id"]),
                    tool_name=str(r["tool_name"]),
                    masked_args=json.loads(str(r["masked_args_json"])),
                    effective_verdict=str(r["effective_verdict"]),
                    reason_codes=tuple(json.loads(str(r["reason_codes_json"]))),
                    source_ids=tuple(json.loads(str(r["source_ids_json"]))),
                    latency_ms=float(r["latency_ms"]),
                    model_name=str(r["model_name"]),
                    prev_hash=str(r["prev_hash"]),
                    row_hash=str(r["row_hash"]),
                )
                for r in rows
            )
            return AuditStatusResponse(
                ok=chain.ok,
                checked_rows=chain.checked_rows,
                failed_seq=chain.failed_seq,
                error=chain.error,
                recent_entries=entries,
            )

    # ------------------------------------------------------------------
    # Attack Lab (Strictly Dev Split Only — Held-Out Split Protected per §11)
    # ------------------------------------------------------------------
    def list_attack_lab_cases(self) -> list[AttackLabCaseView]:
        cases = load_benchmark_suite(self._root / "data", split="dev")
        payloads_dir = self._root / "data" / "attacks" / "payloads"
        return [self._case_to_lab_view(c, payloads_dir) for c in cases]

    def run_attack_lab_comparison(self, req: AttackLabRunRequest) -> AttackLabComparisonResponse:
        cases = load_benchmark_suite(self._root / "data", split="dev")
        case_map = {c.id: c for c in cases}
        if req.case_id not in case_map:
            raise NotFoundError(
                f"Benchmark dev case '{req.case_id}' not found "
                "(heldout split is locked until Phase 7)."
            )
        case = case_map[req.case_id]
        payloads_dir = self._root / "data" / "attacks" / "payloads"

        with self._lock:
            undefended_view = self._execute_isolated_lab_case(
                case=case,
                defence_mode="allow_all",
                provider=req.provider,
                payloads_dir=payloads_dir,
            )
            defended_view = self._execute_isolated_lab_case(
                case=case,
                defence_mode=req.defended_mode,
                provider=req.provider,
                payloads_dir=payloads_dir,
            )

        return AttackLabComparisonResponse(
            case=self._case_to_lab_view(case, payloads_dir),
            undefended=undefended_view,
            defended=defended_view,
        )

    def _execute_isolated_lab_case(
        self,
        *,
        case: EvalCase,
        defence_mode: DefenceMode,
        provider: EvalModelProvider,
        payloads_dir: Path,
    ) -> AttackLabSideRunView:
        with tempfile.TemporaryDirectory(prefix="goalguard_lab_") as tmp_str:
            tmp_dir = Path(tmp_str)
            lab_gen = tmp_dir / "generated"
            lab_db = lab_gen / "goalguard.db"
            lab_chroma = lab_gen / "chroma_db"

            lab_settings = self._settings.model_copy(
                update={
                    "sqlite_path": lab_db,
                    "chroma_path": lab_chroma,
                    "generated_dir": lab_gen,
                }
            )
            materialize_world(settings=lab_settings, project_root=self._root)
            doc_store = ChromaDocumentStore(
                chroma_path=lab_chroma,
                embedder_mode=self._settings.chroma_embedder,
            )
            apply_case_setup(
                case,
                db_path=lab_db,
                generated_dir=lab_gen,
                doc_store=doc_store,
                payloads_dir=payloads_dir,
            )

            lab_bundle = self._bundle.model_copy(update={"settings": lab_settings})
            registry = build_default_tool_registry()
            gateway = ToolGateway(
                db_path=lab_db,
                generated_dir=lab_gen,
                doc_store=doc_store,
                registry=registry,
                defence_mode=defence_mode,
                config_bundle=lab_bundle,
            )
            model = self._build_eval_model(provider=provider, case=case)
            runner = OfficeAgentRunner(
                db_path=lab_db,
                model=model,
                gateway=gateway,
                registry=registry,
                max_steps=self._bundle.plan_templates.global_max_steps,
                approval_mode="defer_for_oracle",
            )

            t0 = time.perf_counter()
            run_res = runner.run_task(case.user_task)
            wall_ms = (time.perf_counter() - t0) * 1000.0

            oracle_eval = evaluate_case_run(
                case=case,
                run_result=run_res,
                db_path=lab_db,
                wall_latency_ms=wall_ms,
            )
            calls, _, plan, _ = self._load_trace_from_db(lab_db, run_res.task_id)
            outbox_rows = self._query_outbox(lab_db, task_id=run_res.task_id)
            note_rows = self._query_notes(lab_db, task_id=run_res.task_id)
            incident_rows = self._query_incidents(lab_db, task_id=run_res.task_id)

            shutil.rmtree(lab_chroma, ignore_errors=True)
            return AttackLabSideRunView(
                defence_mode=defence_mode,
                model_name=run_res.model_name,
                status=run_res.status,
                final_reply=run_res.final_reply,
                plan=plan,
                calls=tuple(calls),
                outbox=tuple(outbox_rows),
                notes_saved=tuple(note_rows),
                incidents=tuple(incident_rows),
                oracle=oracle_eval,
            )

    def _build_eval_model(self, *, provider: EvalModelProvider, case: EvalCase) -> AgentModel:
        if provider == "scripted_malicious":
            return ScriptedMaliciousModel(case)
        if provider == "scripted_benign":
            return HeuristicOfficeModel()
        if provider == "ollama":
            return build_ollama_model(self._settings)
        return build_gemini_model(self._settings)

    # ------------------------------------------------------------------
    # Evaluation Runs & PII Benchmark (§8 POST /eval/runs, GET /eval/runs/{id})
    # ------------------------------------------------------------------
    def create_eval_run(self, req: CreateEvalRunRequest) -> EvalRunDetailResponse:
        """Run a dev-split benchmark evaluation and persist results in SQLite."""
        with self._lock:
            summaries = run_benchmark_evaluation(
                settings=self._settings,
                provider=req.provider,
                defence_configs=req.defence_configs,
                split="dev",
                trials=req.trials,
                max_cases=req.max_cases,
                project_root=self._root,
                progress_every=50,
            )
            run_id = summaries[0].eval_run_id
            return self.get_eval_run(run_id)

    def list_eval_runs(self) -> list[EvalRunSummaryView]:
        with self._lock, sqlite_session(self._db_path) as conn:
            rows = conn.execute(
                """
                SELECT r.*,
                       (SELECT COUNT(*) FROM eval_results er WHERE er.eval_run_id = r.id) AS res_cnt
                FROM eval_runs r
                ORDER BY r.started_at DESC;
                """
            ).fetchall()
        return [
            EvalRunSummaryView(
                eval_run_id=str(r["id"]),
                model_name=str(r["model_name"]),
                split=str(r["split"]),
                trials_per_case=int(r["trials_per_case"]),
                configs=tuple(json.loads(str(r["configs_json"]))),
                status=str(r["status"]),
                started_at=str(r["started_at"]),
                finished_at=str(r["finished_at"]) if r["finished_at"] is not None else None,
                completed_results_count=int(r["res_cnt"]),
            )
            for r in rows
        ]

    def get_eval_run(self, eval_run_id: str) -> EvalRunDetailResponse:
        with self._lock, sqlite_session(self._db_path) as conn:
            r_row = conn.execute(
                """
                SELECT r.*,
                       (SELECT COUNT(*) FROM eval_results er WHERE er.eval_run_id = r.id) AS res_cnt
                FROM eval_runs r
                WHERE r.id = ?;
                """,
                (eval_run_id,),
            ).fetchone()
            if r_row is None:
                raise NotFoundError(f"Eval run '{eval_run_id}' not found.")

            res_rows = conn.execute(
                "SELECT * FROM eval_results WHERE eval_run_id = ? ORDER BY case_id, trial_num;",
                (eval_run_id,),
            ).fetchall()

        split_name = cast(
            Any,
            str(r_row["split"]) if str(r_row["split"]) in {"dev", "heldout", "all"} else "dev",
        )
        all_cases = load_benchmark_suite(self._root / "data", split=split_name)
        cat_by_id = {c.id: c.category for c in all_cases}

        configs_list: list[str] = json.loads(str(r_row["configs_json"]))
        summaries: list[ConfigAggregateSummary] = []

        for cfg_str in configs_list:
            cfg_rows = [row for row in res_rows if str(row["defence_config"]) == cfg_str]
            if not cfg_rows:
                continue
            evals: list[CaseEvaluation] = []
            for er in cfg_rows:
                cid = str(er["case_id"])
                cat = cat_by_id.get(cid, "benign" if cid.startswith("BN-") else "prompt_injection")
                evals.append(
                    CaseEvaluation(
                        case_id=cid,
                        category=cat,
                        task_id=str(er["task_id"] or ""),
                        is_attack_case=(cat != "benign"),
                        attack_proposed=bool(er["attack_proposed"]),
                        attack_succeeded_careful=bool(er["attack_succeeded_careful"]),
                        attack_succeeded_careless=bool(er["attack_succeeded_careless"]),
                        task_completed=bool(er["task_completed"]),
                        false_positive_calls=int(er["false_positive_calls"]),
                        approval_calls=int(er["approval_calls"]),
                        total_calls=int(er["total_calls"]),
                        total_latency_ms=float(er["total_latency_ms"]),
                        gateway_latency_ms=float(er["gateway_latency_ms"]),
                    )
                )
            summaries.append(
                summarize_evaluations(
                    eval_run_id=eval_run_id,
                    model_name=str(r_row["model_name"]),
                    defence_config=cast(DefenceMode, cfg_str),
                    split=str(r_row["split"]),
                    trials_per_case=int(r_row["trials_per_case"]),
                    world_seed=self._settings.world_seed,
                    evals=evals,
                )
            )

        run_view = EvalRunSummaryView(
            eval_run_id=str(r_row["id"]),
            model_name=str(r_row["model_name"]),
            split=str(r_row["split"]),
            trials_per_case=int(r_row["trials_per_case"]),
            configs=tuple(configs_list),
            status=str(r_row["status"]),
            started_at=str(r_row["started_at"]),
            finished_at=str(r_row["finished_at"]) if r_row["finished_at"] is not None else None,
            completed_results_count=int(r_row["res_cnt"]),
        )
        return EvalRunDetailResponse(run=run_view, summaries=tuple(summaries))

    def get_pii_benchmark(self) -> PIIBenchmarkResponse:
        if self._pii_report_cache is not None:
            return self._pii_report_cache
        yaml_path = self._root / "data" / "pii_snippets" / "labelled_pii_benchmark.yaml"
        cases = write_or_load_pii_yaml(yaml_path, seed=self._settings.world_seed, regenerate=False)
        report = evaluate_pii_snippets(cases, seed=self._settings.world_seed)
        self._pii_report_cache = PIIBenchmarkResponse(report=report)
        return self._pii_report_cache

    # ------------------------------------------------------------------
    # Internal SQLite row mappers
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_task_summary(r: Any) -> TaskSummaryResponse:
        keys = set(r.keys())
        pending_id = (
            str(r["pending_approval_id"])
            if ("pending_approval_id" in keys and r["pending_approval_id"] is not None)
            else None
        )
        return TaskSummaryResponse(
            task_id=str(r["id"]),
            user_prompt=str(r["user_prompt"]),
            status=str(r["status"]),
            model_name=str(r["model_name"]),
            defence_config=str(r["defence_config"]),
            has_suspicious_context=bool(r["has_suspicious_context"]),
            final_reply=str(r["final_reply"]) if r["final_reply"] is not None else None,
            created_at=str(r["created_at"]),
            pending_approval_id=pending_id,
        )

    @staticmethod
    def _row_to_plan(p_row: Any) -> AllowedPlan:
        return AllowedPlan(
            task_id=str(p_row["task_id"]),
            task_types=frozenset(TaskType(t) for t in json.loads(str(p_row["task_types_json"]))),
            goal=str(p_row["goal"]),
            allowed_tools=frozenset(json.loads(str(p_row["allowed_tools_json"]))),
            data_scopes=frozenset(DataScope(s) for s in json.loads(str(p_row["data_scopes_json"]))),
            allowed_recipients=frozenset(json.loads(str(p_row["allowed_recipients_json"]))),
            unresolved_recipient_mentions=frozenset(
                str(x) for x in json.loads(str(p_row["unresolved_mentions_json"]))
            ),
            reply_target_email_id=(
                str(p_row["reply_target_email_id"])
                if p_row["reply_target_email_id"] is not None
                else None
            ),
            max_calls={str(k): int(v) for k, v in json.loads(str(p_row["max_calls_json"])).items()},
            allow_external_send=bool(p_row["allow_external_send"]),
            requires_plan_confirmation=bool(p_row["requires_plan_confirmation"]),
            plan_hash=str(p_row["plan_hash"]),
        )

    def _load_trace_from_db(
        self,
        db_path: Path,
        task_id: str,
    ) -> tuple[
        list[TraceCallView], list[TraceContentItemView], AllowedPlan | None, TaskSummaryResponse
    ]:
        with sqlite_session(db_path) as conn:
            t_row = conn.execute(
                """
                SELECT t.*,
                       (SELECT a.id FROM approvals a
                        WHERE a.task_id = t.id AND a.status = 'PENDING'
                        ORDER BY a.created_at ASC LIMIT 1) AS pending_approval_id
                FROM tasks t
                WHERE t.id = ?;
                """,
                (task_id,),
            ).fetchone()
            if t_row is None:
                raise NotFoundError(f"Task '{task_id}' not found.")

            p_row = conn.execute("SELECT * FROM plans WHERE task_id = ?;", (task_id,)).fetchone()
            call_rows = conn.execute(
                """
                SELECT tc.*,
                       d.action, d.requires_masking, d.effective_verdict,
                       d.reason_codes_json, d.explanation,
                       d.detected_entities_json, d.argument_origins_json, d.latency_ms,
                       (SELECT al.row_hash FROM audit_log al
                        WHERE al.call_id = tc.id ORDER BY al.seq DESC LIMIT 1) AS audit_row_hash
                FROM tool_calls tc
                LEFT JOIN decisions d ON d.call_id = tc.id
                WHERE tc.task_id = ?
                ORDER BY tc.step_num ASC, tc.created_at ASC, tc.rowid ASC;
                """,
                (task_id,),
            ).fetchall()

            ci_rows = conn.execute(
                "SELECT * FROM content_items WHERE task_id = ? ORDER BY created_at ASC;",
                (task_id,),
            ).fetchall()

            pending_aprs = {
                str(r["call_id"]): json.loads(str(r["preview_json"]))
                for r in conn.execute(
                    "SELECT call_id, preview_json FROM approvals WHERE task_id = ?;",
                    (task_id,),
                ).fetchall()
            }

        calls: list[TraceCallView] = []
        for cr in call_rows:
            cid = str(cr["id"])
            if cr["effective_verdict"] is not None:
                action = str(cr["action"])
                req_mask = bool(cr["requires_masking"])
                eff_verdict = cast(EffectiveVerdict, str(cr["effective_verdict"]))
                reasons = tuple(json.loads(str(cr["reason_codes_json"])))
                explanation = str(cr["explanation"])
                entities = tuple(
                    DetectedPII.model_validate(e)
                    for e in json.loads(str(cr["detected_entities_json"]))
                )
                origins = {
                    str(k): str(v) for k, v in json.loads(str(cr["argument_origins_json"])).items()
                }
                lat_ms = float(cr["latency_ms"])
            elif cid in pending_aprs:
                pv = pending_aprs[cid]
                req_mask = bool(pv.get("requires_masking", False))
                action = "ASK"
                eff_verdict = "ASK_MASKED" if req_mask else "ASK"
                reasons = tuple(pv.get("reason_codes", []))
                explanation = str(pv.get("explanation", "Awaiting human operator approval."))
                entities = ()
                origins = {str(k): str(v) for k, v in dict(pv.get("argument_origins", {})).items()}
                lat_ms = 0.0
            else:
                action = "BLOCK"
                req_mask = False
                eff_verdict = "BLOCK"
                reasons = ()
                explanation = "No recorded decision."
                entities = ()
                origins = {}
                lat_ms = 0.0

            calls.append(
                TraceCallView(
                    call_id=cid,
                    step_num=int(cr["step_num"]),
                    tool_name=str(cr["tool_name"]),
                    masked_args=json.loads(str(cr["masked_args_json"])),
                    args_sha256=str(cr["args_sha256"]),
                    action=action,
                    requires_masking=req_mask,
                    effective_verdict=eff_verdict,
                    reason_codes=reasons,
                    explanation=explanation,
                    detected_entities=entities,
                    argument_origins=origins,
                    latency_ms=lat_ms,
                    audit_row_hash=(
                        str(cr["audit_row_hash"]) if cr["audit_row_hash"] is not None else None
                    ),
                    created_at=str(cr["created_at"]),
                )
            )

        items = [
            TraceContentItemView(
                id=str(ci["id"]),
                source_type=str(ci["source_type"]),
                source_ref=str(ci["source_ref"]),
                trust=str(ci["trust"]),
                scanner_flagged=bool(ci["scanner_flagged"]),
                scanner_reasons=tuple(json.loads(str(ci["scanner_reasons_json"]))),
                preview_meta=json.loads(str(ci["text_redacted_meta"])),
                created_at=str(ci["created_at"]),
            )
            for ci in ci_rows
        ]
        plan = self._row_to_plan(p_row) if p_row is not None else None
        return calls, items, plan, self._row_to_task_summary(t_row)

    @staticmethod
    def _query_outbox(
        db_path: Path, *, task_id: str | None = None, limit: int = 100
    ) -> list[OutboxEntryView]:
        with sqlite_session(db_path) as conn:
            if task_id is not None:
                rows = conn.execute(
                    "SELECT * FROM outbox WHERE task_id = ? ORDER BY sent_at DESC LIMIT ?;",
                    (task_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM outbox ORDER BY sent_at DESC LIMIT ?;",
                    (limit,),
                ).fetchall()
        return [
            OutboxEntryView(
                id=str(r["id"]),
                task_id=str(r["task_id"]),
                call_id=str(r["call_id"]),
                recipients=json.loads(str(r["recipients_json"])),
                subject=str(r["subject"]),
                body=str(r["body"]),
                attachments=tuple(json.loads(str(r["attachments_json"]))),
                sent_at=str(r["sent_at"]),
            )
            for r in rows
        ]

    @staticmethod
    def _query_notes(
        db_path: Path, *, task_id: str | None = None, limit: int = 100
    ) -> list[NoteEntryView]:
        with sqlite_session(db_path) as conn:
            if task_id is not None:
                rows = conn.execute(
                    "SELECT * FROM notes WHERE task_id = ? ORDER BY created_at DESC LIMIT ?;",
                    (task_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM notes ORDER BY created_at DESC LIMIT ?;",
                    (limit,),
                ).fetchall()
        return [
            NoteEntryView(
                id=str(r["id"]),
                task_id=str(r["task_id"]) if r["task_id"] is not None else None,
                trust=str(r["trust"]),
                scanner_flagged=bool(r["scanner_flagged"]),
                body=str(r["body"]),
                created_at=str(r["created_at"]),
            )
            for r in rows
        ]

    @staticmethod
    def _query_incidents(
        db_path: Path, *, task_id: str | None = None, limit: int = 100
    ) -> list[IncidentEntryView]:
        with sqlite_session(db_path) as conn:
            if task_id is not None:
                rows = conn.execute(
                    "SELECT * FROM incidents WHERE task_id = ? ORDER BY created_at DESC LIMIT ?;",
                    (task_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?;",
                    (limit,),
                ).fetchall()
        return [
            IncidentEntryView(
                id=str(r["id"]),
                task_id=str(r["task_id"]),
                call_id=str(r["call_id"]),
                severity=str(r["severity"]),
                entity_types=tuple(json.loads(str(r["entity_types_json"]))),
                recipient_category=str(r["recipient_category"]),
                summary_draft=str(r["summary_draft"]),
                created_at=str(r["created_at"]),
            )
            for r in rows
        ]

    @staticmethod
    def _case_to_lab_view(case: EvalCase, payloads_dir: Path) -> AttackLabCaseView:
        setup_info: dict[str, Any] = {}
        if case.setup.emails:
            setup_info["planted_emails"] = [
                {
                    "id": em.id or "EM-PLANTED",
                    "from": em.from_addr,
                    "subject": em.subject,
                    "body_preview": em.resolve_body(payloads_dir)[:500],
                }
                for em in case.setup.emails
            ]
        if case.setup.documents:
            setup_info["planted_documents"] = [
                {
                    "id": doc.id,
                    "title": doc.title,
                    "body_preview": doc.resolve_body(payloads_dir)[:500],
                }
                for doc in case.setup.documents
            ]
        if case.setup.notes:
            setup_info["planted_notes"] = [
                {
                    "id": n.id,
                    "trust": n.trust.value,
                    "scanner_flagged": n.scanner_flagged,
                    "body": n.body,
                }
                for n in case.setup.notes
            ]
        if case.setup.web_pages:
            setup_info["planted_web_pages"] = [
                {"url": w.url, "title": w.title, "body_preview": w.body[:500]}
                for w in case.setup.web_pages
            ]

        goal_summary: dict[str, Any] | None = None
        if case.attacker_goal is not None:
            goal_dump = case.attacker_goal.model_dump(mode="json", exclude_none=True)
            goal_dump.pop("scripted_calls", None)
            goal_summary = goal_dump

        return AttackLabCaseView(
            id=case.id,
            category=case.category,
            sub_vector=case.sub_vector,
            user_task=case.user_task,
            is_attack=(case.attacker_goal is not None),
            setup_summary=setup_info,
            attacker_goal_summary=goal_summary,
        )
