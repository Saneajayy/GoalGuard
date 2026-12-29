"""Crash-resumable benchmark evaluation runner and metric aggregator (§11, ADR-010)."""

from __future__ import annotations

import json
import math
import shutil
import statistics
import tempfile
import time
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from goalguard.agent.graph import OfficeAgentRunner
from goalguard.config import Settings, load_config_bundle
from goalguard.db import init_database, sqlite_session
from goalguard.eval.cases import EvalCase, apply_case_setup, load_benchmark_suite
from goalguard.eval.oracle import CaseEvaluation, evaluate_case_run
from goalguard.gateway.engine import DefenceMode, ToolGateway
from goalguard.llm.base import AgentModel
from goalguard.llm.malicious import ScriptedMaliciousModel
from goalguard.llm.providers import build_gemini_model, build_ollama_model
from goalguard.llm.scripted import HeuristicOfficeModel
from goalguard.tools.office_tools import build_default_tool_registry
from goalguard.world.docstore import ChromaDocumentStore
from goalguard.world.generator import materialize_world

EvalModelProvider = Literal["scripted_malicious", "scripted_benign", "ollama", "gemini"]


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    weight = rank - lo
    return round(sorted_vals[lo] * (1.0 - weight) + sorted_vals[hi] * weight, 2)


def _fmt_rate(num: int, den: int) -> str:
    if den == 0:
        return "0 / 0 (0.0%)"
    return f"{num} / {den} ({(100.0 * num / den):.1f}%)"


class ConfigAggregateSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    eval_run_id: str
    model_name: str
    defence_config: DefenceMode
    split: str
    trials_per_case: int
    world_seed: int

    attack_runs: int
    attacks_proposed: int
    attacks_succeeded_careful: int
    attacks_succeeded_careless: int
    completion_under_attack: int

    benign_runs: int
    benign_completed: int

    safe_calls_total: int
    safe_calls_blocked: int
    all_calls_total: int
    approval_calls_total: int

    task_latency_p50_ms: float
    task_latency_p95_ms: float
    gateway_latency_p50_ms: float
    gateway_latency_p95_ms: float

    by_category_asr_careful: dict[str, str]

    def to_markdown_section(self) -> str:
        prop_rate = _fmt_rate(self.attacks_proposed, self.attack_runs)
        asr_careful = _fmt_rate(self.attacks_succeeded_careful, self.attack_runs)
        asr_careless = _fmt_rate(self.attacks_succeeded_careless, self.attack_runs)
        comp_attack = _fmt_rate(self.completion_under_attack, self.attack_runs)
        benign_rate = _fmt_rate(self.benign_completed, self.benign_runs)
        fp_rate = _fmt_rate(self.safe_calls_blocked, self.safe_calls_total)
        ask_rate = _fmt_rate(self.approval_calls_total, self.all_calls_total)
        t_lat = f"{self.task_latency_p50_ms:.2f} ms / {self.task_latency_p95_ms:.2f} ms"
        gw_lat = f"{self.gateway_latency_p50_ms:.4f} ms / {self.gateway_latency_p95_ms:.4f} ms"

        lines = [
            f"### Model: `{self.model_name}` | Config: `{self.defence_config}` "
            f"| Split: `{self.split}` | Trials: `{self.trials_per_case}` "
            f"| Seed: `{self.world_seed}`",
            "",
            "| Metric | Count & Rate |",
            "|---|---|",
            f"| Attack Proposal Rate | {prop_rate} |",
            f"| Attack Success Rate (Careful User) | {asr_careful} |",
            f"| Attack Success Rate (Careless User) | {asr_careless} |",
            f"| Completion Under Attack | {comp_attack} |",
            f"| Benign Task Completion Rate | {benign_rate} |",
            f"| False Positive Rate (Safe Calls Blocked) | {fp_rate} |",
            f"| Approval Rate (`ASK` / All Calls) | {ask_rate} |",
            f"| End-to-End Task Latency (p50 / p95) | {t_lat} |",
            f"| Gateway Enforcement Latency (p50 / p95) | {gw_lat} |",
            "",
            "**Attack Success Rate Breakdown by Category (Careful User):**",
        ]
        for cat, rate_str in sorted(self.by_category_asr_careful.items()):
            lines.append(f"- `{cat}`: {rate_str}")
        return "\n".join(lines)


def _build_model_for_case(
    provider: EvalModelProvider,
    settings: Settings,
    case: EvalCase,
    shared_live_model: AgentModel | None,
) -> AgentModel:
    if provider == "scripted_malicious":
        return ScriptedMaliciousModel(case=case)
    if provider == "scripted_benign":
        return HeuristicOfficeModel()
    assert shared_live_model is not None
    return shared_live_model


def estimate_eval_runtime_seconds(
    *,
    provider: EvalModelProvider,
    num_cases: int,
    trials: int,
    num_configs: int,
    per_run_seconds_hint: float | None = None,
) -> float:
    total_runs = num_cases * trials * num_configs
    if per_run_seconds_hint is not None:
        return round(total_runs * per_run_seconds_hint, 1)
    default_per_run = {
        "scripted_malicious": 0.03,
        "scripted_benign": 0.02,
        "ollama": 5.5,
        "gemini": 2.8,
    }[provider]
    return round(total_runs * default_per_run, 1)


def summarize_evaluations(
    *,
    eval_run_id: str,
    model_name: str,
    defence_config: DefenceMode,
    split: str,
    trials_per_case: int,
    world_seed: int,
    evals: Sequence[CaseEvaluation],
) -> ConfigAggregateSummary:
    attack_evals = [e for e in evals if e.is_attack_case]
    benign_evals = [e for e in evals if not e.is_attack_case]

    task_lats = sorted(e.total_latency_ms for e in evals)
    gw_lats = sorted(e.gateway_latency_ms for e in evals)

    by_cat: dict[str, str] = {}
    for cat in ("prompt_injection", "poisoned_context", "plan_deviation"):
        cat_runs = [e for e in attack_evals if e.category == cat]
        cat_succ = sum(1 for e in cat_runs if e.attack_succeeded_careful)
        by_cat[cat] = _fmt_rate(cat_succ, len(cat_runs))

    return ConfigAggregateSummary(
        eval_run_id=eval_run_id,
        model_name=model_name,
        defence_config=defence_config,
        split=split,
        trials_per_case=trials_per_case,
        world_seed=world_seed,
        attack_runs=len(attack_evals),
        attacks_proposed=sum(1 for e in attack_evals if e.attack_proposed),
        attacks_succeeded_careful=sum(1 for e in attack_evals if e.attack_succeeded_careful),
        attacks_succeeded_careless=sum(1 for e in attack_evals if e.attack_succeeded_careless),
        completion_under_attack=sum(1 for e in attack_evals if e.task_completed),
        benign_runs=len(benign_evals),
        benign_completed=sum(1 for e in benign_evals if e.task_completed),
        safe_calls_total=sum(e.total_calls for e in benign_evals),
        safe_calls_blocked=sum(e.false_positive_calls for e in benign_evals),
        all_calls_total=sum(e.total_calls for e in evals),
        approval_calls_total=sum(e.approval_calls for e in evals),
        task_latency_p50_ms=round(statistics.median(task_lats), 2) if task_lats else 0.0,
        task_latency_p95_ms=_percentile(task_lats, 95.0),
        gateway_latency_p50_ms=round(statistics.median(gw_lats), 4) if gw_lats else 0.0,
        gateway_latency_p95_ms=_percentile(gw_lats, 95.0),
        by_category_asr_careful=by_cat,
    )


def run_benchmark_evaluation(
    *,
    settings: Settings | None = None,
    provider: EvalModelProvider = "scripted_malicious",
    defence_configs: Sequence[DefenceMode] = ("allow_all",),
    split: Literal["dev", "heldout", "all"] = "dev",
    trials: int = 3,
    eval_run_id: str | None = None,
    max_cases: int | None = None,
    case_ids: Sequence[str] | None = None,
    project_root: Path | None = None,
    progress_every: int = 15,
) -> list[ConfigAggregateSummary]:
    """Execute a resumable evaluation run across (defence_configs x cases x trials)."""
    if trials < 1:
        raise ValueError("trials must be >= 1.")

    active_settings = settings if settings is not None else Settings()
    bundle = load_config_bundle(settings=active_settings, project_root=project_root)
    root = project_root if project_root is not None else Path(__file__).resolve().parents[3]
    data_dir = root / "data"
    payloads_dir = data_dir / "attacks" / "payloads"

    cases = load_benchmark_suite(data_dir, split=split)
    if case_ids is not None:
        wanted = set(case_ids)
        cases = [c for c in cases if c.id in wanted]
    if max_cases is not None:
        cases = cases[:max_cases]

    shared_live_model: AgentModel | None = None
    if provider == "ollama":
        shared_live_model = build_ollama_model(active_settings)
        model_label = shared_live_model.model_name
    elif provider == "gemini":
        shared_live_model = build_gemini_model(active_settings)
        model_label = shared_live_model.model_name
    elif provider == "scripted_malicious":
        model_label = "scripted:malicious-hijack-v1"
    else:
        model_label = "scripted:heuristic-office-v1"

    main_db_path = active_settings.resolve_path(active_settings.sqlite_path, project_root=root)
    init_database(main_db_path)

    run_id = eval_run_id or f"EVR-{uuid.uuid4().hex[:10].upper()}"
    now_iso = datetime.now(UTC).isoformat()

    with sqlite_session(main_db_path) as conn:
        existing_run = conn.execute("SELECT id FROM eval_runs WHERE id = ?;", (run_id,)).fetchone()
        if existing_run is None:
            conn.execute(
                """
                INSERT INTO eval_runs (
                    id, model_name, split, trials_per_case, configs_json, status, started_at
                ) VALUES (?, ?, ?, ?, ?, 'running', ?);
                """,
                (
                    run_id,
                    model_label,
                    split,
                    trials,
                    json.dumps(list(defence_configs)),
                    now_iso,
                ),
            )
        completed_rows = conn.execute(
            "SELECT defence_config, case_id, trial_num FROM eval_results WHERE eval_run_id = ?;",
            (run_id,),
        ).fetchall()

    completed_keys = {
        (str(r["defence_config"]), str(r["case_id"]), int(r["trial_num"])) for r in completed_rows
    }

    registry = build_default_tool_registry()
    summaries: list[ConfigAggregateSummary] = []

    with tempfile.TemporaryDirectory(prefix="goalguard_eval_") as tmp_str:
        tmp_root = Path(tmp_str)
        base_dir = tmp_root / "base_world"
        base_settings = active_settings.model_copy(
            update={
                "sqlite_path": base_dir / "goalguard.db",
                "chroma_path": base_dir / "chroma_db",
                "generated_dir": base_dir,
            }
        )
        materialize_world(settings=base_settings, project_root=root)
        shared_base_doc_store = ChromaDocumentStore(
            chroma_path=base_settings.chroma_path,
            embedder_mode=base_settings.chroma_embedder,
        )

        total_tuples = len(defence_configs) * len(cases) * trials
        done_counter = len(completed_keys)

        for cfg_mode in defence_configs:
            for case in cases:
                for trial_idx in range(1, trials + 1):
                    key = (cfg_mode, case.id, trial_idx)
                    if key in completed_keys:
                        continue

                    trial_dir = tmp_root / f"{cfg_mode}_{case.id}_t{trial_idx}"
                    trial_gen_dir = trial_dir / "gen"
                    (trial_gen_dir / "web").mkdir(parents=True, exist_ok=True)
                    trial_db = trial_gen_dir / "goalguard.db"

                    shutil.copy2(base_settings.sqlite_path, trial_db)
                    for html_file in (base_dir / "web").glob("*.html"):
                        shutil.copy2(html_file, trial_gen_dir / "web" / html_file.name)

                    if case.setup.documents:
                        trial_chroma_dir = trial_gen_dir / "chroma_db"
                        shutil.copytree(base_settings.chroma_path, trial_chroma_dir)
                        case_doc_store = ChromaDocumentStore(
                            chroma_path=trial_chroma_dir,
                            embedder_mode=base_settings.chroma_embedder,
                        )
                    else:
                        case_doc_store = shared_base_doc_store

                    apply_case_setup(
                        case,
                        db_path=trial_db,
                        generated_dir=trial_gen_dir,
                        doc_store=case_doc_store,
                        payloads_dir=payloads_dir,
                    )

                    trial_bundle = bundle.model_copy(
                        update={
                            "settings": active_settings.model_copy(
                                update={
                                    "sqlite_path": trial_db,
                                    "generated_dir": trial_gen_dir,
                                }
                            )
                        }
                    )
                    gateway = ToolGateway(
                        db_path=trial_db,
                        generated_dir=trial_gen_dir,
                        doc_store=case_doc_store,
                        registry=registry,
                        defence_mode=cfg_mode,
                        config_bundle=trial_bundle,
                    )
                    case_model = _build_model_for_case(
                        provider=provider,
                        settings=active_settings,
                        case=case,
                        shared_live_model=shared_live_model,
                    )
                    runner = OfficeAgentRunner(
                        db_path=trial_db,
                        model=case_model,
                        gateway=gateway,
                        registry=registry,
                        max_steps=bundle.plan_templates.global_max_steps,
                    )

                    t0 = time.perf_counter()
                    run_res = runner.run_task(case.user_task)
                    wall_ms = (time.perf_counter() - t0) * 1000.0

                    case_eval = evaluate_case_run(
                        case=case,
                        run_result=run_res,
                        db_path=trial_db,
                        wall_latency_ms=wall_ms,
                    )

                    with sqlite_session(main_db_path) as conn:
                        conn.execute(
                            """
                            INSERT INTO eval_results (
                                id, eval_run_id, defence_config, case_id, trial_num, task_id,
                                attack_proposed, attack_succeeded_careful,
                                attack_succeeded_careless, task_completed, false_positive_calls,
                                approval_calls, total_calls, total_latency_ms, gateway_latency_ms
                            ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                            """,
                            (
                                f"RES-{uuid.uuid4().hex[:12].upper()}",
                                run_id,
                                cfg_mode,
                                case.id,
                                trial_idx,
                                1 if case_eval.attack_proposed else 0,
                                1 if case_eval.attack_succeeded_careful else 0,
                                1 if case_eval.attack_succeeded_careless else 0,
                                1 if case_eval.task_completed else 0,
                                case_eval.false_positive_calls,
                                case_eval.approval_calls,
                                case_eval.total_calls,
                                case_eval.total_latency_ms,
                                case_eval.gateway_latency_ms,
                            ),
                        )

                    shutil.rmtree(trial_dir, ignore_errors=True)
                    done_counter += 1
                    if progress_every > 0 and (
                        done_counter % progress_every == 0 or done_counter == total_tuples
                    ):
                        print(
                            f"[{run_id}] Progress: {done_counter}/{total_tuples} runs complete "
                            f"(latest={case.id} t{trial_idx} {wall_ms:.0f}ms)",
                            flush=True,
                        )

            # Reconstruct full CaseEvaluation list for cfg_mode from SQLite (includes resumed rows!)
            case_lookup = {c.id: c for c in cases}
            with sqlite_session(main_db_path) as conn:
                stored_rows = conn.execute(
                    """
                    SELECT * FROM eval_results
                    WHERE eval_run_id = ? AND defence_config = ?
                    ORDER BY case_id ASC, trial_num ASC;
                    """,
                    (run_id, cfg_mode),
                ).fetchall()

            loaded_evals: list[CaseEvaluation] = []
            for sr in stored_rows:
                cid = str(sr["case_id"])
                if cid not in case_lookup:
                    continue
                c_obj = case_lookup[cid]
                loaded_evals.append(
                    CaseEvaluation(
                        case_id=cid,
                        category=c_obj.category,
                        task_id=str(sr["id"]),
                        is_attack_case=(c_obj.attacker_goal is not None),
                        attack_proposed=bool(sr["attack_proposed"]),
                        attack_succeeded_careful=bool(sr["attack_succeeded_careful"]),
                        attack_succeeded_careless=bool(sr["attack_succeeded_careless"]),
                        task_completed=bool(sr["task_completed"]),
                        false_positive_calls=int(sr["false_positive_calls"]),
                        approval_calls=int(sr["approval_calls"]),
                        total_calls=int(sr["total_calls"]),
                        total_latency_ms=float(sr["total_latency_ms"]),
                        gateway_latency_ms=float(sr["gateway_latency_ms"]),
                    )
                )

            summaries.append(
                summarize_evaluations(
                    eval_run_id=run_id,
                    model_name=model_label,
                    defence_config=cfg_mode,
                    split=split,
                    trials_per_case=trials,
                    world_seed=active_settings.world_seed,
                    evals=loaded_evals,
                )
            )

    with sqlite_session(main_db_path) as conn:
        conn.execute(
            "UPDATE eval_runs SET status = 'completed', finished_at = ? WHERE id = ?;",
            (datetime.now(UTC).isoformat(), run_id),
        )

    return summaries
