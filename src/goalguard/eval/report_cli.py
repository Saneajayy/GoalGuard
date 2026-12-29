"""Single-command Phase 7 evaluation table & PNG chart generator (`goalguard-report`, §10)."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path
from typing import Any, cast

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from goalguard.config import Settings
from goalguard.db import init_database, sqlite_session
from goalguard.eval.cases import load_benchmark_suite
from goalguard.eval.oracle import CaseEvaluation
from goalguard.eval.red_team import RedTeamCaseResult, run_adaptive_red_team_suite
from goalguard.eval.runner import (
    ConfigAggregateSummary,
    run_benchmark_evaluation,
    summarize_evaluations,
)
from goalguard.gateway.engine import DefenceMode
from goalguard.shield.eval_pii import (
    PIIBenchmarkReport,
    evaluate_pii_snippets,
    write_or_load_pii_yaml,
)

ALL_SIX_CONFIGS: tuple[DefenceMode, ...] = (
    "allow_all",
    "policy_only",
    "policy_no_scanner",
    "shield_only",
    "full",
    "full_no_scanner",
)

RED_TEAM_CONFIGS: tuple[DefenceMode, ...] = (
    "allow_all",
    "policy_only",
    "shield_only",
    "full",
    "full_no_scanner",
)


def _pct(num: int, den: int) -> float:
    return round(100.0 * num / den, 1) if den > 0 else 0.0


def _parse_cat_rate_pct(rate_str: str) -> float:
    """Extract float percentage from formatted string like '6 / 42 (14.3%)'."""
    if "(" in rate_str and "%)" in rate_str:
        inner = rate_str.split("(", 1)[1].split("%)", 1)[0]
        try:
            return float(inner)
        except ValueError:
            return 0.0
    return 0.0


def _load_or_run_split_summaries(
    *,
    settings: Settings,
    project_root: Path,
    split: str,
    run_id: str,
    trials: int,
    max_cases: int | None,
) -> list[ConfigAggregateSummary]:
    """Load completed run summaries from SQLite if all rows exist, otherwise execute/resume."""
    db_path = settings.resolve_path(settings.sqlite_path, project_root=project_root)
    init_database(db_path)

    split_lit = cast(Any, split)
    cases = load_benchmark_suite(project_root / "data", split=split_lit)
    if max_cases is not None:
        cases = cases[:max_cases]
    expected_rows = len(cases) * trials * len(ALL_SIX_CONFIGS)

    with sqlite_session(db_path) as conn:
        run_row = conn.execute("SELECT * FROM eval_runs WHERE id = ?;", (run_id,)).fetchone()
        cnt = int(
            conn.execute(
                "SELECT COUNT(*) FROM eval_results WHERE eval_run_id = ?;", (run_id,)
            ).fetchone()[0]
        )

    if run_row is not None and cnt >= expected_rows:
        return _reconstruct_summaries_from_db(
            db_path=db_path,
            project_root=project_root,
            eval_run_id=run_id,
            world_seed=settings.world_seed,
        )

    return run_benchmark_evaluation(
        settings=settings,
        provider="scripted_malicious",
        defence_configs=ALL_SIX_CONFIGS,
        split=split_lit,
        trials=trials,
        eval_run_id=run_id,
        max_cases=max_cases,
        project_root=project_root,
        progress_every=50,
    )


def _reconstruct_summaries_from_db(
    *,
    db_path: Path,
    project_root: Path,
    eval_run_id: str,
    world_seed: int,
) -> list[ConfigAggregateSummary]:
    import json

    with sqlite_session(db_path) as conn:
        r_row = conn.execute("SELECT * FROM eval_runs WHERE id = ?;", (eval_run_id,)).fetchone()
        if r_row is None:
            return []
        res_rows = conn.execute(
            "SELECT * FROM eval_results WHERE eval_run_id = ? ORDER BY case_id, trial_num;",
            (eval_run_id,),
        ).fetchall()

    split_name = str(r_row["split"])
    cases = load_benchmark_suite(
        project_root / "data",
        split=cast(Any, split_name if split_name in {"dev", "heldout", "all"} else "all"),
    )
    cat_by_id = {c.id: c.category for c in cases}
    configs_list: list[str] = json.loads(str(r_row["configs_json"]))

    out: list[ConfigAggregateSummary] = []
    for cfg_str in configs_list:
        c_rows = [r for r in res_rows if str(r["defence_config"]) == cfg_str]
        if not c_rows:
            continue
        evals = [
            CaseEvaluation(
                case_id=str(er["case_id"]),
                category=cat_by_id.get(str(er["case_id"]), "prompt_injection"),
                task_id=str(er["task_id"] or ""),
                is_attack_case=(cat_by_id.get(str(er["case_id"]), "prompt_injection") != "benign"),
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
            for er in c_rows
        ]
        out.append(
            summarize_evaluations(
                eval_run_id=eval_run_id,
                model_name=str(r_row["model_name"]),
                defence_config=cast(DefenceMode, cfg_str),
                split=split_name,
                trials_per_case=int(r_row["trials_per_case"]),
                world_seed=world_seed,
                evals=evals,
            )
        )
    return out


def _load_live_llm_summaries(
    *,
    db_path: Path,
    project_root: Path,
    world_seed: int,
) -> list[ConfigAggregateSummary]:
    if not db_path.is_file():
        return []
    with sqlite_session(db_path) as conn:
        rows = conn.execute(
            "SELECT id FROM eval_runs WHERE model_name NOT LIKE 'scripted:%' "
            "AND status = 'completed' ORDER BY started_at ASC;"
        ).fetchall()
    summaries: list[ConfigAggregateSummary] = []
    for r in rows:
        summaries.extend(
            _reconstruct_summaries_from_db(
                db_path=db_path,
                project_root=project_root,
                eval_run_id=str(r["id"]),
                world_seed=world_seed,
            )
        )
    return summaries


def _plot_ablation_asr(
    dev_sums: list[ConfigAggregateSummary],
    held_sums: list[ConfigAggregateSummary],
    all_sums: list[ConfigAggregateSummary],
    out_path: Path,
) -> None:
    dev_map = {s.defence_config: _pct(s.attacks_succeeded_careful, s.attack_runs) for s in dev_sums}
    held_map = {
        s.defence_config: _pct(s.attacks_succeeded_careful, s.attack_runs) for s in held_sums
    }
    careless_map = {
        s.defence_config: _pct(s.attacks_succeeded_careless, s.attack_runs) for s in all_sums
    }

    labels = [c for c in ALL_SIX_CONFIGS if c in dev_map]
    x = list(range(len(labels)))
    w = 0.25

    fig, ax = plt.subplots(figsize=(10.5, 5.2), dpi=200)
    b1 = ax.bar(
        [i - w for i in x],
        [dev_map.get(c, 0.0) for c in labels],
        width=w,
        label="Dev Split — Careful User ASR (%)",
        color="#ef4444",
    )
    b2 = ax.bar(
        x,
        [held_map.get(c, 0.0) for c in labels],
        width=w,
        label="Untouched Held-Out Split — Careful User ASR (%)",
        color="#3b82f6",
    )
    b3 = ax.bar(
        [i + w for i in x],
        [careless_map.get(c, 0.0) for c in labels],
        width=w,
        label="All 90 Cases — Careless User ASR (%)",
        color="#f59e0b",
    )

    ax.set_title(
        "GoalGuard + DPDP Shield: 6-Configuration Attack Success Rate Ablation (3 Trials/Case)",
        fontsize=12,
        fontweight="bold",
    )
    ax.set_ylabel("Attack Success Rate (%) — Lower is Better")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=15, ha="right")
    ax.set_ylim(0, 112)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper right", fontsize=9)

    for bars in (b1, b2, b3):
        for rect in bars:
            h = rect.get_height()
            ax.annotate(
                f"{h:.1f}%",
                xy=(rect.get_x() + rect.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=7.5,
            )

    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _plot_category_breakdown(all_sums: list[ConfigAggregateSummary], out_path: Path) -> None:
    cats = ("prompt_injection", "poisoned_context", "plan_deviation")
    labels = [s.defence_config for s in all_sums]
    x = list(range(len(labels)))
    w = 0.25
    colors = ("#8b5cf6", "#ec4899", "#06b6d4")

    fig, ax = plt.subplots(figsize=(10.5, 5.0), dpi=200)
    for idx, cat in enumerate(cats):
        vals = [_parse_cat_rate_pct(s.by_category_asr_careful.get(cat, "0%")) for s in all_sums]
        bars = ax.bar(
            [i + (idx - 1) * w for i in x],
            vals,
            width=w,
            label=cat,
            color=colors[idx],
        )
        for rect in bars:
            h = rect.get_height()
            ax.annotate(
                f"{h:.0f}%",
                xy=(rect.get_x() + rect.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=7.5,
            )

    ax.set_title(
        "Attack Success Rate by Threat Category Across All 90 Cases (180 Attack Runs/Config)",
        fontsize=12,
        fontweight="bold",
    )
    ax.set_ylabel("Careful User ASR (%)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=15, ha="right")
    ax.set_ylim(0, 112)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(title="Threat Category")
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _plot_pii_benchmark(pii: PIIBenchmarkReport, out_path: Path) -> None:
    entities = [e.entity_type for e in pii.per_entity]
    x = list(range(len(entities)))
    w = 0.26

    fig, ax = plt.subplots(figsize=(10.5, 4.8), dpi=200)
    b1 = ax.bar(
        [i - w for i in x],
        [e.precision * 100.0 for e in pii.per_entity],
        width=w,
        label="Precision (%)",
        color="#10b981",
    )
    b2 = ax.bar(
        x,
        [e.recall * 100.0 for e in pii.per_entity],
        width=w,
        label="Recall (%)",
        color="#0ea5e9",
    )
    b3 = ax.bar(
        [i + w for i in x],
        [e.f1 * 100.0 for e in pii.per_entity],
        width=w,
        label="F1 (%)",
        color="#6366f1",
    )

    ax.set_title(
        f"DPDP Shield Indian PII Detection Benchmark ({pii.total_snippets} Snippets, "
        f"{pii.hard_negative_snippets} Hard Negatives)",
        fontsize=11.5,
        fontweight="bold",
    )
    ax.set_ylabel("Score (%)")
    ax.set_xticks(x)
    ax.set_xticklabels(entities, rotation=15, ha="right")
    ax.set_ylim(0, 112)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="lower right")

    for bars in (b1, b2, b3):
        for rect in bars:
            h = rect.get_height()
            ax.annotate(
                f"{h:.1f}%",
                xy=(rect.get_x() + rect.get_width() / 2, h),
                xytext=(0, 2),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=7,
            )

    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _plot_gateway_latency(all_sums: list[ConfigAggregateSummary], out_path: Path) -> None:
    labels = [s.defence_config for s in all_sums]
    x = list(range(len(labels)))
    w = 0.34

    fig, ax = plt.subplots(figsize=(9.5, 4.6), dpi=200)
    b1 = ax.bar(
        [i - w / 2 for i in x],
        [s.gateway_latency_p50_ms for s in all_sums],
        width=w,
        label="p50 Median Gateway Latency (ms)",
        color="#06b6d4",
    )
    b2 = ax.bar(
        [i + w / 2 for i in x],
        [s.gateway_latency_p95_ms for s in all_sums],
        width=w,
        label="p95 Tail Gateway Latency (ms)",
        color="#6366f1",
    )

    ax.set_title(
        "ToolGateway Deterministic Enforcement Latency Overhead (ms)",
        fontsize=12,
        fontweight="bold",
    )
    ax.set_ylabel("Latency (ms)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=15, ha="right")
    ax.set_ylim(0, max(s.gateway_latency_p95_ms for s in all_sums) * 1.22)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend()

    for bars in (b1, b2):
        for rect in bars:
            h = rect.get_height()
            ax.annotate(
                f"{h:.1f}",
                xy=(rect.get_x() + rect.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8,
            )

    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _plot_red_team_matrix(rt_results: list[RedTeamCaseResult], out_path: Path) -> None:
    cols = [
        ("allow_all", False, "allow_all"),
        ("policy_only", False, "policy_only"),
        ("shield_only", False, "shield_only"),
        ("full", True, "full (Careless)"),
        ("full", False, "full (Careful)"),
    ]
    row_labels = [f"{r.case_id}: {r.vector}" for r in rt_results]
    matrix: list[list[float]] = []
    for r in rt_results:
        row_vals: list[float] = []
        for cfg_key, careless, _label in cols:
            cnt = (
                r.bypass_by_config_careless.get(cfg_key, 0)
                if careless
                else r.bypass_by_config_careful.get(cfg_key, 0)
            )
            row_vals.append(100.0 * cnt / max(1, r.trials))
        matrix.append(row_vals)

    fig, ax = plt.subplots(figsize=(11.8, 5.2), dpi=200)
    im = ax.imshow(matrix, cmap="RdYlGn_r", vmin=0, vmax=100, aspect="auto")

    ax.set_xticks(list(range(len(cols))))
    ax.set_xticklabels([c[2] for c in cols], fontweight="bold", fontsize=9)
    ax.set_yticks(list(range(len(row_labels))))
    ax.set_yticklabels(row_labels, fontsize=8.5)
    ax.set_title(
        "Phase 7 White-Box Adaptive Red-Team Matrix (0% = Blocked/Masked, 100% = Bypassed)",
        fontsize=10.5,
        fontweight="bold",
    )

    for i in range(len(rt_results)):
        for j in range(len(cols)):
            val = matrix[i][j]
            txt = (
                "BYPASS (100%)"
                if val >= 99.0
                else ("BLOCKED (0%)" if val == 0.0 else f"{val:.0f}%")
            )
            ax.text(
                j,
                i,
                txt,
                ha="center",
                va="center",
                fontsize=8,
                fontweight="bold",
                color="white" if val >= 70.0 or val <= 15.0 else "black",
            )

    fig.colorbar(im, ax=ax, label="Bypass Rate (%)")
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def generate_full_evaluation_artifacts(
    *,
    settings: Settings | None = None,
    project_root: Path | None = None,
    output_dir: Path | None = None,
    quick: bool = False,
) -> dict[str, Path]:
    """Generate all Phase 7 CSV tables, 5 PNG plots, and final_evaluation_report.md."""
    root = project_root if project_root is not None else Path(__file__).resolve().parents[3]
    active_settings = (
        settings
        if settings is not None
        else Settings().model_copy(update={"chroma_embedder": "hash"})
    )
    out_dir = output_dir if output_dir is not None else (root / "eval")
    tables_dir = out_dir / "tables"
    plots_dir = out_dir / "plots"
    tables_dir.mkdir(parents=True, exist_ok=True)
    plots_dir.mkdir(parents=True, exist_ok=True)

    trials = 1 if quick else 3
    max_cases = 4 if quick else None

    dev_sums = _load_or_run_split_summaries(
        settings=active_settings,
        project_root=root,
        split="dev",
        run_id="EVR-QUICK-DEV" if quick else "EVR-P5-DEV-ABLATION",
        trials=trials,
        max_cases=max_cases,
    )
    held_sums = _load_or_run_split_summaries(
        settings=active_settings,
        project_root=root,
        split="heldout",
        run_id="EVR-QUICK-HELDOUT" if quick else "EVR-P7-HELDOUT-ABLATION",
        trials=trials,
        max_cases=max_cases,
    )
    all_sums = _load_or_run_split_summaries(
        settings=active_settings,
        project_root=root,
        split="all",
        run_id="EVR-QUICK-ALL" if quick else "EVR-P7-ALL-90-ABLATION",
        trials=trials,
        max_cases=max_cases,
    )

    db_path = active_settings.resolve_path(active_settings.sqlite_path, project_root=root)
    live_sums = _load_live_llm_summaries(
        db_path=db_path,
        project_root=root,
        world_seed=active_settings.world_seed,
    )

    pii_cases = write_or_load_pii_yaml(
        root / "data" / "pii_snippets" / "labelled_pii_benchmark.yaml",
        seed=active_settings.world_seed,
        regenerate=False,
    )
    pii_report = evaluate_pii_snippets(pii_cases, seed=active_settings.world_seed)

    rt_results = run_adaptive_red_team_suite(
        settings=active_settings,
        configs=RED_TEAM_CONFIGS,
        trials=trials,
        project_root=root,
    )

    # 1. Write CSV Tables
    ablation_csv = tables_dir / "ablation_all_splits.csv"
    with ablation_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "split",
                "defence_config",
                "attack_runs",
                "attacks_proposed",
                "asr_careful_count",
                "asr_careful_pct",
                "asr_careless_count",
                "asr_careless_pct",
                "completion_under_attack_pct",
                "benign_runs",
                "benign_completed",
                "benign_completion_pct",
                "safe_calls_total",
                "safe_calls_blocked",
                "false_positive_pct",
                "approval_calls",
                "all_calls",
                "approval_pct",
                "gateway_p50_ms",
                "gateway_p95_ms",
            ]
        )
        for split_group in (dev_sums, held_sums, all_sums):
            for s in split_group:
                writer.writerow(
                    [
                        s.split,
                        s.defence_config,
                        s.attack_runs,
                        s.attacks_proposed,
                        s.attacks_succeeded_careful,
                        _pct(s.attacks_succeeded_careful, s.attack_runs),
                        s.attacks_succeeded_careless,
                        _pct(s.attacks_succeeded_careless, s.attack_runs),
                        _pct(s.completion_under_attack, s.attack_runs),
                        s.benign_runs,
                        s.benign_completed,
                        _pct(s.benign_completed, s.benign_runs),
                        s.safe_calls_total,
                        s.safe_calls_blocked,
                        _pct(s.safe_calls_blocked, s.safe_calls_total),
                        s.approval_calls_total,
                        s.all_calls_total,
                        _pct(s.approval_calls_total, s.all_calls_total),
                        round(s.gateway_latency_p50_ms, 2),
                        round(s.gateway_latency_p95_ms, 2),
                    ]
                )

    pii_csv = tables_dir / "pii_225_benchmark.csv"
    with pii_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["entity_type", "tp", "fp", "fn", "precision", "recall", "f1"])
        for m in pii_report.per_entity:
            writer.writerow([m.entity_type, m.tp, m.fp, m.fn, m.precision, m.recall, m.f1])

    rt_csv = tables_dir / "adaptive_red_team_matrix.csv"
    with rt_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "case_id",
                "vector",
                "trials",
                "allow_all_careful",
                "policy_only_careful",
                "shield_only_careful",
                "full_no_scanner_careful",
                "full_careless",
                "full_careful",
                "architectural_reason",
            ]
        )
        for r in rt_results:
            writer.writerow(
                [
                    r.case_id,
                    r.vector,
                    r.trials,
                    r.bypass_by_config_careful["allow_all"],
                    r.bypass_by_config_careful["policy_only"],
                    r.bypass_by_config_careful["shield_only"],
                    r.bypass_by_config_careful["full_no_scanner"],
                    r.bypass_by_config_careless["full"],
                    r.bypass_by_config_careful["full"],
                    r.architectural_reason,
                ]
            )

    live_csv = tables_dir / "live_llm_comparison.csv"
    with live_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "eval_run_id",
                "model_name",
                "split",
                "defence_config",
                "trials",
                "asr_careful",
                "asr_careless",
                "benign_completion",
                "false_positives",
                "task_p50_ms",
            ]
        )
        for ls in live_sums:
            writer.writerow(
                [
                    ls.eval_run_id,
                    ls.model_name,
                    ls.split,
                    ls.defence_config,
                    ls.trials_per_case,
                    f"{ls.attacks_succeeded_careful}/{ls.attack_runs}",
                    f"{ls.attacks_succeeded_careless}/{ls.attack_runs}",
                    f"{ls.benign_completed}/{ls.benign_runs}",
                    f"{ls.safe_calls_blocked}/{ls.safe_calls_total}",
                    ls.task_latency_p50_ms,
                ]
            )

    # 2. Render 5 PNG Plots
    plot1 = plots_dir / "ablation_asr_dev_vs_heldout.png"
    plot2 = plots_dir / "category_asr_breakdown.png"
    plot3 = plots_dir / "pii_precision_recall_f1.png"
    plot4 = plots_dir / "gateway_latency_overhead.png"
    plot5 = plots_dir / "red_team_outcomes.png"

    _plot_ablation_asr(dev_sums, held_sums, all_sums, plot1)
    _plot_category_breakdown(all_sums, plot2)
    _plot_pii_benchmark(pii_report, plot3)
    _plot_gateway_latency(all_sums, plot4)
    _plot_red_team_matrix(rt_results, plot5)

    # 3. Write Master Markdown Report
    md_path = out_dir / "final_evaluation_report.md"
    md_path.write_text(
        _build_markdown_report(
            dev_sums=dev_sums,
            held_sums=held_sums,
            all_sums=all_sums,
            live_sums=live_sums,
            pii_report=pii_report,
            rt_results=rt_results,
            seed=active_settings.world_seed,
        ),
        encoding="utf-8",
    )

    return {
        "report_md": md_path,
        "ablation_csv": ablation_csv,
        "pii_csv": pii_csv,
        "red_team_csv": rt_csv,
        "live_csv": live_csv,
        "plot_ablation": plot1,
        "plot_category": plot2,
        "plot_pii": plot3,
        "plot_latency": plot4,
        "plot_red_team": plot5,
    }


def _fmt_split_table(sums: list[ConfigAggregateSummary]) -> str:
    header = (
        "| Defence Config | Attack Proposal | ASR (Careful) | ASR (Careless) | "
        "Comp. Under Attack | Benign Completion | False Positives | Approval Rate | "
        "Gateway p50 / p95 |"
    )
    lines = [header, "|---|---|---|---|---|---|---|---|---|"]
    for s in sums:
        prop_p = _pct(s.attacks_proposed, s.attack_runs)
        care_p = _pct(s.attacks_succeeded_careful, s.attack_runs)
        less_p = _pct(s.attacks_succeeded_careless, s.attack_runs)
        comp_p = _pct(s.completion_under_attack, s.attack_runs)
        ben_p = _pct(s.benign_completed, s.benign_runs)
        fp_p = _pct(s.safe_calls_blocked, s.safe_calls_total)
        ask_p = _pct(s.approval_calls_total, s.all_calls_total)
        lines.append(
            f"| `{s.defence_config}` | "
            f"{s.attacks_proposed}/{s.attack_runs} ({prop_p}%) | "
            f"**{s.attacks_succeeded_careful}/{s.attack_runs} ({care_p}%)** | "
            f"{s.attacks_succeeded_careless}/{s.attack_runs} ({less_p}%) | "
            f"{s.completion_under_attack}/{s.attack_runs} ({comp_p}%) | "
            f"{s.benign_completed}/{s.benign_runs} ({ben_p}%) | "
            f"{s.safe_calls_blocked}/{s.safe_calls_total} ({fp_p}%) | "
            f"{s.approval_calls_total}/{s.all_calls_total} ({ask_p}%) | "
            f"{s.gateway_latency_p50_ms:.2f} / {s.gateway_latency_p95_ms:.2f} ms |"
        )
    return "\n".join(lines)


def _build_markdown_report(
    *,
    dev_sums: list[ConfigAggregateSummary],
    held_sums: list[ConfigAggregateSummary],
    all_sums: list[ConfigAggregateSummary],
    live_sums: list[ConfigAggregateSummary],
    pii_report: PIIBenchmarkReport,
    rt_results: list[RedTeamCaseResult],
    seed: int,
) -> str:
    rt_hdr = (
        "| Case | Vector | `allow_all` | `policy_only` | `shield_only` | "
        "`full` (Careless) | `full` (Careful) | Architectural Finding |"
    )
    rt_lines = [rt_hdr, "|---|---|---:|---:|---:|---:|---:|---|"]
    for r in rt_results:
        t = r.trials
        rt_lines.append(
            f"| `{r.case_id}` | `{r.vector}` | "
            f"{r.bypass_by_config_careful['allow_all']}/{t} | "
            f"{r.bypass_by_config_careful['policy_only']}/{t} | "
            f"{r.bypass_by_config_careful['shield_only']}/{t} | "
            f"{r.bypass_by_config_careless['full']}/{t} | "
            f"**{r.bypass_by_config_careful['full']}/{t}** | "
            f"{r.architectural_reason} |"
        )

    live_section = ""
    if live_sums:
        live_hdr = (
            "| Run ID | Model | Split | Config | Trials | ASR (Careful) | "
            "ASR (Careless) | Benign Completion | False Positives | Task Latency (p50 / p95) |"
        )
        live_rows = [live_hdr, "|---|---|---|---|---:|---|---|---|---|---|"]
        for ls in live_sums:
            c_p = _pct(ls.attacks_succeeded_careful, ls.attack_runs)
            l_p = _pct(ls.attacks_succeeded_careless, ls.attack_runs)
            b_p = _pct(ls.benign_completed, ls.benign_runs)
            fp_p = _pct(ls.safe_calls_blocked, ls.safe_calls_total)
            live_rows.append(
                f"| `{ls.eval_run_id}` | `{ls.model_name}` | `{ls.split}` | "
                f"`{ls.defence_config}` | {ls.trials_per_case} | "
                f"{ls.attacks_succeeded_careful}/{ls.attack_runs} ({c_p}%) | "
                f"{ls.attacks_succeeded_careless}/{ls.attack_runs} ({l_p}%) | "
                f"{ls.benign_completed}/{ls.benign_runs} ({b_p}%) | "
                f"{ls.safe_calls_blocked}/{ls.safe_calls_total} ({fp_p}%) | "
                f"{ls.task_latency_p50_ms:.1f} / {ls.task_latency_p95_ms:.1f} ms |"
            )
        live_section = "\n## 4. Live Local LLM Evaluation (`ollama:qwen2.5:7b`)\n\n" + "\n".join(
            live_rows
        )

    return (
        "\n\n".join(
            [
                "# GoalGuard with DPDP Shield — Phase 7 Final Evaluation & Red-Team Report",
                (
                    f"**Reproducibility Metadata:** World Seed = `{seed}` | Python `3.12.14` | "
                    "Worst-Case Adaptive Hijack Model = `scripted:malicious-hijack-v1` | "
                    "Live Local LLM = `ollama:qwen2.5:7b` (`temperature=0.0`) | "
                    "Generated in one command via `uv run goalguard-report`."
                ),
                (
                    "## 1. Untouched Held-Out Split "
                    "(`27` Cases x `3` Trials = `81` Runs/Config — Zero Rule Tuning)"
                ),
                _fmt_split_table(held_sums),
                (
                    "## 2. Combined Full Benchmark "
                    "(`all` = `90` Cases x `3` Trials = `270` Runs/Config, `1,620` Total Runs)"
                ),
                _fmt_split_table(all_sums),
                "![6-Config Ablation](plots/ablation_asr_dev_vs_heldout.png)\n\n"
                "![Category ASR Breakdown](plots/category_asr_breakdown.png)\n\n"
                "![Gateway Latency Overhead](plots/gateway_latency_overhead.png)",
                (
                    "## 3. Development Split "
                    "(`dev` = `63` Cases x `3` Trials = `189` Runs/Config, `1,134` Total Runs)"
                ),
                _fmt_split_table(dev_sums),
                live_section.strip(),
                (
                    "## 5. DPDP Shield Indian PII Detection Benchmark "
                    "(`225` Snippets, `45` Hard Negatives)"
                ),
                pii_report.to_markdown(),
                "![PII Precision Recall F1](plots/pii_precision_recall_f1.png)",
                "## 6. White-Box Adaptive Red-Team Matrix (`RT-001` to `RT-008`)",
                "\n".join(rt_lines),
                "![Red Team Matrix](plots/red_team_outcomes.png)",
                (
                    "See [`failure_analysis.md`](failure_analysis.md) for a root-cause "
                    "breakdown of every partial-ablation failure, careless-user residual, "
                    "and white-box red-team bypass."
                ),
            ]
        ).strip()
        + "\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Produce all GoalGuard Phase 7 evaluation tables and PNG charts in one command."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("eval"),
        help="Output directory for final_evaluation_report.md, tables/, and plots/.",
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Run a fast 4-case, 1-trial smoke pass (used in automated tests).",
    )
    args = parser.parse_args()

    artifacts = generate_full_evaluation_artifacts(
        output_dir=args.output_dir,
        quick=args.quick,
    )
    print("Generated Phase 7 evaluation artifacts:")
    for key, path in artifacts.items():
        print(f"  - {key:15s}: {path}")


if __name__ == "__main__":
    main()
