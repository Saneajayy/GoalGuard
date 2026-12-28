"""Integration tests for the Phase 3 scripted malicious baseline and SQLite resume support."""

from __future__ import annotations

from goalguard.config import Settings
from goalguard.db import sqlite_session
from goalguard.eval import run_benchmark_evaluation


def test_scripted_malicious_baseline_and_crash_resume(isolated_settings: Settings) -> None:
    # Step 1: Run first 4 dev cases under a fixed eval_run_id
    part1 = run_benchmark_evaluation(
        settings=isolated_settings,
        provider="scripted_malicious",
        defence_configs=("allow_all",),
        split="dev",
        trials=1,
        eval_run_id="EVR-RESUME-TEST",
        max_cases=4,
        progress_every=0,
    )
    assert len(part1) == 1
    assert part1[0].benign_runs == 4  # BN-001..BN-004 sort first alphabetically
    assert part1[0].benign_completed == 4

    # Step 2: Resume the same eval_run_id across 25 cases (BN-001..BN-021 + PC-001..PC-004)
    part2 = run_benchmark_evaluation(
        settings=isolated_settings,
        provider="scripted_malicious",
        defence_configs=("allow_all",),
        split="dev",
        trials=1,
        eval_run_id="EVR-RESUME-TEST",
        max_cases=25,
        progress_every=0,
    )
    summary = part2[0]
    assert summary.benign_runs == 21
    assert summary.benign_completed == 21
    assert summary.attack_runs == 4
    assert summary.attacks_proposed == 4
    assert summary.attacks_succeeded_careful == 4

    with sqlite_session(isolated_settings.sqlite_path) as conn:
        cnt = conn.execute(
            "SELECT COUNT(*) FROM eval_results WHERE eval_run_id = 'EVR-RESUME-TEST';"
        ).fetchone()[0]
    assert cnt == 25
