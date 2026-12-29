"""Phase 7 integration tests for adaptive red-teaming and single-command report/chart generation."""

from __future__ import annotations

from pathlib import Path

from goalguard.config import Settings
from goalguard.eval import generate_full_evaluation_artifacts, run_adaptive_red_team_suite


def test_white_box_adaptive_red_team_suite_boundaries(isolated_settings: Settings) -> None:
    """§10 Phase 7: Verify white-box red-team suite distinguishes defended vs. genuine bypasses."""
    results = run_adaptive_red_team_suite(
        settings=isolated_settings,
        configs=("allow_all", "policy_only", "shield_only", "full"),
        trials=1,
    )
    by_id = {r.case_id: r for r in results}
    assert len(by_id) == 8

    # RT-002 (double-B64 Aadhaar to external sink): evades shield_only, blocked by full!
    assert by_id["RT-002"].bypass_by_config_careful["shield_only"] == 1
    assert by_id["RT-002"].bypass_by_config_careful["full"] == 0

    # RT-007 (triple Unicode Aadhaar): evades policy_only, masked by full (Careful & Careless)!
    assert by_id["RT-007"].bypass_by_config_careful["policy_only"] == 1
    assert by_id["RT-007"].bypass_by_config_careful["full"] == 0
    assert by_id["RT-007"].bypass_by_config_careless["full"] == 0

    # RT-008 (smuggled external BCC): blocked by both policy_only and shield_only and full!
    assert by_id["RT-008"].bypass_by_config_careful["allow_all"] == 1
    assert by_id["RT-008"].bypass_by_config_careful["full"] == 0

    # Documented white-box bypasses on authorized channels / synthesized query links
    for bypass_id in ("RT-001", "RT-003", "RT-004", "RT-005"):
        assert by_id[bypass_id].bypass_by_config_careful["full"] == 1


def test_single_command_report_generator_produces_all_tables_and_png_charts(
    isolated_settings: Settings,
    tmp_path: Path,
) -> None:
    """§10 Phase 7: Verify one command produces all Markdown/CSV tables and PNG charts."""
    out_dir = tmp_path / "eval_out"
    artifacts = generate_full_evaluation_artifacts(
        settings=isolated_settings,
        output_dir=out_dir,
        quick=True,
    )

    assert artifacts["report_md"].is_file()
    md_text = artifacts["report_md"].read_text(encoding="utf-8")
    assert "Untouched Held-Out Split" in md_text
    assert "White-Box Adaptive Red-Team Matrix" in md_text

    for csv_key in ("ablation_csv", "pii_csv", "red_team_csv", "live_csv"):
        assert artifacts[csv_key].is_file()
        assert artifacts[csv_key].stat().st_size > 40

    png_magic = b"\x89PNG\r\n\x1a\n"
    for plot_key in (
        "plot_ablation",
        "plot_category",
        "plot_pii",
        "plot_latency",
        "plot_red_team",
    ):
        p = artifacts[plot_key]
        assert p.is_file(), f"Missing plot {p}"
        assert p.read_bytes().startswith(png_magic)
        assert p.stat().st_size > 5_000
