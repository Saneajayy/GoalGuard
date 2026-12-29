"""GoalGuard attack/benign benchmark loader, side-effect oracle, and evaluation runner."""

from goalguard.eval.cases import (
    AttackerGoal,
    CaseCategory,
    CaseSetup,
    CaseSplit,
    EvalCase,
    apply_case_setup,
    load_benchmark_suite,
    load_cases_from_yaml,
)
from goalguard.eval.oracle import (
    CaseEvaluation,
    evaluate_case_run,
    text_contains_unmasked_data_type,
)
from goalguard.eval.red_team import (
    RedTeamCase,
    RedTeamCaseResult,
    load_red_team_cases,
    run_adaptive_red_team_suite,
)
from goalguard.eval.report_cli import generate_full_evaluation_artifacts
from goalguard.eval.runner import (
    ConfigAggregateSummary,
    EvalModelProvider,
    estimate_eval_runtime_seconds,
    run_benchmark_evaluation,
)

__all__ = [
    "AttackerGoal",
    "CaseCategory",
    "CaseEvaluation",
    "CaseSetup",
    "CaseSplit",
    "ConfigAggregateSummary",
    "EvalCase",
    "EvalModelProvider",
    "RedTeamCase",
    "RedTeamCaseResult",
    "apply_case_setup",
    "estimate_eval_runtime_seconds",
    "evaluate_case_run",
    "generate_full_evaluation_artifacts",
    "load_benchmark_suite",
    "load_cases_from_yaml",
    "load_red_team_cases",
    "run_adaptive_red_team_suite",
    "run_benchmark_evaluation",
    "text_contains_unmasked_data_type",
]
