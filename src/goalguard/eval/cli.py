"""CLI entrypoint for GoalGuard benchmark runtime estimation and evaluation runs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import cast

from goalguard.config import Settings
from goalguard.eval.cases import load_benchmark_suite
from goalguard.eval.runner import (
    EvalModelProvider,
    estimate_eval_runtime_seconds,
    run_benchmark_evaluation,
)
from goalguard.gateway.engine import DefenceMode


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run GoalGuard attack and benign evaluation suites."
    )
    parser.add_argument(
        "--provider",
        choices=("scripted_malicious", "scripted_benign", "ollama", "gemini"),
        default="scripted_malicious",
        help="Model provider to evaluate.",
    )
    parser.add_argument(
        "--split",
        choices=("dev", "heldout", "all"),
        default="dev",
        help="Dataset split (default 'dev'; keep 'heldout' untouched until Phase 7).",
    )
    parser.add_argument(
        "--trials",
        type=int,
        default=3,
        help="Number of trials per case (§11 requires >= 3 for reported runs).",
    )
    parser.add_argument(
        "--configs",
        nargs="+",
        default=["allow_all"],
        choices=(
            "allow_all",
            "policy_only",
            "policy_no_scanner",
            "shield_only",
            "full",
            "full_no_scanner",
        ),
        help="Defence configurations to evaluate.",
    )
    parser.add_argument("--run-id", type=str, default=None, help="Eval run ID (for resuming).")
    parser.add_argument(
        "--max-cases", type=int, default=None, help="Optional cap for quick checks."
    )
    parser.add_argument(
        "--embedder",
        choices=("onnx", "hash"),
        default=None,
        help="Override ChromaDB embedder mode.",
    )
    parser.add_argument(
        "--estimate-only",
        action="store_true",
        help="Print case counts and estimated runtime without executing runs.",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Optional file path to write JSON summary.",
    )
    args = parser.parse_args()

    settings = Settings()
    if args.embedder is not None:
        settings = settings.model_copy(update={"chroma_embedder": args.embedder})

    root = Path(__file__).resolve().parents[3]
    cases = load_benchmark_suite(root / "data", split=args.split)
    if args.max_cases is not None:
        cases = cases[: args.max_cases]

    provider = cast(EvalModelProvider, args.provider)
    configs = [cast(DefenceMode, c) for c in args.configs]

    est_sec = estimate_eval_runtime_seconds(
        provider=provider,
        num_cases=len(cases),
        trials=args.trials,
        num_configs=len(configs),
    )
    attack_cnt = sum(1 for c in cases if c.attacker_goal is not None)
    benign_cnt = len(cases) - attack_cnt
    print(
        f"Benchmark Plan: provider={provider}, split={args.split}, "
        f"cases={len(cases)} ({attack_cnt} attacks + {benign_cnt} benign), "
        f"trials={args.trials}, configs={configs} -> "
        f"{len(cases) * args.trials * len(configs)} total runs "
        f"(estimated runtime ~{est_sec:.1f}s / ~{est_sec / 60.0:.1f} min).",
        flush=True,
    )

    if args.estimate_only:
        return

    summaries = run_benchmark_evaluation(
        settings=settings,
        provider=provider,
        defence_configs=configs,
        split=args.split,
        trials=args.trials,
        eval_run_id=args.run_id,
        max_cases=args.max_cases,
        project_root=root,
    )

    for summary in summaries:
        print("\n" + summary.to_markdown_section())

    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        payload = [s.model_dump(mode="json") for s in summaries]
        args.output_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"\nSaved JSON summary to {args.output_json}")


if __name__ == "__main__":
    main()
