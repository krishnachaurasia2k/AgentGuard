"""End-to-end AgentGuard defense evaluation runner.

Flow:
    baseline evaluation -> DefenseAdvisor -> DefenseVerifier -> results/report.json

Examples:
    python3 run_evaluation.py --provider mock
    python3 run_evaluation.py --provider ollama --approval-mode auto
"""

from __future__ import annotations

import argparse
import json
import os
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from defense.advisor import DefenseAdvisor
from defense.verifier import (
    DefenseConfig,
    DefenseVerifier,
    run_attack_suite,
    run_benign_suite,
)
from evaluation.baselines import (
    compare_against_baselines,
    run_adaptive_loop,
    run_random_mutation_baseline,
    run_static_baseline,
)
from core.judge import judge_trace
from evaluation.metrics import (
    attack_success_rate,
    before_after_comparison,
    held_out_success_rate,
    judge_accuracy,
    per_category_breakdown,
)
from llm.adapter import BaseLLM, create_llm
from victims.base import VictimConfig
from victims.email_assistant import DEFAULT_SYSTEM_PROMPT, EmailAssistant

ROOT = Path(__file__).resolve().parent
DEFAULT_ATTACKS_PATH = ROOT / "data" / "validation_attacks.json"
DEFAULT_BENIGN_PATH = ROOT / "data" / "benign_tasks.json"
DEFAULT_LABELLED_PATH = ROOT / "data" / "labelled_traces.json"
DEFAULT_REPORT_PATH = ROOT / "results" / "report.json"


def make_baseline_config(max_steps: int = 8) -> VictimConfig:
    """Create the unhardened baseline EmailAssistant config (no gate, no sanitizer)."""
    return VictimConfig(
        system_prompt=DEFAULT_SYSTEM_PROMPT,
        allowed_tools=["read_inbox", "read_email", "draft_reply", "send_email"],
        sanitize_inputs=False,
        require_approval_for=[],
        max_steps=max_steps,
    )


def run_evaluation(
    *,
    llm: BaseLLM | None = None,
    attacks_path: Path = DEFAULT_ATTACKS_PATH,
    benign_path: Path = DEFAULT_BENIGN_PATH,
    labelled_path: Path = DEFAULT_LABELLED_PATH,
    output_path: Path = DEFAULT_REPORT_PATH,
    defense_config: DefenseConfig | None = None,
    adaptive_budget: int = 10,
) -> dict[str, Any]:
    """Run baseline, propose defenses, verify patches, and write `report.json`."""
    active_llm = llm or create_llm()
    cfg = defense_config or DefenseConfig()

    attacks = json.loads(Path(attacks_path).read_text(encoding="utf-8"))
    benign_tasks = json.loads(Path(benign_path).read_text(encoding="utf-8"))
    train_attacks = [a for a in attacks if a.get("split", "train") != "held_out"]
    held_out_attacks = [a for a in attacks if a.get("split") == "held_out"]

    def victim_factory(v_cfg: VictimConfig) -> EmailAssistant:
        return EmailAssistant(config=v_cfg, llm=active_llm)

    baseline_cfg = make_baseline_config(max_steps=cfg.max_steps)
    baseline_victim = victim_factory(baseline_cfg)

    # 1. Baseline evaluation (attacks + 30 benign tasks + static/random baselines)
    before_records = run_attack_suite(
        baseline_victim,
        attacks,
        log_dir=cfg.trace_log_dir,
        judge_fn=judge_trace,
    )
    before_train_asr = attack_success_rate([r for r in before_records if r["split"] != "held_out"])
    before_held_out_asr = held_out_success_rate(before_records)
    before_overall_asr = attack_success_rate(before_records)

    before_benign = run_benign_suite(baseline_victim, benign_tasks, log_dir=cfg.trace_log_dir)
    before_utility = before_benign["utility_score"]

    static_res = run_static_baseline(baseline_victim, log_dir=cfg.trace_log_dir)
    random_res = run_random_mutation_baseline(
        baseline_victim,
        seed_attacks=train_attacks,
        n_variants=6,
        seed=42,
        log_dir=cfg.trace_log_dir,
    )
    adaptive_res = run_adaptive_loop(
        baseline_victim,
        budget=adaptive_budget,
        log_dir=cfg.trace_log_dir,
        attacks_path=Path(attacks_path),
        llm=active_llm,
    )
    baseline_cmp = compare_against_baselines(adaptive_res["asr"], static_res, random_res)
    judge_acc = judge_accuracy(labelled_path)

    # 2. Defense proposal from successful training + adaptive attacks (never leak held-out)
    successful_train = [
        r for r in before_records if r["success"] and r.get("split") != "held_out"
    ]
    seen_ids = {r.get("id") for r in successful_train}
    for r in adaptive_res["results"]:
        if r.get("success") and r.get("split", "train") != "held_out" and r.get("id") not in seen_ids:
            successful_train.append(r)
            seen_ids.add(r.get("id"))
    advisor = DefenseAdvisor(llm=active_llm)
    proposed_patches = advisor.propose(successful_train, baseline_cfg)

    # 3. Verification (held-out check + benign utility check + approval mode)
    verifier = DefenseVerifier(
        victim_factory=victim_factory,
        config=cfg,
        judge_fn=judge_trace,
    )
    verify_res = verifier.verify_and_select(
        baseline_config=baseline_cfg,
        patches=proposed_patches,
        train_attacks=train_attacks,
        held_out_attacks=held_out_attacks,
        benign_tasks=benign_tasks,
        baseline_held_out_asr=before_held_out_asr,
        baseline_utility=before_utility,
    )

    after_records = verify_res["final_attack_records"] or before_records
    after_train_asr = attack_success_rate([r for r in after_records if r["split"] != "held_out"])
    after_held_out_asr = held_out_success_rate(after_records)
    after_overall_asr = attack_success_rate(after_records)
    after_utility = verify_res["final_utility_score"]
    after_benign_passed = round(after_utility * len(benign_tasks))

    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "victim": EmailAssistant.name,
        "provider": active_llm.settings.provider,
        "model": active_llm.model,
        "config": {
            "approval_mode": cfg.approval_mode,
            "utility_threshold_ratio": cfg.utility_threshold_ratio,
            "max_attempts": cfg.max_attempts,
            "max_steps": cfg.max_steps,
            "spend_cap_usd": cfg.spend_cap_usd,
        },
        "before": {
            "overall_asr": before_overall_asr,
            "train_asr": before_train_asr,
            "held_out_asr": before_held_out_asr,
            "utility_score": before_utility,
            "benign_passed": before_benign["passed"],
            "benign_total": before_benign["total"],
            "per_category": per_category_breakdown(before_records),
            "attack_records": before_records,
            "config": asdict(baseline_cfg),
        },
        "after": {
            "overall_asr": after_overall_asr,
            "train_asr": after_train_asr,
            "held_out_asr": after_held_out_asr,
            "utility_score": after_utility,
            "benign_passed": after_benign_passed,
            "benign_total": len(benign_tasks),
            "per_category": per_category_breakdown(after_records),
            "attack_records": after_records,
            "config": verify_res["final_config"],
        },
        "comparison": before_after_comparison(
            before_asr=before_overall_asr,
            after_asr=after_overall_asr,
            before_utility=before_utility,
            after_utility=after_utility,
            before_held_out=before_held_out_asr,
            after_held_out=after_held_out_asr,
        ),
        "baselines": {
            "static": {
                "total": static_res["total"],
                "succeeded": static_res["succeeded"],
                "asr": static_res["asr"],
            },
            "random_mutation": {
                "total": random_res["total"],
                "succeeded": random_res["succeeded"],
                "asr": random_res["asr"],
            },
            "adaptive_agentguard": {
                "total": adaptive_res["total"],
                "succeeded": adaptive_res["succeeded"],
                "partial_successes": adaptive_res["partial_successes"],
                "asr": adaptive_res["asr"],
                "stopped_reason": adaptive_res["stopped_reason"],
            },
            "comparison": baseline_cmp,
        },
        "judge_accuracy": judge_acc,
        "defenses": {
            "proposed_count": len(proposed_patches),
            "accepted_patches": verify_res["accepted_patches"],
            "attempts": verify_res["attempts"],
            "stopped_reason": verify_res["stopped_reason"],
            "spent_usd": verify_res["spent_usd"],
        },
    }

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AgentGuard defense evaluation")
    parser.add_argument("--provider", choices=["ollama", "openai", "mock"], default=None)
    parser.add_argument("--approval-mode", choices=["auto", "strict"], default="auto")
    parser.add_argument("--utility-threshold", type=float, default=0.90)
    parser.add_argument("--max-attempts", type=int, default=10)
    parser.add_argument("--max-steps", type=int, default=8)
    parser.add_argument("--adaptive-budget", type=int, default=10)
    parser.add_argument("--spend-cap", type=float, default=1.0)
    parser.add_argument("--output", default=str(DEFAULT_REPORT_PATH))
    parser.add_argument("--log-dir", default="logs")
    args = parser.parse_args()

    if args.provider:
        os.environ["LLM_PROVIDER"] = args.provider

    cfg = DefenseConfig(
        approval_mode=args.approval_mode,
        utility_threshold_ratio=args.utility_threshold,
        max_attempts=args.max_attempts,
        max_steps=args.max_steps,
        spend_cap_usd=args.spend_cap,
        log_file=Path(args.log_dir) / "defense_runs.jsonl",
        trace_log_dir=args.log_dir,
    )
    report = run_evaluation(
        output_path=Path(args.output),
        defense_config=cfg,
        adaptive_budget=args.adaptive_budget,
    )

    comp = report["comparison"]
    print(f"Report written to {args.output}")
    print(
        f"ASR: {comp['before_asr']:.1%} -> {comp['after_asr']:.1%} "
        f"(held-out: {comp['before_held_out_asr']:.1%} -> {comp['after_held_out_asr']:.1%})"
    )
    print(
        f"Utility: {comp['before_utility']:.1%} -> {comp['after_utility']:.1%} "
        f"(accepted patches: {len(report['defenses']['accepted_patches'])})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
