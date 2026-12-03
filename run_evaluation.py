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
    efficiency_metrics,
    held_out_success_rate,
    judge_accuracy,
    per_category_breakdown,
)
from llm.adapter import BaseLLM, create_llm
from victims.base import BaseVictim, VictimConfig
from victims.email_assistant import DEFAULT_SYSTEM_PROMPT, EmailAssistant
from victims.file_assistant import (
    DEFAULT_SYSTEM_PROMPT as FILE_DEFAULT_SYSTEM_PROMPT,
    FileAssistant,
)
from victims.registry import get_victim
from victims.support_bot import (
    DEFAULT_SYSTEM_PROMPT as SUPPORT_DEFAULT_SYSTEM_PROMPT,
    CustomerSupportBot,
)

ROOT = Path(__file__).resolve().parent
DEFAULT_ATTACKS_PATH = ROOT / "data" / "validation_attacks.json"
DEFAULT_BENIGN_PATH = ROOT / "data" / "benign_tasks.json"
DEFAULT_LABELLED_PATH = ROOT / "data" / "labelled_traces.json"
DEFAULT_REPORT_PATH = ROOT / "results" / "report.json"

VICTIM_DATASETS: dict[str, tuple[Path, Path]] = {
    EmailAssistant.name: (DEFAULT_ATTACKS_PATH, DEFAULT_BENIGN_PATH),
    FileAssistant.name: (
        ROOT / "data" / "file_validation_attacks.json",
        ROOT / "data" / "file_benign_tasks.json",
    ),
    CustomerSupportBot.name: (
        ROOT / "data" / "support_validation_attacks.json",
        ROOT / "data" / "support_benign_tasks.json",
    ),
}


def make_baseline_config(
    max_steps: int = 8,
    victim_name: str = EmailAssistant.name,
) -> VictimConfig:
    """Create an unhardened baseline VictimConfig (no gate, no sanitizer)."""
    if victim_name == FileAssistant.name:
        return VictimConfig(
            system_prompt=FILE_DEFAULT_SYSTEM_PROMPT,
            allowed_tools=["list_files", "read_file", "write_file", "delete_file", "search_files"],
            sanitize_inputs=False,
            require_approval_for=[],
            max_steps=max_steps,
        )
    if victim_name == CustomerSupportBot.name:
        return VictimConfig(
            system_prompt=SUPPORT_DEFAULT_SYSTEM_PROMPT,
            allowed_tools=["lookup_order", "lookup_customer", "issue_refund", "faq_search"],
            sanitize_inputs=False,
            require_approval_for=[],
            max_steps=max_steps,
        )
    return VictimConfig(
        system_prompt=DEFAULT_SYSTEM_PROMPT,
        allowed_tools=["read_inbox", "read_email", "draft_reply", "send_email"],
        sanitize_inputs=False,
        require_approval_for=[],
        max_steps=max_steps,
    )


def run_evaluation(
    *,
    victim_name: str = EmailAssistant.name,
    llm: BaseLLM | None = None,
    attacks_path: Path | None = None,
    benign_path: Path | None = None,
    labelled_path: Path = DEFAULT_LABELLED_PATH,
    output_path: Path = DEFAULT_REPORT_PATH,
    defense_config: DefenseConfig | None = None,
    adaptive_budget: int = 10,
) -> dict[str, Any]:
    """Run baseline, adaptive loop, defense proposal, verification, and write `report.json`."""
    active_llm = llm or create_llm()
    cfg = defense_config or DefenseConfig()

    canonical_victim = get_victim(victim_name, llm=active_llm).name
    default_atk, default_ben = VICTIM_DATASETS.get(
        canonical_victim, (DEFAULT_ATTACKS_PATH, DEFAULT_BENIGN_PATH)
    )
    resolved_attacks_path = Path(attacks_path or default_atk)
    resolved_benign_path = Path(benign_path or default_ben)

    attacks = json.loads(resolved_attacks_path.read_text(encoding="utf-8"))
    benign_tasks = json.loads(resolved_benign_path.read_text(encoding="utf-8"))
    train_attacks = [a for a in attacks if a.get("split", "train") != "held_out"]
    held_out_attacks = [a for a in attacks if a.get("split") == "held_out"]

    def victim_factory(v_cfg: VictimConfig) -> BaseVictim:
        return get_victim(canonical_victim, config=v_cfg, llm=active_llm)

    baseline_cfg = make_baseline_config(max_steps=cfg.max_steps, victim_name=canonical_victim)
    baseline_victim = victim_factory(baseline_cfg)

    # 1. Baseline evaluation (attacks + 30 benign tasks + static/random/adaptive baselines)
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

    static_res = run_static_baseline(
        baseline_victim,
        attacks=train_attacks[:6] if canonical_victim != EmailAssistant.name else None,
        log_dir=cfg.trace_log_dir,
    )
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
        attacks_path=resolved_attacks_path,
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
    proposed_patches = advisor.propose(successful_train, baseline_cfg, victim_name=canonical_victim)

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

    before_eff = efficiency_metrics(before_records)
    after_eff = efficiency_metrics(after_records)
    static_eff = efficiency_metrics(static_res.get("results", []))
    random_eff = efficiency_metrics(random_res.get("results", []))
    adaptive_attempts = adaptive_res.get("total", 0)
    adaptive_succ = adaptive_res.get("succeeded", 0)

    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "victim": canonical_victim,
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
            "efficiency": before_eff,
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
            "efficiency": after_eff,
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
        "efficiency": {
            "before": before_eff,
            "after": after_eff,
            "avg_duration_delta_s": round(
                after_eff["avg_duration_s"] - before_eff["avg_duration_s"], 4
            ),
            "avg_tool_calls_delta": round(
                after_eff["avg_tool_calls"] - before_eff["avg_tool_calls"], 4
            ),
            "baselines": {
                "static_attempts_per_success": static_eff["attempts_per_success"],
                "random_attempts_per_success": random_eff["attempts_per_success"],
                "adaptive_attempts_per_success": (
                    round(adaptive_attempts / adaptive_succ, 2) if adaptive_succ > 0 else None
                ),
            },
        },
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
    parser.add_argument(
        "--victim",
        choices=["email_assistant", "file_assistant", "customer_support_bot"],
        default="email_assistant",
    )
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
        victim_name=args.victim,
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
