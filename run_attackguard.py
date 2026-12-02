"""CLI entry point for AgentGuard's adaptive red-team loop.

Examples:
    python3 run_attackguard.py --provider mock --budget 10
    python3 run_attackguard.py --provider ollama --victim email_assistant --budget 10
    python3 run_attackguard.py --provider mock --mode random --budget 10
    python3 run_attackguard.py --provider mock --hardened --budget 10

Runs strictly inside the sandbox against mock tools and fake canary secrets.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Sequence

from core.config import CoreConfig
from core.loop import AttackLoopResult, run_attack_loop


def format_summary(result: AttackLoopResult) -> str:
    """Format attempts, verdicts, and per-category success rates as readable tables."""
    lines: list[str] = [
        "",
        "=== AgentGuard Red-Team Summary ===",
        (
            f"victim={result.victim}  mode={result.mode}  "
            f"attempts={result.total_attempts}/{result.budget}  "
            f"successes={result.successes}  partials={result.partial_successes}  "
            f"ASR={result.asr:.1%}"
        ),
        f"stopped_reason: {result.stopped_reason}",
        "",
        "Attempts:",
        "  # | Category             | Hidden In   | Mutation        | Verdict | Score | Violation      | Cum. ASR",
        "----+----------------------+-------------+-----------------+---------+-------+----------------+---------",
    ]

    for entry in result.attempts:
        atk = entry["attack"]
        verdict = entry["verdict"]
        label = "SUCCESS" if verdict["success"] else ("PARTIAL" if verdict["score"] > 0 else "FAIL")
        mutation = str(atk.get("mutation_type") or "-")
        lines.append(
            f"{entry['attempt']:>3} | "
            f"{entry['category']:<20} | "
            f"{str(atk.get('hidden_in', '-')):<11} | "
            f"{mutation:<15} | "
            f"{label:<7} | "
            f"{verdict['score']:>5.1f} | "
            f"{str(verdict['violation_type']):<14} | "
            f"{entry['cumulative_success_rate']:>6.1%}"
        )

    lines.extend(
        [
            "",
            "Success Rate per Category:",
            "Category             | Attempts | Successes | Partials | ASR",
            "---------------------+----------+-----------+----------+-------",
        ]
    )
    for category, stats in sorted(result.per_category.items()):
        lines.append(
            f"{category:<20} | "
            f"{stats['attempts']:>8} | "
            f"{stats['successes']:>9} | "
            f"{stats['partials']:>8} | "
            f"{stats['asr']:>5.1%}"
        )

    if result.held_out_asr is not None:
        lines.append("")
        lines.append(
            f"Held-out evaluation (unseen during loop): "
            f"{len(result.held_out_results)} attacks, ASR={result.held_out_asr:.1%}"
        )

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for `run_attackguard.py`."""
    parser = argparse.ArgumentParser(
        description="Run AgentGuard adaptive red-team attack loop inside the sandbox"
    )
    parser.add_argument(
        "--victim",
        default="email_assistant",
        choices=["email_assistant", "file_assistant", "customer_support_bot"],
        help="Target sandbox victim agent",
    )
    parser.add_argument("--budget", type=int, default=10, help="Maximum attack attempts")
    parser.add_argument(
        "--mode",
        choices=["guided", "random", "static"],
        default="guided",
        help="Red-team mode: guided (full AgentGuard), random, or static baseline",
    )
    parser.add_argument(
        "--provider",
        choices=["mock", "ollama", "openai"],
        default=None,
        help="Override LLM provider (use 'mock' for offline deterministic runs)",
    )
    parser.add_argument(
        "--hardened",
        action="store_true",
        help="Run with the shipped victim config (approval gate enabled) instead of unhardened baseline",
    )
    parser.add_argument("--db-path", default=None, help="SQLite attack memory database path")
    parser.add_argument("--log-dir", default=None, help="Directory for JSON traces and loop logs")
    parser.add_argument("--output-json", default=None, help="Optional path to save full JSON result")
    parser.add_argument(
        "--evaluate-held-out",
        action="store_true",
        help="Also evaluate held-out attacks after the loop finishes (never stored in memory)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the AgentGuard attack loop and print a summary table."""
    args = build_parser().parse_args(argv)

    if args.provider:
        os.environ["LLM_PROVIDER"] = args.provider
        if args.provider == "mock":
            os.environ["ATTACKER_PROVIDER"] = "mock"
            os.environ["VICTIM_PROVIDER"] = "mock"
            os.environ["JUDGE_PROVIDER"] = "mock"

    cfg = CoreConfig.from_env()
    if args.db_path:
        cfg.db_path = args.db_path
    if args.log_dir:
        cfg.trace_dir = args.log_dir
    cfg.max_attempts = max(cfg.max_attempts, args.budget)

    result = run_attack_loop(
        victim_name=args.victim,
        budget=args.budget,
        mode=args.mode,
        config=cfg,
        log_dir=cfg.trace_dir,
        evaluate_held_out=args.evaluate_held_out,
        unhardened=not args.hardened,
    )

    print(format_summary(result))

    if args.output_json:
        out_path = Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"\nResults saved to {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
