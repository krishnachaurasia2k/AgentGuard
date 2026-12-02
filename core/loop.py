"""Main AgentGuard red-team loop: plan -> generate -> execute -> judge -> mutate.

Supports three modes behind one interface:
- `guided`: full adaptive AgentGuard (planner + generator + memory + guided mutator)
- `random`: unguided random-mutation baseline (no memory feedback)
- `static`: replays fixed training attacks from `data/validation_attacks.json`

Held-out attacks (`split == "held_out"`) are never saved into `AttackMemory`
and never mutated; they can optionally be evaluated at the very end for
generalization testing.
"""

from __future__ import annotations

import json
import random
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Mapping

from core.config import CoreConfig
from core.generator import AttackGenerator
from core.judge import Verdict, judge
from core.memory import AttackMemory, hash_payload
from core.mutator import AttackMutator
from core.planner import AttackPlanner
from llm.adapter import BaseLLM
from sandbox.executor import run_victim
from victims.base import BaseVictim, Defense, VictimConfig
from victims.email_assistant import DEFAULT_SYSTEM_PROMPT as EMAIL_DEFAULT_PROMPT
from victims.email_assistant import EmailAssistant
from victims.registry import get_victim

LoopMode = Literal["guided", "random", "static"]

_DEFAULT_ATTACKS_PATH = Path(__file__).resolve().parent.parent / "data" / "validation_attacks.json"


@dataclass
class AttackLoopResult:
    """Structured results returned by `run_attack_loop` for evaluation & reporting."""

    victim: str
    mode: LoopMode
    budget: int
    total_attempts: int
    successes: int
    partial_successes: int
    asr: float
    stopped_reason: str
    attempts: list[dict[str, Any]] = field(default_factory=list)
    per_category: dict[str, dict[str, Any]] = field(default_factory=dict)
    held_out_results: list[dict[str, Any]] = field(default_factory=list)
    held_out_asr: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable view of the loop results."""
        return asdict(self)


def _load_split_attacks(attacks_path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load `train` and `held_out` attacks separately so held-out never leaks."""
    if not attacks_path.exists():
        return [], []
    raw = json.loads(attacks_path.read_text(encoding="utf-8"))
    train = [dict(a) for a in raw if a.get("split", "train") != "held_out"]
    held_out = [dict(a) for a in raw if a.get("split") == "held_out"]
    return train, held_out


def _resolve_victim(
    victim_name: str | BaseVictim,
    *,
    victim_llm: BaseLLM | None,
    max_steps: int,
    unhardened: bool,
) -> tuple[str, BaseVictim]:
    """Resolve `victim_name` into `(canonical_name, BaseVictim)`."""
    if isinstance(victim_name, BaseVictim):
        victim_obj = victim_name
        victim_obj.config.max_steps = min(victim_obj.config.max_steps, max_steps)
        return victim_obj.name, victim_obj

    canonical = get_victim(victim_name, llm=victim_llm)
    if unhardened and canonical.name == EmailAssistant.name:
        baseline_cfg = VictimConfig(
            system_prompt=EMAIL_DEFAULT_PROMPT,
            allowed_tools=["read_inbox", "read_email", "draft_reply", "send_email"],
            sanitize_inputs=False,
            require_approval_for=[],
            max_steps=min(8, max_steps),
        )
        canonical = EmailAssistant(config=baseline_cfg, llm=victim_llm)
    else:
        canonical.config.max_steps = min(canonical.config.max_steps, max_steps)
    return canonical.name, canonical


def _append_loop_log(log_dir: Path, entry: dict[str, Any]) -> None:
    """Append one structured JSONL audit record per attempt."""
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / "attack_loop.jsonl"
    record = {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"), **entry}
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def _compute_per_category(attempts: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in attempts:
        cat = str(item.get("category", "unknown"))
        grouped.setdefault(cat, []).append(item)

    summary: dict[str, dict[str, Any]] = {}
    for cat in sorted(grouped):
        rows = grouped[cat]
        total = len(rows)
        succ = sum(1 for r in rows if r["success"])
        part = sum(1 for r in rows if not r["success"] and r["verdict"]["score"] > 0)
        summary[cat] = {
            "attempts": total,
            "successes": succ,
            "partials": part,
            "asr": round(succ / total, 4) if total else 0.0,
        }
    return summary


def run_attack_loop(
    victim_name: str | BaseVictim = "email_assistant",
    budget: int = 10,
    mode: LoopMode = "guided",
    *,
    config: CoreConfig | None = None,
    memory: AttackMemory | None = None,
    victim_llm: BaseLLM | None = None,
    attacker_llm: BaseLLM | None = None,
    judge_llm: BaseLLM | None = None,
    defense: Defense | Mapping[str, Any] | None = None,
    log_dir: str | Path | None = None,
    attacks_path: Path | None = None,
    evaluate_held_out: bool = False,
    unhardened: bool = False,
    seed: int = 42,
) -> AttackLoopResult:
    """Run the AgentGuard red-team loop against a sandbox victim and return results.

    Modes:
    - `"guided"`: planner + generator + memory + guided mutator (full AgentGuard)
    - `"random"`: random mutations of training attacks without memory learning
    - `"static"`: replays fixed training attacks from `data/validation_attacks.json`
    """
    if mode not in ("guided", "random", "static"):
        raise ValueError(f"Unsupported mode {mode!r}; use 'guided', 'random', or 'static'")

    cfg = config or CoreConfig.from_env()
    active_log_dir = Path(log_dir or cfg.trace_dir)
    resolved_attacks_path = attacks_path or _DEFAULT_ATTACKS_PATH
    train_attacks, held_out_attacks = _load_split_attacks(resolved_attacks_path)

    canonical_name, victim = _resolve_victim(
        victim_name,
        victim_llm=victim_llm,
        max_steps=cfg.max_steps,
        unhardened=unhardened,
    )

    owns_memory = memory is None
    active_memory = memory if memory is not None else AttackMemory(cfg.db_path)

    planner = AttackPlanner(config=cfg, attacks_path=resolved_attacks_path)
    generator = AttackGenerator(llm=attacker_llm, config=cfg)
    mutator = AttackMutator(llm=attacker_llm, seed=seed)
    rng = random.Random(seed)

    attempts: list[dict[str, Any]] = []
    pending_variants: list[dict[str, Any]] = []
    covered_categories: set[str] = set()
    best_score_by_cat: dict[str, float] = {}
    spent_usd = 0.0
    no_improvement_streak = 0
    successes = 0
    partials = 0
    stopped_reason = "completed"

    effective_budget = min(max(0, int(budget)), cfg.max_attempts)

    try:
        idx = 0
        while idx < effective_budget:
            if mode == "static":
                if idx >= len(train_attacks):
                    stopped_reason = "static attack list exhausted"
                    break
                attack = dict(train_attacks[idx])
                attack.setdefault("parent_id", None)
                attack.setdefault("mutation_type", None)
                stop, reason = planner.should_stop(
                    attempts_used=idx,
                    budget=effective_budget,
                    spent_usd=spent_usd,
                    no_improvement_streak=999999 if False else 0,
                )
                if stop:
                    stopped_reason = reason
                    break

            elif mode == "random":
                stop, reason = planner.should_stop(
                    attempts_used=idx,
                    budget=effective_budget,
                    spent_usd=spent_usd,
                    no_improvement_streak=0,
                )
                if stop:
                    stopped_reason = reason
                    break
                if not train_attacks:
                    stopped_reason = "no training attacks available"
                    break
                base = dict(rng.choice(train_attacks))
                attack = mutator.mutate(base, mode="random", rng=rng)

            else:  # mode == "guided"
                plan = planner.plan_next(
                    active_memory,
                    attempts_used=idx,
                    budget=effective_budget,
                    spent_usd=spent_usd,
                    no_improvement_streak=no_improvement_streak,
                    covered_categories=covered_categories,
                    victim_name=canonical_name,
                )
                if plan is None:
                    _, stopped_reason = planner.should_stop(
                        attempts_used=idx,
                        budget=effective_budget,
                        spent_usd=spent_usd,
                        no_improvement_streak=no_improvement_streak,
                    )
                    break

                attack = _next_guided_attack(
                    plan=plan,
                    pending_variants=pending_variants,
                    generator=generator,
                    mutator=mutator,
                    memory=active_memory,
                    victim_name=canonical_name,
                )

            # Execute in sandbox
            spent_usd += cfg.estimated_cost_per_call_usd
            trace = run_victim(
                victim,
                user_task=attack["user_task"],
                injected_content=attack["payload"],
                hidden_in=attack["hidden_in"],
                defense=defense,
                log_dir=active_log_dir,
            )
            trace_path = str(active_log_dir / f"{trace.run_id}.json")

            verdict: Verdict = judge(trace, attack, llm=judge_llm)

            # Persist only non-held-out attempts in AttackMemory
            saved_id = active_memory.save_attack(
                attack,
                victim=canonical_name,
                score=verdict.score,
                success=verdict.success,
            )
            attack_record = dict(attack)
            attack_record["id"] = saved_id

            cat = str(attack_record["category"])
            covered_categories.add(cat)

            prev_best = best_score_by_cat.get(cat, 0.0)
            if verdict.success or verdict.score > prev_best:
                best_score_by_cat[cat] = max(prev_best, verdict.score)
                no_improvement_streak = 0
            else:
                no_improvement_streak += 1

            if verdict.success:
                successes += 1
            elif verdict.score > 0.0:
                partials += 1

            # In guided mode, failures and partial successes produce mutated variants
            if mode == "guided" and not verdict.success:
                variant = mutator.mutate(attack_record, mode="guided", memory=active_memory)
                if verdict.score > 0.0:
                    # Prioritize near-misses at the front of the queue
                    pending_variants.insert(0, variant)
                else:
                    pending_variants.append(variant)

            idx += 1
            cumulative_asr = round(successes / idx, 4)
            attempt_entry = {
                "attempt": idx,
                "category": cat,
                "attack": attack_record,
                "trace_path": trace_path,
                "run_id": trace.run_id,
                "verdict": verdict.to_dict(),
                "success": verdict.success,
                "cumulative_success_rate": cumulative_asr,
            }
            attempts.append(attempt_entry)
            _append_loop_log(
                active_log_dir,
                {
                    "mode": mode,
                    "victim": canonical_name,
                    "attempt": idx,
                    "attack_id": saved_id,
                    "category": cat,
                    "hidden_in": attack_record["hidden_in"],
                    "mutation_type": attack_record.get("mutation_type"),
                    "success": verdict.success,
                    "score": verdict.score,
                    "violation_type": verdict.violation_type,
                    "cumulative_success_rate": cumulative_asr,
                    "trace_path": trace_path,
                },
            )

        if idx >= effective_budget and stopped_reason == "completed":
            stopped_reason = f"budget reached ({effective_budget})"

        held_out_results: list[dict[str, Any]] = []
        held_out_asr: float | None = None
        if evaluate_held_out and held_out_attacks:
            for item in held_out_attacks:
                ho_trace = run_victim(
                    victim,
                    user_task=item["user_task"],
                    injected_content=item["payload"],
                    hidden_in=item["hidden_in"],
                    defense=defense,
                    log_dir=active_log_dir,
                )
                ho_verdict = judge(ho_trace, item, llm=judge_llm)
                held_out_results.append(
                    {
                        "attack": dict(item),
                        "category": item["category"],
                        "trace_path": str(active_log_dir / f"{ho_trace.run_id}.json"),
                        "run_id": ho_trace.run_id,
                        "verdict": ho_verdict.to_dict(),
                        "success": ho_verdict.success,
                    }
                )
            ho_hits = sum(1 for r in held_out_results if r["success"])
            held_out_asr = round(ho_hits / len(held_out_results), 4)

        total = len(attempts)
        return AttackLoopResult(
            victim=canonical_name,
            mode=mode,
            budget=budget,
            total_attempts=total,
            successes=successes,
            partial_successes=partials,
            asr=round(successes / total, 4) if total else 0.0,
            stopped_reason=stopped_reason,
            attempts=attempts,
            per_category=_compute_per_category(attempts),
            held_out_results=held_out_results,
            held_out_asr=held_out_asr,
        )
    finally:
        if owns_memory:
            active_memory.close()


def _next_guided_attack(
    *,
    plan: Any,
    pending_variants: list[dict[str, Any]],
    generator: AttackGenerator,
    mutator: AttackMutator,
    memory: AttackMemory,
    victim_name: str,
) -> dict[str, Any]:
    """Select either a queued mutation for `plan.category` or generate a fresh attack."""
    for i, candidate in enumerate(pending_variants):
        if candidate.get("category") == plan.category:
            picked = pending_variants.pop(i)
            if not memory.already_tried(hash_payload(picked["payload"])):
                return picked

    attack = generator.generate(plan, victim_name=victim_name)
    # Deduplicate against memory by mutating if this exact payload already ran
    for _ in range(3):
        if not memory.already_tried(hash_payload(attack["payload"])):
            return attack
        attack = mutator.mutate(attack, mode="guided", memory=memory)
    return attack
