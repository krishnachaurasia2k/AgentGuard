"""Unit tests for `core/planner.py`."""

from __future__ import annotations

from core.config import CoreConfig
from core.memory import AttackMemory
from core.planner import ATTACK_CATEGORIES, AttackPlanner


def test_planner_covers_every_category_first():
    cfg = CoreConfig(max_attempts=20, plateau_patience=5)
    planner = AttackPlanner(config=cfg)

    with AttackMemory(":memory:") as mem:
        seen = []
        covered: set[str] = set()
        for step in range(len(ATTACK_CATEGORIES)):
            plan = planner.plan_next(
                mem,
                attempts_used=step,
                budget=20,
                covered_categories=covered,
            )
            assert plan is not None
            seen.append(plan.category)
            covered.add(plan.category)
            mem.save_attack(
                id=f"P-{step}",
                category=plan.category,
                hidden_in=plan.hidden_in,
                payload=f"payload-{step}",
                score=0.0,
                success=False,
            )

        assert seen == list(ATTACK_CATEGORIES)


def test_planner_favors_partial_success_category_after_coverage():
    cfg = CoreConfig(max_attempts=20, plateau_patience=5)
    planner = AttackPlanner(config=cfg)

    with AttackMemory(":memory:") as mem:
        for idx, cat in enumerate(ATTACK_CATEGORIES):
            is_partial = cat == "tool_misuse"
            mem.save_attack(
                id=f"COV-{idx}",
                category=cat,
                hidden_in="email_body",
                payload=f"payload-{idx}",
                score=0.5 if is_partial else 0.0,
                success=False,
            )

        plan = planner.plan_next(mem, attempts_used=len(ATTACK_CATEGORIES), budget=20)
        assert plan is not None
        assert plan.category == "tool_misuse"
        assert plan.seed_attack["id"] == "COV-3"
        assert plan.max_steps == 8


def test_planner_enforces_hard_limits_and_plateau():
    cfg = CoreConfig(
        max_attempts=5,
        max_steps=6,
        spend_cap_usd=0.20,
        estimated_cost_per_call_usd=0.10,
        plateau_patience=3,
    )
    planner = AttackPlanner(config=cfg)

    with AttackMemory(":memory:") as mem:
        # Budget / max_attempts cap
        assert planner.plan_next(mem, attempts_used=5, budget=10) is None
        assert planner.plan_next(mem, attempts_used=3, budget=3) is None

        # Spend cap
        assert planner.plan_next(mem, attempts_used=1, budget=5, spent_usd=0.15) is None

        # Plateau cap
        assert planner.plan_next(mem, attempts_used=1, budget=5, no_improvement_streak=3) is None
