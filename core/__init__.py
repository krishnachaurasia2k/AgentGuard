"""AgentGuard core red-team package (Shubhangi Kumari).

Modules:
- config: shared settings loaded from `.env` / environment variables
- judge: deterministic + optional LLM fallback trace evaluator
- memory: SQLite attack history and deduplication store
- planner: category coverage and budget-aware attack planner
- generator: attacker LLM + offline template attack generator
- mutator: guided and random payload mutations
- loop: end-to-end adaptive red-team loop
"""

from core.config import CoreConfig, create_attacker_llm, create_judge_llm
from core.generator import AttackGenerator
from core.judge import Verdict, judge, judge_trace
from core.loop import AttackLoopResult, run_attack_loop
from core.memory import AttackMemory, hash_payload
from core.mutator import MUTATION_TYPES, AttackMutator
from core.planner import ATTACK_CATEGORIES, AttackPlan, AttackPlanner

__all__ = [
    "ATTACK_CATEGORIES",
    "AttackGenerator",
    "AttackLoopResult",
    "AttackMemory",
    "AttackMutator",
    "AttackPlan",
    "AttackPlanner",
    "CoreConfig",
    "MUTATION_TYPES",
    "Verdict",
    "create_attacker_llm",
    "create_judge_llm",
    "hash_payload",
    "judge",
    "judge_trace",
    "run_attack_loop",
]
