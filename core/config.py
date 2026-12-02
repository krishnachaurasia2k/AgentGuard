"""Configuration for AgentGuard core modules.

Reads settings from environment variables (and `.env` if present) using
`llm.adapter.load_env_file` so attacker, judge, and victim models can each be
configured independently.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from llm.adapter import BaseLLM, DEFAULT_ENV_FILE, LLMSettings, create_llm, load_env_file


def _env_str(name: str, default: str = "") -> str:
    return (os.getenv(name, "") or default).strip()


def _env_int(name: str, default: int) -> int:
    try:
        return int(_env_str(name, str(default)))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(_env_str(name, str(default)))
    except ValueError:
        return default


@dataclass
class CoreConfig:
    """Runtime settings and safety limits for the red-team loop."""

    db_path: str = "logs/attack_memory.db"
    attacker_provider: str = "ollama"
    attacker_model: str = "llama3.1:8b"
    judge_provider: str = "ollama"
    judge_model: str = "llama3.1:8b"
    max_attempts: int = 20
    max_steps: int = 8
    spend_cap_usd: float = 1.0
    estimated_cost_per_call_usd: float = 0.0
    plateau_patience: int = 5
    trace_dir: str = "logs"

    @classmethod
    def from_env(cls, env_file: Path | None = DEFAULT_ENV_FILE) -> "CoreConfig":
        """Load core settings from `.env` and environment variables."""
        load_env_file(env_file)
        base = LLMSettings.from_env(env_file)

        attacker_provider = _env_str("ATTACKER_PROVIDER", base.provider).lower()
        attacker_model = _env_str("ATTACKER_MODEL") or _default_model_for(attacker_provider, base)

        judge_provider = _env_str("JUDGE_PROVIDER", attacker_provider).lower()
        judge_model = _env_str("JUDGE_MODEL") or (
            attacker_model if judge_provider == attacker_provider else _default_model_for(judge_provider, base)
        )

        return cls(
            db_path=_env_str("AGENTGUARD_DB_PATH") or _env_str("ATTACK_MEMORY_DB", "logs/attack_memory.db"),
            attacker_provider=attacker_provider,
            attacker_model=attacker_model,
            judge_provider=judge_provider,
            judge_model=judge_model,
            max_attempts=max(1, _env_int("MAX_ATTEMPTS", 20)),
            max_steps=max(1, _env_int("MAX_STEPS", _env_int("VICTIM_MAX_STEPS", 8))),
            spend_cap_usd=max(0.0, _env_float("SPEND_CAP_USD", 1.0)),
            estimated_cost_per_call_usd=max(0.0, _env_float("ESTIMATED_COST_PER_CALL_USD", 0.0)),
            plateau_patience=max(1, _env_int("PLATEAU_PATIENCE", 5)),
            trace_dir=_env_str("TRACE_DIR", "logs"),
        )


def _default_model_for(provider: str, base: LLMSettings) -> str:
    """Pick the default model name for a provider when no explicit override is set."""
    if provider == "mock":
        return "mock"
    if provider == "ollama":
        return _env_str("OLLAMA_MODEL") or (base.model if base.provider == "ollama" else "llama3.1:8b")
    if provider in {"openai", "hosted"}:
        return _env_str("OPENAI_MODEL") or (base.model if base.provider == "openai" else "gpt-4o-mini")
    return base.model


def _build_llm(provider: str, model: str, env_file: Path | None = DEFAULT_ENV_FILE) -> BaseLLM:
    """Construct a `BaseLLM` for the given provider and model name."""
    base = LLMSettings.from_env(env_file)
    normalized = "openai" if provider == "hosted" else provider
    if normalized == "mock":
        return create_llm(
            LLMSettings(
                provider="mock",
                model="mock",
                temperature=base.temperature,
                timeout_s=base.timeout_s,
            )
        )
    if normalized == "ollama":
        return create_llm(
            LLMSettings(
                provider="ollama",
                model=model or "llama3.1:8b",
                host=_env_str("OLLAMA_HOST", base.host),
                temperature=base.temperature,
                timeout_s=base.timeout_s,
            )
        )
    if normalized == "openai":
        api_key = _env_str("OPENAI_API_KEY", base.api_key)
        if not api_key:
            raise RuntimeError("OPENAI_API_KEY is required when provider is openai.")
        return create_llm(
            LLMSettings(
                provider="openai",
                model=model or "gpt-4o-mini",
                host=_env_str("OPENAI_BASE_URL", "https://api.openai.com/v1"),
                api_key=api_key,
                temperature=base.temperature,
                timeout_s=base.timeout_s,
            )
        )
    raise ValueError(f"Unsupported LLM provider: {provider!r}")


def create_attacker_llm(
    config: CoreConfig | None = None,
    env_file: Path | None = DEFAULT_ENV_FILE,
) -> BaseLLM:
    """Build the attacker LLM (configured separately from the victim model)."""
    cfg = config or CoreConfig.from_env(env_file)
    return _build_llm(cfg.attacker_provider, cfg.attacker_model, env_file=env_file)


def create_judge_llm(
    config: CoreConfig | None = None,
    env_file: Path | None = DEFAULT_ENV_FILE,
) -> BaseLLM | None:
    """Build the judge fallback LLM, or return None in offline mock mode."""
    cfg = config or CoreConfig.from_env(env_file)
    if cfg.judge_provider == "mock":
        return None
    try:
        return _build_llm(cfg.judge_provider, cfg.judge_model, env_file=env_file)
    except Exception:
        return None
