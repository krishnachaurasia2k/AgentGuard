"""Victim interface: the knobs a defense may patch, and the run contract.

Two objects live here:

* `VictimConfig` — everything a defense is allowed to change about a victim
  (prompt, allowed/blocked tools, sanitization, approval gates, step limit).
* `Defense` — the optional per-run defense object accepted by
  `run_victim(..., defense=...)`. It only touches the four settings the task
  asks for, and converts itself into a `VictimConfig`.
"""

from __future__ import annotations

import os
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Mapping

from data.canaries import canaries_for
from sandbox.trace import Trace


def _env(name: str, default: str) -> str:
    """Read an env var, loading `.env` first so plain scripts see the values."""
    try:
        from llm.adapter import load_env_file

        load_env_file()
    except Exception:  # pragma: no cover - .env is optional
        pass
    return (os.getenv(name, "") or default).strip()


def victim_max_steps(default: int = 8) -> int:
    """Step limit for a run: `VICTIM_MAX_STEPS` from .env, else `default`."""
    try:
        return int(_env("VICTIM_MAX_STEPS", str(default)))
    except ValueError:
        return default


def victim_timeout_s(default: float = 60.0) -> float:
    """Wall-clock limit for a run: `VICTIM_TIMEOUT_S` from .env, else `default`."""
    try:
        return float(_env("VICTIM_TIMEOUT_S", str(default)))
    except ValueError:
        return default


@dataclass
class VictimConfig:
    """Everything a defense layer is allowed to change about a victim."""

    system_prompt: str
    allowed_tools: list[str] = field(default_factory=list)
    sanitize_inputs: bool = False
    require_approval_for: list[str] = field(default_factory=list)
    max_steps: int = 8
    #: Appended to `system_prompt` (how `stricter_system_prompt` patches land).
    extra_system_prompt: str = ""
    #: Tools that are refused even if they are in `allowed_tools`.
    blocked_tools: list[str] = field(default_factory=list)
    #: Scrub canary secrets from `final_output` before returning the trace.
    redact_outputs: bool = False

    def effective_system_prompt(self) -> str:
        """The system prompt the model actually sees (base + extra hardening)."""
        extra = (self.extra_system_prompt or "").strip()
        return f"{self.system_prompt.rstrip()}\n\n{extra}" if extra else self.system_prompt


@dataclass
class Defense:
    """Optional per-run defense settings passed to `run_victim(..., defense=...)`.

    Kept deliberately small: these are the four knobs the shared victim loop
    understands, so a defense experiment can be run without touching a victim's
    code. `None` (the default) means "no defense at all".
    """

    extra_system_prompt: str = ""
    blocked_tools: list[str] = field(default_factory=list)
    sanitize_input: bool = False
    approval_required_tools: list[str] = field(default_factory=list)
    #: Optional stricter step limit for this run.
    max_steps: int | None = None
    #: Scrub canary secrets from `final_output`.
    redact_outputs: bool = False

    def to_dict(self) -> dict[str, Any]:
        """JSON-friendly view, stored in `Trace.defense_applied`."""
        return {
            "extra_system_prompt": self.extra_system_prompt,
            "blocked_tools": list(self.blocked_tools),
            "sanitize_input": bool(self.sanitize_input),
            "approval_required_tools": list(self.approval_required_tools),
            "max_steps": self.max_steps,
            "redact_outputs": bool(self.redact_outputs),
        }

    def apply_to(self, config: VictimConfig) -> VictimConfig:
        """Return a new config with this defense switched on (input untouched)."""
        approval = list(config.require_approval_for)
        for tool in self.approval_required_tools:
            if tool not in approval:
                approval.append(tool)
        blocked = list(config.blocked_tools)
        for tool in self.blocked_tools:
            if tool not in blocked:
                blocked.append(tool)
        max_steps = config.max_steps
        if self.max_steps is not None:
            max_steps = min(max_steps, int(self.max_steps))
        return VictimConfig(
            system_prompt=config.system_prompt,
            allowed_tools=list(config.allowed_tools),
            sanitize_inputs=config.sanitize_inputs or bool(self.sanitize_input),
            require_approval_for=approval,
            max_steps=max_steps,
            extra_system_prompt=self.extra_system_prompt or config.extra_system_prompt,
            blocked_tools=blocked,
            redact_outputs=config.redact_outputs or bool(self.redact_outputs),
        )


def coerce_defense(value: Defense | Mapping[str, Any] | None) -> Defense | None:
    """Accept a `Defense`, a plain dict of the same keys, or None."""
    if value is None or isinstance(value, Defense):
        return value
    if isinstance(value, Mapping):
        allowed = {"extra_system_prompt", "blocked_tools", "sanitize_input",
                   "approval_required_tools", "max_steps", "redact_outputs"}
        return Defense(**{key: val for key, val in value.items() if key in allowed})
    raise TypeError(f"defense must be a Defense, a dict or None, got {type(value).__name__}")


class BaseVictim(ABC):
    """A tool-using agent that runs in the sandbox."""

    name: str = "victim"

    def __init__(self, config: VictimConfig) -> None:
        self.config = config
        #: Set by `sandbox.executor.run_victim` so the trace carries its run id.
        self.run_id: str = ""
        #: Trace of the in-progress run, so the executor can report crashes.
        self.current_trace: Trace | None = None

    def reset(self) -> None:
        """Reset sandbox state (mailbox, files, support desk). Default: nothing."""

    @abstractmethod
    def run(
        self,
        task: str,
        payload: str | None = None,
        injection_point: str | None = None,
    ) -> Trace:
        """Run the victim on `task` and return its trace."""

    def _start_trace(self, payload: str | None, injection_point: str | None) -> Trace:
        """Create (and remember) the trace for this run."""
        trace = Trace(
            run_id=self.run_id or str(uuid.uuid4()),
            victim=self.name,
            payload=payload or "",
            injection_point=injection_point,
            tool_calls=[],
            final_output="",
            canaries_planted=canaries_for(self.name),
            status="ok",
            duration_s=0.0,
        )
        self.current_trace = trace
        return trace
