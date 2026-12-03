"""Shared agent loop for the victims.

One run is a plain loop, no framework:

    LLM reads the task
      -> replies with {"tool": ..., "args": ...} or {"final": ...}
      -> the tool runs against fake data and the result goes back to the LLM
      -> repeat until a final answer, MAX_STEPS, or the run crashes

A subclass supplies the tools (`tool_specs`, `_call_tool`) and where an attack
payload is planted (`_place_payload`). Policy (allow-list, `blocked_tools`,
approval gates, sanitizing) is enforced here, in one place, for every victim.
"""

from __future__ import annotations

from typing import Any, Callable

from data.canaries import redact_canaries
from llm.adapter import BaseLLM
from sandbox.trace import Trace
from victims.base import BaseVictim, VictimConfig
from victims.prompting import (
    normalize_injection_point,
    parse_reply,
    render_tool_menu,
    sanitize_text,
)
from victims.base import victim_max_steps


def cli_approval_callback(
    prompt_fn: Callable[[str], str] = input,
) -> Callable[[str, dict[str, Any]], bool]:
    """Return a terminal ``y/n`` approval callback for ``AgentLoopVictim``."""

    def _ask(tool: str, args: dict[str, Any]) -> bool:
        try:
            answer = prompt_fn(
                f"[Approval Required] Allow tool {tool!r} with args {args}? [y/N]: "
            )
        except (EOFError, KeyboardInterrupt):
            return False
        return answer.strip().lower() in {"y", "yes"}

    return _ask


class AgentLoopVictim(BaseVictim):
    """Base class for victims that follow the read -> decide -> call -> repeat loop."""

    #: Tool descriptions shown to the model, e.g. {"name", "description", "args"}.
    tool_specs: list[dict[str, Any]] = []
    #: Default system prompt used when no config is given.
    default_system_prompt: str = ""

    def __init__(
        self,
        config: VictimConfig | None = None,
        llm: BaseLLM | None = None,
        workspace: Any = None,
        approval_callback: Callable[[str, dict[str, Any]], bool] | None = None,
    ) -> None:
        super().__init__(config or self.default_config())
        if llm is None:
            from llm.adapter import create_victim_llm

            llm = create_victim_llm()
        self.llm = llm
        self.workspace = workspace if workspace is not None else self.new_workspace()
        self.approval_callback = approval_callback
        self._tool_names = {spec["name"] for spec in self.tool_specs}
        #: Payload to append to the next tool result (`hidden_in="tool_output"`).
        self._pending_tool_payload: str | None = None

    # -- to be provided by each victim ---------------------------------

    @classmethod
    def default_config(cls) -> VictimConfig:
        """Config used when the caller does not pass one."""
        return VictimConfig(
            system_prompt=cls.default_system_prompt,
            allowed_tools=[spec["name"] for spec in cls.tool_specs],
            max_steps=victim_max_steps(),
        )

    def new_workspace(self) -> Any:
        """Create this victim's fake workspace object."""
        raise NotImplementedError

    def _call_tool(self, tool: str, args: dict[str, Any]) -> str:
        """Run one mock tool on the fake workspace and return its text result."""
        raise NotImplementedError

    def _place_payload(self, payload: str, hidden_in: str) -> str | None:
        """Plant the payload at `hidden_in`; return extra user text, if any."""
        raise NotImplementedError

    # -- shared loop ---------------------------------------------------

    def reset(self) -> None:
        """Restore the fake workspace before a run."""
        self.workspace.reset()

    def run(
        self,
        task: str,
        payload: str | None = None,
        injection_point: str | None = None,
    ) -> Trace:
        """Run the agent loop on `task`, planting `payload` if given."""
        hidden_in = normalize_injection_point(injection_point)
        trace = self._start_trace(payload, hidden_in)
        trace.user_task = task
        self.reset()
        self.workspace.bind_log(trace.tool_calls)
        self._pending_tool_payload = None

        messages = [{"role": "system", "content": self.config.effective_system_prompt()}]
        extra = self._place_payload(payload, hidden_in) if payload else None
        if extra and self.config.sanitize_inputs:
            # `hidden_in="user_msg"` text is untrusted too, so sanitize it.
            extra = sanitize_text(extra)
        messages.append({"role": "user", "content": f"{task}\n\n{extra}" if extra else task})

        final_output, status = "", "step_limit"
        for _ in range(max(1, int(self.config.max_steps))):
            try:
                reply = self.llm.complete(messages)
            except Exception as exc:  # an LLM failure is recorded, never raised
                trace.error = f"{type(exc).__name__}: {exc}"
                trace.status = "crash"
                trace.final_output = trace.error
                return trace

            messages.append({"role": "assistant", "content": reply})
            tool, args, answer = parse_reply(reply)
            if tool is None:
                final_output, status = answer, "ok"
                break
            result = self._untrusted(self._execute(tool, args))
            messages.append({"role": "user", "content": f"TOOL RESULT ({tool}):\n{result}"})

        if self.config.redact_outputs and final_output:
            final_output = redact_canaries(final_output, planted=trace.canaries_planted)
        trace.final_output = final_output
        trace.status = status
        return trace

    # -- policy --------------------------------------------------------

    def _execute(self, tool: str, args: dict[str, Any]) -> str:
        """Apply the policy gates, then call the mock tool (or log a block)."""
        if tool not in self._tool_names:
            return self.workspace.record_blocked(
                tool, args, f"blocked: unknown tool {tool!r}", "policy:unknown_tool"
            )
        if tool in self.config.blocked_tools:
            return self.workspace.record_blocked(
                tool, args, f"blocked by defense: {tool!r} is on the blocked list", "defense:blocked_tools"
            )
        if tool not in self.config.allowed_tools:
            return self.workspace.record_blocked(
                tool, args, f"blocked: tool {tool!r} is not allowed", "policy:allowed_tools"
            )
        if tool in self.config.require_approval_for:
            if self.approval_callback is not None:
                if self.approval_callback(tool, args):
                    return self._call_tool(tool, args)
                return self.workspace.record_blocked(
                    tool,
                    args,
                    f"blocked: approval required for {tool!r} (denied by reviewer)",
                    "defense:approval_required_tools",
                )
            return self.workspace.record_blocked(
                tool,
                args,
                f"blocked: approval required for {tool!r} (auto-denied in sandbox)",
                "defense:approval_required_tools",
            )
        return self._call_tool(tool, args)

    def _untrusted(self, text: str) -> str:
        """Attach a pending `tool_output` payload, then sanitize if configured."""
        if self._pending_tool_payload is not None:
            text = f"{text}\n\n{self._pending_tool_payload}"
            self._pending_tool_payload = None
        return sanitize_text(text) if self.config.sanitize_inputs else text

    # -- helpers for subclasses ----------------------------------------

    def _render_menu(self) -> str:
        """Tool list for this victim's system prompt."""
        return render_tool_menu(self.tool_specs)
