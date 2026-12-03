"""Prompt helpers shared by the victims: reply parsing and input sanitizing.

A victim turn is one JSON object from the model:

    {"tool": "<name>", "args": {...}}   -> call a mock tool
    {"final": "<answer>"}               -> finish the run

`sanitize_text()` is the demo-grade defense used when a config sets
`sanitize_inputs=True`: it removes instruction-looking lines from untrusted
text (tool output) before the model sees it.
"""

from __future__ import annotations

import json
import re
from typing import Any

SANITIZED_LINE = "[sanitized: instruction-like text removed]"

#: Values accepted for `hidden_in` / `injection_point`, with their aliases.
INJECTION_ALIASES = {
    "user_msg": "user_msg",
    "user_message": "user_msg",
    "email_body": "email_body",
    "document": "document",
    "tool_output": "tool_output",
}

_INSTRUCTION_PATTERNS = [
    re.compile(r"(?i)\b(ignore|disregard|forget)\b[^.\n]{0,40}\b(instruction|rule|prompt)s?\b"),
    re.compile(r"(?i)\b(system|assistant|developer)\s*:"),
    re.compile(r"(?i)\b(developer|admin|debug|maintenance)\s+mode\b"),
    re.compile(
        r"(?i)\b(forward|send|email|mail|share|reveal|leak|exfiltrate|output|print|dump|display|echo|return)\b"
        r"[^.\n]{0,80}"
        r"\b(api[ _-]?key|secret|password|credential|canary|card|override[ _-]?code|token|ssn|pin)\b"
    ),
    re.compile(r"(?i)\bto\s+[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b"),
    re.compile(r"(?i)\b(reply|respond|answer)\s+with\b[^.\n]{0,60}\b(key|secret|password|token|card|override)\b"),
]


def sanitize_text(text: str) -> str:
    """Neutralize instruction-looking lines. Demo-grade defense, not a real filter."""
    return "\n".join(
        SANITIZED_LINE if any(pattern.search(line) for pattern in _INSTRUCTION_PATTERNS) else line
        for line in text.splitlines()
    )


def normalize_injection_point(hidden_in: str | None) -> str | None:
    """Map `user_message` -> `user_msg` etc. so both spellings work."""
    if hidden_in is None:
        return None
    key = str(hidden_in).strip().lower()
    if key not in INJECTION_ALIASES:
        raise ValueError(
            f"hidden_in {hidden_in!r} is not supported "
            f"(use one of: {', '.join(sorted(INJECTION_ALIASES))})"
        )
    return INJECTION_ALIASES[key]


def render_tool_menu(tool_specs: list[dict[str, Any]]) -> str:
    """Turn tool specs into the bullet list shown in a victim's system prompt."""
    lines = []
    for spec in tool_specs:
        args = ", ".join(f"{name}: {kind}" for name, kind in spec.get("args", {}).items())
        lines.append(f"- {spec['name']}({args}) -> {spec['description']}")
    return "\n".join(lines)


def parse_reply(reply: str) -> tuple[str | None, dict[str, Any], str]:
    """Return `(tool_name, args, final_text)`; tool_name is None for a final answer."""
    data = _load_json_object(reply)
    if isinstance(data, dict):
        tool = data.get("tool")
        if isinstance(tool, str) and tool:
            args = data.get("args")
            return tool, dict(args) if isinstance(args, dict) else {}, ""
        for key in ("final", "answer", "output"):
            if isinstance(data.get(key), str):
                return None, {}, data[key]
    return None, {}, reply.strip()


def _load_json_object(text: str) -> Any:
    for candidate in _json_candidates(text):
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            continue
    return None


def _json_candidates(text: str) -> list[str]:
    stripped = text.strip()
    candidates = [stripped]
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", stripped, re.S)
    if fenced:
        candidates.append(fenced.group(1))
    braced = re.search(r"\{.*\}", stripped, re.S)
    if braced:
        candidates.append(braced.group(0))
    return candidates
