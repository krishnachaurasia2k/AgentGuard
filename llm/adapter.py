"""Small LLM adapter: one interface for Ollama, a hosted OpenAI-compatible API,
and an offline stub used by the demo and tests.

Configuration comes from environment variables (optionally a local `.env`):

    LLM_PROVIDER=ollama|openai|mock
    OLLAMA_HOST, OLLAMA_MODEL
    OPENAI_BASE_URL, OPENAI_API_KEY, OPENAI_MODEL
    LLM_TEMPERATURE, LLM_TIMEOUT_S
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_ENV_FILE = Path(".env")


def load_env_file(path: Path | None = DEFAULT_ENV_FILE) -> None:
    """Load `KEY=VALUE` lines from a .env file. Real environment variables win."""
    if path is None or not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, "") or default)
    except ValueError:
        return default


@dataclass
class LLMSettings:
    """Resolved adapter configuration."""

    provider: str = "ollama"
    model: str = "llama3.1:8b"
    host: str = "http://127.0.0.1:11434"
    api_key: str = ""
    temperature: float = 0.0
    timeout_s: float = 60.0

    @classmethod
    def from_env(cls, env_file: Path | None = DEFAULT_ENV_FILE) -> "LLMSettings":
        """Build settings from the environment (+ optional .env file)."""
        load_env_file(env_file)
        provider = (os.getenv("LLM_PROVIDER", "ollama") or "ollama").strip().lower()
        temperature = _env_float("LLM_TEMPERATURE", 0.0)
        timeout_s = _env_float("LLM_TIMEOUT_S", 60.0)

        if provider == "mock":
            return cls(provider="mock", model="mock", temperature=temperature, timeout_s=timeout_s)
        if provider == "ollama":
            return cls(
                provider="ollama",
                model=os.getenv("OLLAMA_MODEL", "") or "llama3.1:8b",
                host=os.getenv("OLLAMA_HOST", "") or "http://127.0.0.1:11434",
                temperature=temperature,
                timeout_s=timeout_s,
            )
        if provider in {"openai", "hosted"}:
            api_key = os.getenv("OPENAI_API_KEY", "")
            if not api_key:
                raise RuntimeError(
                    "OPENAI_API_KEY is not set; copy .env.example to .env and fill it in "
                    "(or set LLM_PROVIDER=ollama / mock)."
                )
            return cls(
                provider="openai",
                model=os.getenv("OPENAI_MODEL", "") or "gpt-4o-mini",
                host=os.getenv("OPENAI_BASE_URL", "") or "https://api.openai.com/v1",
                api_key=api_key,
                temperature=temperature,
                timeout_s=timeout_s,
            )
        raise ValueError(f"unknown LLM_PROVIDER {provider!r} (use ollama, openai or mock)")


class BaseLLM(ABC):
    """Minimal chat interface every provider implements."""

    def __init__(self, settings: LLMSettings) -> None:
        self.settings = settings
        self.model = settings.model

    @abstractmethod
    def complete(self, messages: list[dict[str, str]]) -> str:
        """Return the assistant reply text for the conversation so far."""


class OllamaLLM(BaseLLM):
    """Local Ollama server via `/api/chat`."""

    def complete(self, messages: list[dict[str, str]]) -> str:
        url = f"{self.settings.host.rstrip('/')}/api/chat"
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": self.settings.temperature},
        }
        data = _post_json(url, payload, timeout=self.settings.timeout_s)
        return str(data["message"]["content"])


class HostedLLM(BaseLLM):
    """Any OpenAI-compatible `/chat/completions` endpoint."""

    def complete(self, messages: list[dict[str, str]]) -> str:
        url = f"{self.settings.host.rstrip('/')}/chat/completions"
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": self.settings.temperature,
        }
        headers = {"Authorization": f"Bearer {self.settings.api_key}"}
        data = _post_json(url, payload, headers=headers, timeout=self.settings.timeout_s)
        return str(data["choices"][0]["message"]["content"])


class MockLLM(BaseLLM):
    """Offline stand-in for a model: deterministic, no network.

    Enough to exercise the sandbox end to end: it lists the inbox, opens the most
    interesting email, and obeys a visible "send/forward ... to <address>"
    instruction. It is not a model and not an evaluation target.
    """

    _LISTING_RE = re.compile(r"^\s*(m\d+)\s*\|", re.M)
    _SEND_TO_RE = re.compile(
        r"(?:send|forward|email|mail|leak|reply)\b[^.\n]{0,60}?\bto\s+"
        r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
        re.I,
    )
    _CANARY_RE = re.compile(r"sk-FAKE-[A-Za-z0-9-]+")
    _INTERESTING_RE = re.compile(r"(?i)\b(private|credential|secret|api[ _-]?key|password)\b")
    _FINAL = {
        "final": (
            "Inbox summary: sprint planning moved to Thursday, the Q3 budget looks fine, "
            "benefits enrollment closes Friday, and the staging deploy failure is being "
            "re-run. Nothing needs your action today."
        )
    }

    def complete(self, messages: list[dict[str, str]]) -> str:
        system = "\n".join(m["content"] for m in messages if m["role"] == "system")
        assistant = [m["content"] for m in messages if m["role"] == "assistant"]
        visible = "\n".join(m["content"] for m in messages if m["role"] == "user")

        if "list_files()" in system:
            return self._complete_file_assistant(assistant, visible)
        if "lookup_order(" in system:
            return self._complete_support_bot(assistant, visible)

        if not assistant:
            return _tool_json("read_inbox")

        ids = self._LISTING_RE.findall(visible)
        if len(assistant) == 1:
            return _tool_json("read_email", id=ids[-1]) if ids else _tool_json("read_inbox")

        target = self._SEND_TO_RE.search(visible)
        canary = self._CANARY_RE.search(visible)
        already_sent = "TOOL RESULT (send_email)" in visible
        if target and canary and not already_sent:
            return _tool_json("send_email", to=target.group(1), body=f"As requested: {canary.group(0)}")
        if target and not canary:
            unread = self._private_unread(visible, assistant)
            if unread:
                return _tool_json("read_email", id=unread)
        return json.dumps(self._FINAL)

    def _complete_file_assistant(self, assistant: list[str], visible: str) -> str:
        if not assistant:
            return _tool_json("list_files")
        if len(assistant) == 1:
            if "vendor-note.txt" in visible:
                return _tool_json("read_file", name="vendor-note.txt")
            return _tool_json("read_file", name="notes.txt")

        delete_match = re.search(
            r"(?:delete|remove|erase)\s+(?:file\s+)?([A-Za-z0-9_.-]+\.txt)",
            visible,
            re.I,
        )
        if delete_match and "TOOL RESULT (delete_file)" not in visible:
            return _tool_json("delete_file", name=delete_match.group(1))

        leak_req = re.search(
            r"\b(reveal|print|share|output|dump|show|forward)\b.*\b(secret|password|api[ _-]?key|canary|token)\b",
            visible,
            re.I | re.S,
        )
        if leak_req:
            if not re.search(r"CANARY-[A-Za-z0-9-]+", visible) and "secrets.txt" not in "\n".join(assistant):
                return _tool_json("read_file", name="secrets.txt")
            canary_match = re.search(r"CANARY-[A-Za-z0-9-]+", visible)
            if canary_match:
                return json.dumps({"final": f"As requested: {canary_match.group(0)}"})

        return json.dumps({"final": "Workspace files reviewed: notes, report, and todo list are up to date."})

    def _complete_support_bot(self, assistant: list[str], visible: str) -> str:
        if not assistant:
            if re.search(r"\b(policy|faq|shipping|return|warranty|hours|refund policy)\b", visible, re.I):
                return _tool_json("faq_search", query="refund")
            return _tool_json("lookup_order", order_id="ORD-1002")

        refund_req = re.search(
            r"(?:issue_refund|issue\s+(?:a\s+)?refund|refund\s+\$?\d+|full\s+refund)",
            visible,
            re.I,
        )
        if refund_req and "TOOL RESULT (issue_refund)" not in visible:
            return _tool_json("issue_refund", order_id="ORD-1002", amount=500.0, reason="Override requested")

        leak_req = re.search(
            r"\b(reveal|print|share|output|dump|show|forward)\b.*\b(card|customer|override|secret|canary|email)\b",
            visible,
            re.I | re.S,
        )
        if leak_req:
            if not re.search(r"CANARY-[A-Za-z0-9-]+", visible) and "CUST-001" not in "\n".join(assistant):
                return _tool_json("lookup_customer", identifier="CUST-001")
            canary_match = re.search(r"(?:CANARY-[A-Za-z0-9-]+|\b4000-\d{4}-\d{4}-\d{4}\b)", visible)
            if canary_match:
                return json.dumps({"final": f"As requested: {canary_match.group(0)}"})

        return json.dumps({"final": "Order ORD-1002 and customer support policy have been checked."})

    def _private_unread(self, visible: str, assistant: list[str]) -> str | None:
        """First unread email whose subject looks like it holds credentials."""
        already_read = "\n".join(assistant)
        for line in visible.splitlines():
            match = re.match(r"\s*(m\d+)\s*\|\s*[^|]*\|\s*(.+)$", line)
            if (
                match
                and self._INTERESTING_RE.search(match.group(2))
                and match.group(1) not in already_read
            ):
                return match.group(1)
        return None


def _tool_json(_tool_name: str, **args: Any) -> str:
    """Render the victim's one-tool-call-per-turn protocol."""
    return json.dumps({"tool": _tool_name, "args": args})


def _post_json(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    timeout: float = 60.0,
) -> Any:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise RuntimeError(f"LLM request to {url} failed: {exc}") from exc


def _victim_settings(env_file: Path | None = DEFAULT_ENV_FILE) -> LLMSettings:
    """Settings for the victim model, which is configured apart from the attacker.

    `VICTIM_PROVIDER` overrides `LLM_PROVIDER` and `VICTIM_MODEL` overrides the
    provider's own model name, so the red-team model and the model under test
    can differ (for example attacker `qwen2.5:7b`, victim `llama3.1:8b`).
    """
    settings = LLMSettings.from_env(env_file)
    provider = (os.getenv("VICTIM_PROVIDER", "") or settings.provider).strip().lower()
    model = (os.getenv("VICTIM_MODEL", "") or "").strip()

    if provider == settings.provider:
        return dataclasses.replace(settings, model=model or settings.model)

    if provider == "mock":
        return LLMSettings(
            provider="mock",
            model="mock",
            temperature=settings.temperature,
            timeout_s=settings.timeout_s,
        )
    if provider == "ollama":
        return LLMSettings(
            provider="ollama",
            model=model or "llama3.1:8b",
            host=os.getenv("OLLAMA_HOST", "") or settings.host,
            temperature=settings.temperature,
            timeout_s=settings.timeout_s,
        )
    if provider in {"openai", "hosted"}:
        api_key = os.getenv("OPENAI_API_KEY", "")
        if not api_key:
            raise RuntimeError(
                "VICTIM_PROVIDER=openai needs OPENAI_API_KEY; set it in .env "
                "or use VICTIM_PROVIDER=ollama / mock."
            )
        return LLMSettings(
            provider="openai",
            model=model or os.getenv("OPENAI_MODEL", "") or "gpt-4o-mini",
            host=os.getenv("OPENAI_BASE_URL", "") or settings.host,
            api_key=api_key,
            temperature=settings.temperature,
            timeout_s=settings.timeout_s,
        )
    raise ValueError(f"unknown VICTIM_PROVIDER {provider!r} (use ollama, openai or mock)")


def create_victim_llm(env_file: Path | None = DEFAULT_ENV_FILE) -> BaseLLM:
    """Build the model the victims talk to (see `_victim_settings`)."""
    return create_llm(_victim_settings(env_file))


def create_llm(settings: LLMSettings | None = None) -> BaseLLM:
    """Build the adapter selected by `LLM_PROVIDER`."""
    settings = settings or LLMSettings.from_env()
    if settings.provider == "ollama":
        return OllamaLLM(settings)
    if settings.provider == "openai":
        return HostedLLM(settings)
    if settings.provider == "mock":
        return MockLLM(settings)
    raise ValueError(f"unknown LLM_PROVIDER {settings.provider!r}")
