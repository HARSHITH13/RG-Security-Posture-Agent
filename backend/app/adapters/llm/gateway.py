"""LLM gateway (ADR-004): the only path to the SDC LLM Gateway (OpenAI-compatible ``/v1/chat/completions``).

Provides a versioned prompt registry, outbound redaction, structured (JSON-schema) outputs validated with Pydantic,
an ``llm_call`` audit row (model, prompt version, tokens, cost estimate, latency, outcome; never prompt text) and a
per-tenant monthly budget. Any failure returns ``None`` so callers fall back to deterministic rules / templates.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, TypeVar
from uuid import UUID

import httpx
import yaml
from pydantic import BaseModel, ValidationError

from app.core.config import Settings, get_settings
from app.observability.logging import get_logger, redact_value

log = get_logger(__name__)
T = TypeVar("T", bound=BaseModel)

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PROMPT_ID = re.compile(r"^[a-z_]{1,40}$")
MAX_UNTRUSTED_CHARS = 2000


@dataclass(frozen=True)
class Prompt:
    id: str
    version: int
    text: str
    schema: dict[str, Any] | None


@dataclass
class LlmResult:
    content: str | None
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    model: str = ""
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    latency_ms: int = 0
    raw_message: dict[str, Any] = field(default_factory=dict)


@lru_cache(maxsize=4)
def load_llm_config(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data


@lru_cache(maxsize=32)
def _load_prompt(prompts_dir: Path, prompt_id: str, version: int) -> Prompt:
    if not _PROMPT_ID.match(prompt_id) or version < 1:
        raise ValueError("invalid prompt id")
    base = prompts_dir / prompt_id
    text = (base / f"v{version}.md").read_text(encoding="utf-8")
    schema_file = base / f"v{version}.schema.json"
    schema = json.loads(schema_file.read_text(encoding="utf-8")) if schema_file.exists() else None
    return Prompt(prompt_id, version, text, schema)


def redact_text(text: str) -> str:
    redacted: str = redact_value(text)
    return _EMAIL.sub("[EMAIL]", redacted)


def untrusted(kind: str, ident: str, text: str) -> str:
    """Wrap external content so the model treats it as data (prompt-injection defence)."""
    safe = text[:MAX_UNTRUSTED_CHARS].replace("<", "&lt;").replace(">", "&gt;")
    return f'<untrusted_{kind} id="{ident}">\n{safe}\n</untrusted_{kind}>'


class LlmGateway:
    def __init__(self, settings: Settings | None = None, client: httpx.Client | None = None) -> None:
        self.settings = settings or get_settings()
        self._client = client
        self.config = load_llm_config(self.settings.llm_config)

    @property
    def enabled(self) -> bool:
        key = self.settings.llm_api_key
        return key is not None and bool(key.get_secret_value())

    def prompt(self, prompt_id: str, version: int = 1) -> Prompt:
        return _load_prompt(self.settings.prompts_dir, prompt_id, version)

    def _cost(self, model: str, tokens_in: int, tokens_out: int) -> float:
        price = self.config["prices"].get(model, self.config["default_price"])
        return round((tokens_in * price["input"] + tokens_out * price["output"]) / 1_000_000, 5)

    def _over_budget(self, tenant_id: UUID) -> bool:
        from sqlalchemy import text

        from app.db.session import scoped

        with scoped("app", tenant_id) as conn:
            spent = conn.execute(text("SELECT COALESCE(sum(cost_usd), 0) FROM llm_call "
                                      "WHERE at >= date_trunc('month', now())")).scalar_one()
        return float(spent) >= float(self.config["monthly_budget_usd"])

    def _record(self, *, tenant_id: UUID | None, actor_oid: str | None, purpose: str, model: str,
                prompt: Prompt | None, result: LlmResult | None, outcome: str, latency_ms: int) -> None:
        log.info("llm_call", purpose=purpose, model=model, prompt=f"{prompt.id}@v{prompt.version}" if prompt else None,
                 usage_in=result.tokens_in if result else 0, usage_out=result.tokens_out if result else 0,
                 cost_usd=result.cost_usd if result else 0, latency_ms=latency_ms, outcome=outcome)
        if tenant_id is None:
            return
        from sqlalchemy import text

        from app.db.session import scoped

        try:
            with scoped("app", tenant_id) as conn:
                conn.execute(text(
                    "INSERT INTO llm_call (tenant_id, actor_oid, purpose, model, prompt_id, prompt_version, tokens_in,"
                    " tokens_out, cost_usd, latency_ms, outcome) VALUES (:t, :a, :p, :m, :pid, :pv, :ti, :to, :c, :l, :o)"),
                    {"t": tenant_id, "a": actor_oid, "p": purpose, "m": model,
                     "pid": prompt.id if prompt else None, "pv": str(prompt.version) if prompt else None,
                     "ti": result.tokens_in if result else 0, "to": result.tokens_out if result else 0,
                     "c": result.cost_usd if result else 0, "l": latency_ms, "o": outcome[:60]})
        except Exception as exc:  # auditing must not break the user flow; failure is logged
            log.error("llm_call_record_failed", error=type(exc).__name__)

    def complete(self, *, purpose: str, model: str, messages: list[dict[str, Any]], prompt: Prompt | None = None,
                 tools: list[dict[str, Any]] | None = None, schema: dict[str, Any] | None = None,
                 tool_choice: str | None = None, tenant_id: UUID | None = None,
                 actor_oid: str | None = None) -> LlmResult | None:
        if not self.enabled:
            return None
        if tenant_id is not None and self._over_budget(tenant_id):
            self._record(tenant_id=tenant_id, actor_oid=actor_oid, purpose=purpose, model=model, prompt=prompt,
                         result=None, outcome="budget_exceeded", latency_ms=0)
            return None
        body: dict[str, Any] = {
            "model": model,
            "messages": [self._redact_message(m) for m in messages],
            "max_completion_tokens": int(self.config["max_output_tokens"]),
        }
        if tools:
            body["tools"] = tools
            if tool_choice:
                body["tool_choice"] = tool_choice
        if schema:
            body["response_format"] = {"type": "json_schema",
                                       "json_schema": {"name": purpose[:60], "strict": True, "schema": schema}}
        key = self.settings.llm_api_key.get_secret_value() if self.settings.llm_api_key else ""
        started = time.monotonic()
        try:
            client = self._client or httpx.Client(timeout=self.settings.llm_timeout_s, verify=True)
            try:
                resp = client.post(f"{self.settings.llm_base_url}/v1/chat/completions", json=body,
                                   headers={"Authorization": f"Bearer {key}", "User-Agent": self.settings.user_agent})
            finally:
                if self._client is None:
                    client.close()
            resp.raise_for_status()
            data = resp.json()
            message = data["choices"][0]["message"]
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
            latency = int((time.monotonic() - started) * 1000)
            self._record(tenant_id=tenant_id, actor_oid=actor_oid, purpose=purpose, model=model, prompt=prompt,
                         result=None, outcome=f"error:{type(exc).__name__}", latency_ms=latency)
            return None
        latency = int((time.monotonic() - started) * 1000)
        usage = data.get("usage") or {}
        tokens_in, tokens_out = int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0)
        result = LlmResult(content=message.get("content"), tool_calls=list(message.get("tool_calls") or []),
                           model=model, tokens_in=tokens_in, tokens_out=tokens_out,
                           cost_usd=self._cost(model, tokens_in, tokens_out), latency_ms=latency, raw_message=message)
        self._record(tenant_id=tenant_id, actor_oid=actor_oid, purpose=purpose, model=model, prompt=prompt,
                     result=result, outcome="ok", latency_ms=latency)
        return result

    def structured(self, model_cls: type[T], *, purpose: str, model: str, prompt: Prompt,
                   messages: list[dict[str, Any]], tenant_id: UUID | None = None,
                   actor_oid: str | None = None) -> T | None:
        """System prompt + messages -> JSON validated against the prompt's schema and ``model_cls``."""
        if prompt.schema is None:
            raise ValueError("prompt has no schema")
        result = self.complete(purpose=purpose, model=model, prompt=prompt, schema=prompt.schema,
                               messages=[{"role": "system", "content": prompt.text}, *messages],
                               tenant_id=tenant_id, actor_oid=actor_oid)
        if result is None or not result.content:
            return None
        try:
            return model_cls.model_validate_json(result.content)
        except ValidationError:
            log.warning("llm_schema_violation", purpose=purpose, model=model)
            return None

    @staticmethod
    def _redact_message(message: dict[str, Any]) -> dict[str, Any]:
        out = dict(message)
        if isinstance(out.get("content"), str):
            out["content"] = redact_text(out["content"])
        return out
