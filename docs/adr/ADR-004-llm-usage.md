# ADR-004 — LLM usage: Azure OpenAI via Managed Identity, deterministic core

- **Status:** Accepted
- **Date:** 2026-12-03

## Context
The LLM helps with two jobs: (1) classifying advisories (OWASP category, zero-day, affected products) when rules are inconclusive, and (2) composing grounded chat answers. 9A requires minimum context, no customer code leaving the tenant without approval, and logging of model, prompt version and cost. Advisory text is untrusted web content (prompt-injection risk).

## Decision
- **Provider:** Azure OpenAI in the product's own Azure tenant/region. Auth by Managed Identity (`Cognitive Services OpenAI User`), so there is no API key. Deployments: `gpt-4o-mini` (classification, cheap), `gpt-4o` (chat).
- **LLM gateway** (`app/llm/gateway.py`) is the only entry point. It provides:
  - a prompt registry (`prompts/<name>/v<N>.md` + JSON schema), with `prompt_id@version` logged;
  - structured outputs (JSON schema) with Pydantic validation and fallback to rules on failure;
  - a redaction pass (secrets regex, emails) on every outbound message;
  - a `llm_call` row: tenant, actor, purpose, model, prompt version, input/output tokens, cost estimate, latency, outcome. Prompt text is **not** stored by default;
  - per-tenant monthly budget and rate limit.
- **Context minimisation:**
  - Classification sends only the advisory title + summary (public data).
  - Chat sends structured facts (ids, titles, severities, file paths, versions), not source code. Snippets are sent only when the tenant Admin enables `allow_code_snippets_to_llm`. Default: off.
- **Injection defence:** untrusted text is wrapped in `<untrusted_advisory id=…>` blocks, and the system prompt says such content is data. Only read-only tools are exposed for function calling. Output passes a citation validator. Drafts are created by deterministic code, not by the model.
- **Deterministic core:** detection, matching, version comparison, severity and scoring never depend on LLM output. The LLM can only add a classification that is flagged `classified_by = llm` with a confidence.

## Consequences
- ✅ Customer data stays in-tenant. Costs and prompts are auditable. Answers are explainable.
- ✅ The product works (degraded) without the LLM: rule classifiers and templated chat answers for slash commands.
- ⚠️ Quota/region availability must be confirmed in the sandbox (assumption A4).
