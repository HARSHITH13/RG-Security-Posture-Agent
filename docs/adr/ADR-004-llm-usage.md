# ADR-004 — LLM usage: SDC LLM Gateway (OpenAI-compatible), deterministic core

- **Status:** Accepted (revised 2026-12-07: provider changed from Azure OpenAI to the Siemens SDC LLM Gateway)
- **Date:** 2026-12-03

## Context
The LLM helps with two jobs: (1) classifying advisories (OWASP category, zero-day, affected products) when rules are inconclusive, and (2) composing grounded chat answers. 9A requires minimum context, no customer code leaving the tenant without approval, and logging of model, prompt version and cost. Advisory text is untrusted web content (prompt-injection risk).

## Decision
- **Provider:** Siemens **SDC LLM Gateway** (`https://llm.sdc.siemens.cloud`), an approved Siemens-internal service. We use its OpenAI-compatible `POST /v1/chat/completions` API with tool calling and JSON output. Auth is an API key sent as a Bearer token: `LLM_API_KEY` is a Key Vault reference in Azure and in `.env` locally. It is never logged or committed. Models are config: `LLM_CLASSIFY_MODEL` (default `gpt-5-mini`, cheap) and `LLM_CHAT_MODEL` (default `gpt-5.4`). Both must be in the gateway catalogue (`GET /v1/models`). The gateway is called with `httpx` (TLS verification, timeouts, retries), so it can be swapped for any OpenAI-compatible endpoint by config.
- **LLM gateway** (`app/adapters/llm/gateway.py`) is the only entry point. It provides:
  - a prompt registry (`prompts/<name>/v<N>.md` + JSON schema), with `prompt_id@version` logged;
  - structured outputs (JSON schema) with Pydantic validation and fallback to rules on failure;
  - a redaction pass (secrets regex, emails) on every outbound message;
  - a `llm_call` row: tenant, actor, purpose, model, prompt version, input/output tokens, cost estimate, latency, outcome. Prompt text is **not** stored by default;
  - per-tenant monthly budget and rate limit.
- **Context minimisation:**
  - Classification sends only the advisory title + summary (public data).
  - Chat sends structured facts (ids, titles, severities, file paths, versions), not source code. Snippets are sent only when the tenant Admin enables `allow_code_snippets_to_llm`. Default: off. The current approval covers advisory text and finding metadata only, so this setting stays off.
- **Injection defence:** untrusted text is wrapped in `<untrusted_advisory id=…>` blocks, and the system prompt says such content is data. Only read-only tools are exposed for function calling. Output passes a citation validator. Drafts are created by deterministic code, not by the model.
- **Deterministic core:** detection, matching, version comparison, severity and scoring never depend on LLM output. The LLM can only add a classification that is flagged `classified_by = llm` with a confidence.

## Consequences
- ✅ No customer code leaves the product. Data sent to the gateway stays inside Siemens-managed infrastructure. Costs and prompts are auditable. Answers are explainable.
- ✅ The product works (degraded) without the LLM: rule classifiers and templated chat answers for slash commands. This is also the behaviour when `LLM_API_KEY` is not set.
- ✅ No Azure OpenAI resource, quota or region dependency.
- ⚠️ An API key is a secret to rotate (Key Vault), unlike Managed Identity.
- ⚠️ Reachability from App Service egress, rate limits and per-model cost must be confirmed (implementation plan, "LLM provider").

## Alternatives considered
- **Azure OpenAI with Managed Identity** (original decision): no key to manage, but needs our own deployment, quota and region. Replaced because the SDC LLM Gateway is the Siemens-approved route and offers a wider model choice.
