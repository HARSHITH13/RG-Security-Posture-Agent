"""Chat copilot orchestrator (03-detailed-design section 6.4).

question -> slash command (fixed, deterministic tool plan + templated answer)
         | free text -> LLM function calling over read-only tools -> structured answer
         -> citation validator (ids not in the evidence bundle are dropped) -> sections + citations + draft action.
Without an LLM (no key, budget reached, gateway error) free text falls back to the deterministic top-risks answer.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ValidationError

from app.adapters.llm.gateway import LlmGateway, untrusted
from app.db.session import scoped
from app.observability.logging import get_logger
from app.services import tools

log = get_logger(__name__)

MAX_TOOL_ROUNDS = 4
HELP = ("Commands: /summarize-posture, /top-risks, /zero-days, /todays-advisories, /findings, /draft-ticket. "
        "Or ask a question, for example \"which modules use log4j?\".")


@dataclass
class Scope:
    tenant_id: UUID
    rg_ids: list[UUID]
    actor_oid: str
    area: str | None = None
    module: str | None = None


@dataclass
class Evidence:
    findings: dict[str, dict[str, Any]] = field(default_factory=dict)
    matches: dict[str, dict[str, Any]] = field(default_factory=dict)
    advisories: dict[str, dict[str, Any]] = field(default_factory=dict)

    def add(self, kind: str, rows: list[dict[str, Any]]) -> None:
        target = {"finding": self.findings, "match": self.matches, "advisory": self.advisories}[kind]
        for r in rows:
            target[r["id"]] = r

    def empty(self) -> bool:
        return not (self.findings or self.matches or self.advisories)

    def citation(self, ident: str) -> dict[str, Any] | None:
        if ident in self.findings:
            f = self.findings[ident]
            return {"type": "finding", "id": ident, "label": f"{f['rule_id']} {f['file']}:{f['line']}", "url": None}
        if ident in self.matches:
            m = self.matches[ident]
            return {"type": "match", "id": ident, "label": f"{m['component']} {m['version'] or ''}".strip(),
                    "url": m["advisory"]["url"]}
        if ident in self.advisories:
            a = self.advisories[ident]
            return {"type": "advisory", "id": ident, "label": a["title"][:120], "url": a["url"]}
        return None


class _LlmAnswer(BaseModel):
    answer_markdown: str
    confirmed_ids: list[str]
    match_ids: list[str]
    plan: list[dict[str, Any]]


# ----------------------------------------------------------------------------------------------- deterministic parts
def _finding_step(f: dict[str, Any]) -> dict[str, Any]:
    fix = tools.remediation(f["rule_id"]) or "Fix the flagged code."
    st011 = f" ({f['st011']})" if f.get("st011") else ""
    return {"step": f"{f['module']}: {f['title']} at {f['file']}:{f['line']}{st011}. {fix}", "owner": None,
            "refs": [f["id"]]}


def _match_step(m: dict[str, Any]) -> dict[str, Any]:
    verb = "Upgrade" if m["verdict"] == "affected" else "Verify the version of"
    zd = " (zero-day)" if m["is_zero_day"] else ""
    where = m["module"] + (f" / {m['resource']}" if m.get("resource") else "")
    return {"step": f"{verb} {m['component']} {m['version'] or ''} in {where}{zd}: {m['reason']}".replace("  ", " "),
            "owner": None, "refs": [m["id"]]}


def _plan(findings: list[dict[str, Any]], matches: list[dict[str, Any]], limit: int = 6) -> list[dict[str, Any]]:
    steps = [_match_step(m) for m in matches if m["is_zero_day"]]
    steps += [_finding_step(f) for f in findings if f["severity"] == "critical"]
    steps += [_match_step(m) for m in matches if not m["is_zero_day"]]
    steps += [_finding_step(f) for f in findings if f["severity"] != "critical"]
    return steps[:limit]


def _draft_action(plan: list[dict[str, Any]], ev: Evidence, title: str) -> list[dict[str, Any]]:
    if not plan:
        return []
    refs = list(dict.fromkeys(r for s in plan for r in s["refs"]))
    sev_rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    severities = [ev.findings[r]["severity"] for r in refs if r in ev.findings]
    severities += ["critical" if ev.matches[r]["is_zero_day"] else "high" for r in refs if r in ev.matches]
    severity = max(severities, key=lambda s: sev_rank[s]) if severities else None
    lines = [f"{i}. {s['step']}" for i, s in enumerate(plan, 1)]
    cites = [c["label"] for c in (ev.citation(r) for r in refs) if c]
    description = "Remediation plan:\n" + "\n".join(lines) + "\n\nEvidence:\n" + "\n".join(f"- {c}" for c in cites)
    return [{"kind": "draft_ticket",
             "payload": {"title": title[:200], "description": description[:6000], "severity": severity,
                         "refs": refs[:50]}}]


def _response(answer: str, mode: str, ev: Evidence, confirmed: list[str], matched: list[str],
              plan: list[dict[str, Any]], action_title: str | None = None) -> dict[str, Any]:
    confirmed = [i for i in dict.fromkeys(confirmed) if i in ev.findings]
    matched = [i for i in dict.fromkeys(matched) if i in ev.matches]
    known = set(ev.findings) | set(ev.matches) | set(ev.advisories)
    clean_plan: list[dict[str, Any]] = []
    for s in plan:
        refs = [r for r in s.get("refs", []) if r in known]
        text = str(s.get("step", "")).strip()[:600]
        if text:
            clean_plan.append({"step": text, "owner": s.get("owner"), "refs": refs})
    plan_refs = [r for s in clean_plan for r in s["refs"]]
    cited = list(dict.fromkeys(confirmed + matched + plan_refs))
    citations = [c for c in (ev.citation(i) for i in cited) if c]
    actions = _draft_action(clean_plan, ev, action_title) if action_title else []
    return {"answer_markdown": answer.strip()[:4000], "mode": mode,
            "sections": {"confirmed": [ev.findings[i] for i in confirmed],
                         "advisory_matches": [ev.matches[i] for i in matched], "plan": clean_plan},
            "citations": citations, "actions": actions}


def _top_risks(conn: Any, scope: Scope, mode: str, note: str = "", draft: bool = True) -> dict[str, Any]:
    ev = Evidence()
    summary = tools.posture_summary(conn)
    findings = tools.list_findings(conn, area=scope.area, module=scope.module, severity_min="high", limit=5)
    matches = tools.list_matches(conn, module=scope.module, limit=5)
    ev.add("finding", findings)
    ev.add("match", matches)
    zd = sum(1 for m in matches if m["is_zero_day"])
    answer = (f"{note}Posture {summary['score']}/100 ({summary['readiness'].replace('_', ' ')}). "
              f"{len(findings)} high/critical findings confirmed in code and {len(matches)} advisory matches "
              f"to verify ({zd} zero-day).")
    if not findings and not matches:
        answer = f"{note}No open high-severity findings or advisory matches in this scope."
    plan = _plan(findings, matches)
    return _response(answer, mode, ev, [f["id"] for f in findings], [m["id"] for m in matches], plan,
                     "Remediate top security risks" if draft else None)


def _command(conn: Any, scope: Scope, cmd: str, arg: str) -> dict[str, Any]:
    ev = Evidence()
    if cmd in ("/top-risks", "/draft-ticket"):
        res = _top_risks(conn, scope, "command")
        if cmd == "/draft-ticket" and res["actions"]:
            res["answer_markdown"] = ("Draft ticket prepared from the top risks below. Review it, then use "
                                      "'Create draft ticket'. Nothing is sent until you confirm.")
        return res
    if cmd == "/summarize-posture":
        s = tools.posture_summary(conn)
        gaps = ", ".join(f"{g['module']}/{g['area']}" for g in s["top_gaps"][:5]) or "none"
        answer = (f"Posture {s['score']}/100, readiness {s['readiness'].replace('_', ' ')}"
                  f"{' (capped by an open zero-day match)' if s['capped_by_zero_day'] else ''}. "
                  f"{s['summary']['open_findings']} open findings, {s['summary']['zero_day_matches']} zero-day matches, "
                  f"{s['summary']['components']} components tracked. Weakest cells: {gaps}. "
                  f"Advisory feed: {s['ingest_health']}.")
        return _response(answer, "command", ev, [], [], [])
    if cmd == "/zero-days":
        matches = tools.list_matches(conn, module=scope.module, zero_day_only=True, limit=10)
        ev.add("match", matches)
        answer = (f"{len(matches)} components match zero-day reports. Verify versions and patch first."
                  if matches else "No open zero-day matches in this scope.")
        return _response(answer, "command", ev, [], [m["id"] for m in matches], _plan([], matches),
                         "Patch zero-day exposure")
    if cmd == "/todays-advisories":
        advisories = tools.list_advisories(conn, limit=10)
        ev.add("advisory", advisories)
        lines = [f"- {a['title']}{' (zero-day)' if a['is_zero_day'] else ''}" for a in advisories]
        res = _response("Latest stored advisories:\n" + "\n".join(lines) if lines else "No advisories stored yet.",
                        "command", ev, [], [], [])
        res["citations"] = [c for c in (ev.citation(a["id"]) for a in advisories) if c]
        return res
    if cmd == "/findings":
        area = arg.upper() if arg.upper() in ("APP", "DEP", "CFG") else scope.area
        module = None if arg.upper() in ("APP", "DEP", "CFG") else (arg or scope.module)
        findings = tools.list_findings(conn, area=area, module=module, limit=10)
        ev.add("finding", findings)
        answer = f"{len(findings)} open findings" + (f" in {module}" if module else "") + (f" ({area})" if area else "")
        return _response(answer + ".", "command", ev, [f["id"] for f in findings], [], _plan(findings, []),
                         "Fix open findings")
    return _response(HELP, "command", ev, [], [], [])


# ----------------------------------------------------------------------------------------------------- LLM path
TOOLS: list[dict[str, Any]] = [
    {"type": "function", "function": {
        "name": "get_posture_summary", "description": "Posture score, readiness, KPIs and weakest heatmap cells.",
        "parameters": {"type": "object", "properties": {}, "additionalProperties": False}}},
    {"type": "function", "function": {
        "name": "list_findings", "description": "Open findings confirmed in code (scanner results). Filter by "
                                                "`repository` for a project/repo name (e.g. a scanned app) or by "
                                                "`module` for a module inside a project.",
        "parameters": {"type": "object", "additionalProperties": False, "properties": {
            "area": {"type": "string", "enum": ["APP", "DEP", "CFG"]},
            "module": {"type": "string"},
            "repository": {"type": "string"},
            "severity_min": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
            "limit": {"type": "integer", "minimum": 1, "maximum": 20}}}}},
    {"type": "function", "function": {
        "name": "list_matches", "description": "Components matched to security news advisories (need verification). "
                                               "Filter by `repository` (project) or `module`.",
        "parameters": {"type": "object", "additionalProperties": False, "properties": {
            "module": {"type": "string"}, "repository": {"type": "string"}, "component": {"type": "string"},
            "zero_day_only": {"type": "boolean"}, "limit": {"type": "integer", "minimum": 1, "maximum": 20}}}}},
    {"type": "function", "function": {
        "name": "list_advisories", "description": "Latest stored security news advisories.",
        "parameters": {"type": "object", "additionalProperties": False, "properties": {
            "zero_day": {"type": "boolean"}, "limit": {"type": "integer", "minimum": 1, "maximum": 10}}}}},
]


def _clip(value: Any, maxlen: int = 200) -> str | None:
    return str(value)[:maxlen] if isinstance(value, str) and value else None


def _run_tool(conn: Any, scope: Scope, name: str, args: dict[str, Any], ev: Evidence) -> Any:
    raw_limit = args.get("limit")
    limit: int = raw_limit if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) else 10
    if name == "get_posture_summary":
        return tools.posture_summary(conn)
    if name == "list_findings":
        area = args.get("area") if args.get("area") in ("APP", "DEP", "CFG") else scope.area
        sev = args.get("severity_min") if args.get("severity_min") in tools.SEVERITY_RANK else None
        rows = tools.list_findings(conn, area=area, module=_clip(args.get("module")) or scope.module,
                                   repository=_clip(args.get("repository")), severity_min=sev, limit=min(limit, 20))
        ev.add("finding", rows)
        return [{"id": r["id"], "rule_id": r["rule_id"], "title": r["title"], "severity": r["severity"],
                 "repository": r["repository"], "module": r["module"], "file": r["file"], "line": r["line"],
                 "st011": r["st011"], "owasp": r["owasp"], "fix": tools.remediation(r["rule_id"])} for r in rows]
    if name == "list_matches":
        rows = tools.list_matches(conn, module=_clip(args.get("module")) or scope.module,
                                  repository=_clip(args.get("repository")), component=_clip(args.get("component")),
                                  zero_day_only=args.get("zero_day_only") is True, limit=min(limit, 20))
        ev.add("match", rows)
        return [{"id": r["id"], "component": r["component"], "version": r["version"], "module": r["module"],
                 "repository": r["repository"], "resource": r["resource"], "cves": r["cves"],
                 "zero_day": r["is_zero_day"],
                 "confidence": r["confidence"], "verdict": r["verdict"], "reason": r["reason"],
                 "advisory": untrusted("advisory", r["advisory"]["id"][:8], r["advisory"]["title"])} for r in rows]
    if name == "list_advisories":
        zero_day = args.get("zero_day") if isinstance(args.get("zero_day"), bool) else None
        rows = tools.list_advisories(conn, zero_day=zero_day, limit=min(limit, 10))
        ev.add("advisory", rows)
        return [{"id": r["id"], "cves": r["cves"], "zero_day": r["is_zero_day"], "severity": r["severity"],
                 "report": untrusted("advisory", r["id"][:8], f"{r['title']}\n{r['summary']}")} for r in rows]
    return {"error": "unknown tool"}


def _llm(conn: Any, scope: Scope, message: str, history: list[dict[str, str]],
         gateway: LlmGateway) -> dict[str, Any] | None:
    prompt = gateway.prompt("chat_answer", 1)
    model = gateway.settings.llm_chat_model
    focus = ", ".join(f"{k}={v}" for k, v in (("area", scope.area), ("module", scope.module)) if v)
    system = prompt.text + (f"\nThe user is looking at: {focus}." if focus else "")
    messages: list[dict[str, Any]] = [{"role": "system", "content": system}, *history[-8:],
                                      {"role": "user", "content": message}]
    ev = Evidence()
    for _ in range(MAX_TOOL_ROUNDS):
        res = gateway.complete(purpose="chat_tools", model=model, messages=messages, tools=TOOLS, prompt=prompt,
                               tenant_id=scope.tenant_id, actor_oid=scope.actor_oid)
        if res is None:
            return None
        if not res.tool_calls:
            break
        messages.append({"role": "assistant", "content": res.content, "tool_calls": res.tool_calls})
        for call in res.tool_calls[:6]:
            fn = call.get("function") or {}
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except ValueError:
                args = {}
            result = _run_tool(conn, scope, str(fn.get("name")), args if isinstance(args, dict) else {}, ev)
            messages.append({"role": "tool", "tool_call_id": call.get("id"),
                             "content": json.dumps(result, default=str)[:12000]})
    if ev.empty():
        data = {"posture": tools.posture_summary(conn),
                "findings": _run_tool(conn, scope, "list_findings", {"severity_min": "high", "limit": 5}, ev),
                "matches": _run_tool(conn, scope, "list_matches", {"limit": 5}, ev)}
        messages.append({"role": "user", "content": "Tool results:\n" + json.dumps(data, default=str)[:12000]})
    messages.append({"role": "user", "content": "Compose the final answer now as JSON per the schema, "
                                                "using only ids that appear in the tool results."})
    final = gateway.complete(purpose="chat_answer", model=model, messages=messages, tools=TOOLS, tool_choice="none",
                             schema=prompt.schema, prompt=prompt, tenant_id=scope.tenant_id,
                             actor_oid=scope.actor_oid)
    if final is None or not final.content:
        return None
    try:
        parsed = _LlmAnswer.model_validate_json(final.content)
    except ValidationError:
        log.warning("llm_schema_violation", purpose="chat_answer")
        return None
    plan = [{"step": p.get("step", ""), "owner": None, "refs": [r for r in p.get("refs", []) if isinstance(r, str)]}
            for p in parsed.plan if isinstance(p, dict)]
    return _response(parsed.answer_markdown, "llm", ev, parsed.confirmed_ids, parsed.match_ids, plan,
                     "Remediation plan from copilot")


def answer(scope: Scope, message: str, history: list[dict[str, str]], gateway: LlmGateway) -> dict[str, Any]:
    text = message.strip()
    with scoped("app", scope.tenant_id, scope.rg_ids) as conn:
        if text.startswith("/"):
            cmd, _, arg = text.partition(" ")
            return _command(conn, scope, cmd.lower(), arg.strip()[:200])
        if gateway.enabled:
            result = _llm(conn, scope, text, history, gateway)
            if result is not None:
                return result
            note = "The AI assistant is unavailable right now, so here are the top risks instead. "
        else:
            note = "The AI assistant is not configured, so here are the top risks instead. "
        return _top_risks(conn, scope, "fallback", note)
