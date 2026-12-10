// The template's SAMPLE data reshaped to the API contract. All names, CVEs and advisories are placeholders.
import type {
  Advisory,
  AreaKey,
  BlastRadius,
  CellStatus,
  ChatResponse,
  Finding,
  Graph,
  GraphEdge,
  GraphNode,
  HeatmapArea,
  Match,
  Me,
  Overview,
  Severity,
} from '../api/types';
import { trace } from '../features/graph/flow';

const now = new Date();
const daysAgo = (d: number) => new Date(now.getTime() - d * 86_400_000).toISOString();

export const sampleModules = [
  'auth-service',
  'billing-api',
  'web-ui',
  'data-layer',
  'ci-pipeline',
  'edge-gateway',
  'reporting',
  'mobile-bff',
];

const areaDefs: { key: AreaKey; name: string; desc: string; status: CellStatus[] }[] = [
  { key: 'APP', name: 'Application code', desc: 'OWASP Top 10 flaws in source', status: ['ok', 'gap', 'risk', 'ok', 'ok', 'risk', 'ok', 'ok'] },
  { key: 'DEP', name: 'Dependencies & supply chain', desc: 'Unpinned, outdated, untrusted', status: ['risk', 'ok', 'gap', 'risk', 'ok', 'ok', 'risk', 'ok'] },
  { key: 'CFG', name: 'Secrets, crypto & misconfiguration', desc: 'Credentials (A07), weak crypto/TLS (A02), insecure defaults (A05)', status: ['ok', 'risk', 'ok', 'gap', 'risk', 'ok', 'ok', 'risk'] },
  { key: 'THREAT', name: 'Emerging threat exposure', desc: "Matched to today's reports", status: ['ok', 'ok', 'gap', 'risk', 'ok', 'gap', 'ok', 'na'] },
];

const MOCK_PROJECTS: Record<string, { id: string; name: string }> = {
  platform: { id: '00000000-0000-4000-8000-000000000001', name: 'platform-core' },
  customer: { id: '00000000-0000-4000-8000-000000000002', name: 'customer-apps' },
};
const PROJECT_OF_MODULE: Record<string, keyof typeof MOCK_PROJECTS> = {
  'auth-service': 'platform',
  'data-layer': 'platform',
  'ci-pipeline': 'platform',
  'edge-gateway': 'platform',
  'billing-api': 'customer',
  'web-ui': 'customer',
  reporting: 'customer',
  'mobile-bff': 'customer',
};

const f = (
  rule_id: string,
  area: AreaKey,
  module: string,
  severity: Severity,
  title: string,
  fileLine: string,
  owasp: string,
  st011: string,
  snippet: string | null = null,
  status: Finding['status'] = 'open',
): Finding => {
  const [file, line] = fileLine.split(':');
  const project = MOCK_PROJECTS[PROJECT_OF_MODULE[module] ?? 'platform']!;
  return {
    id: `f-${rule_id}-${fileLine}`,
    status,
    rule_id,
    area,
    module,
    repository_id: project.id,
    repository: project.name,
    severity,
    confidence: 'high',
    title,
    file: file ?? fileLine,
    line: line ? Number(line) : null,
    snippet,
    owasp,
    st011,
    first_seen: daysAgo(2),
  };
};

export const sampleFindings: Finding[] = [
  f('CFG-001', 'CFG', 'data-layer', 'critical', 'Hard-coded database credential', 'config/db.py:14', 'A07:2021 Authentication Failures', 'ST011-1025', 'DB_PASSWORD = "****************"'),
  f('APP-001', 'APP', 'billing-api', 'high', 'SQL built by string concatenation', 'invoice/query.py:88', 'A03:2021 Injection', 'ST011-4025', 'cur.execute("SELECT * FROM invoice WHERE id=" + invoice_id)'),
  f('APP-007', 'APP', 'billing-api', 'high', 'User-supplied URL fetched server-side', 'webhook/send.py:41', 'A10:2021 SSRF', 'ST011-3010', 'requests.post(payload["callback_url"], json=body)'),
  f('CFG-004', 'CFG', 'data-layer', 'high', 'TLS certificate validation disabled', 'client/http.py:23', 'A02:2021 Cryptographic Failures', 'ST011-8025', 'session.get(url, verify=False)'),
  f('DEP-003', 'DEP', 'web-ui', 'high', 'Package pulled from a non-registry URL', 'package.json:31', 'A08:2021 Integrity Failures', 'ST011-1040', '"ui-kit": "git+http://example.invalid/ui-kit.git"'),
  f('APP-005', 'APP', 'web-ui', 'medium', 'Unescaped output written to the page', 'src/render.tsx:67', 'A03:2021 Injection', 'ST011-3020', 'el.innerHTML = comment.body'),
  f('APP-009', 'APP', 'edge-gateway', 'medium', 'Session cookie missing HttpOnly flag', 'gateway/session.js:52', 'A07:2021 Authentication Failures', 'ST011-5010', "res.cookie('sid', id, { secure: true })"),
  f('DEP-002', 'DEP', 'auth-service', 'medium', 'No lockfile next to manifest', 'pom.xml', 'A06:2021 Outdated Components', 'ST011-1045'),
  f('CFG-006', 'CFG', 'mobile-bff', 'medium', 'Debug mode enabled', 'settings.py:9', 'A05:2021 Misconfiguration', 'ST011-1025', 'DEBUG = True'),
  f('APP-012', 'APP', 'reporting', 'low', 'Swallowed exception', 'export/job.py:120', 'A09:2021 Logging Failures', 'ST011-2025', 'except Exception: pass'),
  f('CFG-009', 'CFG', 'reporting', 'low', 'Test fixture uses placeholder password', 'tests/fixtures/conf.py:3', 'A07:2021 Authentication Failures', 'ST011-1025', 'password = "********"', 'suppressed'),
];

const thn = (slug: string) => `https://thehackernews.com/2026/12/${slug}.html`;
const ATTR = 'Source: The Hacker News';

export const sampleAdvisories: Advisory[] = [
  { id: 'adv-1', title: 'Sample report: pre-auth remote code execution under active attack', url: thn('sample-pre-auth-rce'), source_attribution: ATTR, cves: ['CVE-2026-00001'], owasp: 'A03:2021 Injection', is_zero_day: true, actively_exploited: true, severity: 'critical', first_seen: daysAgo(0), summary: 'Placeholder summary: a web framework flaw allows unauthenticated attackers to run code. Exploitation has been observed.' },
  { id: 'adv-2', title: 'Sample report: logging library flaw lets attackers run code', url: thn('sample-logging-flaw'), source_attribution: ATTR, cves: ['CVE-2026-00002'], owasp: 'A09:2021 Logging Failures', is_zero_day: true, actively_exploited: true, severity: 'critical', first_seen: daysAgo(0), summary: 'Placeholder summary: crafted log messages trigger remote lookups in a popular logging library.' },
  { id: 'adv-3', title: 'Sample report: malicious packages found in public registry', url: thn('sample-malicious-packages'), source_attribution: ATTR, cves: [], owasp: 'A08:2021 Integrity Failures', is_zero_day: false, actively_exploited: false, severity: null, first_seen: daysAgo(0), summary: 'Placeholder summary: typosquatted packages exfiltrate environment variables on install.' },
  { id: 'adv-4', title: 'Sample report: privilege escalation in database server', url: thn('sample-db-privesc'), source_attribution: ATTR, cves: ['CVE-2026-00003'], owasp: 'A01:2021 Broken Access Control', is_zero_day: false, actively_exploited: false, severity: 'high', first_seen: daysAgo(1), summary: 'Placeholder summary: a low-privileged database role can escalate to superuser.' },
  { id: 'adv-5', title: 'Sample report: unsafe deserialization in JSON library', url: thn('sample-json-deser'), source_attribution: ATTR, cves: ['CVE-2026-00004'], owasp: 'A08:2021 Integrity Failures', is_zero_day: false, actively_exploited: false, severity: 'high', first_seen: daysAgo(1), summary: 'Placeholder summary: polymorphic typing allows gadget chains during deserialization.' },
  { id: 'adv-6', title: 'Sample report: SSRF in cloud metadata proxy', url: thn('sample-ssrf-proxy'), source_attribution: ATTR, cves: ['CVE-2026-00005'], owasp: 'A10:2021 SSRF', is_zero_day: false, actively_exploited: false, severity: 'medium', first_seen: daysAgo(2), summary: 'Placeholder summary: a proxy forwards attacker-chosen URLs to the instance metadata service.' },
];

const advRef = (i: number) => {
  const a = sampleAdvisories[i]!;
  return { id: a.id, title: a.title, url: a.url };
};

export const sampleMatches: Match[] = [
  { id: 'm-1', component: 'example-web-framework', version: '4.1.0', module: 'edge-gateway', resource: 'app-gateway-dev', advisory: advRef(0), cves: ['CVE-2026-00001'], is_zero_day: true, confidence: 'high', verdict: 'affected', reason: 'Version 4.1.0 is below fixed version 4.1.7', kind: 'advisory_match' },
  { id: 'm-2', component: 'example-logging-lib', version: '2.14.1', module: 'web-ui', resource: 'app-web-dev', advisory: advRef(1), cves: ['CVE-2026-00002'], is_zero_day: true, confidence: 'high', verdict: 'affected', reason: 'Named with npm context; below fixed version 2.17.1', kind: 'advisory_match' },
  { id: 'm-3', component: 'postgresql', version: '15.4', module: 'data-layer', resource: 'db-rgplus-dev', advisory: advRef(3), cves: ['CVE-2026-00003'], is_zero_day: false, confidence: 'medium', verdict: 'unknown', reason: 'Named in report; fixed version not stated, verify', kind: 'advisory_match' },
  { id: 'm-4', component: 'example-json-lib', version: null, module: 'billing-api', resource: null, advisory: advRef(4), cves: ['CVE-2026-00004'], is_zero_day: false, confidence: 'medium', verdict: 'unknown', reason: 'Named in report; version unknown, verify', kind: 'advisory_match' },
];

const openFindings = sampleFindings.filter((x) => (x.status ?? 'open') === 'open');

const CELL_SCORE: Record<CellStatus, number> = { ok: 100, risk: 70, gap: 30, na: 0 };

const areas: HeatmapArea[] = areaDefs.map((a) => ({
  key: a.key,
  name: a.name,
  desc: a.desc,
  cells: sampleModules.map((module, i) => {
    const status = a.status[i] ?? 'na';
    const count =
      a.key === 'THREAT'
        ? sampleMatches.filter((m) => m.module === module).length
        : openFindings.filter((x) => x.area === a.key && x.module === module).length;
    return { module, status, score: CELL_SCORE[status], count };
  }),
}));

function templatePosture(): number {
  const all = areas.flatMap((a) => a.cells.map((c) => c.status)).filter((s) => s !== 'na');
  const gap = all.filter((s) => s === 'gap').length;
  const risk = all.filter((s) => s === 'risk').length;
  return Math.round((100 * (all.length - gap - 0.5 * risk)) / all.length);
}

export const sampleOverview: Overview = {
  score: templatePosture(),
  readiness: 'At risk',
  modules: sampleModules,
  areas,
  summary: {
    open_findings: openFindings.length,
    advisories_today: 3,
    zero_day_matches: sampleMatches.filter((m) => m.is_zero_day && m.confidence === 'high').length,
    components: 214,
  },
  scan: { target: 'sample-repo (mock)', scanned_at: daysAgo(0) },
  ingest_health: { status: 'ok', last_success_at: daysAgo(0), last_error: null },
};

export const sampleMe: Me = {
  name: 'Sarah Chen',
  upn: 'sarah.chen@contoso.example',
  tenant_id: '00000000-0000-0000-0000-000000000000',
  roles: ['Viewer', 'Scanner'],
};

const n = (id: string, type: GraphNode['type'], label: string, extra: Partial<GraphNode> = {}): GraphNode => ({
  id,
  type,
  label,
  props: {},
  ...extra,
});
const e = (from: string, to: string, rel: string): GraphEdge => ({
  from,
  to,
  rel,
  confidence: 'high',
  evidence: null,
  first_seen: daysAgo(3),
  last_seen: daysAgo(0),
});

export const sampleGraph: Graph = {
  nodes: [
    n('advisory:a1', 'advisory', 'Pre-auth RCE · CVE-2026-00001', { zero_day: true }),
    n('advisory:a2', 'advisory', 'Logging flaw · CVE-2026-00002', { zero_day: true }),
    n('advisory:a3', 'advisory', 'DB privilege escalation · CVE-2026-00003'),
    n('component:c1', 'component', 'example-web-framework 4.1.0'),
    n('component:c2', 'component', 'example-logging-lib 2.14.1'),
    n('component:c3', 'component', 'postgresql 15.4'),
    n('module:m1', 'module', 'edge-gateway'),
    n('module:m2', 'module', 'web-ui'),
    n('module:m3', 'module', 'data-layer'),
    n('resource:r1', 'resource', 'App Service · app-gateway-dev'),
    n('resource:r2', 'resource', 'App Service · app-web-dev'),
    n('resource:r3', 'resource', 'PostgreSQL · db-rgplus-dev'),
    n('repo:p1', 'repo', 'rgplus-platform (GitHub)'),
    n('rg:rg-rgplus-dev', 'rg', 'rg-rgplus-dev'),
    n('rg:rg-rgplus-data', 'rg', 'rg-rgplus-data'),
    n('finding:f1', 'finding', 'CFG-004 TLS check disabled'),
    n('team:data-platform', 'team', 'data-platform'),
  ],
  // Stored directions, as written by the graph updater (the page flips depends_on / runs_or_uses / contains).
  edges: [
    e('advisory:a1', 'component:c1', 'affects'), e('advisory:a2', 'component:c2', 'affects'),
    e('advisory:a3', 'component:c3', 'affects'),
    e('module:m1', 'component:c1', 'depends_on'), e('module:m2', 'component:c2', 'depends_on'),
    e('module:m3', 'component:c3', 'depends_on'),
    e('resource:r1', 'component:c1', 'runs_or_uses'), e('resource:r2', 'component:c2', 'runs_or_uses'),
    e('resource:r3', 'component:c3', 'runs_or_uses'),
    e('repo:p1', 'module:m1', 'contains'), e('repo:p1', 'module:m2', 'contains'), e('repo:p1', 'module:m3', 'contains'),
    e('rg:rg-rgplus-dev', 'resource:r1', 'contains'), e('rg:rg-rgplus-dev', 'resource:r2', 'contains'),
    e('rg:rg-rgplus-data', 'resource:r3', 'contains'),
    e('module:m3', 'finding:f1', 'has'),
    e('team:data-platform', 'resource:r3', 'owns'),
  ],
  paths: [],
  truncated: 0,
};

export function sampleBlastRadius(advisoryId: string): BlastRadius {
  const focus = `advisory:${advisoryId}`;
  const reached = [...trace(sampleGraph, focus, 'down')].map((id) => sampleGraph.nodes.find((x) => x.id === id)!);
  const refs = (type: GraphNode['type']) => reached.filter((x) => x.type === type).map(({ id, label }) => ({ id, label }));
  const ids = new Set(reached.map((x) => x.id));
  const owns = sampleGraph.edges.filter((x) => x.rel === 'owns' && ids.has(x.to));
  const teams = [...new Set(owns.map((x) => x.from))].map((id) => ({
    id,
    label: id.replace('team:', ''),
    contact: null,
    owns: owns.filter((x) => x.from === id).map((x) => x.to),
    sources: ['inventory'],
  }));
  return {
    focus,
    advisories: [],
    components: refs('component'),
    modules: refs('module'),
    repos: refs('repo'),
    resources: refs('resource'),
    rgs: refs('rg'),
    teams,
    paths: [],
  };
}

const SEV_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export function sampleChatAnswer(message: string): ChatResponse {
  const q = message.toLowerCase();
  const confirmed = [...openFindings].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]).slice(0, 3);
  const advisory_matches = sampleMatches.filter((m) => m.is_zero_day);
  const cite = (items: (Finding | Match)[]): ChatResponse['citations'] =>
    items.map((x) =>
      'rule_id' in x
        ? { type: 'finding', id: x.id, label: `${x.rule_id} ${x.file}:${x.line ?? ''}`, url: null }
        : { type: 'match', id: x.id, label: `${x.component} ${x.version ?? ''}`.trim(), url: x.advisory.url },
    );
  const base = { mode: 'command' as const, citations: [] as ChatResponse['citations'], actions: [] as ChatResponse['actions'] };
  if (q.startsWith('/todays') || q.includes('advis') || q.includes('today')) {
    const answer = 'Reported today:\n' + sampleAdvisories.slice(0, 3).map((a) => `• ${a.is_zero_day ? '[0-day] ' : ''}${a.title}`).join('\n');
    return { ...base, answer_markdown: answer, sections: { confirmed: [], advisory_matches, plan: [] }, citations: cite(advisory_matches) };
  }
  if (q.startsWith('/top') || q.startsWith('/draft') || q.includes('risk') || q.includes('ticket') || q.includes('plan')) {
    const plan = [
      ...advisory_matches.map((m) => ({ step: `Upgrade ${m.component} ${m.version ?? ''} in ${m.module}: ${m.reason}`, owner: null, refs: [m.id] })),
      ...confirmed.map((f) => ({ step: `${f.module}: ${f.title} at ${f.file}:${f.line ?? ''}`, owner: null, refs: [f.id] })),
    ];
    const refs = plan.flatMap((p) => p.refs);
    return {
      ...base,
      answer_markdown: 'Top risks, split into confirmed code findings and advisory matches that need a version check. (Mock mode.)',
      sections: { confirmed, advisory_matches, plan },
      citations: cite([...advisory_matches, ...confirmed]),
      actions: [
        {
          kind: 'draft_ticket',
          payload: {
            title: 'Remediate top security risks',
            description: plan.map((p, i) => `${i + 1}. ${p.step}`).join('\n'),
            severity: 'critical',
            refs,
          },
        },
      ],
    };
  }
  return {
    ...base,
    mode: 'llm',
    answer_markdown: `Posture is ${sampleOverview.score}%. ${openFindings.length} open findings, ${sampleOverview.summary.zero_day_matches} zero-day component matches.\n(Sample answer from mock mode.)`,
    sections: { confirmed: confirmed.slice(0, 1), advisory_matches: [], plan: [] },
    citations: cite(confirmed.slice(0, 1)),
  };
}
