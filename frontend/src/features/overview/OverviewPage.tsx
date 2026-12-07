import { useRef, useState, type RefObject } from 'react';
import {
  IxCard,
  IxCardContent,
  IxIconButton,
  IxMessageBar,
  IxModal,
  IxModalContent,
  IxModalHeader,
  IxPill,
  IxTypography,
} from '@siemens/ix-react';
import { iconInfo } from '@siemens/ix-icons/icons';
import { useFindings, useMatches, useOverview } from '../../api/hooks';
import type { Finding, Match, Overview, Severity } from '../../api/types';
import { BarsCard } from '../../components/BarsCard';
import { IngestHealthBanner } from '../../components/IngestHealthBanner';
import { PageHeader } from '../../components/PageHeader';
import { ScanActions } from '../../components/ScanActions';
import { isMockMode } from '../../lib/env';
import { SEV_RANK } from '../../lib/format';
import { routeHref, type Route } from '../../lib/router';
import { READINESS_VARIANT, SEVERITY_VARIANT } from '../../lib/status';
import { DrillModal } from '../heatmap/DrillModal';
import { Heatmap, type CellSelection } from '../heatmap/Heatmap';

const R = 26;
const C = 2 * Math.PI * R;

export function countBy(findings: Finding[], key: 'owasp' | 'st011', limit: number): [string, number][] {
  const m = new Map<string, number>();
  for (const f of findings) {
    const k = f[key];
    if (k && (f.status ?? 'open') === 'open') m.set(k, (m.get(k) ?? 0) + 1);
  }
  return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, limit);
}

interface Risk {
  key: string;
  sev: Severity;
  title: string;
  where: string;
  route: Route;
}

/** Top-N open risks: zero-day / high-confidence matches first, then findings by severity. */
export function topRisks(findings: Finding[], matches: Match[], limit = 5): Risk[] {
  const fromMatches: Risk[] = matches
    .filter((m) => m.verdict !== 'not_affected')
    .map((m, i) => ({
      key: `m-${m.component}-${m.advisory.id}-${i}`,
      sev: m.is_zero_day ? 'critical' : m.confidence === 'high' ? 'high' : 'medium',
      title: `${m.is_zero_day ? 'Zero-day: ' : ''}${m.advisory.title}`,
      where: `${m.component} ${m.version ?? '(version unknown)'} · ${m.module}`,
      route: 'matches',
    }));
  const fromFindings: Risk[] = findings
    .filter((f) => (f.status ?? 'open') === 'open')
    .map((f, i) => ({
      key: `f-${f.rule_id}-${f.file}-${f.line ?? ''}-${i}`,
      sev: f.severity,
      title: f.title,
      where: `${f.line ? `${f.file}:${f.line}` : f.file} · ${f.module}`,
      route: 'findings',
    }));
  return [...fromMatches, ...fromFindings].sort((a, b) => SEV_RANK[a.sev] - SEV_RANK[b.sev]).slice(0, limit);
}

function ScoreGauge({ score }: { score: number }) {
  const p = Math.max(0, Math.min(100, Math.round(score)));
  const tone = p >= 80 ? 'ok' : p >= 60 ? 'risk' : 'gap';
  return (
    <svg className="gauge" width="64" height="64" viewBox="0 0 64 64" role="img" aria-label={`Posture score ${p} of 100`}>
      <circle cx="32" cy="32" r={R} className="ring-track" />
      <circle
        cx="32"
        cy="32"
        r={R}
        className={`ring-value status-${tone}`}
        strokeDasharray={`${(C * p) / 100} ${C}`}
        transform="rotate(-90 32 32)"
      />
      <text x="32" y="38" textAnchor="middle" className="ring-text">
        {p}
      </text>
    </svg>
  );
}

function CalcModal({ modalRef }: { modalRef: RefObject<HTMLIxModalElement> }) {
  return (
    <IxModal ref={modalRef} size="600" closeOnBackdropClick>
      <IxModalHeader>How is the posture score calculated?</IxModalHeader>
      <IxModalContent>
        <div className="calc">
          <p>
            Each cell (area × module) starts at 100 and loses points per open finding or match: critical 40, high 20,
            medium 8, low 2, multiplied by confidence (high 1.0, medium 0.6, low 0).
          </p>
          <p>
            <b>Gap</b>: any confirmed critical/high finding or high-confidence zero-day match. <b>At risk</b>: score below
            85 or a medium-confidence zero-day match. <b>Compliant</b>: otherwise. <b>N/A</b>: area not assessed for the
            module.
          </p>
          <p>
            Posture = area-weighted mean of cell scores (APP 0.3, DEP 0.2, CFG 0.25, THREAT 0.25), capped at 59 while a
            high-confidence zero-day match is open.
          </p>
        </div>
      </IxModalContent>
    </IxModal>
  );
}

interface KpiProps {
  label: string;
  value: number | undefined;
  hint: string;
  route: Route;
  tone?: 'alarm' | 'warn' | 'info' | 'neutral';
}

function KpiTile({ label, value, hint, route, tone = 'neutral' }: KpiProps) {
  return (
    <a className={`kpi-tile tone-${tone}`} href={routeHref(route)}>
      <span className="kpi-label">{label}</span>
      <span className="kpi-value">{value ?? '–'}</span>
      <span className="kpi-hint">{hint}</span>
    </a>
  );
}

function PostureBand({ overview, highOrCritical }: { overview: Overview | undefined; highOrCritical: number }) {
  const calcRef = useRef<HTMLIxModalElement>(null);
  const s = overview?.summary;
  const gaps = overview?.areas.flatMap((a) => a.cells).filter((c) => c.status === 'gap').length ?? 0;
  const cells = overview ? overview.areas.length * overview.modules.length : 0;

  return (
    <section className="posture-band" aria-label="Posture summary">
      <div className="pb-score">
        {overview ? <ScoreGauge score={overview.score} /> : <div className="gauge" aria-hidden="true" />}
        <div className="pb-score-text">
          <div className="pb-score-title">
            <span className="pb-label">Posture score</span>
            <IxIconButton
              variant="subtle-tertiary"
              size="16"
              icon={iconInfo}
              aria-label="How is this calculated?"
              title="How is this calculated?"
              onClick={() => void calcRef.current?.showModal()}
            />
          </div>
          {overview && (
            <IxPill variant={READINESS_VARIANT[overview.readiness]} aria-live="polite">
              Readiness: {overview.readiness}
            </IxPill>
          )}
          <span className="muted small">
            {overview ? `${gaps} gaps across ${cells} cells` : 'Loading…'}
          </span>
        </div>
      </div>
      <div className="pb-kpis" aria-label="Key figures">
        <KpiTile
          label="Open findings"
          value={s?.open_findings}
          hint={`${highOrCritical} high or critical`}
          route="findings"
          tone={highOrCritical ? 'warn' : 'neutral'}
        />
        <KpiTile
          label="Zero-day matches"
          value={s?.zero_day_matches}
          hint={s?.zero_day_matches ? 'Verify and patch now' : 'None open'}
          route="matches"
          tone={s?.zero_day_matches ? 'alarm' : 'neutral'}
        />
        <KpiTile label="Advisories today" value={s?.advisories_today} hint="From the daily feed" route="feed" tone="info" />
        <KpiTile label="Components" value={s?.components} hint="Tracked in the graph" route="graph" />
      </div>
      <ScanActions lastScan={overview?.scan} />
      <CalcModal modalRef={calcRef} />
    </section>
  );
}

function TopRisks({ risks }: { risks: Risk[] }) {
  return (
    <IxCard className="fill">
      <IxCardContent>
        <div className="section-head">
          <div>
            <h2 className="section-title">Top risks</h2>
            <IxTypography format="body-sm" textColor="secondary">
              Highest-severity open findings and threat matches
            </IxTypography>
          </div>
        </div>
        {risks.length === 0 ? (
          <IxTypography textColor="secondary">No open risks.</IxTypography>
        ) : (
          <ol className="risk-list">
            {risks.map((r) => (
              <li key={r.key} className={`risk sev-${r.sev}`}>
                <IxPill variant={SEVERITY_VARIANT[r.sev]}>{r.sev}</IxPill>
                <a className="risk-text" href={routeHref(r.route)}>
                  <span className="risk-title">{r.title}</span>
                  <span className="risk-where">{r.where}</span>
                </a>
              </li>
            ))}
          </ol>
        )}
      </IxCardContent>
    </IxCard>
  );
}

interface Props {
  selection: CellSelection | null;
  onSelect: (sel: CellSelection | null) => void;
}

export function OverviewPage({ selection, onSelect }: Props) {
  const overview = useOverview();
  const findings = useFindings();
  const matches = useMatches();
  const modalRef = useRef<HTMLIxModalElement>(null);
  const [drill, setDrill] = useState<CellSelection | null>(selection);
  const data = overview.data;
  const highOrCritical = (findings.data ?? []).filter(
    (f) => (f.status ?? 'open') === 'open' && (f.severity === 'critical' || f.severity === 'high'),
  ).length;

  const openDrill = (sel: CellSelection) => {
    setDrill(sel);
    onSelect(sel);
    void modalRef.current?.showModal();
  };

  return (
    <>
      <PageHeader
        title="Overview"
        subtitle="Posture across code, dependencies, configuration and today's reported threats"
      />
      <div className="page">
        {isMockMode && (
          <IxMessageBar type="information" className="slim">
            Mock mode: sample data served by MSW. All names, CVE numbers and advisories are placeholders.
          </IxMessageBar>
        )}
        <IngestHealthBanner health={data?.ingest_health} />
        {overview.error && (
          <IxMessageBar type="danger" persistent role="alert">
            Could not load the overview: {overview.error.message}
          </IxMessageBar>
        )}

        <PostureBand overview={data} highOrCritical={highOrCritical} />

        <Heatmap selection={selection} onSelect={openDrill} />

        <div className="overview-row">
          <TopRisks risks={topRisks(findings.data ?? [], matches.data ?? [])} />
          <BarsCard
            title="OWASP Top 10"
            subtitle="Open findings by category"
            data={countBy(findings.data ?? [], 'owasp', 6)}
          />
          <BarsCard
            title="ST011 rules"
            subtitle="Most violated secure-development rules"
            data={countBy(findings.data ?? [], 'st011', 6)}
          />
        </div>
      </div>
      <DrillModal
        ref={modalRef}
        overview={data}
        selection={drill}
        findings={findings.data ?? []}
        matches={matches.data ?? []}
        onClose={() => undefined}
      />
    </>
  );
}
