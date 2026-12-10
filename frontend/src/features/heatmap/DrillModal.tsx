import { forwardRef } from 'react';
import { IxModal, IxModalContent, IxModalHeader, IxPill, IxTypography } from '@siemens/ix-react';
import type { Finding, Match, Overview, Severity } from '../../api/types';
import { STATUS_LABEL } from '../../lib/format';
import { SEVERITY_VARIANT, STATUS_VARIANT } from '../../lib/status';
import type { CellSelection } from './Heatmap';

interface Item {
  key: string;
  sev: Severity;
  title: string;
  detail: string;
}

export function drillItems(sel: CellSelection, findings: Finding[], matches: Match[]): Item[] {
  if (sel.area === 'THREAT') {
    return matches
      // Same rule as the backend cell count/score (posture.py): not-affected and low-confidence matches don't count.
      .filter((m) => m.module === sel.module && m.verdict !== 'not_affected' && m.confidence !== 'low')
      .map((m, i) => ({
        key: `${m.component}-${m.advisory.id}-${i}`,
        sev: m.is_zero_day ? 'critical' : m.confidence === 'high' ? 'high' : 'medium',
        title: `${m.component} ${m.version ?? '(version unknown)'}`,
        detail: `${m.advisory.title} · ${m.reason}`,
      }));
  }
  return findings
    .filter((f) => f.area === sel.area && f.module === sel.module && (f.status ?? 'open') === 'open')
    .map((f, i) => ({
      key: `${f.rule_id}-${f.file}-${f.line ?? ''}-${i}`,
      sev: f.severity,
      title: f.title,
      detail: [f.rule_id, f.line ? `${f.file}:${f.line}` : f.file, f.st011].filter(Boolean).join(' · '),
    }));
}

interface Props {
  overview: Overview | undefined;
  selection: CellSelection | null;
  findings: Finding[];
  matches: Match[];
  onClose: () => void;
}

/** Heatmap drill-down. Opened imperatively via ref.current.showModal(). */
export const DrillModal = forwardRef<HTMLIxModalElement, Props>(function DrillModal(
  { overview, selection, findings, matches, onClose },
  ref,
) {
  const area = selection ? overview?.areas.find((a) => a.key === selection.area) : undefined;
  const cell = area?.cells.find((c) => c.module === selection?.module);
  const list = selection ? drillItems(selection, findings, matches) : [];

  return (
    <IxModal ref={ref} size="720" closeOnBackdropClick onDialogClose={onClose} onDialogDismiss={onClose}>
      <IxModalHeader>
        {area?.name ?? selection?.area} · {selection?.module}
      </IxModalHeader>
      <IxModalContent>
        {cell && (
          <div className="row-gap">
            <IxPill variant={STATUS_VARIANT[cell.status]}>{STATUS_LABEL[cell.status]}</IxPill>
            <IxTypography format="body-sm" textColor="secondary">
              Cell score {cell.score} · {cell.count} items
            </IxTypography>
          </div>
        )}
        {list.length ? (
          <ul className="item-list">
            {list.map((i) => (
              <li key={i.key} className="item">
                <IxPill variant={SEVERITY_VARIANT[i.sev]} outline>
                  {i.sev}
                </IxPill>
                <div className="item-text">
                  <IxTypography format="body-sbold">{i.title}</IxTypography>
                  <IxTypography format="body-sm" textColor="secondary">
                    {i.detail}
                  </IxTypography>
                </div>
              </li>
            ))}
          </ul>
        ) : (
          <IxTypography textColor="secondary">No open items in this cell.</IxTypography>
        )}
      </IxModalContent>
    </IxModal>
  );
});
