import { IxCard, IxCardContent, IxIcon, IxTypography } from '@siemens/ix-react';
import { iconError, iconMinus, iconSuccess, iconWarning } from '@siemens/ix-icons/icons';
import { useOverview } from '../../api/hooks';
import type { AreaKey, CellStatus, HeatmapCell } from '../../api/types';
import { QueryState } from '../../components/QueryState';
import { AREA_LABEL, STATUS_LABEL } from '../../lib/format';

export interface CellSelection {
  area: AreaKey;
  module: string;
}

interface Props {
  selection: CellSelection | null;
  onSelect: (sel: CellSelection) => void;
}

const LEGEND: CellStatus[] = ['ok', 'risk', 'gap', 'na'];
export const STATUS_ICON: Record<CellStatus, string> = {
  ok: iconSuccess,
  risk: iconWarning,
  gap: iconError,
  na: iconMinus,
};

/** Modules (rows) × areas (APP/DEP/SECRETS-CRYPTO/THREAT columns). Each cell shows colour, icon, text label and score. */
export function Heatmap({ selection, onSelect }: Props) {
  const { data, isLoading, error } = useOverview();
  const cellOf = (area: AreaKey, module: string): HeatmapCell | undefined =>
    data?.areas.find((a) => a.key === area)?.cells.find((c) => c.module === module);

  return (
    <IxCard className="heatmap-card">
      <IxCardContent>
        <div className="section-head">
          <div>
            <h2 className="section-title" id="heatmap-title">
              Security heatmap
            </h2>
            <IxTypography format="body-sm" textColor="secondary">
              Modules × areas. Select a cell to see the findings and matches behind it.
            </IxTypography>
          </div>
          <ul className="legend" aria-label="Legend">
            {LEGEND.map((s) => (
              <li key={s}>
                <i className={`swatch status-${s}`} aria-hidden="true" />
                {STATUS_LABEL[s]}
              </li>
            ))}
          </ul>
        </div>
        <QueryState isLoading={isLoading} error={error} label="heatmap" />
        {data && (
          <div className="scroll-x">
            <div className="hm" role="grid" aria-labelledby="heatmap-title">
              <div role="row" className="hm-row">
                <div role="columnheader" className="hm-corner">
                  Module
                </div>
                {data.areas.map((a) => (
                  <div role="columnheader" className="hm-col" key={a.key} title={a.desc}>
                    <b>{AREA_LABEL[a.key]}</b>
                    <span>{a.name}</span>
                  </div>
                ))}
              </div>
              {data.modules.map((m) => (
                <div role="row" className="hm-row" key={m}>
                  <div role="rowheader" className="hm-mod" title={m}>
                    {m}
                  </div>
                  {data.areas.map((a) => {
                    const c = cellOf(a.key, m);
                    if (!c) return <div role="gridcell" key={a.key} />;
                    const label = STATUS_LABEL[c.status];
                    return (
                      <div role="gridcell" key={a.key}>
                        <button
                          type="button"
                          className={`hm-cell status-${c.status}`}
                          aria-pressed={selection?.area === a.key && selection.module === m}
                          aria-label={`${a.name}, ${m}: ${label}, score ${c.score}, ${c.count} items`}
                          onClick={() => onSelect({ area: a.key, module: m })}
                        >
                          <IxIcon name={STATUS_ICON[c.status]} size="16" aria-hidden="true" />
                          <span className="cell-label">{label}</span>
                          {c.status !== 'na' && (
                            <span className="cell-meta">
                              <b>{c.score}</b>
                              {c.count > 0 && <span className="cell-count"> · {c.count === 1 ? '1 item' : `${c.count} items`}</span>}
                            </span>
                          )}
                        </button>
                      </div>
                    );
                  })}
                </div>
              ))}
            </div>
          </div>
        )}
      </IxCardContent>
    </IxCard>
  );
}
