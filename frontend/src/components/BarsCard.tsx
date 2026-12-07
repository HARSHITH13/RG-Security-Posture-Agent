import { IxCard, IxCardContent, IxTypography } from '@siemens/ix-react';

interface Props {
  title: string;
  subtitle: string;
  data: [string, number][];
}

/** Horizontal bar list (top-N counts) inside an iX card. */
export function BarsCard({ title, subtitle, data }: Props) {
  const max = Math.max(1, ...data.map(([, v]) => v));
  return (
    <IxCard className="fill">
      <IxCardContent>
        <div className="section-head">
          <div>
            <h2 className="section-title">{title}</h2>
            <IxTypography format="body-sm" textColor="secondary">
              {subtitle}
            </IxTypography>
          </div>
        </div>
        {data.length === 0 ? (
          <IxTypography textColor="secondary">No data</IxTypography>
        ) : (
          <ul className="bars" aria-label={title}>
            {data.map(([k, v]) => (
              <li className="bar" key={k}>
                <span className="bar-label" title={k}>
                  {k}
                </span>
                <span className="bar-value">{v}</span>
                <div className="bar-track" aria-hidden="true">
                  <i style={{ width: `${(100 * v) / max}%` }} />
                </div>
              </li>
            ))}
          </ul>
        )}
      </IxCardContent>
    </IxCard>
  );
}
