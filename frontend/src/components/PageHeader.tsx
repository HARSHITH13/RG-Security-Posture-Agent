import type { ReactNode } from 'react';

interface Props {
  title: string;
  subtitle?: string;
  children?: ReactNode;
}

/** Page title block placed in the IxContent header slot (24/32 bold title, secondary subtitle, optional actions). */
export function PageHeader({ title, subtitle, children }: Props) {
  return (
    <header slot="header" className="page-header">
      <div className="page-header-text">
        <h1 className="page-title">{title}</h1>
        {subtitle && <p className="page-subtitle">{subtitle}</p>}
      </div>
      {children && <div className="page-header-actions">{children}</div>}
    </header>
  );
}
