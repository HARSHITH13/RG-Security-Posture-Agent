import { describe, expect, it } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import { renderWithClient } from '../../test/utils';
import { Heatmap } from './Heatmap';

describe('Heatmap', () => {
  it('renders a text status label in every cell from the mock overview', async () => {
    renderWithClient(<Heatmap selection={null} onSelect={() => undefined} />);

    const gapCell = await screen.findByRole('button', { name: /^Application code, billing-api: Gap, score \d+, 2 items$/ });
    expect(gapCell.textContent).toContain('Gap');

    const cells = screen.getAllByRole('button').filter((b) => b.classList.contains('hm-cell'));
    expect(cells).toHaveLength(32);
    // Modules are rows, areas are columns.
    expect(screen.getAllByRole('rowheader').map((r) => r.textContent)).toContain('billing-api');
    expect(screen.getAllByRole('columnheader').map((c) => c.querySelector('b')?.textContent)).toEqual(
      expect.arrayContaining(['APP', 'DEP', 'SECRETS/CRYPTO', 'THREAT']),
    );
    const labels = new Set(cells.map((c) => c.querySelector('.cell-label')?.textContent));
    expect(labels).toEqual(new Set(['Compliant', 'At risk', 'Gap', 'N/A']));
    // Colour comes from the status class (iX semantic tokens); the text label is always present too.
    expect(gapCell.classList.contains('status-gap')).toBe(true);
  });

  it('calls onSelect with the area and module of the clicked cell', async () => {
    const picks: unknown[] = [];
    renderWithClient(<Heatmap selection={null} onSelect={(s) => picks.push(s)} />);
    fireEvent.click(await screen.findByRole('button', { name: /^Secrets, crypto & misconfiguration, data-layer: Gap/ }));
    expect(picks).toEqual([{ area: 'CFG', module: 'data-layer' }]);
  });
});
