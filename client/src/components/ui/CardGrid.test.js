import React from 'react';
import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import CardGrid from './CardGrid';
import { SectionOffToolsProvider } from '../../contexts/SectionOffToolsContext';

const cards = ['gau', 'ctl'].map((key) => ({
  cardKey: `wildcard/subdomain-scraping/${key}`,
  toolKey: key,
  turnedOff: false,
  element: <div>card {key}</div>,
}));

describe('CardGrid and tools a custom workflow leaves out', () => {
  it('shows every card on a standard workflow', () => {
    render(<CardGrid cards={cards} />);
    expect(screen.getByText('card gau')).toBeTruthy();
    expect(screen.queryByText(/not in this workflow/)).toBeNull();
  });

  it('folds the left-out card away and shows it on request', () => {
    render(
      <SectionOffToolsProvider value={new Set(['gau'])}>
        <CardGrid cards={cards} />
      </SectionOffToolsProvider>
    );
    expect(screen.getByText('card ctl')).toBeTruthy();
    expect(screen.queryByText('card gau')).toBeNull();
    expect(screen.getByText('1 tool is not in this workflow.')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Show' }));
    expect(screen.getByText('card gau')).toBeTruthy();
  });
});
