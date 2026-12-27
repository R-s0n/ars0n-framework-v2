import React, { useState } from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import Tabs from './Tabs';

const SAMPLE_TABS = [
  { id: 'subdomains', label: 'Subdomains', count: 1204, panelId: 'panel-subdomains' },
  { id: 'dns', label: 'DNS records', count: 3881, panelId: 'panel-dns' },
  { id: 'raw', label: 'Raw output', panelId: 'panel-raw' },
];

function ControlledTabs({ initial = 'subdomains', tabs = SAMPLE_TABS, onChangeSpy = vi.fn() }) {
  const [active, setActive] = useState(initial);
  return (
    <div>
      <Tabs
        aria-label="Amass Enum results"
        tabs={tabs}
        active={active}
        onChange={(next) => {
          setActive(next);
          onChangeSpy(next);
        }}
      />
      <div id={`panel-${active}`} role="tabpanel">
        Active panel: {active}
      </div>
    </div>
  );
}

describe('Tabs primitive', () => {
  test('renders tablist and tabs with aria-selected, aria-controls, roving tabindex, and formatted counts', () => {
    render(<ControlledTabs />);

    const tablist = screen.getByRole('tablist', { name: 'Amass Enum results' });
    expect(tablist).toHaveClass('af-tabs');

    const tabs = screen.getAllByRole('tab');
    expect(tabs).toHaveLength(3);
    expect(tabs[0]).toHaveAttribute('aria-selected', 'true');
    expect(tabs[0]).toHaveAttribute('aria-controls', 'panel-subdomains');
    expect(tabs[0]).toHaveAttribute('tabindex', '0');
    expect(tabs[0]).toHaveTextContent('Subdomains1,204');

    expect(tabs[1]).toHaveAttribute('aria-selected', 'false');
    expect(tabs[1]).toHaveAttribute('aria-controls', 'panel-dns');
    expect(tabs[1]).toHaveAttribute('tabindex', '-1');
    expect(tabs[1]).toHaveTextContent('DNS records3,881');

    expect(tabs[2]).toHaveAttribute('aria-selected', 'false');
    expect(tabs[2]).toHaveAttribute('aria-controls', 'panel-raw');
    expect(tabs[2]).toHaveAttribute('tabindex', '-1');
    expect(tabs[2]).toHaveTextContent('Raw output');
  });

  test('moves focus and selection with ArrowRight, ArrowLeft, Home, and End (skipping disabled tabs)', () => {
    const onChangeSpy = vi.fn();
    const tabsWithDisabled = [
      { id: 'findings', label: 'Findings', count: 12 },
      { id: 'skipped', label: 'Disabled tab', disabled: true },
      { id: 'raw', label: 'Raw output' },
    ];
    render(<ControlledTabs initial="findings" tabs={tabsWithDisabled} onChangeSpy={onChangeSpy} />);

    const tabs = screen.getAllByRole('tab');
    tabs[0].focus();

    fireEvent.keyDown(tabs[0], { key: 'ArrowRight' });
    expect(tabs[2]).toHaveAttribute('aria-selected', 'true');
    expect(document.activeElement).toBe(tabs[2]);
    expect(onChangeSpy).toHaveBeenLastCalledWith('raw');

    fireEvent.keyDown(tabs[2], { key: 'ArrowRight' });
    expect(tabs[0]).toHaveAttribute('aria-selected', 'true');
    expect(document.activeElement).toBe(tabs[0]);
    expect(onChangeSpy).toHaveBeenLastCalledWith('findings');

    fireEvent.keyDown(tabs[0], { key: 'ArrowLeft' });
    expect(tabs[2]).toHaveAttribute('aria-selected', 'true');
    expect(document.activeElement).toBe(tabs[2]);

    fireEvent.keyDown(tabs[2], { key: 'Home' });
    expect(tabs[0]).toHaveAttribute('aria-selected', 'true');
    expect(document.activeElement).toBe(tabs[0]);

    fireEvent.keyDown(tabs[0], { key: 'End' });
    expect(tabs[2]).toHaveAttribute('aria-selected', 'true');
    expect(document.activeElement).toBe(tabs[2]);
  });

  test('clicking an unselected tab activates it and calls onChange', () => {
    const onChangeSpy = vi.fn();
    render(<ControlledTabs onChangeSpy={onChangeSpy} />);

    const tabs = screen.getAllByRole('tab');
    fireEvent.click(tabs[1]);
    expect(onChangeSpy).toHaveBeenCalledWith('dns');
    expect(tabs[1]).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tabpanel')).toHaveTextContent('Active panel: dns');
  });
});
