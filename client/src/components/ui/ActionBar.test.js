import React from 'react';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import ActionBar, { planActionBarFold, VERB_BUSY, busyLabelFor } from './ActionBar';

afterEach(() => cleanup());

describe('ActionBar (BUILD-SPEC 2.8.1)', () => {
  it('renders slots in strict decision-1 order: primary -> views -> History -> Configure -> More -> cancelLink -> meta', () => {
    render(
      <ActionBar
        name="Subfinder"
        actions={{
          primary: { label: 'Scan', onClick: vi.fn() },
          views: [
            { label: 'Results', onClick: vi.fn() },
            { label: 'Coverage', onClick: vi.fn() },
          ],
          history: { onClick: vi.fn() },
          configure: { onClick: vi.fn() },
          fixedMore: [{ label: 'Turn off', onClick: vi.fn() }],
          cancelLink: { label: 'Cancel', onClick: vi.fn() },
        }}
        meta="Passive"
      />
    );

    const visibleButtons = Array.from(document.querySelectorAll('.af-actions > button, .af-actions > .af-overflow-menu > button'));
    const labels = visibleButtons.map((b) => b.getAttribute('aria-label') || b.textContent.trim());
    expect(labels).toEqual([
      'Scan',
      'Results',
      'Coverage',
      'History',
      'Configure',
      'More actions for Subfinder',
      'Cancel',
    ]);
    expect(screen.getByText('Passive')).toBeInTheDocument();
  });

  it('keeps busy primary focusable with aria-busy and aria-disabled, ignoring second press', () => {
    const onClick = vi.fn();
    render(
      <ActionBar
        name="Subfinder"
        actions={{
          primary: { label: 'Scan', busy: true, onClick },
        }}
      />
    );

    const btn = screen.getByRole('button', { name: /Scanning\u2026/i });
    expect(btn).toHaveAttribute('aria-busy', 'true');
    expect(btn).toHaveAttribute('aria-disabled', 'true');
    expect(btn).not.toBeDisabled();
    fireEvent.click(btn);
    expect(onClick).not.toHaveBeenCalled();
  });

  it('planActionBarFold folds Configure, then History, then trailing views, never folding primary or first view', () => {
    const widths = {
      primary: 84,
      'view-0': 84,
      'view-1': 110,
      history: 80,
      configure: 96,
    };

    // Fits all + More (84+84+110+80+96+40 + 5*8 = 534)
    expect(
      planActionBarFold({ available: 600, widths, gap: 8, moreWidth: 40, hasMore: true })
    ).toEqual({
      shown: ['primary', 'view-0', 'view-1', 'history', 'configure'],
      folded: [],
      wrapped: false,
    });

    // Narrow enough to fold Configure first (need 430, available 450)
    expect(
      planActionBarFold({ available: 450, widths, gap: 8, moreWidth: 40, hasMore: true })
    ).toEqual({
      shown: ['primary', 'view-0', 'view-1', 'history'],
      folded: ['configure'],
      wrapped: false,
    });

    // Narrower: folds Configure + History (kept in bar order: ['history', 'configure'])
    expect(
      planActionBarFold({ available: 350, widths, gap: 8, moreWidth: 40, hasMore: true })
    ).toEqual({
      shown: ['primary', 'view-0', 'view-1'],
      folded: ['history', 'configure'],
      wrapped: false,
    });

    // Narrowest 18rem (~288px): folds view-1 too, keeps primary + view-0 + More
    expect(
      planActionBarFold({ available: 260, widths, gap: 8, moreWidth: 40, hasMore: true })
    ).toEqual({
      shown: ['primary', 'view-0'],
      folded: ['view-1', 'history', 'configure'],
      wrapped: false,
    });

    // Extremely narrow (< 224px): never folds primary or view-0, marks wrapped: true
    expect(
      planActionBarFold({ available: 180, widths, gap: 8, moreWidth: 40, hasMore: true })
    ).toEqual({
      shown: ['primary', 'view-0'],
      folded: ['view-1', 'history', 'configure'],
      wrapped: true,
    });
  });

  it('exports the closed 14-verb VERB_BUSY list and resolves busy labels', () => {
    expect(Object.keys(VERB_BUSY)).toHaveLength(14);
    expect(busyLabelFor('Scan')).toBe('Scanning\u2026');
    expect(busyLabelFor('Probe web servers')).toBe('Probing\u2026');
    expect(busyLabelFor('Capture session')).toBe('Capturing\u2026');
    expect(busyLabelFor('Download')).toBe('Downloading\u2026');
  });

  it('orders OverflowMenu items as folded -> views -> manage -> fixed with group captions only when >=2 caller groups exist', () => {
    render(
      <ActionBar
        name="Amass Enum"
        actions={{
          primary: { label: 'Scan', onClick: vi.fn() },
          more: [
            { group: 'manage', label: 'Tool settings', onClick: vi.fn() },
            { group: 'views', label: 'Infrastructure map', onClick: vi.fn() },
          ],
          fixedMore: [
            { label: 'Open tool repository', href: 'https://github.com/OWASP/Amass' },
            { label: 'Turn off', onClick: vi.fn() },
          ],
        }}
      />
    );

    const trigger = screen.getByRole('button', { name: 'More actions for Amass Enum' });
    fireEvent.click(trigger);

    expect(screen.getByText('Views')).toBeInTheDocument();
    expect(screen.getByText('Manage')).toBeInTheDocument();

    const items = screen.getAllByRole('menuitem').map((el) => el.textContent.trim());
    expect(items).toEqual([
      'Infrastructure map',
      'Tool settings',
      'Open tool repository',
      'Turn off',
    ]);
  });
});
