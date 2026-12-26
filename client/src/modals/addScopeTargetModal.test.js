import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup, within } from '@testing-library/react';
import AddScopeTargetModal from './addScopeTargetModal';

afterEach(() => {
  cleanup();
});

describe('AddScopeTargetModal (BUILD-SPEC 3.15.1 row 3, 3.20.2)', () => {
  it('renders TARGET_TYPES radio cards, Restrict checkbox, arrow-key navigation, and no Program link', () => {
    const handleSelect = vi.fn();
    render(
      <AddScopeTargetModal
        show
        handleClose={() => {}}
        selections={{ type: 'Wildcard', inputText: '', visibility: 'workspace' }}
        handleSelect={handleSelect}
        handleFormSubmit={() => {}}
        scopeTargets={[]}
      />
    );

    expect(screen.getByRole('heading', { name: 'Add scope target' })).toBeInTheDocument();
    expect(screen.queryByText(/Program link/i)).toBeNull();

    const group = screen.getByRole('radiogroup', { name: 'Target type' });
    const radios = within(group).getAllByRole('radio');
    expect(radios).toHaveLength(3);
    expect(radios[1]).toHaveAttribute('aria-checked', 'true');
    expect(screen.getByText('Unlocks subdomain discovery and Auto scan.')).toBeInTheDocument();

    // ArrowDown moves selection from Wildcard (index 1) to URL (index 2)
    fireEvent.keyDown(radios[1], { key: 'ArrowDown' });
    expect(handleSelect).toHaveBeenCalledWith('type', 'URL');

    // Restrict checkbox toggles visibility to 'restricted'
    const restrict = screen.getByRole('checkbox', {
      name: 'Restrict this target to me, invited collaborators and admins',
    });
    expect(restrict).not.toBeChecked();
    fireEvent.click(restrict);
    expect(handleSelect).toHaveBeenCalledWith('visibility', 'restricted');
  });

  it('shows the exact duplicate callout above the footer and blocks submit', () => {
    const handleFormSubmit = vi.fn();
    render(
      <AddScopeTargetModal
        show
        handleClose={() => {}}
        selections={{ type: 'Wildcard', inputText: '*.northwind.example', visibility: 'workspace' }}
        handleSelect={() => {}}
        handleFormSubmit={handleFormSubmit}
        scopeTargets={[
          { id: 'w1', type: 'Wildcard', scope_target: '*.northwind.example' },
        ]}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: 'Add scope target' }));
    expect(
      screen.getByText('*.northwind.example is already a scope target. Open it from the target switcher.')
    ).toBeInTheDocument();
    expect(handleFormSubmit).not.toHaveBeenCalled();
  });
});
