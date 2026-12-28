import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup, within } from '@testing-library/react';
import AddScopeTargetModal from './addScopeTargetModal';
import { PRACTICE_TARGETS } from '../data/practiceTargets';
import { targetTypeById } from '../data/targetTypes';

afterEach(() => {
  cleanup();
});

describe('AddScopeTargetModal (BUILD-SPEC 3.15.1 row 3, 3.20.2 + Boards 10 & 11)', () => {
  it('renders available + 8 planned radio cards in a sideways row, shows Unlocks once below, and keeps selection unchanged when choosing a planned card', () => {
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
    expect(screen.getByRole('button', { name: 'Scroll target types left' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Scroll target types right' })).toBeInTheDocument();

    const group = screen.getByRole('radiogroup', { name: 'Target type' });
    const radios = within(group).getAllByRole('radio');
    expect(radios).toHaveLength(11);
    expect(radios[1]).toHaveAttribute('aria-checked', 'true');
    expect(radios[3]).toHaveAttribute('aria-disabled', 'true');
    expect(screen.getByText('Unlocks subdomain discovery and Auto scan.')).toBeInTheDocument();

    // ArrowDown moves selection from Wildcard (index 1) to URL (index 2)
    fireEvent.keyDown(radios[1], { key: 'ArrowDown' });
    expect(handleSelect).toHaveBeenCalledWith('type', 'URL');

    handleSelect.mockClear();

    // Clicking or choosing a planned card announces under construction and does not change selection
    fireEvent.click(radios[3]);
    expect(screen.getByRole('status')).toHaveTextContent(
      'API is under construction. It cannot be added yet.'
    );
    expect(handleSelect).not.toHaveBeenCalled();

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

describe('Practice sites and URLs with a port', () => {
  it('fills the form from a practice site, says its rule and marks one that is already a target', () => {
    const handleSelect = vi.fn();
    const props = { show: true, handleClose: () => {}, handleSelect, handleFormSubmit: () => {} };
    const { rerender } = render(
      <AddScopeTargetModal
        {...props}
        practiceOpen
        selections={{ type: 'URL', inputText: '' }}
        scopeTargets={[{ id: 'x', type: 'URL', scope_target: 'https://ginandjuice.shop/' }]}
      />
    );
    expect(screen.getByRole('button', { name: 'Use Gin & Juice Shop' })).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Use GuardianLeaks' }));
    expect(handleSelect).toHaveBeenCalledWith('type', 'URL');
    expect(handleSelect).toHaveBeenCalledWith('inputText', 'https://pentest-ground.com:81');
    expect(screen.queryByRole('button', { name: 'Use GuardianLeaks' })).toBeNull();

    rerender(<AddScopeTargetModal {...props} selections={{ type: 'URL', inputText: 'https://pentest-ground.com:81' }} scopeTargets={[]} />);
    expect(screen.getByText(/It resets every 30 minutes/)).toBeInTheDocument();
  });

  it('every practice site passes the check of its own target type', () => {
    for (const site of PRACTICE_TARGETS) {
      expect([site.id, targetTypeById(site.type).validate(site.target).valid]).toEqual([site.id, true]);
    }
  });

  it('accepts a port and an address, and refuses what no scanner can use', () => {
    const { validate } = targetTypeById('URL');
    for (const ok of ['http://app.northwind.example:8080/a', 'http://192.0.2.10:3000', 'northwind.example', 'https://a.example/x?y=1']) {
      expect([ok, validate(ok).valid]).toEqual([ok, true]);
    }
    for (const bad of ['javascript:alert(1)', 'file:///etc/passwd', '-h', 'https://a.example/ x', 'northwind']) {
      expect([bad, validate(bad).valid]).toEqual([bad, false]);
    }
  });
});

describe('Include the whole domain', () => {
  const open = (selections, more = {}) => {
    const handleSelect = vi.fn();
    render(<AddScopeTargetModal show handleClose={() => {}} handleSelect={handleSelect} handleFormSubmit={() => {}} selections={selections} {...more} />);
    return handleSelect;
  };
  const box = () => screen.queryByRole('checkbox', { name: /^Include the whole domain/ });

  it('is off, names the domain and says what holds without it', () => {
    const handleSelect = open({ type: 'URL', inputText: 'https://app.northwind.example/login' });
    expect(box()).not.toBeChecked();
    expect(box()).toHaveAccessibleName('Include the whole domain northwind.example');
    expect(box()).toHaveAccessibleDescription('Without it, tools request only app.northwind.example and the hosts you open while recording.');
    fireEvent.click(box());
    expect(handleSelect).toHaveBeenCalledWith('wholeDomain', true);
  });

  it('does not name a domain that only the server can tell', () => {
    open({ type: 'URL', inputText: 'https://app.example.co.uk' });
    expect(box()).toHaveAccessibleName('Include the whole domain');
  });

  it.each([
    ['URL', 'http://192.0.2.10:8080'],
    ['URL', 'http://localhost:3000'],
    ['URL', PRACTICE_TARGETS.find((site) => site.type === 'URL').target],
    ['URL', ''],
    ['Wildcard', '*.northwind.example'],
  ])('is not offered for %s %s', (type, inputText) => {
    open({ type, inputText });
    expect(box()).toBeNull();
  });

  it('shows the refusal of the server at the checkbox, and any other one below the form', () => {
    const errorMessage = 'app.hosting.example has no domain of its own to include. Allow single hosts instead.';
    open({ type: 'URL', inputText: 'https://app.hosting.example', wholeDomain: true }, { errorMessage });
    expect(box()).toHaveAccessibleDescription(errorMessage);
    expect(box()).toBeInvalid();
    expect(screen.getAllByText(errorMessage)).toHaveLength(1);
    cleanup();
    open({ type: 'URL', inputText: 'https://app.hosting.example', wholeDomain: true }, { errorMessage: 'Selected workflow was not found' });
    expect(box()).toBeValid();
    expect(screen.getByRole('alert')).toHaveTextContent('Selected workflow was not found');
  });

  it('is forgotten when another target type is chosen', () => {
    const handleSelect = open({ type: 'URL', inputText: 'https://app.northwind.example', wholeDomain: true });
    fireEvent.click(within(screen.getByRole('radiogroup')).getAllByRole('radio')[1]);
    expect(handleSelect).toHaveBeenCalledWith('wholeDomain', false);
  });
});
