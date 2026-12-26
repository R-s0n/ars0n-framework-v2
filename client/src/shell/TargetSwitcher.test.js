import { act, fireEvent, render, screen, within } from '@testing-library/react';
import TargetSwitcher, { groupTargets } from './TargetSwitcher';

const TARGETS = [
  { id: 'u1', type: 'URL', scope_target: 'https://app.northwind.example' },
  { id: 'w2', type: 'Wildcard', scope_target: '*.northwind.example' },
  { id: 'c1', type: 'Company', scope_target: 'Northwind Group' },
  { id: 'w1', type: 'Wildcard', scope_target: '*.contoso.example' },
];

function open(props = {}) {
  const onSelect = vi.fn();
  render(<TargetSwitcher activeTarget={TARGETS[1]} scopeTargets={TARGETS} onSelect={onSelect} {...props} />);
  const trigger = screen.getByRole('button', { name: /Switch scope target/ });
  fireEvent.click(trigger);
  return { onSelect, trigger };
}

describe('TargetSwitcher', () => {
  it('opens a list in place, grouped by type, with the current target marked', () => {
    const { trigger } = open();

    expect(trigger).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual([
      'Northwind Group',
      '*.contoso.example',
      '*.northwind.example',
      'https://app.northwind.example',
    ]);
    expect(screen.getByRole('option', { selected: true })).toHaveTextContent('*.northwind.example');
    expect(screen.getByRole('combobox')).toHaveFocus();
  });

  it('chooses a target with a click and closes', () => {
    const { onSelect, trigger } = open();
    fireEvent.click(screen.getByRole('option', { name: 'Northwind Group' }));

    expect(onSelect).toHaveBeenCalledWith(TARGETS[2]);
    expect(screen.queryByRole('listbox')).not.toBeInTheDocument();
    expect(trigger).toHaveFocus();
  });

  it('filters, moves with the arrow keys and chooses with Enter', () => {
    const { onSelect } = open();
    const input = screen.getByRole('combobox');
    fireEvent.change(input, { target: { value: 'northwind' } });
    expect(screen.getAllByRole('option')).toHaveLength(3);

    // The current target stays highlighted while it is in the list; one step down is the URL.
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(onSelect).toHaveBeenCalledWith(TARGETS[0]);
  });

  it('closes on Escape and on a click outside without choosing', () => {
    const { onSelect, trigger } = open();
    fireEvent.keyDown(screen.getByRole('combobox'), { key: 'Escape' });
    expect(screen.queryByRole('listbox')).not.toBeInTheDocument();

    fireEvent.click(trigger);
    act(() => { document.body.dispatchEvent(new MouseEvent('pointerdown', { bubbles: true })); });
    expect(screen.queryByRole('listbox')).not.toBeInTheDocument();
    expect(onSelect).not.toHaveBeenCalled();
  });

  it('links to the full Scope targets page at the bottom', () => {
    open();
    expect(screen.getByRole('link', { name: /Manage scope targets/ })).toHaveAttribute('href', '#/targets');
  });

  it('says why nothing can be chosen while a scan holds the target, and keeps the link', () => {
    const { onSelect } = open({ disabledReason: 'Auto scan is running on this target.' });
    const dialog = screen.getByRole('dialog', { name: 'Switch scope target' });
    expect(dialog).toHaveTextContent('Auto scan is running on this target.');

    fireEvent.click(within(dialog).getByRole('option', { name: 'Northwind Group' }));
    fireEvent.keyDown(screen.getByRole('combobox'), { key: 'Enter' });
    expect(onSelect).not.toHaveBeenCalled();
    expect(within(dialog).getByRole('link', { name: /Manage scope targets/ })).toBeInTheDocument();
  });

  it('puts a type it does not know last instead of dropping it', () => {
    const groups = groupTargets([{ id: 'x', type: 'Somethingnew', scope_target: 'x' }, ...TARGETS]);
    expect(groups.map((g) => g.type)).toEqual(['Company', 'Wildcard', 'URL', 'Somethingnew']);
  });
});
