import React, { createRef } from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import Button from './Button';

describe('Button primitive', () => {
  test('renders every tier and size with native button semantics and default type="button"', () => {
    const tiers = ['primary', 'secondary', 'ghost', 'link', 'danger'];
    render(
      <div>
        {tiers.map((tier) => (
          <Button key={tier} tier={tier} size="md">
            {tier === 'danger' ? 'Delete 3 targets' : tier}
          </Button>
        ))}
        <Button tier="icon" size="lg" icon="bi-three-dots-vertical" aria-label="More actions" />
        <Button tier="secondary" size="sm">Compact</Button>
      </div>
    );

    const primary = screen.getByRole('button', { name: 'primary' });
    expect(primary).toHaveAttribute('type', 'button');
    expect(primary).toHaveClass('af-ui-btn', 'af-ui-btn--primary', 'af-ui-btn--md');

    const iconBtn = screen.getByRole('button', { name: 'More actions' });
    expect(iconBtn).toHaveClass('af-ui-btn--icon', 'af-ui-btn--lg');
    expect(iconBtn.querySelector('i.bi-three-dots-vertical')).toHaveAttribute('aria-hidden', 'true');

    const smallBtn = screen.getByRole('button', { name: 'Compact' });
    expect(smallBtn).toHaveClass('af-ui-btn--sm');
  });

  test('warns in development when tier="icon" is missing an accessible name', () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    render(<Button tier="icon" icon="bi-gear" />);
    expect(warnSpy).toHaveBeenCalledWith(
      'Button with tier="icon" requires an aria-label or aria-labelledby.'
    );
    warnSpy.mockRestore();
  });

  test('busy sets aria-busy, preserves idle label in hidden swap slot, shows busyLabel, and ignores clicks', () => {
    const onClick = vi.fn();
    render(
      <Button tier="primary" busy busyLabel="Scanning…" onClick={onClick}>
        Scan
      </Button>
    );

    const btn = screen.getByRole('button');
    expect(btn).toHaveAttribute('aria-busy', 'true');
    expect(btn).toHaveAttribute('aria-disabled', 'true');
    expect(btn).not.toBeDisabled();
    expect(btn.querySelector('svg.af-btn-spin')).toHaveAttribute('aria-hidden', 'true');
    expect(btn).toHaveTextContent('Scanning…');

    const hiddenIdle = btn.querySelector('.af-swap > span[aria-hidden="true"]');
    expect(hiddenIdle).toHaveTextContent('Scan');

    fireEvent.click(btn);
    expect(onClick).not.toHaveBeenCalled();
  });

  test('disabled button sets native disabled attribute and blocks clicks', () => {
    const onClick = vi.fn();
    render(
      <Button tier="primary" disabled onClick={onClick}>
        Scan
      </Button>
    );

    const btn = screen.getByRole('button', { name: 'Scan' });
    expect(btn).toBeDisabled();
    fireEvent.click(btn);
    expect(onClick).not.toHaveBeenCalled();
  });

  test('forwards ref to the underlying button element and invokes onClick when enabled', () => {
    const ref = createRef();
    const onClick = vi.fn();
    render(
      <Button ref={ref} tier="secondary" icon={<span data-testid="custom-icon" />} onClick={onClick}>
        Results
      </Button>
    );

    expect(ref.current).toBeInstanceOf(HTMLButtonElement);
    expect(screen.getByTestId('custom-icon').parentElement).toHaveAttribute('aria-hidden', 'true');
    fireEvent.click(ref.current);
    expect(onClick).toHaveBeenCalledTimes(1);
  });
});
