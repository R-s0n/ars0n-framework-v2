import React from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import Callout from './Callout';
import { ErrorBanner } from './StateBlocks';

describe('Callout primitive and ErrorBanner', () => {
  test('renders all four tones with icons, visually hidden tone words, and expected roles', () => {
    render(
      <div>
        <Callout tone="danger">Scan timed out.</Callout>
        <Callout tone="warning">Partial results returned.</Callout>
        <Callout tone="success">Saved 12 targets.</Callout>
        <Callout tone="info" compact>Add a Shodan key to get more results.</Callout>
      </div>
    );

    const alert = screen.getByRole('alert');
    expect(alert).toHaveClass('af-callout', 'af-callout--danger');
    expect(alert).toHaveTextContent('Danger: Scan timed out.');
    expect(alert.querySelector('i.af-callout-icon')).toHaveAttribute('aria-hidden', 'true');

    const statuses = screen.getAllByRole('status');
    expect(statuses).toHaveLength(3);
    expect(statuses[0]).toHaveTextContent('Warning: Partial results returned.');
    expect(statuses[1]).toHaveTextContent('Success: Saved 12 targets.');
    expect(statuses[2]).toHaveClass('af-callout--info', 'is-compact');
    expect(statuses[2]).toHaveTextContent('Info: Add a Shodan key to get more results.');
  });

  test('toggles details well with aria-expanded and aria-controls', () => {
    render(
      <Callout tone="danger" compact details="HTTP 504 from upstream resolver">
        crt.sh did not answer within 60 seconds.
      </Callout>
    );

    const toggle = screen.getByRole('button', { name: 'View details' });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    const panelId = toggle.getAttribute('aria-controls');
    expect(panelId).toBeTruthy();
    expect(screen.queryByText('HTTP 504 from upstream resolver')).not.toBeInTheDocument();

    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(toggle).toHaveTextContent('Hide details');
    const well = document.getElementById(panelId);
    expect(well).toHaveClass('af-well');
    expect(well).toHaveTextContent('HTTP 504 from upstream resolver');

    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByText('HTTP 504 from upstream resolver')).not.toBeInTheDocument();
  });

  test('supports action link and allows dismissing only non-critical tones', () => {
    const onAction = vi.fn();
    const onDismissInfo = vi.fn();
    const onDismissDanger = vi.fn();

    render(
      <div>
        <Callout tone="info" action={{ label: 'Add key', onClick: onAction }} onDismiss={onDismissInfo}>
          Optional provider key available.
        </Callout>
        <Callout tone="danger" onDismiss={onDismissDanger}>
          Critical failure.
        </Callout>
      </div>
    );

    fireEvent.click(screen.getByRole('button', { name: 'Add key' }));
    expect(onAction).toHaveBeenCalledTimes(1);

    const dismissButtons = screen.getAllByRole('button', { name: 'Dismiss notice' });
    expect(dismissButtons).toHaveLength(1);
    fireEvent.click(dismissButtons[0]);
    expect(onDismissInfo).toHaveBeenCalledTimes(1);
    expect(onDismissDanger).not.toHaveBeenCalled();
  });

  test('ErrorBanner renders a danger Callout with Retry action', () => {
    const onRetry = vi.fn();
    const { rerender } = render(<ErrorBanner error={null} onRetry={onRetry} />);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    rerender(<ErrorBanner error={new Error('Backend timeout')} onRetry={onRetry} />);
    const alert = screen.getByRole('alert');
    expect(alert).toHaveClass('af-callout--danger');
    expect(alert).toHaveTextContent('Backend timeout');

    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });
});
