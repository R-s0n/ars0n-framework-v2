import React, { useState } from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import InlineConfirm from './InlineConfirm';

function Harness({
  tone = 'danger',
  confirmLabel = 'Delete 12 ranges',
  cancelLabel = 'Cancel',
  pending = false,
  pendingLabel = null,
  error = null,
  facts = null,
  onConfirm = vi.fn(),
  onParentKeyDown = vi.fn(),
}) {
  const [open, setOpen] = useState(false);
  return (
    <div onKeyDown={onParentKeyDown}>
      <button type="button" onClick={() => setOpen(true)}>
        Open confirm
      </button>
      <InlineConfirm
        open={open}
        title="Delete 12 network ranges?"
        body="This can't be undone. They are removed from Amass Intel results."
        facts={facts}
        confirmLabel={confirmLabel}
        cancelLabel={cancelLabel}
        tone={tone}
        pending={pending}
        pendingLabel={pendingLabel}
        error={error}
        onConfirm={() => {
          onConfirm();
          if (!error && !pending) setOpen(false);
        }}
        onCancel={() => setOpen(false)}
      />
    </div>
  );
}

describe('InlineConfirm primitive', () => {
  test('renders nothing when closed, focuses heading on open, and returns focus to trigger on cancel', () => {
    render(<Harness />);
    expect(screen.queryByRole('region', { name: 'Delete 12 network ranges?' })).not.toBeInTheDocument();

    const trigger = screen.getByRole('button', { name: 'Open confirm' });
    trigger.focus();
    fireEvent.click(trigger);

    const region = screen.getByRole('region', { name: 'Delete 12 network ranges?' });
    expect(region).toHaveClass('af-inline-confirm--danger');

    const heading = screen.getByRole('heading', { name: 'Delete 12 network ranges?' });
    expect(heading).toHaveAttribute('tabindex', '-1');
    expect(document.activeElement).toBe(heading);

    const cancelBtn = screen.getByRole('button', { name: 'Cancel' });
    expect(cancelBtn).toHaveClass('af-ui-btn--link');
    fireEvent.click(cancelBtn);

    expect(screen.queryByRole('region', { name: 'Delete 12 network ranges?' })).not.toBeInTheDocument();
    expect(document.activeElement).toBe(trigger);
  });

  test('Escape cancels and stops propagation without bubbling to parent modal', () => {
    const onParentKeyDown = vi.fn();
    render(<Harness onParentKeyDown={onParentKeyDown} />);

    const trigger = screen.getByRole('button', { name: 'Open confirm' });
    trigger.focus();
    fireEvent.click(trigger);

    const heading = screen.getByRole('heading', { name: 'Delete 12 network ranges?' });
    fireEvent.keyDown(heading, { key: 'Escape' });

    expect(screen.queryByRole('region', { name: 'Delete 12 network ranges?' })).not.toBeInTheDocument();
    expect(onParentKeyDown).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(trigger);
  });

  test('renders primary tone, facts list, and custom cancel label', () => {
    render(
      <Harness
        tone="primary"
        confirmLabel="Run anyway"
        cancelLabel="Keep running"
        facts={[
          { label: 'Deleted', value: '12 ranges' },
          { label: 'Afterwards', value: 'IP/Port scan skips them' },
        ]}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: 'Open confirm' }));

    const region = screen.getByRole('region', { name: 'Delete 12 network ranges?' });
    expect(region).toHaveClass('af-inline-confirm--primary');
    expect(screen.getByRole('button', { name: 'Run anyway' })).toHaveClass('af-ui-btn--primary');
    expect(screen.getByRole('button', { name: 'Keep running' })).toHaveClass('af-ui-btn--link');
    expect(screen.getByText('Deleted')).toBeInTheDocument();
    expect(screen.getByText('12 ranges')).toBeInTheDocument();
  });

  test('pending state shows busy spinner with derived label, disables Cancel, and blocks Escape', () => {
    const onConfirm = vi.fn();
    render(<Harness pending onConfirm={onConfirm} />);

    fireEvent.click(screen.getByRole('button', { name: 'Open confirm' }));

    const confirmBtn = screen.getByRole('button', { name: /Deleting…/ });
    expect(confirmBtn).toHaveAttribute('aria-busy', 'true');
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeDisabled();

    fireEvent.click(confirmBtn);
    expect(onConfirm).not.toHaveBeenCalled();

    fireEvent.keyDown(confirmBtn, { key: 'Escape' });
    expect(screen.getByRole('region', { name: 'Delete 12 network ranges?' })).toBeInTheDocument();
  });

  test('renders error as a danger Callout inside the open panel', () => {
    render(<Harness error="Could not delete ranges: server returned 500." />);

    fireEvent.click(screen.getByRole('button', { name: 'Open confirm' }));

    const alert = screen.getByRole('alert');
    expect(alert).toHaveClass('af-callout--danger', 'is-compact');
    expect(alert).toHaveTextContent('Could not delete ranges: server returned 500.');
  });
});
