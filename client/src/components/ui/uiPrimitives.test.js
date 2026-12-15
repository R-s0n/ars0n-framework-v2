import React from 'react';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import {
  ErrorBoundary,
  ToastProvider,
  useToast,
  showToast,
  ConfirmProvider,
  useConfirm,
  confirmDialog,
  AppModal,
  LoadingState,
  EmptyState,
  ErrorBanner,
  ToolCard,
  DataTable,
} from './index';

function ToastTester() {
  const { error, success } = useToast();
  return (
    <div>
      <button type="button" onClick={() => error('Scan failed to start')}>Trigger Error</button>
      <button type="button" onClick={() => success('Saved')}>Trigger Success</button>
    </div>
  );
}

function ConfirmTester({ onResult }) {
  const confirm = useConfirm();
  return (
    <button
      type="button"
      onClick={async () => {
        const ok = await confirm({
          title: 'Delete Target',
          message: 'Remove this asset?',
          confirmLabel: 'Delete',
        });
        onResult(ok);
      }}
    >
      Ask Confirm
    </button>
  );
}

function BoomComponent() {
  throw new Error('Synthetic render crash');
}

describe('Shared UI Primitives (Phase 3B)', () => {
  test('ToastProvider renders stacked notifications and supports imperative showToast + dismiss', async () => {
    render(
      <ToastProvider>
        <ToastTester />
      </ToastProvider>
    );

    const region = screen.getByRole('region', { name: 'Notifications' });
    fireEvent.click(screen.getByText('Trigger Error'));
    expect(await within(region).findByText('Scan failed to start')).toBeInTheDocument();

    showToast('Imperative notice', 'info');
    expect(await within(region).findByText('Imperative notice')).toBeInTheDocument();

    const dismissBtns = within(region).getAllByLabelText('Dismiss notification');
    fireEvent.click(dismissBtns[0]);
    await waitFor(() => {
      expect(within(region).queryByText('Scan failed to start')).not.toBeInTheDocument();
    });
  });

  test('ConfirmProvider resolves true on confirm and false on cancel (including imperative bridge)', async () => {
    const onResult = vi.fn();
    render(
      <ConfirmProvider>
        <ConfirmTester onResult={onResult} />
      </ConfirmProvider>
    );

    fireEvent.click(screen.getByText('Ask Confirm'));
    expect(await screen.findByText('Remove this asset?')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(onResult).toHaveBeenCalledWith(false));

    const p = confirmDialog({ title: 'Proceed?', message: 'Run anyway?', confirmLabel: 'Run' });
    expect(await screen.findByText('Run anyway?')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Run' }));
    await expect(p).resolves.toBe(true);
  });

  test('ErrorBoundary catches render errors and shows recovery UI', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    render(
      <ErrorBoundary>
        <BoomComponent />
      </ErrorBoundary>
    );
    expect(screen.getByText('Interface Error Recovered')).toBeInTheDocument();
    expect(screen.getByText('Synthetic render crash')).toBeInTheDocument();
    spy.mockRestore();
  });

  test('AppModal, StateBlocks, ToolCard, and DataTable render cleanly', () => {
    render(
      <div>
        <LoadingState message="Scanning..." />
        <EmptyState title="No items" description="Run a scan first" />
        <ErrorBanner error="Backend timeout" />
        <ToolCard title="Subfinder" status="Ready" metrics={[{ label: 'Found', value: 42 }]} />
        <DataTable
          searchable
          columns={[
            { key: 'host', label: 'Host', sortable: true },
            { key: 'code', label: 'Status', sortable: true },
          ]}
          rows={[
            { id: 1, host: 'b.example.com', code: 200 },
            { id: 2, host: 'a.example.com', code: 403 },
          ]}
        />
        <AppModal show onHide={() => {}} title="Details" wide>
          <div>Body text</div>
        </AppModal>
      </div>
    );
    expect(screen.getByText('Scanning...')).toBeInTheDocument();
    expect(screen.getByText('No items')).toBeInTheDocument();
    expect(screen.getByText('Backend timeout')).toBeInTheDocument();
    expect(screen.getByText('Subfinder')).toBeInTheDocument();
    expect(screen.getByText('a.example.com')).toBeInTheDocument();
    expect(screen.getByText('Details')).toBeInTheDocument();
  });
});
