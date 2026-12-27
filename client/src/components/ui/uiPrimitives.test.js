import React from 'react';
import { onTestFinished } from 'vitest';
import { act, render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import {
  ErrorBoundary,
  ToastProvider,
  useToast,
  showToast,
  ConfirmProvider,
  useConfirm,
  confirmDialog,
  AppModal,
  FormField,
  LoadingState,
  EmptyState,
  ErrorBanner,
  ToolCard,
  DataTable,
  FilterBar,
  StatusPill,
  SeverityBadge,
  HttpStatusCode,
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

  test('a failure leaves by itself, and the page gives up the room the messages take', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    onTestFinished(() => { vi.useRealTimers(); });
    vi.spyOn(HTMLElement.prototype, 'offsetHeight', 'get').mockImplementation(function height() {
      return this.childElementCount * 40;
    });
    onTestFinished(() => { vi.restoreAllMocks(); });
    const view = render(<ToastProvider><p>Page</p></ToastProvider>);
    const region = screen.getByRole('region', { name: 'Notifications' });
    const room = () => document.documentElement.style.getPropertyValue('--notice-h');
    expect(room()).toBe('0px');
    act(() => { ['One', 'Two', 'Three', 'Four'].forEach((name) => showToast({ variant: 'danger', title: `${name} failed` })); });
    expect(within(region).queryByText('One failed')).toBeNull();
    expect(within(region).getByText('Four failed')).toBeInTheDocument();
    expect(room()).toBe('120px');

    // Somebody who is reading or about to click keeps the message.
    fireEvent.mouseEnter(within(region).getByText('Four failed').closest('.af-toast-card'));
    await act(() => vi.advanceTimersByTimeAsync(15000));
    expect(region.textContent).toBe('Four failed');
    fireEvent.mouseLeave(within(region).getByText('Four failed').closest('.af-toast-card'));
    await act(() => vi.advanceTimersByTimeAsync(15000));
    expect(region.textContent).toBe('');
    expect(room()).toBe('0px');
    view.unmount();
    expect(room()).toBe('');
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
    expect(screen.getByText('Interface error recovered')).toBeInTheDocument();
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

  test('DataTable supports -term filtering, accessible button sorting, and StatusPill/SeverityBadge render', () => {
    render(
      <div>
        <StatusPill status="success" />
        <SeverityBadge severity="critical" count={4} />
        <HttpStatusCode code={200} />
        <FilterBar
          searchValue=""
          onSearchChange={() => {}}
          totalCount={10}
          filteredCount={3}
        />
        <DataTable
          searchable
          copyable
          exportable
          columns={[
            { key: 'host', label: 'Host', sortable: true },
            { key: 'code', label: 'Status', sortable: true },
          ]}
          rows={[
            { id: 1, host: 'api.staging.example.com', code: 403 },
            { id: 2, host: 'api.prod.example.com', code: 200 },
            { id: 3, host: 'cdn.example.com', code: 200 },
          ]}
        />
      </div>
    );

    expect(screen.getByText('Completed')).toBeInTheDocument();
    expect(screen.getByText('Critical')).toBeInTheDocument();
    expect(screen.getByText((_, node) => node?.classList?.contains('af-filter-meta-count') && node.textContent === '3 of 10')).toBeInTheDocument();

    const searchInputs = screen.getAllByRole('searchbox');
    const tableSearch = searchInputs[searchInputs.length - 1];
    fireEvent.change(tableSearch, { target: { value: 'api -staging' } });

    expect(screen.getByText('api.prod.example.com')).toBeInTheDocument();
    expect(screen.queryByText('api.staging.example.com')).not.toBeInTheDocument();
    expect(screen.getByText((_, node) => node?.classList?.contains('af-filter-meta-count') && node.textContent === '1 of 3')).toBeInTheDocument();

    const hostSortBtn = screen.getByRole('button', { name: 'Host' });
    fireEvent.click(hostSortBtn);
    expect(hostSortBtn.closest('th')).toHaveAttribute('aria-sort', 'ascending');
    fireEvent.click(hostSortBtn);
    expect(hostSortBtn.closest('th')).toHaveAttribute('aria-sort', 'descending');
  });

  test('FormField links its label to the input through htmlFor, id or its own id', () => {
    render(
      <div>
        <FormField label="Threads" htmlFor="threads" hint="1 to 50"><input id="threads" /></FormField>
        <FormField label="Timeout" id="timeout"><input id="timeout" /></FormField>
        <FormField label="Depth">{(field) => <input {...field} />}</FormField>
      </div>
    );
    expect(screen.getByLabelText('Threads')).toHaveAttribute('id', 'threads');
    expect(screen.getByLabelText('Timeout')).toHaveAttribute('id', 'timeout');
    expect(screen.getByLabelText('Depth').tagName).toBe('INPUT');
  });

  test('LoadingState and DataTable show the loading text they are given', () => {
    render(
      <div>
        <LoadingState label="Loading notes..." />
        <DataTable status="loading" loadingLabel="Loading Wildcard targets..." />
      </div>
    );
    expect(screen.getByText('Loading notes...')).toBeInTheDocument();
    expect(screen.getByText('Loading Wildcard targets...')).toBeInTheDocument();
  });
});
