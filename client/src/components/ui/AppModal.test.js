import React from 'react';
import { describe, test, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup, waitFor } from '@testing-library/react';
import AppModal from './AppModal';
import { ConfirmProvider, confirmDialog } from './ConfirmModal';
import InlineConfirm from './InlineConfirm';
import Tabs from './Tabs';
import FilterBar from './FilterBar';
import OverflowMenu from './OverflowMenu';

afterEach(() => {
  cleanup();
});

describe('AppModal, ConfirmModal, InlineConfirm, and Tabs overflow (BUILD-SPEC 3.18 checks 17-19, 23b)', () => {
  test('check 17: AppModal applies af-modal-<size>, labels close as Close, and guards dirty close', async () => {
    const onHide = vi.fn();
    const onSave = vi.fn().mockResolvedValue(true);

    const { rerender } = render(
      <AppModal show onHide={onHide} size="xl" title="Configure Nuclei" dirty onSaveFromGuard={onSave}>
        <div>Body</div>
      </AppModal>
    );

    expect(document.querySelector('.modal-dialog.af-modal.af-modal-xl')).toBeTruthy();
    expect(document.querySelector('.af-modal-content.is-sheet')).toBeTruthy();
    const closeBtn = screen.getByRole('button', { name: 'Close' });

    // Closing while dirty shows unsaved guard instead of calling onHide
    fireEvent.click(closeBtn);
    expect(onHide).not.toHaveBeenCalled();
    expect(screen.getByText('Save your changes to Configure Nuclei?')).toBeInTheDocument();

    // Keep editing closes guard and keeps modal open
    fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }));
    expect(screen.queryByText('Save your changes to Configure Nuclei?')).toBeNull();
    expect(onHide).not.toHaveBeenCalled();

    // Discard changes calls onHide
    fireEvent.click(closeBtn);
    fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
    expect(onHide).toHaveBeenCalledTimes(1);

    // Check sm dialog surface
    rerender(
      <AppModal show onHide={onHide} size="sm" title="Small dialog">
        <div>Small body</div>
      </AppModal>
    );
    expect(document.querySelector('.modal-dialog.af-modal-sm')).toBeTruthy();
    expect(document.querySelector('.af-modal-content.is-dialog')).toBeTruthy();
  });

  test('check 18: confirmDialog orders Confirm before Cancel, focuses Cancel, resolves true/false, maps warning to primary', async () => {
    render(
      <ConfirmProvider>
        <div>App</div>
      </ConfirmProvider>
    );

    const p1 = confirmDialog({
      title: 'Delete 3 targets?',
      body: "This can't be undone.",
      confirmLabel: 'Delete 3 targets',
      cancelLabel: 'Cancel',
    });

    const confirmBtn = await screen.findByRole('button', { name: 'Delete 3 targets' });
    const cancelBtn = screen.getByRole('button', { name: 'Cancel' });

    // Confirm precedes Cancel in DOM order
    expect(confirmBtn.compareDocumentPosition(cancelBtn) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(confirmBtn.className).toContain('af-ui-btn--danger');

    // Focus lands on Cancel (safe action)
    await waitFor(() => {
      expect(document.activeElement).toBe(cancelBtn);
    });

    fireEvent.click(cancelBtn);
    await expect(p1).resolves.toBe(false);

    // Warning variant maps to primary tier (never danger)
    const p2 = confirmDialog({
      title: 'Run large fuzz job?',
      message: '14,200 requests queued.',
      confirmLabel: 'Run anyway',
      variant: 'warning',
    });
    const runBtn = await screen.findByRole('button', { name: 'Run anyway' });
    expect(runBtn.className).toContain('af-ui-btn--primary');
    fireEvent.click(runBtn);
    await expect(p2).resolves.toBe(true);
  });

  test('check 19: InlineConfirm focuses heading on open, cancels on Escape, preserves width with pendingLabel', () => {
    const onConfirm = vi.fn();
    const onCancel = vi.fn();
    const { rerender } = render(
      <InlineConfirm
        open
        title="Delete 12 network ranges?"
        body="This can't be undone."
        confirmLabel="Delete 12 ranges"
        onConfirm={onConfirm}
        onCancel={onCancel}
      />
    );

    const heading = screen.getByRole('heading', { name: 'Delete 12 network ranges?' });
    expect(document.activeElement).toBe(heading);

    fireEvent.keyDown(heading, { key: 'Escape' });
    expect(onCancel).toHaveBeenCalledTimes(1);

    rerender(
      <InlineConfirm
        open
        pending
        title="Delete 12 network ranges?"
        confirmLabel="Delete 12 ranges"
        pendingLabel="Deleting 4 of 12…"
        onConfirm={onConfirm}
        onCancel={onCancel}
      />
    );
    const busyBtn = screen.getByRole('button', { name: /Deleting 4 of 12/ });
    expect(busyBtn).toHaveAttribute('aria-busy', 'true');
    expect(busyBtn.querySelector('.af-swap')).toBeTruthy();
  });

  test('check 23b: Tabs with 7 kinds renders 5 inline, More views 2, and Raw output last', () => {
    const onChange = vi.fn();
    const tabs = [
      { id: 'subdomains', label: 'Subdomains', count: 1204 },
      { id: 'ips', label: 'IP addresses', count: 412 },
      { id: 'dns', label: 'DNS records', count: 2960 },
      { id: 'cloud', label: 'Cloud domains', count: 37 },
      { id: 'ranges', label: 'Network ranges', count: 18 },
      { id: 'asns', label: 'ASNs', count: 6 },
      { id: 'providers', label: 'Service providers', count: 4 },
      { id: 'raw', label: 'Raw output' },
    ];

    render(
      <Tabs
        tabs={tabs}
        active="subdomains"
        onChange={onChange}
        overflowAfter={5}
        pinnedLast="raw"
        ariaLabel="Amass results"
      />
    );

    const renderedTabs = screen.getAllByRole('tab');
    expect(renderedTabs.map((t) => t.textContent)).toEqual([
      'Subdomains1,204',
      'IP addresses412',
      'DNS records2,960',
      'Cloud domains37',
      'Network ranges18',
      'Raw output',
    ]);

    const moreTrigger = screen.getByRole('button', { name: /More views/ });
    expect(moreTrigger.textContent).toContain('2');
    // Raw output appears after More views in DOM order
    expect(
      moreTrigger.compareDocumentPosition(renderedTabs[5]) & Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy();

    fireEvent.click(moreTrigger);
    fireEvent.click(screen.getByRole('menuitem', { name: 'ASNs (6)' }));
    expect(onChange).toHaveBeenCalledWith('asns');
  });

  test('Escape closes an open menu or help first, and the window only the next time', () => {
    const onHide = vi.fn();
    render(
      <AppModal show onHide={onHide} title="Request flows">
        <FilterBar preset="query" queryLanguage={{ value: '', onChange: () => {}, presets: [] }} />
        <OverflowMenu ariaLabel="More actions" items={[{ key: 'a', label: 'Rename', onSelect: () => {} }]} />
      </AppModal>
    );
    const escape = () => fireEvent.keyDown(document.activeElement || document.body, { key: 'Escape', code: 'Escape', keyCode: 27 });

    const help = screen.getByRole('button', { name: 'Query help' });
    fireEvent.click(help);
    expect(help).toHaveAttribute('aria-expanded', 'true');
    escape();
    expect(help).toHaveAttribute('aria-expanded', 'false');
    expect(onHide).not.toHaveBeenCalled();

    const menu = screen.getByRole('button', { name: 'More actions' });
    fireEvent.click(menu);
    expect(screen.getByRole('menuitem', { name: 'Rename' })).toBeInTheDocument();
    escape();
    expect(screen.queryByRole('menuitem', { name: 'Rename' })).toBeNull();
    expect(onHide).not.toHaveBeenCalled();

    escape();
    expect(onHide).toHaveBeenCalledTimes(1);
  });
});
