import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import ExportModal from './ExportModal';

describe('ExportModal secrets', () => {
  let bodies;

  beforeEach(() => {
    bodies = [];
    window.URL.createObjectURL = vi.fn(() => 'blob:export');
    window.URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    vi.stubGlobal('fetch', vi.fn(async (url, options) => {
      if (String(url).endsWith('/scope-targets-for-export')) {
        return { ok: true, json: async () => [{ id: 't1', type: 'URL', scope_target: 'https://a.test', active: true }] };
      }
      bodies.push(JSON.parse(options.body));
      return { ok: true, blob: async () => new Blob(['x']) };
    }));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  const openDatabaseExport = async () => {
    render(<ExportModal show handleClose={() => {}} />);
    await screen.findByRole('button', { name: 'Export 1 target' });
    fireEvent.click(screen.getByText('Database (.rs0n)'));
  };

  it('leaves saved tokens and passwords out unless asked', async () => {
    await openDatabaseExport();
    expect(screen.getByText(/passwords are replaced with a mark.*Look through the file before you share it/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Export 1 target' }));
    await waitFor(() => expect(bodies).toEqual([{ scope_target_ids: ['t1'], redact_secrets: true }]));
  });

  it('saves nothing and says so when the download breaks off', async () => {
    const load = fetch.getMockImplementation();
    fetch.mockImplementation(async (url, options) => (String(url).endsWith('/database-export')
      ? { ok: true, blob: async () => { throw new TypeError('network error'); } }
      : load(url, options)));
    await openDatabaseExport();
    fireEvent.click(screen.getByRole('button', { name: 'Export 1 target' }));
    expect(await screen.findByText(/Export failed: the download broke off before the file was complete/)).toBeInTheDocument();
    expect(HTMLAnchorElement.prototype.click).not.toHaveBeenCalled();
  });

  it('includes them, with a warning, when switched on', async () => {
    await openDatabaseExport();
    fireEvent.click(screen.getByLabelText('Include saved tokens and passwords'));
    expect(screen.getByText(/Anyone who gets this file can read/)).toBeInTheDocument();
    expect(screen.queryByText(/are replaced with a mark/)).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Export 1 target' }));
    await waitFor(() => expect(bodies).toEqual([{ scope_target_ids: ['t1'], redact_secrets: false }]));
  });
});
