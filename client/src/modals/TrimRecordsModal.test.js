import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';
import TrimRecordsModal from './TrimRecordsModal';

const TARGET = { id: 't-company-1', scope_target: 'Northwind Group', type: 'Company' };

const AMASS_SCANS = [
  { scan_id: 'amass-scan-3', status: 'error' },
  { scan_id: 'amass-scan-2', status: 'success' },
  { scan_id: 'amass-scan-1', status: 'success' },
];
const AMASS_RANGES = [
  { id: 'r1', cidr_block: '198.51.100.0/24', asn: 'AS64512', organization: 'Northwind Corp', description: 'Primary', country: 'US', scan_type: 'ripestat' },
  { id: 'r2', cidr_block: '203.0.113.0/24', asn: 'AS64513', organization: 'Northwind EU', description: 'Backup', country: 'DE', scan_type: 'ripestat' },
];
// An older scan of the same target: one range of its own, one that the other scan found too.
const OLDER_AMASS_RANGES = [
  { id: 'r3', cidr_block: '192.0.2.0/24', asn: 'AS64512', organization: 'Northwind Corp', description: 'Old', country: 'US' },
  { id: 'r4', cidr_block: '198.51.100.0/24', asn: 'AS64512', organization: 'Northwind Corp', description: 'Primary', country: 'US' },
];
const DOMAINS_MAP = {
  google_dorking: ['northwind.example', 'portal.northwind.example'],
  ctl_company: ['vpn.northwind.example'],
};

let fetchCalls = [];

function setupMockFetch() {
  fetchCalls = [];
  global.fetch = vi.fn((url, init = {}) => {
    const u = String(url);
    const method = (init.method || 'GET').toUpperCase();
    fetchCalls.push({ url: u, method });

    if (method === 'DELETE') {
      return Promise.resolve({ ok: true, json: () => Promise.resolve({ deleted: true }) });
    }
    if (u.includes('/scans/amass-intel')) {
      return Promise.resolve({ ok: true, json: () => Promise.resolve(AMASS_SCANS) });
    }
    if (u.includes('/amass-intel/amass-scan-2/networks')) {
      return Promise.resolve({ ok: true, json: () => Promise.resolve(AMASS_RANGES) });
    }
    if (u.includes('/amass-intel/amass-scan-1/networks')) {
      return Promise.resolve({ ok: true, json: () => Promise.resolve(OLDER_AMASS_RANGES) });
    }
    if (u.includes('/scans/metabigor-company')) {
      return Promise.resolve({ ok: true, json: () => Promise.resolve([]) });
    }
    if (u.includes('/api/api/company-domains/')) {
      const toolKey = u.split('/').pop();
      return Promise.resolve({
        ok: true,
        json: () => Promise.resolve({ domains: DOMAINS_MAP[toolKey] || [] }),
      });
    }
    return Promise.resolve({ ok: true, json: () => Promise.resolve([]) });
  });
}

beforeEach(() => {
  setupMockFetch();
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('TrimRecordsModal (BUILD-SPEC 3.13.2)', () => {
  it('lists the ranges of every successful scan once, and deletes them scan by scan when all are selected', async () => {
    const onRecordsDeleted = vi.fn();
    render(
      <TrimRecordsModal
        show
        onHide={() => {}}
        activeTarget={TARGET}
        initialKind="network_ranges"
        onRecordsDeleted={onRecordsDeleted}
      />
    );

    await waitFor(() => {
      expect(screen.getByText('198.51.100.0/24')).toBeInTheDocument();
      expect(screen.getByText('203.0.113.0/24')).toBeInTheDocument();
      expect(screen.getByText('192.0.2.0/24')).toBeInTheDocument();
    });

    // RIPEstat is only named for the range that no Amass Intel scan found itself.
    const rowOf = (cidr) => screen.getByText(cidr).closest('tr').textContent;
    expect(rowOf('203.0.113.0/24')).toContain('RIPEstat');
    expect(rowOf('198.51.100.0/24')).toContain('Amass Intel');

    // Select all rows via header checkbox
    const selectAll = screen.getByRole('checkbox', { name: /Select all/i });
    fireEvent.click(selectAll);

    // Click bulk Delete button -> opens InlineConfirm
    fireEvent.click(screen.getByRole('button', { name: 'Delete 3 ranges' }));
    expect(screen.getByText('Delete 3 network ranges?')).toBeInTheDocument();

    // Confirm danger delete inside InlineConfirm region
    const confirmRegion = screen.getByRole('region', { name: 'Delete 3 network ranges?' });
    fireEvent.click(within(confirmRegion).getByRole('button', { name: 'Delete 3 ranges' }));

    await waitFor(() => {
      expect(fetchCalls.filter((c) => c.method === 'DELETE').map((c) => c.url)).toEqual([
        '/api/amass-intel/scan/amass-scan-2/network-ranges',
        '/api/amass-intel/scan/amass-scan-1/network-ranges',
      ]);
    });
    expect(onRecordsDeleted).toHaveBeenCalled();
  });

  it('keeps the exact /api/api/company-domains prefix for fetching and deleting root domains', async () => {
    const onRecordsDeleted = vi.fn();
    render(
      <TrimRecordsModal
        show
        onHide={() => {}}
        activeTarget={TARGET}
        initialKind="root_domains"
        onRecordsDeleted={onRecordsDeleted}
      />
    );

    await waitFor(() => {
      expect(screen.getByText('northwind.example')).toBeInTheDocument();
      expect(screen.getByText('portal.northwind.example')).toBeInTheDocument();
    });

    // Verify doubled /api/api prefix was used on GET
    expect(
      fetchCalls.some(
        (c) => c.method === 'GET' && c.url === '/api/api/company-domains/t-company-1/google_dorking'
      )
    ).toBe(true);

    // Select only 1 row -> single delete endpoint (not /all)
    const rowCheckboxes = screen.getAllByRole('checkbox');
    fireEvent.click(rowCheckboxes[1]);

    fireEvent.click(screen.getByRole('button', { name: 'Delete 1 domain' }));
    const confirmRegion = screen.getByRole('region', { name: 'Delete 1 root domain?' });
    fireEvent.click(within(confirmRegion).getByRole('button', { name: 'Delete 1 domain' }));

    await waitFor(() => {
      expect(
        fetchCalls.some(
          (c) =>
            c.method === 'DELETE' &&
            c.url === '/api/api/company-domains/t-company-1/google_dorking/northwind.example'
        )
      ).toBe(true);
    });
    expect(onRecordsDeleted).toHaveBeenCalled();
  });
});
