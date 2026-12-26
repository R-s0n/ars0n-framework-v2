import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';
import TrimRecordsModal from './TrimRecordsModal';

const TARGET = { id: 't-company-1', scope_target: 'Northwind Group', type: 'Company' };

const AMASS_SCANS = [{ scan_id: 'amass-scan-1', status: 'completed' }];
const AMASS_RANGES = [
  { id: 'r1', cidr_block: '198.51.100.0/24', asn: 'AS64512', organization: 'Northwind Corp', description: 'Primary', country: 'US' },
  { id: 'r2', cidr_block: '203.0.113.0/24', asn: 'AS64513', organization: 'Northwind EU', description: 'Backup', country: 'DE' },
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
    if (u.includes('/amass-intel/amass-scan-1/networks')) {
      return Promise.resolve({ ok: true, json: () => Promise.resolve(AMASS_RANGES) });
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
  it('loads ranges and issues single delete-all endpoint when every row of source is selected without a filter', async () => {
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
    });

    // Select all rows via header checkbox
    const selectAll = screen.getByRole('checkbox', { name: /Select all/i });
    fireEvent.click(selectAll);

    // Click bulk Delete button -> opens InlineConfirm
    fireEvent.click(screen.getByRole('button', { name: 'Delete 2 ranges' }));
    expect(screen.getByText('Delete 2 network ranges?')).toBeInTheDocument();

    // Confirm danger delete inside InlineConfirm region
    const confirmRegion = screen.getByRole('region', { name: 'Delete 2 network ranges?' });
    fireEvent.click(within(confirmRegion).getByRole('button', { name: 'Delete 2 ranges' }));

    await waitFor(() => {
      expect(
        fetchCalls.some(
          (c) => c.method === 'DELETE' && c.url === '/api/amass-intel/scan/amass-scan-1/network-ranges'
        )
      ).toBe(true);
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
