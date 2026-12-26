import React from 'react';
import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import AmassResultsSheet from './AmassResultsSheet';

describe('AmassResultsSheet (BUILD-SPEC 3.13.1, checks 22 and 23b)', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url) => {
        const s = String(url);
        if (s.endsWith('/ip')) {
          return { ok: true, json: async () => ['203.0.113.10', '203.0.113.20'] };
        }
        if (s.endsWith('/subnet')) {
          return { ok: true, json: async () => [{ cidr: '203.0.113.0/24', raw_data: 'AS64512 -> 203.0.113.0/24' }] };
        }
        if (s.endsWith('/asn')) {
          return { ok: true, json: async () => [{ number: '64512', raw_data: '64512 (ASN)' }] };
        }
        if (s.endsWith('/sp')) {
          return { ok: true, json: async () => [{ provider: 'Northwind ISP', raw_data: 'Northwind ISP' }] };
        }
        return { ok: true, json: async () => [] };
      })
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    sessionStorage.clear();
  });

  const sampleScan = {
    scan_id: 'scan-1',
    status: 'success',
    execution_time: '45s',
    created_at: new Date().toISOString(),
    result: 'api.example.com (FQDN)\napp.example.com (FQDN)\ndev.example.com (FQDN)',
  };

  it('opens on initialTab, shows 5 inline kind tabs + More views 2 + Raw output last, and matches array lengths', async () => {
    render(
      <AmassResultsSheet
        show
        onHide={() => {}}
        scopeTarget="*.example.com"
        scan={sampleScan}
        subdomains={['api.example.com', 'app.example.com']}
        dnsRecords={[
          { id: 1, type: 'A', record: 'api.example.com -> 203.0.113.10' },
          { id: 2, type: 'CNAME', record: 'www.example.com -> app.example.com' },
          { id: 3, type: 'NS', record: 'example.com -> ns1.example.com' },
        ]}
        cloudDomains={[{ type: 'AWS', name: 's3.example.com' }]}
        initialTab="dns"
      />
    );

    // Wait for parallel endpoint fetches to resolve
    await waitFor(() => {
      expect(global.fetch).toHaveBeenCalledWith('/api/amass/scan-1/ip');
      expect(global.fetch).toHaveBeenCalledWith('/api/amass/scan-1/subnet');
      expect(global.fetch).toHaveBeenCalledWith('/api/amass/scan-1/asn');
      expect(global.fetch).toHaveBeenCalledWith('/api/amass/scan-1/sp');
    });

    // Opens on initialTab = 'dns'
    const dnsTab = screen.getByRole('tab', { name: /DNS records/i });
    expect(dnsTab).toHaveAttribute('aria-selected', 'true');
    expect(dnsTab).toHaveTextContent('3');

    // Growth limit (check 23b): 5 inline kind tabs + More views 2 + Raw output last
    const directTabs = screen.getAllByRole('tab');
    expect(directTabs).toHaveLength(6); // 5 inline + Raw output pinned last
    expect(directTabs[0]).toHaveTextContent('Subdomains2');
    expect(directTabs[1]).toHaveTextContent('IP addresses2');
    expect(directTabs[2]).toHaveTextContent('DNS records3');
    expect(directTabs[3]).toHaveTextContent('Cloud domains1');
    expect(directTabs[4]).toHaveTextContent('Network ranges1');
    expect(directTabs[5]).toHaveTextContent('Raw output');

    // More views button shows count 2 (ASNs and Service providers)
    const moreBtn = screen.getByRole('button', { name: /More views/i });
    expect(moreBtn).toHaveTextContent('2');
  });

  it('shows one line per result line on the Raw output tab', async () => {
    render(
      <AmassResultsSheet
        show
        onHide={() => {}}
        scopeTarget="*.example.com"
        scan={sampleScan}
        subdomains={['api.example.com']}
        dnsRecords={[]}
        cloudDomains={[]}
        initialTab="raw"
      />
    );

    const rawTab = screen.getByRole('tab', { name: /Raw output/i });
    expect(rawTab).toHaveAttribute('aria-selected', 'true');

    expect(screen.getByText('api.example.com (FQDN)')).toBeInTheDocument();
    expect(screen.getByText('app.example.com (FQDN)')).toBeInTheDocument();
    expect(screen.getByText('dev.example.com (FQDN)')).toBeInTheDocument();

    // Line filter works with -term syntax
    const input = screen.getByPlaceholderText(/Filter raw output lines/i);
    fireEvent.change(input, { target: { value: '-dev' } });
    expect(screen.getByText('api.example.com (FQDN)')).toBeInTheDocument();
    expect(screen.queryByText('dev.example.com (FQDN)')).not.toBeInTheDocument();
  });
});
