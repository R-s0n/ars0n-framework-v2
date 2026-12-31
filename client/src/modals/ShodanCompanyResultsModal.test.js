import React from 'react';
import { describe, expect, test } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import { ShodanCompanyResultsModal } from './ShodanCompanyResultsModal';

describe('ShodanCompanyResultsModal', () => {
  test('renders How Shodan found it and What it matched columns for new runs', () => {
    const scan = {
      status: 'success',
      company_name: 'Northwind',
      execution_time: '4s',
      created_at: '2026-12-30T10:00:00Z',
      result: JSON.stringify({
        domains: [
          'nwtstatic.example',
          'supplierportal.example',
          'northwindcabinets.example',
          'northwind-fair.example',
          'fibernet.example',
        ],
        found: {
          'nwtstatic.example': [{ how: 'certificate', matched: 'Northwind Traders Co., Inc.' }],
          'supplierportal.example': [{ how: 'network', matched: '198.51.100.0/24, Northwind Traders Co.' }],
          'northwindcabinets.example': [{ how: 'title', matched: 'Northwind Cabinets, kitchens and baths' }],
          'northwind-fair.example': [{ how: 'words', matched: 'Northwind baby fair, 28 to 31 May' }],
          'fibernet.example': [{ how: 'provider', matched: 'host-17.fibernet.example' }],
        },
      }),
    };

    render(<ShodanCompanyResultsModal show handleClose={() => {}} scan={scan} />);

    expect(screen.getByText('How Shodan found it')).toBeInTheDocument();
    expect(screen.getByText('What it matched')).toBeInTheDocument();

    const certRow = screen.getByText('nwtstatic.example').closest('tr');
    expect(within(certRow).getByText('Certificate owner')).toHaveClass('af-shodan-how-strong');
    expect(within(certRow).getByText('Issued to Northwind Traders Co., Inc.')).toBeInTheDocument();

    const netRow = screen.getByText('supplierportal.example').closest('tr');
    expect(within(netRow).getByText('Network owner')).toHaveClass('af-shodan-how-strong');
    expect(within(netRow).getByText('Server in 198.51.100.0/24, Northwind Traders Co.')).toBeInTheDocument();

    const titleRow = screen.getByText('northwindcabinets.example').closest('tr');
    expect(within(titleRow).getByText('Page title')).toHaveClass('af-shodan-how-weak');
    expect(within(titleRow).getByText('"Northwind Cabinets, kitchens and baths"')).toBeInTheDocument();

    const provRow = screen.getByText('fibernet.example').closest('tr');
    expect(within(provRow).getByText('Provider of the server')).toBeInTheDocument();
    expect(within(provRow).getByText("The server's own name is host-17.fibernet.example")).toBeInTheDocument();
  });

  test('shows dashes in the new columns for older runs without found metadata', () => {
    const legacyScan = {
      status: 'success',
      company_name: 'Northwind',
      execution_time: '3s',
      created_at: '2026-12-01T10:00:00Z',
      result: JSON.stringify({
        domains: ['legacy.example'],
      }),
    };

    render(<ShodanCompanyResultsModal show handleClose={() => {}} scan={legacyScan} />);

    const row = screen.getByText('legacy.example').closest('tr');
    const dashes = within(row).getAllByText('-');
    expect(dashes.length).toBeGreaterThanOrEqual(2);
  });
});
