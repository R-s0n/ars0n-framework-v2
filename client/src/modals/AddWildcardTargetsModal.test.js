import React from 'react';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import AddWildcardTargetsModal from './AddWildcardTargetsModal';

const mockAddChild = vi.fn();
vi.mock('../utils/addChildTarget', () => ({
  addChildScopeTarget: (...args) => mockAddChild(...args),
}));

vi.mock('../components/ui/ToastProvider', () => ({
  showToast: vi.fn(),
}));

const COMPANY_TARGET = { id: 'comp-1', type: 'Company', scope_target: 'Northwind' };

function makeCandidates() {
  return {
    confirmed: { domain: 'northwind.example', by_user: true },
    suggestions: [{ domain: 'northwind.example', names: 880 }],
    run: { scan_id: 'inv-1', status: 'success', finished_at: '2026-12-30T12:00:00Z', records_missing: 0 },
    counts: { theirs: 2, maybe: 1, none: 1, other: 1, unchecked: 0, all: 5 },
    answers: { ok: 3, no_address: 1, cut_off: 1 },
    needs_certificate_search: false,
    domains: [
      {
        domain: 'northwind.example',
        whose: 'proven',
        signs: [
          { says: 'yes', code: 'registered', value: 'NWT Holdings, Inc.' },
          { says: 'yes', code: 'confirmed', value: 'northwind.example' },
        ],
        points: 50,
        parts: { names: 30, test_names: 20, forgotten: 0, easy_to_miss: 0, try_now: 0 },
        names_below: 880,
        test_names: 301,
        sample: ['access.stage', 'vpn2'],
        front: { answer: 'cut_off', status: 0, title: '', goes_to: '' },
        same_page_as: 0,
        found_by: ['ctl_company'],
        shodan: [],
        target_id: null,
      },
      {
        domain: 'northwindbusiness.example',
        whose: 'proven',
        signs: [{ says: 'yes', code: 'registered', value: 'NWT Holdings, Inc.' }],
        points: 30,
        parts: { names: 14, test_names: 6, forgotten: 0, easy_to_miss: 0, try_now: 10 },
        names_below: 13,
        test_names: 4,
        sample: ['api', 'admin-qa'],
        front: { answer: 'ok', status: 200, title: 'Sign in', goes_to: '', sign_in: true },
        same_page_as: 0,
        found_by: ['ctl_company'],
        shodan: [],
        target_id: null,
      },
      {
        domain: 'carecall.example',
        whose: 'maybe',
        signs: [{ says: 'yes', code: 'redirects_to', value: 'northwind.example' }],
        points: 32,
        parts: { names: 12, test_names: 5, forgotten: 0, easy_to_miss: 15, try_now: 0 },
        names_below: 10,
        test_names: 3,
        sample: ['my', 'api'],
        front: { answer: 'ok', status: 301, title: '', goes_to: 'northwind.example' },
        same_page_as: 0,
        found_by: ['ctl_company'],
        shodan: [],
        target_id: null,
      },
      {
        domain: 'northwind-fair.example',
        whose: 'none',
        signs: [{ says: 'no', code: 'only_page_words', value: 'Northwind' }],
        points: 5,
        parts: { names: 0, test_names: 0, forgotten: 0, easy_to_miss: 0, try_now: 5 },
        names_below: 0,
        test_names: 0,
        sample: [],
        front: { answer: 'ok', status: 200, title: 'Northwind baby fair', goes_to: '' },
        same_page_as: 0,
        found_by: ['shodan_company'],
        shodan: [{ how: 'words', matched: 'Northwind baby fair' }],
        target_id: null,
      },
      {
        domain: 'northwindliquors.example',
        whose: 'other',
        signs: [{ says: 'no', code: 'registered_other', value: 'Northwind Liquors Inc.' }],
        points: 9,
        parts: { names: 4, test_names: 0, forgotten: 0, easy_to_miss: 0, try_now: 5 },
        names_below: 1,
        test_names: 0,
        sample: ['www'],
        front: { answer: 'ok', status: 200, title: 'Wine and liquor store', goes_to: '' },
        same_page_as: 0,
        found_by: ['shodan_company'],
        shodan: [{ how: 'title', matched: 'Wine and liquor store' }],
        target_id: null,
      },
    ],
  };
}

afterEach(() => {
  mockAddChild.mockReset();
  vi.restoreAllMocks();
});

describe('AddWildcardTargetsModal (Choose wildcard targets)', () => {
  test('renders 5 tabs, score groups, expandable details, and adds proven domains directly', async () => {
    mockAddChild.mockResolvedValue(true);
    const fetchScopeTargets = vi.fn().mockResolvedValue(undefined);

    render(
      <AddWildcardTargetsModal
        show
        handleClose={() => {}}
        activeTarget={COMPANY_TARGET}
        candidatesData={makeCandidates()}
        fetchScopeTargets={fetchScopeTargets}
      />
    );

    expect(screen.getByRole('heading', { name: 'Choose wildcard targets' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Northwind's/i })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByRole('heading', { name: 'Start here' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Worth a look' })).toBeInTheDocument();
    expect(screen.getByText('northwind.example')).toBeInTheDocument();
    expect(screen.getByText('northwindbusiness.example')).toBeInTheDocument();

    // Expand details drawer for northwind.example
    fireEvent.click(screen.getByRole('button', { name: 'Details of northwind.example' }));
    expect(screen.getAllByText('Registered to NWT Holdings, Inc.').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('This is the domain you confirmed.')).toBeInTheDocument();
    expect(screen.getByText('Is it worth your time? 50 points')).toBeInTheDocument();
    expect(screen.getByText('access.stage')).toBeInTheDocument();
    expect(screen.getByText('and 878 more')).toBeInTheDocument();

    // Adding a proven domain calls addChildScopeTarget immediately without confirmation
    fireEvent.click(screen.getByRole('button', { name: 'Add northwind.example as a wildcard target' }));
    await waitFor(() => {
      expect(mockAddChild).toHaveBeenCalledWith({
        parentId: 'comp-1',
        type: 'Wildcard',
        value: '*.northwind.example',
      });
    });
    expect(screen.getByText('Added')).toBeInTheDocument();
    expect(screen.getByText('1 target added')).toBeInTheDocument();
  });

  test('asks once inline in the row before adding No link found or Someone else\'s domains', async () => {
    mockAddChild.mockResolvedValue(true);

    render(
      <AddWildcardTargetsModal
        show
        handleClose={() => {}}
        activeTarget={COMPANY_TARGET}
        candidatesData={makeCandidates()}
      />
    );

    // Switch to No link found
    fireEvent.click(screen.getByRole('button', { name: /No link found/i }));
    fireEvent.click(screen.getByRole('button', { name: 'Add northwind-fair.example as a wildcard target' }));

    expect(mockAddChild).not.toHaveBeenCalled();
    const alert = screen.getByRole('alert');
    expect(within(alert).getByText("Nothing shows that this domain is Northwind's.")).toBeInTheDocument();

    // Dismiss with Don't add
    fireEvent.click(within(alert).getByRole('button', { name: "Don't add" }));
    expect(screen.queryByRole('alert')).toBeNull();

    // Switch to Someone else's and confirm Add anyway
    fireEvent.click(screen.getByRole('button', { name: /Someone else's/i }));
    fireEvent.click(screen.getByRole('button', { name: 'Add northwindliquors.example as a wildcard target' }));
    expect(mockAddChild).not.toHaveBeenCalled();
    expect(screen.getByText('This domain belongs to someone else.')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Add anyway' }));
    await waitFor(() => {
      expect(mockAddChild).toHaveBeenCalledWith({
        parentId: 'comp-1',
        type: 'Wildcard',
        value: '*.northwindliquors.example',
      });
    });
  });

  test('paginates groups at 50 rows with a Show 50 more button', () => {
    const many = Array.from({ length: 65 }, (_, i) => ({
      domain: `site-${String(i + 1).padStart(3, '0')}.example`,
      whose: 'proven',
      signs: [{ says: 'yes', code: 'registered', value: 'NWT Holdings, Inc.' }],
      points: 45,
      parts: { names: 25, test_names: 10, forgotten: 0, easy_to_miss: 10, try_now: 0 },
      names_below: 20,
      test_names: 4,
      sample: ['app'],
      front: { answer: 'ok', status: 200, title: 'Portal', goes_to: '' },
      same_page_as: 0,
      found_by: ['ctl_company'],
      shodan: [],
      target_id: null,
    }));

    render(
      <AddWildcardTargetsModal
        show
        handleClose={() => {}}
        activeTarget={COMPANY_TARGET}
        candidatesData={{
          confirmed: { domain: 'site-001.example', by_user: true },
          suggestions: [],
          run: { scan_id: 'inv-2', status: 'success', records_missing: 0 },
          counts: { theirs: 65, maybe: 0, none: 0, other: 0, unchecked: 0, all: 65 },
          answers: { ok: 65 },
          needs_certificate_search: false,
          domains: many,
        }}
      />
    );

    expect(screen.getByText('site-050.example')).toBeInTheDocument();
    expect(screen.queryByText('site-051.example')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Show 15 more' }));
    expect(screen.getByText('site-065.example')).toBeInTheDocument();
  });

  test('shows legacy guidance note on old runs while still letting users add targets', async () => {
    mockAddChild.mockResolvedValue(true);

    render(
      <AddWildcardTargetsModal
        show
        handleClose={() => {}}
        activeTarget={COMPANY_TARGET}
        consolidatedCompanyDomains={['old.example']}
        investigateResults={[{ domain: 'old.example', http: { status_code: 200, title: 'Old' } }]}
      />
    );

    expect(screen.getByText('Run Investigate again to see whose these are.')).toBeInTheDocument();
    expect(screen.getByText('old.example')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Add old.example as a wildcard target' }));
    await waitFor(() => {
      expect(mockAddChild).toHaveBeenCalledWith({
        parentId: 'comp-1',
        type: 'Wildcard',
        value: '*.old.example',
      });
    });
  });
});
