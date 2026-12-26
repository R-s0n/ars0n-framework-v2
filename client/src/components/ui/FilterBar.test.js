import React, { useState } from 'react';
import { describe, test, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import FilterBar from './FilterBar';
import { QUERY_PRESETS } from '../QueryLanguageHelp';

afterEach(() => {
  cleanup();
});

function StatefulFacetBar() {
  const [host, setHost] = useState('all');
  const [server, setServer] = useState('all');
  const [cdn, setCdn] = useState('all');
  const [status, setStatus] = useState('');
  const [proto, setProto] = useState('');

  const facets = [
    {
      key: 'host',
      label: 'Host',
      kind: 'select',
      value: host,
      onChange: setHost,
      options: [
        { value: 'all', label: 'All hosts', count: 24 },
        { value: 'api', label: 'api.example.com', count: 10 },
      ],
    },
    {
      key: 'server',
      label: 'Web server',
      kind: 'select',
      value: server,
      onChange: setServer,
      options: [
        { value: 'all', label: 'Any server', count: 24 },
        { value: 'nginx', label: 'nginx', count: 14 },
      ],
    },
    {
      key: 'cdn',
      label: 'CDN',
      kind: 'select',
      value: cdn,
      onChange: setCdn,
      options: [
        { value: 'all', label: 'Any CDN', count: 24 },
        { value: 'cloudflare', label: 'Cloudflare', count: 8 },
      ],
    },
    {
      key: 'status',
      label: 'Status class',
      kind: 'chips',
      value: status,
      onChange: setStatus,
      options: [
        { value: '2xx', label: '2xx', count: 18 },
        { value: '4xx', label: '4xx', count: 6 },
      ],
    },
    {
      key: 'proto',
      label: 'Protocol',
      kind: 'chips',
      value: proto,
      onChange: setProto,
      options: [
        { value: 'https', label: 'HTTPS', count: 20 },
        { value: 'http', label: 'HTTP', count: 4 },
      ],
    },
  ];

  return (
    <FilterBar
      preset="faceted"
      noun={{ one: 'server', many: 'servers' }}
      total={24}
      shown={cdn === 'cloudflare' ? 8 : 24}
      query=""
      onQueryChange={() => {}}
      facets={facets}
      onClearFilters={() => {
        setHost('all');
        setServer('all');
        setCdn('all');
        setStatus('');
        setProto('');
      }}
    />
  );
}

describe('FilterBar presets and MoreFiltersMenu (BUILD-SPEC 3.5, 3.18 checks 23b & 23d)', () => {
  test('check 23b: limits inline facets to 2 selects + 1 chip group, folds rest into More filters with live active count and Clear filters', () => {
    render(<StatefulFacetBar />);

    // First 2 selects + 1st chip group inline
    expect(screen.getByRole('combobox', { name: 'Host' })).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Web server' })).toBeInTheDocument();
    expect(screen.queryByRole('combobox', { name: 'CDN' })).toBeNull();
    expect(screen.getByRole('group', { name: 'Status class' })).toBeInTheDocument();
    expect(screen.queryByRole('group', { name: 'Protocol' })).toBeNull();

    // Open More filters popover
    const moreBtn = screen.getByRole('button', { name: 'More filters' });
    expect(moreBtn).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(moreBtn);
    expect(moreBtn).toHaveAttribute('aria-expanded', 'true');

    // Set CDN inside popover -> trigger updates to "More filters (1 active)"
    fireEvent.change(screen.getByRole('combobox', { name: 'CDN' }), {
      target: { value: 'cloudflare' },
    });
    expect(screen.getByRole('button', { name: 'More filters (1 active)' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Clear these 1' })).toBeInTheDocument();

    // Clear filters clears the overflow facet too
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(screen.getByRole('button', { name: 'More filters' })).toBeInTheDocument();
  });

  test('check 23d: triage verdict renders SegmentedControl for 4 options and select for 5 options', () => {
    const fourOptions = [
      { value: 'all', label: 'All', count: 10 },
      { value: 'valid', label: 'Valid', count: 5 },
      { value: 'unverified', label: 'Unverified', count: 3 },
      { value: 'ruled_out', label: 'Ruled out', count: 2 },
    ];
    const fiveOptions = [
      { value: 'not_dismissed', label: 'Not dismissed', count: 112 },
      { value: 'new', label: 'New', count: 74 },
      { value: 'interesting', label: 'Interesting', count: 38 },
      { value: 'dismissed', label: 'Dismissed', count: 12 },
      { value: 'all', label: 'All', count: 124 },
    ];

    const { rerender } = render(
      <FilterBar
        preset="triage"
        severity={{
          counts: { critical: 2, high: 4, medium: 0, low: 1, info: 5 },
          selected: new Set(['critical']),
          onToggle: () => {},
        }}
        verdict={{ options: fourOptions, value: 'all', onChange: () => {} }}
      />
    );

    expect(screen.getByRole('radiogroup', { name: 'Verdict' })).toBeInTheDocument();
    expect(screen.queryByRole('combobox', { name: 'Verdict' })).toBeNull();
    expect(screen.getByRole('button', { name: /Critical/ })).toHaveAttribute('aria-pressed', 'true');
    // Zero-count severity still renders
    expect(screen.getByRole('button', { name: /Medium/ })).toBeInTheDocument();

    rerender(
      <FilterBar
        preset="triage"
        severity={{
          counts: { critical: 2, high: 4, medium: 0, low: 1, info: 5 },
          selected: new Set(),
          onToggle: () => {},
        }}
        verdict={{ options: fiveOptions, value: 'not_dismissed', onChange: () => {} }}
      />
    );

    expect(screen.queryByRole('radiogroup', { name: 'Verdict' })).toBeNull();
    expect(screen.getByRole('combobox', { name: 'Verdict' })).toBeInTheDocument();
  });

  test('query preset renders presets, submits on Enter and preset click, shows help popover and truncation callout', () => {
    const onChange = vi.fn();
    const onSubmit = vi.fn();
    render(
      <FilterBar
        preset="query"
        noun={{ one: 'request', many: 'requests' }}
        total={50000}
        shown={50000}
        queryLanguage={{
          value: '',
          onChange,
          onSubmit,
          presets: QUERY_PRESETS,
          truncated: { limit: 50000 },
        }}
      />
    );

    expect(screen.getByText(/Showing the newest 50,000 matches/)).toBeInTheDocument();

    // Clicking a preset sets and submits the query
    fireEvent.click(screen.getByRole('button', { name: 'POST, 400 and up' }));
    expect(onChange).toHaveBeenCalledWith('method = POST AND status >= 400');
    expect(onSubmit).toHaveBeenCalledWith('method = POST AND status >= 400');

    // Opening Query help renders DataTable inside dialog popover
    fireEvent.click(screen.getByRole('button', { name: 'Query help' }));
    expect(screen.getByRole('dialog', { name: 'Query language help' })).toBeInTheDocument();
    expect(screen.getByText('Fields (click a row to insert example)')).toBeInTheDocument();
  });

  test('bulk bar caps visible action buttons at 4 and puts overflow in More actions menu', () => {
    const items = [
      { key: 'a1', label: 'Mark interesting', onClick: vi.fn() },
      { key: 'a2', label: 'Dismiss', onClick: vi.fn() },
      { key: 'a3', label: 'Copy URLs', onClick: vi.fn() },
      { key: 'a4', label: 'Send to Burp', onClick: vi.fn() },
      { key: 'a5', label: 'Add as scope targets', onClick: vi.fn() },
      { key: 'a6', label: 'Delete 3 rows', tone: 'danger', onClick: vi.fn() },
    ];
    render(
      <FilterBar
        preset="simple"
        selection={{ count: 3, items, onClear: vi.fn() }}
      />
    );
    expect(screen.getByRole('button', { name: 'Mark interesting' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Send to Burp' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete 3 rows' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'More actions' }));
    expect(screen.getByRole('menuitem', { name: 'Add as scope targets' })).toBeInTheDocument();
    expect(screen.getByRole('menuitem', { name: 'Delete 3 rows' })).toBeInTheDocument();
  });
});
