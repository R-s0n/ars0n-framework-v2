import React from 'react';
import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import CrawlerResultsSheet from './CrawlerResultsSheet';

const MOCK_ENDPOINTS = [
  {
    id: 1,
    url: 'https://app.example.com/login',
    domain: 'app.example.com',
    path: '/login',
    normalized_path: '/login',
    status_code: 200,
    is_direct: true,
    parameters: [{ name: 'next', type: 'query', example_value: '/home' }],
  },
  {
    id: 2,
    url: 'https://app.example.com/api/orders',
    domain: 'app.example.com',
    path: '/api/orders',
    normalized_path: '/api/orders',
    status_code: 403,
    is_direct: true,
    parameters: [],
  },
  {
    id: 3,
    url: 'https://cdn.example.com/bundle.js',
    domain: 'cdn.example.com',
    path: '/bundle.js',
    normalized_path: '/bundle.js',
    status_code: 200,
    is_direct: false,
    parameters: [],
  },
];

describe('CrawlerResultsSheet (BUILD-SPEC 3.13.3, check 23)', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({
        ok: true,
        json: async () => MOCK_ENDPOINTS,
      }))
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    sessionStorage.clear();
  });

  it.each([
    ['gau', 'GAU results'],
    ['waybackurls', 'Waybackurls results'],
    ['gospider', 'GoSpider results'],
    ['katana', 'Katana results'],
  ])('fetches /api/tool-endpoints/{id}/%s and renders title %s', async (tool, expectedTitle) => {
    render(
      <CrawlerResultsSheet
        show
        onHide={() => {}}
        activeTarget={{ id: 'target-42', scope_target: 'https://app.example.com' }}
        tool={tool}
        scan={{ status: 'success', execution_time: '12s', created_at: new Date().toISOString(), result: 'Found 2 direct endpoints. 1 host was not queried.' }}
      />
    );

    expect(screen.getByText('Found 2 direct endpoints. 1 host was not queried.')).toBeInTheDocument();

    expect(screen.getByText(expectedTitle)).toBeInTheDocument();
    await waitFor(() => {
      expect(global.fetch).toHaveBeenCalledWith(`/api/tool-endpoints/target-42/${tool}`);
    });
    expect(await screen.findByText('https://app.example.com/login')).toBeInTheDocument();
  });

  it('filters endpoints by is_direct using the Direct / Adjacent / All control and renders neutral status codes', async () => {
    const { container } = render(
      <CrawlerResultsSheet
        show
        onHide={() => {}}
        activeTarget={{ id: 'target-42', scope_target: 'https://app.example.com' }}
        tool="gau"
        scan={{
          status: 'success',
          execution_time: '12s',
          created_at: new Date().toISOString(),
          target_results: JSON.stringify([
            { host: 'app.example.com', is_direct: true, status: 'success', urls: 2, elapsed: '4s' },
          ]),
        }}
      />
    );

    expect(await screen.findByText('https://cdn.example.com/bundle.js')).toBeInTheDocument();

    // Filter to Direct only
    fireEvent.click(screen.getByRole('radio', { name: /Direct/i }));
    expect(screen.getByText('https://app.example.com/login')).toBeInTheDocument();
    expect(screen.queryByText('https://cdn.example.com/bundle.js')).not.toBeInTheDocument();

    // Filter to Adjacent only
    fireEvent.click(screen.getByRole('radio', { name: /Adjacent/i }));
    expect(screen.getByText('https://cdn.example.com/bundle.js')).toBeInTheDocument();
    expect(screen.queryByText('https://app.example.com/login')).not.toBeInTheDocument();

    // Neutral status code (no semantic tone class on HttpStatusCode)
    const statusCells = container.querySelectorAll('.af-http-code');
    statusCells.forEach((el) => {
      expect(el.className).not.toMatch(/af-http-2xx|af-http-3xx|af-http-4xx|af-http-5xx|text-danger|text-success/);
    });
  });
});
