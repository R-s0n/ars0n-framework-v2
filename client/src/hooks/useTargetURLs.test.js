import React from 'react';
import { describe, test, expect, vi, afterEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import ROIReport from '../components/ROIReport';
import { ToastProvider } from '../components/ui';
import { useTargetURLs } from './useTargetURLs';

const BODY = '<html><form action="/login"></form>secret page text</html>';
const ROWS = Array.from({ length: 260 }, (_, i) => ({
  id: `u-${i}`,
  url: `https://h${i}.example.com`,
  status_code: 200,
  title: `Host ${i}`,
}));
let loaded;

function Report() {
  const query = useTargetURLs('t-1', { projection: 'roi' });
  loaded = query.data;
  return query.data ? <ROIReport show onHide={() => {}} targetURLs={query.data} /> : null;
}

afterEach(() => vi.unstubAllGlobals());

describe('the ROI report of a target with many servers', () => {
  test('reads page bodies one page of rows at a time, keeps only the scores, and loads one body on opening a row', async () => {
    const asked = [];
    vi.stubGlobal('fetch', vi.fn(async (input) => {
      const url = new URL(String(input), 'http://localhost');
      asked.push(url.pathname + url.search);
      const json = (body) => ({ ok: true, status: 200, json: async () => body });
      if (url.pathname.endsWith('/target-urls')) {
        const from = Number(url.searchParams.get('offset'));
        return json(ROWS.slice(from, from + Number(url.searchParams.get('limit')))
          .map((row) => ({ ...row, http_response: BODY })));
      }
      if (/\/target-urls\/u-\d+$/.test(url.pathname)) return json({ id: 'u-1', http_response: BODY });
      return json([]);
    }));
    render(
      <ToastProvider>
        <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
          <Report />
        </QueryClientProvider>
      </ToastProvider>
    );
    await waitFor(() => expect(loaded).toHaveLength(260));
    expect(asked.filter((path) => path.includes('response=true'))).toHaveLength(2);
    expect(JSON.stringify(loaded)).not.toContain('secret page text');
    expect(loaded[0]._roi.score).toBeGreaterThan(0);

    fireEvent.click((await screen.findAllByText(/^https:\/\/h\d+\.example\.com$/, {}, { timeout: 4000 }))[0]);
    expect(await screen.findByText(/secret page text/)).toBeInTheDocument();
    expect(asked.filter((path) => /\/target-urls\/u-\d+$/.test(path))).toHaveLength(1);
  });
});
