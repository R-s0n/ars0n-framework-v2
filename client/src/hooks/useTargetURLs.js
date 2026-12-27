import { useQuery } from '@tanstack/react-query';

/**
 * useTargetURLs - react-query hook for a scope target's target-urls list (G1.7).
 *
 * One hook for every heavy target-urls read (ROI / Metadata / Screenshots / config). Benefits
 * over the old imperative fetches:
 *   - cancel-on-switch: the query is keyed by scope-target id, so changing targets aborts the
 *     in-flight request (AbortSignal) and a late response can't overwrite the new target's data.
 *   - de-dup: concurrent callers with the same key share a single network request.
 *   - cache: revisiting a screen paints instantly from cache, then revalidates.
 *
 * `projection` selects the server-side payload shape (see GetTargetURLsForScopeTarget). It is
 * part of the query key, so different shapes are cached independently:
 *   - 'lean' ids/url/status/tech/roi + has_screenshot
 *   - 'meta' every column except the screenshot and the page body (Metadata)
 *   - 'roi'  the same, plus the score that the page body gives (ROI report)
 */

const PROJECTION_QUERY = {
  lean: '?lean=true',
  meta: '',
  roi: '?response=true',
};

const PAGE_ROWS = 250;

// The score needs every page body, and the bodies of a large target do not fit in a browser tab. So they
// come in pages, and each page is scored and its bodies dropped before the next one is read.
async function fetchScored(url, signal) {
  const { scoreTargetURL } = await import('../components/ROIReport');
  // By id, because a scan that adds servers meanwhile moves rows on to the next page.
  const rows = new Map();
  for (let offset = 0; ; offset += PAGE_ROWS) {
    const response = await fetch(`${url}&limit=${PAGE_ROWS}&offset=${offset}`, { signal });
    if (!response.ok) throw new Error('Failed to fetch target URLs');
    const page = (await response.json()) || [];
    page.forEach((row) => rows.set(row.id, scoreTargetURL(row)));
    if (page.length < PAGE_ROWS) return [...rows.values()];
  }
}

export const targetURLsKey = (scopeTargetId, projection = 'meta') => [
  'target-urls',
  scopeTargetId,
  projection,
];

export function useTargetURLs(scopeTargetId, { projection = 'meta', enabled = true } = {}) {
  return useQuery({
    queryKey: targetURLsKey(scopeTargetId, projection),
    enabled: !!scopeTargetId && enabled,
    queryFn: async ({ signal }) => {
      const qs = PROJECTION_QUERY[projection] ?? '';
      const url = `/api/api/scope-targets/${scopeTargetId}/target-urls${qs}`;
      if (projection === 'roi') return fetchScored(url, signal);
      const response = await fetch(url, { signal });
      if (!response.ok) {
        throw new Error('Failed to fetch target URLs');
      }
      return (await response.json()) || [];
    },
  });
}

export default useTargetURLs;
