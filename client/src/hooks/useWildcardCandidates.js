import { useCallback, useEffect, useState } from 'react';

/**
 * Fetches GET /api/scopetarget/{id}/wildcard-candidates for a Company target.
 * Re-fetches whenever targetId or refreshKey changes, cancelling in-flight requests cleanly.
 */
export function useWildcardCandidates(targetId, { enabled = true, refreshKey = '' } = {}) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [manualTick, setManualTick] = useState(0);

  const refresh = useCallback(() => {
    setManualTick((n) => n + 1);
  }, []);

  useEffect(() => {
    if (!enabled || !targetId) {
      setData(null);
      setLoading(false);
      setError('');
      return undefined;
    }

    const controller = new AbortController();
    let cancelled = false;
    setLoading(true);
    setError('');

    (async () => {
      try {
        const res = await fetch(`/api/scopetarget/${encodeURIComponent(targetId)}/wildcard-candidates`, {
          signal: controller.signal,
        });
        if (!res.ok) {
          const msg = await res.text().catch(() => '');
          throw new Error(msg.trim() || `Request failed (${res.status})`);
        }
        const json = await res.json();
        if (!cancelled) {
          setData(json);
          setLoading(false);
        }
      } catch (err) {
        if (cancelled || err?.name === 'AbortError') return;
        setError(err?.message || 'Could not load wildcard candidates.');
        setLoading(false);
      }
    })();

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [targetId, enabled, refreshKey, manualTick]);

  return { data, loading, error, refresh };
}

export default useWildcardCandidates;
