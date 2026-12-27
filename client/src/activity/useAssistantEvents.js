import { useCallback, useEffect, useRef, useState } from 'react';

const POLL_MS = 2000;
const QUIET_POLL_MS = 5000;
const PAGE = 60;

/** Merge a fresh first page into what is shown: an event can change from running to finished. */
export function mergeEvents(shown, fresh) {
  const byId = new Map(shown.map((e) => [e.id, e]));
  for (const e of fresh) byId.set(e.id, e);
  return [...byId.values()].sort((a, b) => b.id - a.id);
}

/**
 * What AI assistants do through the MCP server, newest first, refreshed every two seconds while the
 * page is visible. `serverOffsetMs` turns a server time into this browser's clock.
 */
export function useAssistantEvents() {
  const [state, setState] = useState({ status: 'loading', events: [], assistant: null, serverOffsetMs: 0 });
  const [hasOlder, setHasOlder] = useState(false);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const pagedRef = useRef(false);
  const eventsRef = useRef([]);
  eventsRef.current = state.events;

  useEffect(() => {
    let stopped = false;
    let timer = null;
    const poll = async () => {
      clearTimeout(timer);
      if (stopped || document.hidden) return;
      let next = QUIET_POLL_MS;
      try {
        const res = await fetch(`/api/assistant/events?limit=${PAGE}`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        if (stopped) return;
        setState((prev) => ({
          status: 'ready',
          events: mergeEvents(prev.events, data.events || []),
          assistant: data.assistant || null,
          serverOffsetMs: Date.now() - Date.parse(data.server_time),
        }));
        if (!pagedRef.current) setHasOlder(Boolean(data.has_more));
        if (data.assistant) next = POLL_MS;
      } catch {
        if (stopped) return;
        setState((prev) => ({ ...prev, status: prev.events.length > 0 ? 'stale' : 'error' }));
      }
      timer = setTimeout(poll, next);
    };
    const onVisible = () => { if (!document.hidden) poll(); };
    document.addEventListener('visibilitychange', onVisible);
    poll();
    return () => {
      stopped = true;
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, []);

  const loadOlder = useCallback(async () => {
    const oldest = eventsRef.current[eventsRef.current.length - 1];
    if (!oldest) return;
    setLoadingOlder(true);
    try {
      const res = await fetch(`/api/assistant/events?limit=${PAGE}&before=${oldest.id}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      pagedRef.current = true;
      setState((prev) => ({ ...prev, events: mergeEvents(prev.events, data.events || []) }));
      setHasOlder(Boolean(data.has_more));
    } catch {
      setState((prev) => ({ ...prev, status: 'stale' }));
    } finally {
      setLoadingOlder(false);
    }
  }, []);

  return { ...state, hasOlder, loadingOlder, loadOlder };
}
