import { useCallback, useEffect, useRef, useState } from 'react';

const WORKFLOWS = new Set(['company', 'wildcard', 'url']);

export function parseHashRoute(rawHash) {
  const cleaned = String(rawHash || '').replace(/^#\/?/, '').replace(/\/+$/, '');
  if (!cleaned) {
    return { view: 'workspace', workflow: null, sectionId: null };
  }
  const parts = cleaned.split('/').filter(Boolean);
  const head = parts[0];

  if (head === 'targets') {
    return { view: 'targets', workflow: null, sectionId: null };
  }
  if (head === 'global-scans') {
    return { view: 'global-scans', workflow: null, sectionId: null };
  }
  if (head === 'knowledge-base') {
    return { view: 'knowledge-base', workflow: null, sectionId: parts[1] || null };
  }
  if (head === 'tools') {
    return { view: 'tools', workflow: null, sectionId: null };
  }
  if (WORKFLOWS.has(head)) {
    return {
      view: 'workspace',
      workflow: head,
      sectionId: parts[1] || 'overview',
    };
  }
  return { view: 'workspace', workflow: null, sectionId: null };
}

export function serializeHashRoute(route) {
  if (!route) return '#/';
  if (route.view === 'targets') return '#/targets';
  if (route.view === 'global-scans') return '#/global-scans';
  if (route.view === 'knowledge-base') {
    return route.sectionId ? `#/knowledge-base/${route.sectionId}` : '#/knowledge-base';
  }
  if (route.view === 'tools') return '#/tools';
  if (route.view === 'workspace' && route.workflow) {
    return `#/${route.workflow}/${route.sectionId || 'overview'}`;
  }
  return '#/';
}

export function useHashRoute() {
  const [route, setRoute] = useState(() => parseHashRoute(window.location.hash));
  const lastWorkspaceHash = useRef('#/');

  const syncFromLocation = useCallback(() => {
    const parsed = parseHashRoute(window.location.hash);
    if (parsed.view === 'workspace' && parsed.workflow) {
      lastWorkspaceHash.current = serializeHashRoute(parsed);
    }
    setRoute(parsed);
  }, []);

  useEffect(() => {
    syncFromLocation();
    window.addEventListener('hashchange', syncFromLocation);
    return () => window.removeEventListener('hashchange', syncFromLocation);
  }, [syncFromLocation]);

  const navigate = useCallback((hash) => {
    const normalized = hash.startsWith('#') ? hash : `#${hash}`;
    if (window.location.hash === normalized) {
      syncFromLocation();
      return;
    }
    window.location.hash = normalized;
  }, [syncFromLocation]);

  const replace = useCallback((hash) => {
    const normalized = hash.startsWith('#') ? hash : `#${hash}`;
    try {
      window.history.replaceState(null, '', normalized);
    } catch {
      window.location.hash = normalized;
    }
    syncFromLocation();
  }, [syncFromLocation]);

  return { route, navigate, replace, lastWorkspaceHash };
}

export default useHashRoute;
