import { useCallback, useEffect, useRef, useState } from 'react';
import { askBeforeLeaving } from '../components/ui/useUnsavedGuard';
import { getSection, WORKFLOWS } from '../workspace/sections';

const WORKFLOW_KEYS = new Set(Object.keys(WORKFLOWS));

export function readLastSection(scopeTargetId) {
  if (!scopeTargetId) return null;
  try {
    return window.localStorage.getItem(`ars0n.workspace.lastSection.${scopeTargetId}`) || null;
  } catch {
    return null;
  }
}

export function writeLastSection(scopeTargetId, sectionId) {
  if (!scopeTargetId || !sectionId) return;
  try {
    window.localStorage.setItem(`ars0n.workspace.lastSection.${scopeTargetId}`, sectionId);
  } catch {
    // ignore storage errors
  }
}

export function isValidSectionId(workflowKey, sectionId) {
  if (!workflowKey || !WORKFLOW_KEYS.has(workflowKey)) return false;
  if (!sectionId || sectionId === 'overview') return true;
  return Boolean(getSection(workflowKey, sectionId));
}

export function resolveRememberedSection(workflowKey, scopeTargetId) {
  const saved = readLastSection(scopeTargetId);
  if (saved && isValidSectionId(workflowKey, saved)) {
    return saved;
  }
  return 'overview';
}

function decodePath(path) {
  try {
    return decodeURI(path);
  } catch {
    return path;
  }
}

export function parseHashRoute(rawHash) {
  const str = String(rawHash || '').replace(/^#\/?/, '');
  const qIdx = str.indexOf('?');
  const pathPart = (qIdx >= 0 ? str.slice(0, qIdx) : str).replace(/\/+$/, '');
  const queryPart = qIdx >= 0 ? str.slice(qIdx + 1) : '';
  let targetId = null;
  let headingId = null;
  let errorId = null;
  if (queryPart) {
    try {
      const params = new URLSearchParams(queryPart);
      const t = params.get('t');
      if (t && t.trim()) targetId = t.trim();
      const h = params.get('h');
      if (h && h.trim()) headingId = h.trim();
      const err = params.get('err');
      if (err && err.trim()) errorId = err.trim();
    } catch {
      // ignore malformed query string
    }
  }

  if (!pathPart) {
    return { view: 'workspace', workflow: null, sectionId: null };
  }
  const parts = pathPart.split('/').filter(Boolean);
  const head = parts[0];

  if (head === 'targets') {
    return { view: 'targets', workflow: null, sectionId: null };
  }
  if (head === 'workflows') {
    return { view: 'workflows', workflow: null, sectionId: parts[1] ? decodePath(parts[1]) : null };
  }
  if (head === 'global-scans') {
    return { view: 'global-scans', workflow: null, sectionId: null };
  }
  if (head === 'knowledge-base') {
    // Article paths have folders: #/knowledge-base/methodology/web-app-methodology.md
    return { view: 'knowledge-base', workflow: null, sectionId: decodePath(parts.slice(1).join('/')) || null };
  }
  if (head === 'docs') {
    const out = { view: 'docs', workflow: null, sectionId: decodePath(parts.slice(1).join('/')) || null };
    if (headingId) out.headingId = headingId;
    if (errorId) out.errorId = errorId;
    return out;
  }
  if (head === 'tools') {
    return { view: 'tools', workflow: null, sectionId: null };
  }
  if (head === 'activity' || head === 'ai') {
    return { view: head, workflow: null, sectionId: null };
  }
  if (WORKFLOW_KEYS.has(head)) {
    const out = {
      view: 'workspace',
      workflow: head,
      sectionId: parts[1] || 'overview',
    };
    if (targetId) out.targetId = targetId;
    return out;
  }
  return { view: 'workspace', workflow: null, sectionId: null };
}

export function serializeHashRoute(route) {
  if (!route) return '#/';
  if (route.view === 'targets') return '#/targets';
  if (route.view === 'workflows') {
    return route.sectionId ? `#/workflows/${encodeURIComponent(route.sectionId)}` : '#/workflows';
  }
  if (route.view === 'global-scans') return '#/global-scans';
  if (route.view === 'knowledge-base') {
    return route.sectionId ? `#/knowledge-base/${encodeURI(route.sectionId)}` : '#/knowledge-base';
  }
  if (route.view === 'docs') {
    const base = route.sectionId ? `#/docs/${encodeURI(route.sectionId)}` : '#/docs';
    const q = [];
    if (route.headingId) q.push(`h=${encodeURIComponent(route.headingId)}`);
    if (route.errorId) q.push(`err=${encodeURIComponent(route.errorId)}`);
    return q.length ? `${base}?${q.join('&')}` : base;
  }
  if (route.view === 'tools') return '#/tools';
  if (route.view === 'activity') return '#/activity';
  if (route.view === 'ai') return '#/ai';
  if (route.view === 'workspace' && route.workflow) {
    const base = `#/${route.workflow}/${route.sectionId || 'overview'}`;
    if (route.targetId) {
      return `${base}?t=${encodeURIComponent(route.targetId)}`;
    }
    return base;
  }
  return '#/';
}

export function useHashRoute() {
  const [route, setRoute] = useState(() => parseHashRoute(window.location.hash));
  const lastWorkspaceHash = useRef('#/');
  const navReasonRef = useRef('initial');

  // The page on screen. The address runs ahead of it while a question about typed work is open.
  const shownHash = useRef(window.location.hash);

  const syncFromLocation = useCallback((reason = 'hashchange') => {
    const parsed = parseHashRoute(window.location.hash);
    if (parsed.view === 'workspace' && parsed.workflow) {
      if (isValidSectionId(parsed.workflow, parsed.sectionId)) {
        lastWorkspaceHash.current = serializeHashRoute(parsed);
      }
    }
    navReasonRef.current = reason;
    shownHash.current = window.location.hash;
    setRoute(parsed);
  }, []);

  useEffect(() => {
    syncFromLocation('initial');
    const onHash = () => askBeforeLeaving(
      () => syncFromLocation('hashchange'),
      () => {
        if (window.location.hash !== shownHash.current) {
          window.history.pushState(null, '', shownHash.current || '#/');
        }
      }
    );
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, [syncFromLocation]);

  const navigate = useCallback((hash) => {
    const normalized = hash.startsWith('#') ? hash : `#${hash}`;
    if (window.location.hash === normalized) {
      syncFromLocation('navigate');
      return;
    }
    navReasonRef.current = 'navigate';
    window.location.hash = normalized;
  }, [syncFromLocation]);

  const replace = useCallback((hash) => {
    const normalized = hash.startsWith('#') ? hash : `#${hash}`;
    try {
      window.history.replaceState(null, '', normalized);
    } catch {
      window.location.hash = normalized;
    }
    syncFromLocation('replace');
  }, [syncFromLocation]);

  return { route, navigate, replace, lastWorkspaceHash, navReasonRef };
}

export default useHashRoute;
