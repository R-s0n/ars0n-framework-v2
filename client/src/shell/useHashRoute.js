import { useCallback, useEffect, useRef, useState } from 'react';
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
    // Article paths have folders: #/knowledge-base/methodology/web-app-methodology.md
    return { view: 'knowledge-base', workflow: null, sectionId: decodePath(parts.slice(1).join('/')) || null };
  }
  if (head === 'tools') {
    return { view: 'tools', workflow: null, sectionId: null };
  }
  if (WORKFLOW_KEYS.has(head)) {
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
    return route.sectionId ? `#/knowledge-base/${encodeURI(route.sectionId)}` : '#/knowledge-base';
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
  const navReasonRef = useRef('initial');

  const syncFromLocation = useCallback((reason = 'hashchange') => {
    const parsed = parseHashRoute(window.location.hash);
    if (parsed.view === 'workspace' && parsed.workflow) {
      if (isValidSectionId(parsed.workflow, parsed.sectionId)) {
        lastWorkspaceHash.current = serializeHashRoute(parsed);
      }
    }
    navReasonRef.current = reason;
    setRoute(parsed);
  }, []);

  useEffect(() => {
    syncFromLocation('initial');
    const onHash = () => syncFromLocation('hashchange');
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
