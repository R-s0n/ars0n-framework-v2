import React, { useCallback, useEffect, useState } from 'react';

const NONE = new Set();

function hostOf(address) {
  const text = String(address || '').trim().toLowerCase();
  if (!text.includes('://')) return text.split(/[/:]/)[0];
  try {
    return new URL(text).hostname;
  } catch {
    return '';
  }
}

/** Marks a row whose host no tool requests. */
export function NotInScopeTag() {
  return (
    <span className="af-a2-badge is-muted ms-2" title="No tool requests this host. Allow it in the results of Manual crawling, under Hosts.">
      Not in scope
    </span>
  );
}

/**
 * Tells for an address or a host whether the target leaves it out. It reads the hosts of the target once
 * for each opening of a list, never for each row. A host that is not known gets no mark.
 */
export function useNotInScope(scopeTargetId, show = true) {
  const [closed, setClosed] = useState(NONE);
  useEffect(() => {
    setClosed(NONE);
    if (!scopeTargetId || !show) return undefined;
    let current = true;
    (async () => {
      try {
        const response = await fetch(`/api/manual-crawl/hosts/${scopeTargetId}?found=1`);
        const data = response.ok ? await response.json() : null;
        const out = (data?.hosts || []).filter((h) => h.in_scope === false).map((h) => h.host);
        if (current && out.length > 0) setClosed(new Set(out));
      } catch {
        // The list works without the marks.
      }
    })();
    return () => { current = false; };
  }, [scopeTargetId, show]);
  return useCallback((address) => closed.size > 0 && closed.has(hostOf(address)), [closed]);
}
