import { useCallback, useEffect, useRef, useState } from 'react';

const TABLE_STATE_VERSION = 1;
const COMPACT_PREF_KEY = 'af:pref:compactTables';

function storageKey(tableId) {
  return `af:table:${tableId}`;
}

function readTableState(tableId) {
  if (!tableId || typeof window === 'undefined' || !window.sessionStorage) return null;
  const key = storageKey(tableId);
  try {
    const raw = window.sessionStorage.getItem(key);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || parsed.v !== TABLE_STATE_VERSION) {
      window.sessionStorage.removeItem(key);
      return null;
    }
    return parsed;
  } catch {
    try {
      window.sessionStorage.removeItem(key);
    } catch {
      // Ignore storage access errors
    }
    return null;
  }
}

function writeTableState(tableId, state) {
  if (!tableId || typeof window === 'undefined' || !window.sessionStorage) return;
  try {
    window.sessionStorage.setItem(
      storageKey(tableId),
      JSON.stringify({ ...state, v: TABLE_STATE_VERSION })
    );
  } catch {
    // Ignore storage quota or privacy-mode errors
  }
}

/**
 * Persist table UI state (query, sort, hiddenColumns, collapsedGroups, facets, chips)
 * in sessionStorage['af:table:<tableId>'] (BUILD-SPEC 3.1.13).
 */
export function useTableState(tableId, defaults = {}) {
  const defaultsRef = useRef(defaults);
  defaultsRef.current = defaults;

  const [state, setStateRaw] = useState(() => {
    const saved = readTableState(tableId);
    return saved ? { ...defaults, ...saved, v: TABLE_STATE_VERSION } : { ...defaults, v: TABLE_STATE_VERSION };
  });

  const prevIdRef = useRef(tableId);
  useEffect(() => {
    if (prevIdRef.current !== tableId) {
      prevIdRef.current = tableId;
      const saved = readTableState(tableId);
      setStateRaw(
        saved
          ? { ...defaultsRef.current, ...saved, v: TABLE_STATE_VERSION }
          : { ...defaultsRef.current, v: TABLE_STATE_VERSION }
      );
    }
  }, [tableId]);

  const setState = useCallback(
    (updater) => {
      setStateRaw((prev) => {
        const next =
          typeof updater === 'function'
            ? updater(prev)
            : { ...prev, ...updater };
        const payload = { ...next, v: TABLE_STATE_VERSION };
        writeTableState(tableId, payload);
        return payload;
      });
    },
    [tableId]
  );

  const reset = useCallback(
    (fields = null) => {
      setStateRaw((prev) => {
        let next;
        if (Array.isArray(fields) && fields.length > 0) {
          next = { ...prev };
          for (const f of fields) {
            next[f] = defaultsRef.current[f];
          }
        } else {
          next = { ...defaultsRef.current };
        }
        const payload = { ...next, v: TABLE_STATE_VERSION };
        writeTableState(tableId, payload);
        return payload;
      });
    },
    [tableId]
  );

  return [state, setState, reset];
}

// Shared listeners so toggling compact rows updates every open A2 table immediately (3.1.10)
const compactListeners = new Set();

function readCompactPreference() {
  if (typeof window === 'undefined' || !window.localStorage) return false;
  try {
    return window.localStorage.getItem(COMPACT_PREF_KEY) === '1';
  } catch {
    return false;
  }
}

export function setCompactTablesPreference(next) {
  const val = Boolean(next);
  if (typeof window !== 'undefined' && window.localStorage) {
    try {
      window.localStorage.setItem(COMPACT_PREF_KEY, val ? '1' : '0');
    } catch {
      // Ignore storage errors
    }
  }
  for (const fn of compactListeners) {
    fn(val);
  }
}

export function useCompactTablesPreference() {
  const [compact, setCompactState] = useState(readCompactPreference);

  useEffect(() => {
    const listener = (val) => setCompactState(Boolean(val));
    compactListeners.add(listener);

    const handleStorage = (e) => {
      if (e.key === COMPACT_PREF_KEY) {
        setCompactState(e.newValue === '1');
      }
    };
    if (typeof window !== 'undefined') {
      window.addEventListener('storage', handleStorage);
    }
    return () => {
      compactListeners.delete(listener);
      if (typeof window !== 'undefined') {
        window.removeEventListener('storage', handleStorage);
      }
    };
  }, []);

  const setCompact = useCallback((next) => {
    const resolved = typeof next === 'function' ? next(readCompactPreference()) : next;
    setCompactTablesPreference(resolved);
  }, []);

  return [compact, setCompact];
}
