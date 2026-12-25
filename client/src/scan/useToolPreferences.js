import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { apiGet, apiPost } from '../utils/apiClient';
import { WORKFLOW_CARDS } from '../data/workflowCards';
import { toolName } from '../data/toolNames';
import { showToast } from '../components/ui/ToastProvider';
import { useAuth } from '../contexts/AuthContext';

const PLACEMENT_TO_TOOL = new Map();
for (const p of WORKFLOW_CARDS) {
  if (p?.id && p?.tool) {
    PLACEMENT_TO_TOOL.set(p.id, p.tool);
  }
}

export function resolvePreferenceToolKey(toolKeyOrPlacementId) {
  if (!toolKeyOrPlacementId) return '';
  if (PLACEMENT_TO_TOOL.has(toolKeyOrPlacementId)) {
    return PLACEMENT_TO_TOOL.get(toolKeyOrPlacementId);
  }
  return String(toolKeyOrPlacementId);
}

const defaultPrefs = {
  loading: false,
  turnedOffMap: new Map(),
  isTurnedOff: () => null,
  canChange: () => false,
  turnOff: async () => ({ ok: false }),
  turnOn: async () => ({ ok: false }),
  refresh: async () => {},
};

export const ToolPreferencesContext = createContext(defaultPrefs);

/**
 * Loads and updates server-backed turned-off tool preferences (BUILD-SPEC 2.4.8, 2.11.2, 2.12).
 */
export function useToolPreferencesState(targetId) {
  const { isAdmin } = useAuth();
  const [turnedOffMap, setTurnedOffMap] = useState(() => new Map());
  const [canWrite, setCanWrite] = useState(true);
  const [loading, setLoading] = useState(false);

  const refresh = useCallback(async () => {
    if (!targetId) {
      setTurnedOffMap(new Map());
      setCanWrite(false);
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const data = await apiGet(`/api/tool-preferences/${encodeURIComponent(targetId)}`);
      const next = new Map();
      const rows = Array.isArray(data?.turned_off) ? data.turned_off : [];
      for (const row of rows) {
        if (!row?.tool_key) continue;
        // 'everywhere' takes precedence if both target and everywhere exist
        const prev = next.get(row.tool_key);
        if (prev !== 'everywhere') {
          next.set(row.tool_key, row.scope === 'everywhere' ? 'everywhere' : 'target');
        }
      }
      setTurnedOffMap(next);
      setCanWrite(data?.can_write !== false);
    } catch {
      // Keep previous preferences if the fetch fails (e.g. older backend before PR 1 merges).
    } finally {
      setLoading(false);
    }
  }, [targetId]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const isTurnedOff = useCallback(
    (toolKeyOrPlacementId) => {
      const key = resolvePreferenceToolKey(toolKeyOrPlacementId);
      if (!key) return null;
      return turnedOffMap.get(key) || null;
    },
    [turnedOffMap]
  );

  const canChange = useCallback(
    (scope) => {
      if (scope === 'everywhere') return Boolean(isAdmin);
      return Boolean(canWrite);
    },
    [isAdmin, canWrite]
  );

  const turnOn = useCallback(
    async (toolKeyOrPlacementId, explicitScope = null) => {
      const key = resolvePreferenceToolKey(toolKeyOrPlacementId);
      if (!key || !targetId) return { ok: false };
      const scope = explicitScope || turnedOffMap.get(key) || 'target';
      const label = toolName(key);
      try {
        await apiPost(`/api/tool-preferences/${encodeURIComponent(targetId)}`, {
          tool_key: key,
          scope,
          turned_off: false,
        });
        await refresh();
        return { ok: true };
      } catch (err) {
        showToast({
          variant: 'danger',
          duration: 0,
          title: `Couldn't turn on ${label}`,
          message: err?.message || 'Could not update tool preferences.',
        });
        return { ok: false, error: err?.message };
      }
    },
    [targetId, turnedOffMap, refresh]
  );

  const turnOff = useCallback(
    async (toolKeyOrPlacementId, scope = 'target') => {
      const key = resolvePreferenceToolKey(toolKeyOrPlacementId);
      if (!key || !targetId) return { ok: false };
      const effectiveScope = scope === 'everywhere' ? 'everywhere' : 'target';
      const label = toolName(key);
      try {
        await apiPost(`/api/tool-preferences/${encodeURIComponent(targetId)}`, {
          tool_key: key,
          scope: effectiveScope,
          turned_off: true,
        });
        await refresh();
        showToast({
          variant: 'info',
          title: `${label} turned off`,
          message: effectiveScope === 'everywhere' ? 'For every target.' : 'For this target.',
          action: {
            label: 'Undo',
            onClick: () => {
              turnOn(key, effectiveScope);
            },
          },
        });
        return { ok: true };
      } catch (err) {
        showToast({
          variant: 'danger',
          duration: 0,
          title: `Couldn't turn off ${label}`,
          message: err?.message || 'Could not update tool preferences.',
        });
        return { ok: false, error: err?.message };
      }
    },
    [targetId, refresh, turnOn]
  );

  return useMemo(
    () => ({
      loading,
      turnedOffMap,
      isTurnedOff,
      canChange,
      turnOff,
      turnOn,
      refresh,
    }),
    [loading, turnedOffMap, isTurnedOff, canChange, turnOff, turnOn, refresh]
  );
}

export function ToolPreferencesProvider({ value, children }) {
  return (
    <ToolPreferencesContext.Provider value={value || defaultPrefs}>
      {children}
    </ToolPreferencesContext.Provider>
  );
}

export function useToolPreferences() {
  return useContext(ToolPreferencesContext);
}

export default useToolPreferences;
