import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { buildSettingsPayload } from '../toolOptionSchema';

export function stableSerialize(value) {
  if (value instanceof Set) {
    return JSON.stringify([...value].map(String).sort());
  }
  if (Array.isArray(value)) {
    return JSON.stringify(value.map((v) => (typeof v === 'object' && v !== null ? stableSerialize(v) : v)));
  }
  if (value && typeof value === 'object') {
    // Sorted at every level: a server is free to return the same nested document in another key order,
    // and that must not read as an edit.
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${stableSerialize(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

function setsEqual(a, b) {
  const sa = a instanceof Set ? a : new Set(a || []);
  const sb = b instanceof Set ? b : new Set(b || []);
  if (sa.size !== sb.size) return false;
  for (const item of sa) {
    if (!sb.has(item)) return false;
  }
  return true;
}

/**
 * Unified draft controller for A4 ConfigureToolSheet modals (BUILD-SPEC 3.9.3).
 */
export function useConfigDraft({
  show = true,
  load,
  save,
  validate = null,
  fieldTab = {},
  selectionTab = 'targets',
  countOptions = null,
} = {}) {
  const [status, setStatus] = useState('ready');
  const [loadError, setLoadError] = useState('');
  const [values, setValues] = useState({});
  const [baselineValues, setBaselineValues] = useState({});
  const [defaults, setDefaults] = useState({});
  const [selection, setSelectionState] = useState(() => new Set());
  const [baselineSelection, setBaselineSelection] = useState(() => new Set());
  const [defaultSelection, setDefaultSelection] = useState(() => new Set());
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');
  const [saveNotice, setSaveNotice] = useState('');
  const [saveNoticeTone, setSaveNoticeTone] = useState('success');
  const [savedAt, setSavedAt] = useState(null);
  const [extraFieldErrors, setExtraFieldErrors] = useState({});
  const noticeTimerRef = useRef(null);

  const loadRef = useRef(load);
  loadRef.current = load;
  const saveRef = useRef(save);
  saveRef.current = save;

  const clearNoticeTimer = () => {
    if (noticeTimerRef.current) {
      clearTimeout(noticeTimerRef.current);
      noticeTimerRef.current = null;
    }
  };

  useEffect(() => () => clearNoticeTimer(), []);

  const flashNotice = useCallback((text, tone = 'success', durationMs = 3000) => {
    clearNoticeTimer();
    setSaveNotice(text);
    setSaveNoticeTone(tone);
    if (durationMs > 0) {
      noticeTimerRef.current = setTimeout(() => {
        setSaveNotice('');
      }, durationMs);
    }
  }, []);

  const reload = useCallback(async () => {
    if (typeof loadRef.current !== 'function') return;
    setStatus('loading');
    setLoadError('');
    setSaveError('');
    setExtraFieldErrors({});
    try {
      const result = (await loadRef.current()) || {};
      const nextValues = result.values && typeof result.values === 'object' ? result.values : {};
      const nextDefaults = result.defaults && typeof result.defaults === 'object' ? result.defaults : {};
      const nextSel = result.selection instanceof Set
        ? new Set(result.selection)
        : new Set(Array.isArray(result.selection) ? result.selection : []);
      const nextDefSel = result.defaultSelection instanceof Set
        ? new Set(result.defaultSelection)
        : new Set(Array.isArray(result.defaultSelection) ? result.defaultSelection : []);

      setValues(nextValues);
      setBaselineValues(nextValues);
      setDefaults(nextDefaults);
      setSelectionState(nextSel);
      setBaselineSelection(new Set(nextSel));
      setDefaultSelection(nextDefSel);
      setStatus('ready');
    } catch (err) {
      setLoadError(err?.message || 'Could not load configuration.');
      setStatus('error');
    }
  }, []);

  useEffect(() => {
    if (show && typeof loadRef.current === 'function') {
      reload();
    }
    if (!show) {
      clearNoticeTimer();
      setSaveNotice('');
      setSaveError('');
    }
  }, [show, reload]);

  const setValue = useCallback((key, value) => {
    setValues((prev) => ({ ...prev, [key]: typeof value === 'function' ? value(prev[key]) : value }));
    setExtraFieldErrors((prev) => (prev[key] ? { ...prev, [key]: '' } : prev));
    setSaveError('');
  }, []);

  const setSelection = useCallback((next) => {
    setSelectionState((prev) => {
      const resolved = typeof next === 'function' ? next(prev) : next;
      return resolved instanceof Set ? new Set(resolved) : new Set(resolved || []);
    });
    setSaveError('');
  }, []);

  const selectionDirty = useMemo(
    () => !setsEqual(selection, baselineSelection),
    [selection, baselineSelection]
  );

  const dirtyFieldKeys = useMemo(() => {
    const keys = new Set([...Object.keys(values || {}), ...Object.keys(baselineValues || {})]);
    const changed = [];
    for (const k of keys) {
      if (stableSerialize(values?.[k]) !== stableSerialize(baselineValues?.[k])) {
        changed.push(k);
      }
    }
    return changed;
  }, [values, baselineValues]);

  const dirty = dirtyFieldKeys.length > 0 || selectionDirty;

  const dirtyTabs = useMemo(() => {
    const tabs = new Set();
    if (selectionDirty && selectionTab) tabs.add(selectionTab);
    for (const k of dirtyFieldKeys) {
      tabs.add(fieldTab[k] || 'options');
    }
    return tabs;
  }, [dirtyFieldKeys, selectionDirty, selectionTab, fieldTab]);

  const validation = useMemo(() => {
    if (typeof validate !== 'function') return { blockedReason: null, fieldErrors: {} };
    const res = validate({ values, selection, defaults }) || {};
    return {
      blockedReason: res.blockedReason || null,
      fieldErrors: { ...(res.fieldErrors || {}), ...extraFieldErrors },
    };
  }, [validate, values, selection, defaults, extraFieldErrors]);

  const { setCount, optionCount } = useMemo(() => {
    if (typeof countOptions === 'function') {
      return countOptions({ values, defaults, selection });
    }
    const keys = Object.keys(defaults).length > 0 ? Object.keys(defaults) : Object.keys(values);
    let set = 0;
    for (const k of keys) {
      const cur = values?.[k];
      const def = defaults?.[k];
      if (Object.keys(defaults).length > 0) {
        if (stableSerialize(cur) !== stableSerialize(def)) set += 1;
      } else if (cur !== undefined && cur !== null && cur !== '' && !(Array.isArray(cur) && cur.length === 0)) {
        set += 1;
      }
    }
    return { setCount: set, optionCount: keys.length };
  }, [countOptions, values, defaults, selection]);

  const resetToDefaults = useCallback(() => {
    setValues({ ...defaults });
    if (defaultSelection.size > 0) {
      setSelectionState(new Set(defaultSelection));
    }
    setExtraFieldErrors({});
    setSaveError('');
  }, [defaults, defaultSelection]);

  const discard = useCallback(() => {
    setValues({ ...baselineValues });
    setSelectionState(new Set(baselineSelection));
    setExtraFieldErrors({});
    setSaveError('');
  }, [baselineValues, baselineSelection]);

  const performSave = useCallback(async () => {
    if (validation.blockedReason) return false;
    if (typeof saveRef.current !== 'function') return true;
    setSaving(true);
    setSaveError('');
    try {
      const result = await saveRef.current(
        { values, selection, defaults },
        { values: baselineValues, selection: baselineSelection }
      );
      if (result === false) {
        return false;
      }
      if (result && typeof result === 'object' && result.ok === false) {
        if (result.selectionSaved) {
          setBaselineSelection(new Set(selection));
        }
        if (result.fieldErrors) {
          setExtraFieldErrors(result.fieldErrors);
        }
        setSaveError(result.error || 'Could not save settings.');
        return false;
      }
      // `values` in the result is what the server stored, which can differ from what was typed (clamped,
      // normalised, or with a revoked switch turned off). The form shows it and it is the new baseline,
      // so a clean save never reads as unsaved changes. Without it the form is left alone, because the
      // operator may have typed something while the save was in flight.
      if (result && typeof result === 'object' && result.values && typeof result.values === 'object') {
        const stored = { ...values, ...result.values };
        setValues(stored);
        setBaselineValues(stored);
      } else {
        setBaselineValues({ ...values });
      }
      setBaselineSelection(new Set(selection));
      setSavedAt(Date.now());
      const customMsg = result && typeof result === 'object' ? result.notice : null;
      const customTone = result && typeof result === 'object' ? result.noticeTone : 'success';
      flashNotice(customMsg || 'Saved. The next scan uses these settings.', customTone || 'success');
      return true;
    } catch (err) {
      setSaveError(err?.message || 'Could not save settings.');
      return false;
    } finally {
      setSaving(false);
    }
  }, [validation.blockedReason, values, selection, defaults, baselineValues, baselineSelection, flashNotice]);

  return {
    status,
    loadError,
    reload,
    values,
    setValue,
    setValues,
    defaults,
    selection,
    setSelection,
    dirty,
    dirtyTabs,
    setCount,
    optionCount,
    blockedReason: validation.blockedReason,
    fieldErrors: validation.fieldErrors,
    saving,
    saveError,
    saveNotice,
    saveNoticeTone,
    savedAt,
    save: performSave,
    resetToDefaults,
    discard,
    setSaveError,
    flashNotice,
  };
}

/**
 * Adapter that wraps a useToolSettings() controller (and optional picker selection)
 * into the ConfigureToolSheet draft interface (BUILD-SPEC 3.9.3).
 */
export function draftFromToolSettings(ctl, extra = {}) {
  const {
    selectionDirty = false,
    selectionBlockedReason = null,
    saveSelection = null,
    discardSelection = null,
    resetSelection = null,
    selectionTab = 'targets',
    savingSelection = false,
    selectionError = '',
  } = extra;

  const settingsDirty = Boolean(ctl.dirty);
  const dirty = settingsDirty || Boolean(selectionDirty);

  const dirtyTabs = new Set();
  if (selectionDirty) dirtyTabs.add(selectionTab);
  if (settingsDirty) dirtyTabs.add('options');

  const blockedReason = selectionBlockedReason
    || (ctl.invalidKeys?.length > 0
      ? (() => {
          const names = ctl.invalidKeys.map((k) => ctl.options?.[k]?.label || k);
          return `Fix ${names.slice(0, 3).join(', ')}${names.length > 3 ? ` and ${names.length - 3} more` : ''} to save.`;
        })()
      : null);

  const save = async () => {
    if (blockedReason) return false;
    let selectionSavedNow = false;
    if (typeof saveSelection === 'function') {
      const selOk = await saveSelection();
      if (!selOk) return false;
      selectionSavedNow = true;
    }
    const shouldSaveSettings = Boolean(
      ctl.hasVocabulary &&
      (typeof saveSelection !== 'function' || ctl.dirty || (ctl.orphaned && ctl.orphaned.length > 0))
    );
    if (shouldSaveSettings) {
      const ok = await ctl.save();
      if (!ok) {
        if (selectionSavedNow && !ctl.error) {
          ctl.setError('Targets saved. Settings could not be saved.');
        }
        return false;
      }
    } else if (selectionSavedNow) {
      if (typeof ctl.flashNotice === 'function') {
        ctl.flashNotice('Saved. The next scan uses these settings.', 'success');
      } else if (typeof ctl.setNotice === 'function') {
        ctl.setNotice('Saved. The next scan uses these settings.');
      }
    }
    return true;
  };

  const resetToDefaults = () => {
    if (typeof ctl.resetToDefaults === 'function') ctl.resetToDefaults();
    else if (typeof ctl.clearAll === 'function') ctl.clearAll();
    if (typeof resetSelection === 'function') resetSelection();
  };

  const discard = () => {
    if (typeof ctl.discard === 'function') ctl.discard();
    if (typeof discardSelection === 'function') discardSelection();
  };

  const setCount = ctl.configuredCount ?? Object.keys(buildSettingsPayload(ctl.options || {}, ctl.values || {})).length;
  const optionCount = ctl.optionCount ?? Object.keys(ctl.options || {}).length;

  return {
    status: (ctl.loading && !ctl.data && typeof saveSelection !== 'function')
      ? 'loading'
      : (ctl.error && !ctl.data && !saveSelection ? 'error' : 'ready'),
    loadError: ctl.error && !ctl.data ? ctl.error : '',
    reload: ctl.reload,
    values: ctl.values,
    setValue: ctl.setValue,
    dirty,
    dirtyTabs,
    setCount,
    optionCount,
    blockedReason,
    fieldErrors: ctl.clientErrors || {},
    saving: Boolean(ctl.saving || savingSelection),
    saveError: selectionError || ctl.error || '',
    saveNotice: ctl.notice || '',
    saveNoticeTone: ctl.noticeVariant || 'success',
    save,
    resetToDefaults,
    discard,
    hasVocabulary: Boolean(ctl.hasVocabulary),
  };
}

export default useConfigDraft;
