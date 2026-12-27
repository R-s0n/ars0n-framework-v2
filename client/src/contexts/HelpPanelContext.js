import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';

const STORAGE_KEY = 'ars0n.help.open';

function readStoredOpen() {
  try {
    return window.localStorage.getItem(STORAGE_KEY) === '1';
  } catch {
    return false;
  }
}

function writeStoredOpen(open) {
  try {
    if (open) {
      window.localStorage.setItem(STORAGE_KEY, '1');
    } else {
      window.localStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // ignore
  }
}

const HelpPanelContext = createContext(null);

export function HelpPanelProvider({ children }) {
  const [open, setOpen] = useState(() => readStoredOpen());
  const [tab, setTab] = useState('step');
  const [selectedToolKey, setSelectedToolKey] = useState(null);
  const [selectedErrorId, setSelectedErrorId] = useState(null);
  const [overrideDocPath, setOverrideDocPath] = useState(null);

  const setOpenPersisted = useCallback((next) => {
    setOpen((prev) => {
      const val = typeof next === 'function' ? next(prev) : Boolean(next);
      writeStoredOpen(val);
      return val;
    });
  }, []);

  const toggleHelp = useCallback(() => {
    setOverrideDocPath(null);
    setOpenPersisted((v) => !v);
  }, [setOpenPersisted]);

  const closeHelp = useCallback(() => {
    setOpenPersisted(false);
  }, [setOpenPersisted]);

  const resetToStep = useCallback(() => {
    setOverrideDocPath(null);
    setSelectedToolKey(null);
    setSelectedErrorId(null);
    setTab('step');
  }, []);

  const openStepHelp = useCallback(() => {
    resetToStep();
    setOpenPersisted(true);
  }, [resetToStep, setOpenPersisted]);

  const openToolHelp = useCallback(
    (toolKey) => {
      setOverrideDocPath(null);
      setSelectedErrorId(null);
      setSelectedToolKey(toolKey || null);
      setTab('tools');
      setOpenPersisted(true);
    },
    [setOpenPersisted]
  );

  const openErrorFix = useCallback(
    (errorId, toolKey = null) => {
      setOverrideDocPath(null);
      setSelectedToolKey(toolKey || null);
      setSelectedErrorId(errorId || 'scan-generic-error');
      setTab('problems');
      setOpenPersisted(true);
    },
    [setOpenPersisted]
  );

  const openDocInPanel = useCallback(
    (docPath) => {
      setOverrideDocPath(docPath || null);
      setOpenPersisted(true);
    },
    [setOpenPersisted]
  );

  const clearOverrideDoc = useCallback(() => {
    setOverrideDocPath(null);
  }, []);

  const value = useMemo(
    () => ({
      open,
      tab,
      setTab: (nextTab) => {
        setOverrideDocPath(null);
        setTab(nextTab);
      },
      selectedToolKey,
      setSelectedToolKey,
      selectedErrorId,
      setSelectedErrorId,
      overrideDocPath,
      toggleHelp,
      closeHelp,
      resetToStep,
      openStepHelp,
      openToolHelp,
      openErrorFix,
      openDocInPanel,
      clearOverrideDoc,
    }),
    [
      open,
      tab,
      selectedToolKey,
      selectedErrorId,
      overrideDocPath,
      toggleHelp,
      closeHelp,
      resetToStep,
      openStepHelp,
      openToolHelp,
      openErrorFix,
      openDocInPanel,
      clearOverrideDoc,
    ]
  );

  return <HelpPanelContext.Provider value={value}>{children}</HelpPanelContext.Provider>;
}

export function useOptionalHelpPanel() {
  return useContext(HelpPanelContext);
}

export default HelpPanelContext;
