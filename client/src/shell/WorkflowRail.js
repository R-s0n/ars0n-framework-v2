import React, { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { Button } from '../components/ui';
import { useScanStoreContext } from '../scan/ScanStateProvider';
import { AUTO_SCAN_STEP_SECTION } from '../utils/autoScanConstants';
import { formatCount } from '../utils/formatters';
import {
  displayIndex,
  headlineOf,
  isChosen,
  orderSections,
  toolPlacements,
} from '../workspace/sections/derive';

const noopSubscribe = () => () => {};

function useStoreVersion(store) {
  return useSyncExternalStore(
    store ? store.subscribe : noopSubscribe,
    () => (store ? store.getVersion() : 0),
    () => 0
  );
}

function getResponsiveMode() {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return 'expanded';
  }
  if (window.matchMedia('(min-width: 1280px)').matches) return 'expanded';
  if (window.matchMedia('(min-width: 960px)').matches) return 'collapsed';
  return 'strip';
}

function useRailMode() {
  const [mode, setMode] = useState(getResponsiveMode);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return undefined;
    }
    const mqWide = window.matchMedia('(min-width: 1280px)');
    const mqMed = window.matchMedia('(min-width: 960px)');
    const update = () => setMode(getResponsiveMode());

    const add = (mq) => {
      if (typeof mq.addEventListener === 'function') mq.addEventListener('change', update);
      else if (typeof mq.addListener === 'function') mq.addListener(update);
    };
    const remove = (mq) => {
      if (typeof mq.removeEventListener === 'function') mq.removeEventListener('change', update);
      else if (typeof mq.removeListener === 'function') mq.removeListener(update);
    };

    add(mqWide);
    add(mqMed);
    return () => {
      remove(mqWide);
      remove(mqMed);
    };
  }, []);

  return mode;
}

function storageKeyForGroups(workflowKey) {
  return `ars0n.workspace.railGroups.${workflowKey}`;
}

function readStoredGroups(workflowKey) {
  if (!workflowKey) return {};
  try {
    const raw = window.localStorage.getItem(storageKeyForGroups(workflowKey));
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function writeStoredGroups(workflowKey, map) {
  if (!workflowKey) return;
  try {
    window.localStorage.setItem(storageKeyForGroups(workflowKey), JSON.stringify(map));
  } catch {
    // ignore storage errors
  }
}

function matchesWordStart(title, rawQuery) {
  const q = String(rawQuery || '').trim().toLowerCase();
  if (!q) return true;
  const words = String(title || '')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  return words.some((w) => w.startsWith(q));
}

function isAutoScanLive(autoScan) {
  const st = autoScan?.status;
  return st === 'running' || st === 'pausing' || st === 'paused' || st === 'resuming' || st === 'cancelling';
}

function computeSectionMarkers(section, workflow, ws, store, { needsSetupTools = null, isTurnedOff = null } = {}) {
  const wfKey = workflow.workflow;
  const sectionKey = `${wfKey}/${section.id}`;
  const offCheck = (k) => (typeof isTurnedOff === 'function' && Boolean(isTurnedOff(k)));

  let running = false;
  let failed = 0;

  // Gather jobs that route to this section (including jobs declared on another section with sectionFor)
  const routedJobs = [];
  for (const s of workflow.sections || []) {
    for (const job of s.jobs || []) {
      const targetSecId = typeof job.sectionFor === 'function' ? job.sectionFor(ws || {}) : s.id;
      if (targetSecId === section.id) {
        routedJobs.push(job);
      }
    }
  }

  for (const job of routedJobs) {
    if (offCheck(job.key)) continue;
    if (typeof job.busy === 'function') {
      if (job.busy(ws || {})) running = true;
      continue;
    }
    if (store) {
      const snap = store.get(job.key);
      if (snap) {
        // Respect sectionKey on shared tools (like Wildcard httpx) if set
        const snapSec = snap.sectionKey;
        const matchesRound = !snapSec || snapSec === sectionKey || !job.sectionFor;
        if (matchesRound) {
          if (snap.isLive) running = true;
          else if (snap.status === 'failed') failed += 1;
        }
      }
    }
  }

  // Wildcard Auto scan live step lights its section's spinner (1.8.2)
  if (wfKey === 'wildcard' && ws?.autoScan && isAutoScanLive(ws.autoScan)) {
    const activeStepSection = AUTO_SCAN_STEP_SECTION[ws.autoScan.currentStep];
    if (activeStepSection === section.id) {
      running = true;
    }
  }

  // Chosen placements needing setup (R10, 1.8.2)
  let needsSetupChosen = 0;
  const setupSet = needsSetupTools || ws?.needsSetupTools || null;
  if (setupSet && setupSet.size > 0) {
    const placements = toolPlacements(section);
    for (const p of placements) {
      if (!p.tool || offCheck(p.tool)) continue;
      if (!setupSet.has(p.tool)) continue;
      const snap = store ? store.get(p.tool) : null;
      if (isChosen(p, ws || {}, snap)) {
        needsSetupChosen += 1;
      }
    }
  }

  return { running, failed, needsSetupChosen };
}

/**
 * Sticky, independently scrolling section rail with collapsible groups,
 * rollups, "Find a section", and 3 responsive modes (BUILD-SPEC 1.8).
 */
export default function WorkflowRail({
  workflow,
  sectionId = 'overview',
  ws = {},
  onNavigate = null,
  needsSetupTools = null,
  isTurnedOff = null,
}) {
  const store = useScanStoreContext();
  const storeVersion = useStoreVersion(store);
  const mode = useRailMode();
  const [query, setQuery] = useState('');
  const [storedGroups, setStoredGroups] = useState(() => readStoredGroups(workflow?.workflow));
  const currentItemRef = useRef(null);
  const findInputRef = useRef(null);
  const lastWorkflowRef = useRef(workflow?.workflow);

  const wfKey = workflow?.workflow || '';
  const orderedSections = useMemo(
    () => (workflow ? orderSections(workflow.sections || []) : []),
    [workflow]
  );
  const groups = workflow?.groups || [];
  const hasGroups = groups.length > 0;
  const showFind = mode === 'expanded' && orderedSections.length > 15;
  const trimmedQuery = query.trim();
  const isFiltering = showFind && trimmedQuery.length > 0;

  // Reload group collapse preferences when switching workflow type
  useEffect(() => {
    if (lastWorkflowRef.current !== wfKey) {
      lastWorkflowRef.current = wfKey;
      setStoredGroups(readStoredGroups(wfKey));
      setQuery('');
    }
  }, [wfKey]);

  // Navigating to a section always opens its group (1.8.3)
  useEffect(() => {
    if (!hasGroups || !sectionId || sectionId === 'overview') return;
    const sec = orderedSections.find((s) => s.id === sectionId);
    if (!sec?.group) return;
    setStoredGroups((prev) => {
      if (prev[sec.group] === false) {
        const next = { ...prev, [sec.group]: true };
        writeStoredGroups(wfKey, next);
        return next;
      }
      return prev;
    });
  }, [hasGroups, sectionId, orderedSections, wfKey]);

  // Scroll the current item into view inside .af-rail-list on mount and route change (1.8.1)
  useEffect(() => {
    const el = currentItemRef.current;
    if (el && typeof el.scrollIntoView === 'function') {
      el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
  }, [sectionId, wfKey, mode]);

  const effectiveIsTurnedOff = isTurnedOff || ws?.isTurnedOff || null;

  const sectionStats = useMemo(() => {
    void storeVersion;
    if (!workflow) return new Map();
    const map = new Map();
    for (const sec of orderedSections) {
      map.set(
        sec.id,
        computeSectionMarkers(sec, workflow, ws, store, { needsSetupTools, isTurnedOff: effectiveIsTurnedOff })
      );
    }
    return map;
  }, [workflow, orderedSections, ws, store, storeVersion, needsSetupTools, effectiveIsTurnedOff]);

  const overviewRunning = useMemo(() => {
    void storeVersion;
    if (!workflow) return false;
    if (wfKey === 'wildcard' && ws?.autoScan && isAutoScanLive(ws.autoScan)) {
      return true;
    }
    for (const job of workflow.overviewJobs || []) {
      const snap = store ? store.get(job.key) : null;
      if (snap?.isLive) return true;
    }
    return false;
  }, [workflow, wfKey, ws, store, storeVersion]);

  const isGroupOpen = useCallback(
    (groupId, groupSections) => {
      if (mode !== 'expanded') return true;
      if (isFiltering) return true;
      if (Object.prototype.hasOwnProperty.call(storedGroups, groupId)) {
        return Boolean(storedGroups[groupId]);
      }
      if (groupSections.some((s) => s.id === sectionId)) return true;
      return groupSections.length <= 6;
    },
    [mode, isFiltering, storedGroups, sectionId]
  );

  const toggleGroup = (groupId, currentOpen) => {
    setStoredGroups((prev) => {
      const next = { ...prev, [groupId]: !currentOpen };
      writeStoredGroups(wfKey, next);
      return next;
    });
  };

  const filteredSections = useMemo(() => {
    if (!isFiltering) return orderedSections;
    return orderedSections.filter((s) => matchesWordStart(s.title, trimmedQuery));
  }, [isFiltering, orderedSections, trimmedQuery]);

  const handleFindKeyDown = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      if (query) {
        setQuery('');
      } else {
        currentItemRef.current?.focus();
      }
    } else if (e.key === 'Enter' && isFiltering && filteredSections.length > 0) {
      e.preventDefault();
      const firstHash = `#/${wfKey}/${filteredSections[0].id}`;
      if (typeof onNavigate === 'function') {
        onNavigate(firstHash);
      } else if (typeof ws?.navigate === 'function') {
        ws.navigate(firstHash);
      } else {
        window.location.hash = firstHash;
      }
    }
  };

  if (!workflow) return null;

  const renderSectionLink = (sec, groupLabel = '') => {
    const idx = displayIndex(sec, workflow);
    const isCurrent = sectionId === sec.id;
    const stats = sectionStats.get(sec.id) || { running: false, failed: 0, needsSetupChosen: 0 };
    const hl = headlineOf(sec, ws);
    const hasHeadline = Boolean(sec.headlineMetric);
    const countText = hl.value !== null && hl.value !== undefined ? formatCount(hl.value) : '-';

    const collapsedAccessibleParts = [];
    if (groupLabel) collapsedAccessibleParts.push(groupLabel);
    collapsedAccessibleParts.push(idx, sec.title);
    if (stats.running) collapsedAccessibleParts.push('Running.');
    if (stats.failed > 0) {
      collapsedAccessibleParts.push(stats.failed === 1 ? '1 tool failed.' : `${stats.failed} tools failed.`);
    }
    if (stats.needsSetupChosen > 0) {
      collapsedAccessibleParts.push(
        stats.needsSetupChosen === 1 ? '1 tool needs setup.' : `${stats.needsSetupChosen} tools need setup.`
      );
    }
    if (hasHeadline) {
      collapsedAccessibleParts.push(hl.value !== null && hl.value !== undefined ? countText : 'Nothing recorded yet.');
    }
    const collapsedLabel = collapsedAccessibleParts.join(' ');

    return (
      <a
        key={sec.id}
        ref={isCurrent ? currentItemRef : null}
        className="af-rail-item"
        href={`#/${wfKey}/${sec.id}`}
        aria-current={isCurrent ? 'page' : undefined}
        title={mode === 'collapsed' ? sec.title : undefined}
        aria-label={mode === 'collapsed' ? collapsedLabel : undefined}
      >
        <span className="af-rail-idx">{idx}</span>
        {' '}
        {mode !== 'collapsed' && (
          <>
            <span className="af-rail-title">{sec.title}</span>
            {' '}
          </>
        )}
        <span className="af-rail-end">
          {stats.running && (
            <>
              <span className="af-rail-spin" aria-hidden="true" />
              <span className="visually-hidden">Running.</span>
              {' '}
            </>
          )}
          {stats.failed > 0 && (
            <>
              <i className="bi bi-exclamation-circle af-rail-fail" aria-hidden="true" />
              <span className="visually-hidden">
                {stats.failed === 1 ? '1 tool failed.' : `${stats.failed} tools failed.`}
              </span>
              {' '}
            </>
          )}
          {stats.needsSetupChosen > 0 && (
            <>
              <span className="af-rail-dot" aria-hidden="true" />
              <span className="visually-hidden">
                {stats.needsSetupChosen === 1 ? '1 tool needs setup.' : `${stats.needsSetupChosen} tools need setup.`}
              </span>
              {' '}
            </>
          )}
          {hasHeadline && (
            hl.value !== null && hl.value !== undefined ? (
              <span className="af-rail-count">{countText}</span>
            ) : (
              <span className="af-rail-count">
                <span aria-hidden="true">-</span>
                <span className="visually-hidden">Nothing recorded yet.</span>
              </span>
            )
          )}
        </span>
      </a>
    );
  };

  const renderOverviewLink = () => {
    const isCurrent = sectionId === 'overview';
    return (
      <a
        ref={isCurrent ? currentItemRef : null}
        className="af-rail-item af-rail-overview"
        href={`#/${wfKey}/overview`}
        aria-current={isCurrent ? 'page' : undefined}
        title={mode === 'collapsed' ? 'Overview' : undefined}
        aria-label={mode === 'collapsed' ? (overviewRunning ? 'Overview Running.' : 'Overview') : undefined}
      >
        <span className="af-rail-idx af-rail-idx--spacer" aria-hidden="true">00</span>
        {' '}
        {mode !== 'collapsed' && <span className="af-rail-title">Overview</span>}
        {mode === 'collapsed' && <span className="af-rail-idx" aria-hidden="true">OV</span>}
        {overviewRunning && (
          <span className="af-rail-end">
            <span className="af-rail-spin" aria-hidden="true" />
            <span className="visually-hidden">Running. </span>
          </span>
        )}
      </a>
    );
  };

  return (
    <nav
      className={`af-rail af-rail--${mode}`}
      data-mode={mode}
      aria-label="Workflow sections"
    >
      {showFind && (
        <div className="af-rail-find">
          <div className="af-rail-find-wrap">
            <i className="bi bi-search af-rail-find-ico" aria-hidden="true" />
            <input
              ref={findInputRef}
              type="search"
              className="af-input af-rail-find-input"
              aria-label="Find a section"
              placeholder="Find a section"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={handleFindKeyDown}
            />
          </div>
        </div>
      )}

      <div className="af-rail-list">
        {!isFiltering && renderOverviewLink()}

        {!hasGroups && orderedSections.map((sec) => renderSectionLink(sec))}

        {hasGroups && (
          <>
            {isFiltering && filteredSections.length === 0 ? (
              <div className="af-rail-empty">
                <p>{`No section matches "${trimmedQuery}".`}</p>
                <Button tier="link" size="sm" onClick={() => setQuery('')}>
                  Clear
                </Button>
              </div>
            ) : (
              groups.map((grp) => {
                const allInGroup = orderedSections.filter((s) => s.group === grp.id);
                const visibleInGroup = isFiltering
                  ? allInGroup.filter((s) => matchesWordStart(s.title, trimmedQuery))
                  : allInGroup;

                if (isFiltering && visibleInGroup.length === 0) return null;

                const open = isGroupOpen(grp.id, allInGroup);
                let grpRunning = false;
                let grpFailed = false;
                let grpNeedsSetup = false;
                for (const s of allInGroup) {
                  const st = sectionStats.get(s.id);
                  if (st?.running) grpRunning = true;
                  if (st?.failed > 0) grpFailed = true;
                  if (st?.needsSetupChosen > 0) grpNeedsSetup = true;
                }

                if (mode === 'collapsed') {
                  return (
                    <div key={grp.id} className="af-rail-grp-block">
                      <div className="af-rail-grp-sep" role="separator" />
                      <div role="group" aria-label={grp.label}>
                        {visibleInGroup.map((sec) => renderSectionLink(sec, grp.label))}
                      </div>
                    </div>
                  );
                }

                if (mode === 'strip') {
                  return (
                    <React.Fragment key={grp.id}>
                      <span className="af-rail-strip-sep" aria-hidden="true" />
                      <span className="af-rail-strip-cap">{grp.label}</span>
                      {visibleInGroup.map((sec) => renderSectionLink(sec, grp.label))}
                    </React.Fragment>
                  );
                }

                return (
                  <div key={grp.id} className="af-rail-grp-block">
                    <button
                      type="button"
                      className="af-rail-grp"
                      aria-expanded={open}
                      aria-controls={`af-rail-grp-${grp.id}`}
                      onClick={() => toggleGroup(grp.id, open)}
                    >
                      <i
                        className={`bi ${open ? 'bi-chevron-down' : 'bi-chevron-right'} af-rail-grp-chev`}
                        aria-hidden="true"
                      />
                      <span>{grp.label}</span>
                      {!open && (
                        <span className="af-rail-end">
                          {grpRunning && (
                            <>
                              <span className="af-rail-spin" aria-hidden="true" />
                              <span className="visually-hidden">Running.</span>
                              {' '}
                            </>
                          )}
                          {grpFailed && (
                            <>
                              <i className="bi bi-exclamation-circle af-rail-fail" aria-hidden="true" />
                              <span className="visually-hidden">A tool failed.</span>
                              {' '}
                            </>
                          )}
                          {grpNeedsSetup && (
                            <>
                              <span className="af-rail-dot" aria-hidden="true" />
                              <span className="visually-hidden">A tool needs setup.</span>
                              {' '}
                            </>
                          )}
                          <span>
                            {allInGroup.length} {allInGroup.length === 1 ? 'section' : 'sections'}
                          </span>
                        </span>
                      )}
                    </button>

                    {open && (
                      <div
                        id={`af-rail-grp-${grp.id}`}
                        className="af-rail-grp-items"
                        role="group"
                        aria-label={grp.label}
                      >
                        {visibleInGroup.map((sec) => renderSectionLink(sec, grp.label))}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </>
        )}
      </div>
    </nav>
  );
}
