import React, { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Button, Callout, LoadingState, NestedLayersIcon, TreeGuides, useTypedForm, useUnsavedGuard } from '../components/ui';
import { showToast } from '../components/ui/ToastProvider';
import { useAuth } from '../contexts/AuthContext';
import { TARGET_TYPES } from '../data/targetTypes';
import { TOOL_NAMES } from '../data/toolNames';
import {
  LESSON_CATEGORY_LIST,
  categoryInfo,
  defaultCategoryForBase,
  isValidLessonCategory,
} from '../data/categories';
import { WORKFLOWS } from './sections';
import { toolFitsWorkflow } from './shared/customToolHelpers';
import OwnToolSettings, { ownToolSettingsPayload } from './shared/OwnToolSettings';
import { dataKeyMeta, sectionGivesKeys } from './sections/dataKeys';
import { computeTreeGuides, placementsFor, providersForDataKey } from './sections/derive';
import {
  MAX_MANUAL_NOTE_LEN,
  MAX_WORKFLOW_LEVELS,
  buildDefaultStepsFromBase,
  buildWorkflowExportPayload,
  computeWorkflowGraphMetrics,
  generateUniqueStepId,
  validateCustomWorkflowDraft,
} from './sections/customWorkflow';
import { useWorkspace } from './WorkspaceContext';
import { countOf } from '../utils/formatters';
import { BOARD_COL_STEP } from './board/boardLayout';

const WorkflowBoardEditor = lazy(() => import('./WorkflowBoardEditor'));
const MAX_BOARD_HISTORY = 60;

function downloadWorkflowJson(draft, allCustomWorkflows, allCustomTools = []) {
  const payload = buildWorkflowExportPayload(draft, allCustomWorkflows, allCustomTools);
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const slug = String(draft.name || 'workflow')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'workflow';
  const a = document.createElement('a');
  a.href = url;
  a.download = `${slug}.workflow.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

/**
 * Custom workflow editor (#/workflows/<id>) and read-only base viewer (#/workflows/base-<key>).
 * Supports built-in steps, plain-text steps by hand (kind:"manual"), nested workflows
 * (kind:"workflow") up to 5 levels deep with read-only inline preview and "Open this workflow",
 * ineligible-workflow explanations, drag/keyboard reorder, and v2 JSON export.
 */
export default function WorkflowEditorPage({ workflowId, onBack, onOpenEditor, initialView = 'board' }) {
  const ws = useWorkspace();
  const { customToolsEnabled } = useAuth();
  const customWorkflows = useMemo(
    () => (Array.isArray(ws.customWorkflows) ? ws.customWorkflows : []),
    [ws.customWorkflows]
  );
  const customTools = useMemo(
    () => (Array.isArray(ws.customTools) ? ws.customTools : []),
    [ws.customTools]
  );
  const customSteps = useMemo(
    () => (Array.isArray(ws.customSteps) ? ws.customSteps : []),
    [ws.customSteps]
  );
  const toolById = useMemo(
    () => new Map(customTools.map((t) => [t.id, t])),
    [customTools]
  );

  const isBaseView = typeof workflowId === 'string' && workflowId.startsWith('base-');
  const baseKeyFromParam = isBaseView ? workflowId.slice(5) : null;
  const savedWf = useMemo(
    () => (isBaseView ? null : customWorkflows.find((w) => w.id === workflowId) || null),
    [isBaseView, customWorkflows, workflowId]
  );

  const baseKey = isBaseView ? baseKeyFromParam : savedWf?.base || null;
  const baseWf = baseKey ? WORKFLOWS[baseKey] || null : null;
  const readOnly = isBaseView || (savedWf ? savedWf.can_edit === false : true);

  const [name, setName, { dirty: nameDirty, load: loadName }] = useTypedForm('');
  const [rows, setRows, { dirty: rowsDirty, load: loadRows }] = useTypedForm([]);
  const [selectedId, setSelectedId] = useState(null);
  const [draggedId, setDraggedId] = useState(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');
  const [addPanel, setAddPanel] = useState(null); // null | 'builtin' | 'workflow'
  const [expandedNested, setExpandedNested] = useState({});
  const [preferredView, setPreferredView] = useState(initialView === 'list' ? 'list' : 'board');
  const [isNarrowViewport, setIsNarrowViewport] = useState(
    () => typeof window !== 'undefined' && window.innerWidth < 900
  );
  const [history, setHistory] = useState({ past: [], future: [] });
  const initialRowsRef = useRef([]);
  const usedStepIdsRef = useRef(new Set());
  const stepListRef = useRef(null);
  const addedStepRef = useRef(null);

  useEffect(() => {
    if (typeof window === 'undefined') return undefined;
    const onResize = () => setIsNarrowViewport(window.innerWidth < 900);
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, []);

  const effectiveView = isNarrowViewport ? 'list' : preferredView;

  // typing names the field a change was typed into. A word typed in one go is one change to undo, not
  // one per letter.
  const typingRef = useRef({ field: '', at: 0 });
  const commitRows = useCallback(
    (next, typing = '') => {
      if (next === rows) return;
      const last = typingRef.current;
      const now = Date.now();
      typingRef.current = { field: typing, at: now };
      setRows(next);
      if (typing && last.field === typing && now - last.at < 1500) return;
      setHistory((h) => ({ past: [...h.past.slice(-(MAX_BOARD_HISTORY - 1)), rows], future: [] }));
    },
    [rows, setRows]
  );

  const handleUndo = useCallback(() => {
    if (history.past.length === 0) return;
    typingRef.current = { field: '', at: 0 };
    setRows(history.past[history.past.length - 1]);
    setHistory({
      past: history.past.slice(0, -1),
      future: [rows, ...history.future.slice(0, MAX_BOARD_HISTORY - 1)],
    });
  }, [history, rows, setRows]);

  const handleRedo = useCallback(() => {
    if (history.future.length === 0) return;
    typingRef.current = { field: '', at: 0 };
    setRows(history.future[0]);
    setHistory({
      past: [...history.past.slice(-(MAX_BOARD_HISTORY - 1)), rows],
      future: history.future.slice(1),
    });
  }, [history, rows, setRows]);

  // The list editor doesn't record its changes, so an undo from before would take them back unseen.
  useEffect(() => {
    setHistory({ past: [], future: [] });
  }, [effectiveView]);

  const handleResetToLoaded = useCallback(() => {
    if (readOnly || initialRowsRef.current.length === 0) return;
    commitRows(initialRowsRef.current.map((r) => ({ ...r })));
  }, [readOnly, commitRows]);

  const wfById = useMemo(
    () => new Map(customWorkflows.map((w) => [w.id, w])),
    [customWorkflows]
  );

  // Hydrate editor rows from saved workflow or base workflow.
  useEffect(() => {
    if (!baseWf) return;
    setAddPanel(null);
    setExpandedNested({});
    if (isBaseView) {
      const rec = TARGET_TYPES.find((t) => t.workflow === baseWf.workflow);
      loadName(rec ? rec.label : baseWf.workflow);
      const defaults = buildDefaultStepsFromBase(baseWf.workflow).map((s) => ({
        ...s,
        after: [],
        moved_tools: [],
        tools: [],
        own_tools: [],
        enabled: true,
      }));
      usedStepIdsRef.current = new Set(defaults.map((d) => d.id));
      initialRowsRef.current = defaults;
      setHistory({ past: [], future: [] });
      loadRows(defaults);
      setSelectedId(defaults[0]?.id || null);
      return;
    }
    if (!savedWf) return;

    loadName(savedWf.name || '');
    const savedBuiltInIds = new Set();
    const baseById = new Map(baseWf.sections.map((s) => [s.id, s]));
    const seenIds = new Set(baseWf.sections.map((s) => s.id));

    const enabledList = [];
    for (const s of savedWf.steps || []) {
      const kind = String(s.kind || '').toLowerCase();
      seenIds.add(s.id);
      const pos =
        typeof s.x === 'number' && Number.isFinite(s.x) && typeof s.y === 'number' && Number.isFinite(s.y)
          ? { x: s.x, y: s.y }
          : {};
      const after = Array.isArray(s.after) ? [...s.after] : [];
      const movedTools = Array.isArray(s.moved_tools) ? [...s.moved_tools] : [];
      if (kind === 'manual') {
        enabledList.push({
          id: s.id,
          kind: 'manual',
          category: isValidLessonCategory(s.category) ? s.category : '',
          parent: s.parent || null,
          after,
          ...pos,
          title: s.title || s.id,
          note: s.note || '',
          off_tools: [],
          moved_tools: [],
          tools: [],
          own_tools: [],
          workflow_id: null,
          enabled: true,
        });
        continue;
      }
      if (kind === 'custom') {
        enabledList.push({
          id: s.id,
          kind: 'custom',
          category: isValidLessonCategory(s.category) ? s.category : '',
          parent: s.parent || null,
          after,
          ...pos,
          title: s.title || s.id,
          note: s.note || '',
          off_tools: [],
          moved_tools: movedTools,
          tools: Array.isArray(s.tools) ? s.tools.map((t) => ({ ...t, settings: { ...(t.settings || {}) } })) : [],
          own_tools: [],
          workflow_id: null,
          enabled: true,
        });
        continue;
      }
      if (kind === 'workflow') {
        const refWf = s.workflow_id ? wfById.get(s.workflow_id) : null;
        enabledList.push({
          id: s.id,
          kind: 'workflow',
          parent: s.parent || null,
          after,
          ...pos,
          title: s.title || refWf?.name || 'Nested workflow',
          note: '',
          off_tools: [],
          moved_tools: [],
          tools: [],
          own_tools: [],
          workflow_id: s.workflow_id || null,
          enabled: true,
        });
        continue;
      }
      const baseSec = baseById.get(s.id);
      if (!baseSec) continue;
      savedBuiltInIds.add(baseSec.id);
      enabledList.push({
        id: baseSec.id,
        kind: '',
        parent: s.parent || null,
        after,
        ...pos,
        title: s.title || baseSec.title,
        note: '',
        off_tools: Array.isArray(s.off_tools) ? [...s.off_tools] : [],
        moved_tools: movedTools,
        tools: [],
        own_tools: Array.isArray(s.own_tools) ? s.own_tools.map((t) => ({ ...t, settings: { ...(t.settings || {}) } })) : [],
        workflow_id: s.workflow_id || null,
        enabled: true,
      });
    }
    usedStepIdsRef.current = seenIds;

    const disabledBuiltIn = baseWf.sections
      .filter((s) => !savedBuiltInIds.has(s.id))
      .map((s) => ({
        id: s.id,
        kind: '',
        parent: s.parent || null,
        after: [],
        title: s.title,
        note: '',
        off_tools: [],
        moved_tools: [],
        tools: [],
        own_tools: [],
        workflow_id: null,
        enabled: false,
      }));

    // Keep enabled steps in exact saved order, followed by disabled built-in steps.
    const merged = [...enabledList, ...disabledBuiltIn];
    initialRowsRef.current = merged;
    setHistory({ past: [], future: [] });
    loadRows(merged);
    setSelectedId((prev) => (prev && merged.some((r) => r.id === prev) ? prev : merged[0]?.id || null));
  }, [baseWf, isBaseView, savedWf, loadName, loadRows, wfById]);

  const baseById = useMemo(
    () => new Map((baseWf?.sections || []).map((s) => [s.id, s])),
    [baseWf]
  );

  const enabledSteps = useMemo(
    () =>
      rows
        .filter((r) => r.enabled)
        .map((r) => {
          const pos =
            typeof r.x === 'number' && Number.isFinite(r.x) && typeof r.y === 'number' && Number.isFinite(r.y)
              ? { x: r.x, y: r.y }
              : {};
          return {
            id: r.id,
            kind: r.kind || '',
            category: isValidLessonCategory(r.category) ? r.category : '',
            parent: r.parent || null,
            after: Array.isArray(r.after) ? r.after : [],
            ...pos,
            title: r.title,
            note: r.note || '',
            off_tools: r.off_tools || [],
            moved_tools: r.moved_tools || [],
            tools: r.tools || [],
            own_tools: r.own_tools || [],
            workflow_id: r.workflow_id || null,
          };
        }),
    [rows]
  );

  const graphMetrics = useMemo(
    () =>
      computeWorkflowGraphMetrics(customWorkflows, {
        id: savedWf?.id || '__base__',
        name: name || `${baseKey || ''} workflow`,
        base: baseKey || 'url',
        steps: enabledSteps,
      }),
    [customWorkflows, savedWf?.id, name, baseKey, enabledSteps]
  );

  const validation = useMemo(
    () =>
      baseKey
        ? validateCustomWorkflowDraft(baseKey, enabledSteps, name, customWorkflows, savedWf?.id || null)
        : { valid: false, errors: [], warnings: [] },
    [baseKey, enabledSteps, name, customWorkflows, savedWf?.id]
  );

  const warningByStepId = useMemo(
    () => new Map(validation.warnings.map((w) => [w.stepId, w])),
    [validation.warnings]
  );

  const guideMap = useMemo(
    () => computeTreeGuides(rows.map((r) => ({ id: r.id, parent: r.parent || null }))),
    [rows]
  );

  const handleSave = async () => {
    if (readOnly || !validation.valid || saving || !savedWf) return false;
    let settingsError = '';
    const toolRefsPayload = (refs) =>
      (Array.isArray(refs) ? refs : []).map((ref) => {
        const tool = toolById.get(ref.tool_id);
        if (!tool) return ref;
        const { settings, error } = ownToolSettingsPayload(tool, ref.settings);
        if (error && !settingsError) settingsError = error;
        return { ...ref, settings: settings || {} };
      });
    const ownRefsByStep = new Map(
      enabledSteps.map((s) => [s.id, { tools: toolRefsPayload(s.tools), own: toolRefsPayload(s.own_tools) }])
    );
    if (settingsError) {
      setSaveError(settingsError);
      return false;
    }
    setSaving(true);
    setSaveError('');
    try {
      const stepsPayload = enabledSteps.map((s) => {
        const kind = String(s.kind || '').toLowerCase();
        const entry = { id: s.id, parent: s.parent || null };
        if (Array.isArray(s.after) && s.after.length > 0) {
          entry.after = s.after;
        }
        if (typeof s.x === 'number' && Number.isFinite(s.x) && typeof s.y === 'number' && Number.isFinite(s.y)) {
          entry.x = Math.round(s.x);
          entry.y = Math.round(s.y);
        }
        if (kind === 'manual') {
          entry.kind = 'manual';
          entry.title = String(s.title || '').trim();
          if (isValidLessonCategory(s.category)) entry.category = s.category;
          if (s.note && s.note.trim()) entry.note = s.note.trim();
          return entry;
        }
        if (kind === 'custom') {
          entry.kind = 'custom';
          entry.title = String(s.title || '').trim();
          if (isValidLessonCategory(s.category)) entry.category = s.category;
          if (s.note && s.note.trim()) entry.note = s.note.trim();
          entry.tools = ownRefsByStep.get(s.id).tools;
          if (Array.isArray(s.moved_tools) && s.moved_tools.length > 0) {
            entry.moved_tools = s.moved_tools;
          }
          return entry;
        }
        if (kind === 'workflow') {
          entry.kind = 'workflow';
          if (s.title && s.title.trim()) entry.title = s.title.trim();
          if (s.workflow_id) entry.workflow_id = s.workflow_id;
          return entry;
        }
        const baseSec = baseById.get(s.id);
        if (s.title && baseSec && s.title.trim() !== baseSec.title) {
          entry.title = s.title.trim();
        }
        if (Array.isArray(s.off_tools) && s.off_tools.length > 0) {
          entry.off_tools = s.off_tools;
        }
        if (Array.isArray(s.moved_tools) && s.moved_tools.length > 0) {
          entry.moved_tools = s.moved_tools;
        }
        if (Array.isArray(s.own_tools) && s.own_tools.length > 0) {
          entry.own_tools = ownRefsByStep.get(s.id).own;
        }
        if (s.workflow_id) {
          entry.workflow_id = s.workflow_id;
        }
        return entry;
      });

      const res = await fetch(`/api/workflows/${savedWf.id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: name.trim(),
          base: baseKey,
          steps: stepsPayload,
        }),
      });
      if (!res.ok) {
        const msg = await res.text().catch(() => '');
        throw new Error(msg || `Save failed (${res.status})`);
      }
      loadName((prev) => prev);
      loadRows((prev) => prev);
      await ws.fetchCustomWorkflows?.();
      showToast({ variant: 'success', title: `Saved "${name.trim()}"` });
      return true;
    } catch (err) {
      setSaveError(err?.message || 'Could not save workflow.');
      return false;
    } finally {
      setSaving(false);
    }
  };

  const guard = useUnsavedGuard({
    dirty: !readOnly && (nameDirty || rowsDirty),
    onSave: handleSave,
    title: 'Save your changes to this workflow?',
    saveLabel: 'Save and leave',
    blockedReason: validation.valid ? null : validation.errors[0] || 'This workflow cannot be saved yet.',
  });

  const baseLabel = TARGET_TYPES.find((t) => t.workflow === baseKey)?.label || baseKey;
  const selectedRow = rows.find((r) => r.id === selectedId) || rows[0] || null;
  const selectedKind = String(selectedRow?.kind || '').toLowerCase();
  const selectedBaseSec = selectedRow && selectedKind === '' ? baseById.get(selectedRow.id) : null;
  const selectedNestedWf = selectedRow && selectedKind === 'workflow' && selectedRow.workflow_id
    ? wfById.get(selectedRow.workflow_id) || null
    : null;
  const selectedIdx = selectedRow ? rows.findIndex((r) => r.id === selectedRow.id) : -1;

  // Normalize parents so no enabled step points at a missing/later/disabled parent or exceeds depth 3.
  const normalizeRows = (list) => {
    const enabledDepth = new Map();
    return list.map((row) => {
      if (!row.enabled) return row;
      let parent = row.parent || null;
      if (parent && (!enabledDepth.has(parent) || enabledDepth.get(parent) >= 3)) {
        parent = null;
      }
      const depth = parent ? enabledDepth.get(parent) + 1 : 1;
      enabledDepth.set(row.id, depth);
      return parent === row.parent ? row : { ...row, parent };
    });
  };

  const toggleStep = (stepId, nextOn) => {
    if (readOnly) return;
    setRows((prev) =>
      normalizeRows(
        prev.map((r) => (r.id === stepId ? { ...r, enabled: nextOn } : r))
      )
    );
  };

  const removeCustomStep = (stepId) => {
    if (readOnly) return;
    // Keep stepId inside usedStepIdsRef so new steps never reuse a removed step ID.
    usedStepIdsRef.current.add(stepId);
    setRows((prev) => normalizeRows(prev.filter((r) => r.id !== stepId)));
    setSelectedId((prev) => (prev === stepId ? null : prev));
  };

  // The add buttons sit below the list and the new step lands above the steps that are off, often
  // far out of view: scroll there and put the focus on it.
  const showAddedStep = (stepId) => {
    addedStepRef.current = stepId;
    setSelectedId(stepId);
    setAddPanel(null);
  };

  useEffect(() => {
    if (!addedStepRef.current || addedStepRef.current !== selectedId) return;
    addedStepRef.current = null;
    const row = stepListRef.current?.querySelector('.af-erow-select[aria-current="true"]');
    row?.scrollIntoView?.({ block: 'center' });
    row?.focus({ preventScroll: true });
  }, [selectedId, rows]);

  const handleAddOwnStep = (template = null) => {
    if (readOnly) return;
    const baseTitle = template?.title ? String(template.title).slice(0, 36) : 'Custom step';
    const id = generateUniqueStepId(usedStepIdsRef.current, baseTitle || 'custom');
    usedStepIdsRef.current.add(id);
    const copiedTools = Array.isArray(template?.tools)
      ? template.tools
          .filter((t) => {
            const toolObj = toolById.get(t.tool_id);
            return toolObj && toolFitsWorkflow(toolObj, baseKey);
          })
          .map((t) => ({ tool_id: t.tool_id, settings: { ...(t.settings || {}) } }))
      : [];
    const newRow = {
      id,
      kind: 'custom',
      parent: null,
      title: baseTitle,
      note: template?.note || '',
      off_tools: [],
      tools: copiedTools,
      own_tools: [],
      workflow_id: null,
      enabled: true,
    };
    setRows((prev) => {
      const firstDisabled = prev.findIndex((r) => !r.enabled);
      const next = [...prev];
      if (firstDisabled >= 0) next.splice(firstDisabled, 0, newRow);
      else next.push(newRow);
      return normalizeRows(next);
    });
    showAddedStep(id);
  };

  const addCustomToolToStep = (stepId, toolId) => {
    if (readOnly || !toolId) return;
    setRows((prev) =>
      prev.map((r) => {
        if (r.id !== stepId) return r;
        const field = String(r.kind || '').toLowerCase() === 'custom' ? 'tools' : 'own_tools';
        const list = Array.isArray(r[field]) ? r[field] : [];
        if (list.some((t) => t.tool_id === toolId) || list.length >= 20) return r;
        return { ...r, [field]: [...list, { tool_id: toolId, settings: {} }] };
      })
    );
  };

  const removeCustomToolFromStep = (stepId, toolId) => {
    if (readOnly || !toolId) return;
    setRows((prev) =>
      prev.map((r) => {
        if (r.id !== stepId) return r;
        const field = String(r.kind || '').toLowerCase() === 'custom' ? 'tools' : 'own_tools';
        const list = Array.isArray(r[field]) ? r[field] : [];
        return { ...r, [field]: list.filter((t) => t.tool_id !== toolId) };
      })
    );
  };

  const updateCustomToolSettingInStep = (stepId, toolId, optionKey, rawVal) => {
    if (readOnly) return;
    setRows((prev) =>
      prev.map((r) => {
        if (r.id !== stepId) return r;
        const field = String(r.kind || '').toLowerCase() === 'custom' ? 'tools' : 'own_tools';
        const list = Array.isArray(r[field]) ? r[field] : [];
        return {
          ...r,
          [field]: list.map((ref) =>
            ref.tool_id === toolId
              ? { ...ref, settings: { ...(ref.settings || {}), [optionKey]: rawVal } }
              : ref
          ),
        };
      })
    );
  };

  const handleAddManualStep = () => {
    if (readOnly) return;
    const id = generateUniqueStepId(usedStepIdsRef.current, 'manual');
    usedStepIdsRef.current.add(id);
    const newRow = {
      id,
      kind: 'manual',
      parent: null,
      title: 'Manual check',
      note: '',
      off_tools: [],
      workflow_id: null,
      enabled: true,
    };
    setRows((prev) => {
      const firstDisabled = prev.findIndex((r) => !r.enabled);
      const next = [...prev];
      if (firstDisabled >= 0) next.splice(firstDisabled, 0, newRow);
      else next.push(newRow);
      return normalizeRows(next);
    });
    showAddedStep(id);
  };

  const handleAddNestedWorkflow = (candidateWf) => {
    if (readOnly || !candidateWf) return;
    const id = generateUniqueStepId(usedStepIdsRef.current, candidateWf.name || 'workflow');
    usedStepIdsRef.current.add(id);
    const newRow = {
      id,
      kind: 'workflow',
      parent: null,
      title: String(candidateWf.name || 'Nested workflow').slice(0, 36),
      note: '',
      off_tools: [],
      workflow_id: candidateWf.id,
      enabled: true,
    };
    setRows((prev) => {
      const firstDisabled = prev.findIndex((r) => !r.enabled);
      const next = [...prev];
      if (firstDisabled >= 0) next.splice(firstDisabled, 0, newRow);
      else next.push(newRow);
      return normalizeRows(next);
    });
    showAddedStep(id);
  };

  const turnOnMissingProvider = (providerId, beforeStepId) => {
    if (readOnly || !providerId) return;
    if (effectiveView === 'board') {
      // Left of everything, so it covers no other step.
      const placed = rows.filter((r) => r.enabled && typeof r.x === 'number' && typeof r.y === 'number');
      const step = placed.find((r) => r.id === beforeStepId);
      const spot = step
        ? { x: Math.max(-20000, Math.min(...placed.map((r) => r.x)) - BOARD_COL_STEP), y: step.y }
        : {};
      const provider = { ...rows.find((r) => r.id === providerId), enabled: true, parent: null, after: [], ...spot };
      const others = rows.filter((r) => r.id !== providerId);
      others.splice(others.findIndex((r) => r.id === beforeStepId), 0, provider);
      commitRows(others);
      return;
    }
    setRows((prev) => {
      const next = prev.map((r) => (r.id === providerId ? { ...r, enabled: true } : r));
      const pIdx = next.findIndex((r) => r.id === providerId);
      const tIdx = next.findIndex((r) => r.id === beforeStepId);
      if (pIdx > tIdx && tIdx >= 0) {
        const [moved] = next.splice(pIdx, 1);
        moved.parent = null;
        next.splice(tIdx, 0, moved);
      }
      return normalizeRows(next);
    });
  };

  const moveStepBy = (stepId, delta) => {
    if (readOnly) return;
    setRows((prev) => {
      const idx = prev.findIndex((r) => r.id === stepId);
      const targetIdx = idx + delta;
      if (idx < 0 || targetIdx < 0 || targetIdx >= prev.length) return prev;
      const next = [...prev];
      const [item] = next.splice(idx, 1);
      next.splice(targetIdx, 0, item);
      return normalizeRows(next);
    });
  };

  const setStepParent = (stepId, parentId) => {
    if (readOnly) return;
    setRows((prev) =>
      normalizeRows(
        prev.map((r) => (r.id === stepId ? { ...r, parent: parentId || null } : r))
      )
    );
  };

  const handleDropOnStep = (targetId) => {
    if (readOnly || !draggedId || draggedId === targetId) {
      setDraggedId(null);
      return;
    }
    setRows((prev) => {
      const fromIdx = prev.findIndex((r) => r.id === draggedId);
      const toIdx = prev.findIndex((r) => r.id === targetId);
      if (fromIdx < 0 || toIdx < 0) return prev;
      const next = [...prev];
      const [moved] = next.splice(fromIdx, 1);
      const newTargetIdx = next.findIndex((r) => r.id === targetId);
      next.splice(newTargetIdx + 1, 0, { ...moved, parent: targetId });
      return normalizeRows(next);
    });
    setDraggedId(null);
  };

  const toggleToolInStep = (stepId, toolKey, checked) => {
    if (readOnly) return;
    setRows((prev) =>
      prev.map((r) => {
        if (r.id !== stepId) return r;
        const set = new Set(r.off_tools || []);
        if (checked) set.delete(toolKey);
        else set.add(toolKey);
        return { ...r, off_tools: [...set] };
      })
    );
  };

  const setStepTitle = (stepId, val) => {
    if (readOnly) return;
    setRows((prev) =>
      prev.map((r) => (r.id === stepId ? { ...r, title: val.slice(0, 36) } : r))
    );
  };

  const setStepNote = (stepId, val) => {
    if (readOnly) return;
    setRows((prev) =>
      prev.map((r) => (r.id === stepId ? { ...r, note: val.slice(0, MAX_MANUAL_NOTE_LEN) } : r))
    );
  };

  const setStepCategory = (stepId, val) => {
    if (readOnly) return;
    const nextCat = isValidLessonCategory(val) ? val : '';
    setRows((prev) =>
      prev.map((r) => (r.id === stepId ? { ...r, category: nextCat } : r))
    );
  };

  const setStepChildWorkflow = (stepId, wfId) => {
    if (readOnly) return;
    setRows((prev) =>
      prev.map((r) => (r.id === stepId ? { ...r, workflow_id: wfId || null } : r))
    );
  };

  const handleCloneFromBaseView = async () => {
    setSaving(true);
    try {
      const steps = buildDefaultStepsFromBase(baseKey).map((s) => ({
        id: s.id,
        parent: s.parent,
      }));
      const res = await fetch('/api/workflows', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: `${baseLabel} copy`, base: baseKey, steps }),
      });
      if (!res.ok) throw new Error('Could not clone workflow');
      const created = await res.json();
      await ws.fetchCustomWorkflows?.();
      onOpenEditor?.(created.id);
    } catch (err) {
      setSaveError(err?.message || 'Could not clone workflow.');
    } finally {
      setSaving(false);
    }
  };

  // Valid "Sits under" parent choices: enabled rows appearing BEFORE selectedRow whose depth < 3.
  const validParentsForSelected = useMemo(() => {
    if (!selectedRow || selectedIdx <= 0) return [];
    const depths = new Map();
    const out = [];
    for (let i = 0; i < selectedIdx; i += 1) {
      const r = rows[i];
      if (!r.enabled) continue;
      const d = r.parent && depths.has(r.parent) ? depths.get(r.parent) + 1 : 1;
      depths.set(r.id, d);
      if (d < 3) out.push(r);
    }
    return out;
  }, [rows, selectedRow, selectedIdx]);

  const disabledRegularSteps = rows.filter(
    (r) => !r.enabled && r.kind === '' && baseById.get(r.id)?.kind !== 'workflow'
  );
  const disabledBuiltInNestedSteps = rows.filter(
    (r) => !r.enabled && r.kind === '' && baseById.get(r.id)?.kind === 'workflow'
  );

  // List ALL custom workflows with their eligibility reason (ineligible workflows stay visible with reason!).
  const workflowCandidates = useMemo(
    () =>
      customWorkflows.map((wf) => ({
        wf,
        reason: graphMetrics.reasonForAdding(wf, baseKey),
      })),
    [customWorkflows, graphMetrics, baseKey]
  );

  const selectedTools = useMemo(() => {
    if (!selectedBaseSec) return [];
    const out = [];
    const seen = new Set();
    for (const p of placementsFor(selectedBaseSec, { includeSteps: true })) {
      if (!p.tool || p.pipeline || seen.has(p.tool)) continue;
      seen.add(p.tool);
      out.push({
        key: p.tool,
        name: TOOL_NAMES[p.tool]?.name || p.name || p.title || p.tool,
      });
    }
    return out;
  }, [selectedBaseSec]);

  const selectedWarning = selectedRow ? warningByStepId.get(selectedRow.id) : null;
  const boardWarning = validation.warnings[0] || null;
  const selectedNeedsMeta = selectedBaseSec?.needs ? dataKeyMeta(selectedBaseSec.needs) : null;
  const selectedNeedsProviders = selectedBaseSec?.needs
    ? providersForDataKey(selectedBaseSec.needs, baseWf.sections)
    : [];
  const selectedGivesLabels = selectedBaseSec
    ? sectionGivesKeys(selectedBaseSec).map((k) => dataKeyMeta(k)?.label || k)
    : [];

  const childWorkflowBase =
    selectedBaseSec?.kind === 'workflow'
      ? (selectedBaseSec.id === 'wildcard-workflow' ? 'wildcard' : 'url')
      : null;
  const matchingChildWorkflows = childWorkflowBase
    ? customWorkflows.map((w) => ({
        wf: w,
        reason: graphMetrics.reasonForAdding(w, childWorkflowBase),
      })).filter((c) => c.wf.base === childWorkflowBase && c.wf.id !== savedWf?.id)
    : [];

  if (!baseWf) {
    return (
      <div className="af-wf-page">
        <button type="button" className="af-inline-back" onClick={onBack}>
          Workflows
        </button>
        <h1 id="af-section-title" tabIndex={-1}>
          Workflow not found
        </h1>
        <p className="af-wf-lead">This workflow could not be loaded or may have been deleted.</p>
      </div>
    );
  }

  return (
    <div className={`af-wf-page${effectiveView === 'board' ? ' is-board-view' : ''}`}>
      <div className="af-wf-editor-head">
        <div>
          <a
            href="#/workflows"
            className="af-inline-link"
            onClick={(e) => {
              e.preventDefault();
              onBack?.();
            }}
          >
            Workflows
          </a>
          <h1 id="af-section-title" tabIndex={-1}>
            {name || `${baseLabel} workflow`}
          </h1>
          <p className="af-wf-lead">
            {isBaseView
              ? `Standard ${baseLabel} workflow. ${rows.length} steps.`
              : `For ${baseLabel} targets. ${countOf(enabledSteps.length, 'steps')} on. The ready-made workflow never changes.`}
            {' \u00b7 '}
            <span className="af-wf-level-badge" data-testid="workflow-levels-badge">
              {`${graphMetrics.totalLevels} of ${MAX_WORKFLOW_LEVELS} levels`}
            </span>
          </p>
        </div>

        <div className="af-wf-editor-actions">
          {!isNarrowViewport && (
            <div className="af-wf-view-switch" role="tablist" aria-label="Editor view">
              <button
                type="button"
                role="tab"
                aria-selected={effectiveView === 'board'}
                className={`af-wf-view-btn${effectiveView === 'board' ? ' is-active' : ''}`}
                onClick={() => setPreferredView('board')}
              >
                Board
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={effectiveView === 'list'}
                className={`af-wf-view-btn${effectiveView === 'list' ? ' is-active' : ''}`}
                onClick={() => setPreferredView('list')}
              >
                List
              </button>
            </div>
          )}
          <Button
            tier="secondary"
            size="lg"
            onClick={() =>
              downloadWorkflowJson(
                { id: savedWf?.id, name, base: baseKey, steps: enabledSteps },
                customWorkflows,
                customTools
              )
            }
          >
            Export
          </Button>
          {isBaseView ? (
            <Button
              tier="primary"
              size="lg"
              busy={saving}
              busyLabel="Cloning…"
              onClick={handleCloneFromBaseView}
            >
              Clone
            </Button>
          ) : (
            <Button
              tier="primary"
              size="lg"
              busy={saving}
              busyLabel="Saving…"
              disabled={readOnly || !validation.valid}
              onClick={handleSave}
            >
              Save workflow
            </Button>
          )}
        </div>
      </div>

      {guard.node}

      {saveError && (
        <Callout tone="danger" compact>
          {saveError}
        </Callout>
      )}
      {validation.errors.length > 0 && (
        <Callout tone="danger" compact>
          {validation.errors[0]}
        </Callout>
      )}

      {effectiveView === 'board' && !readOnly && boardWarning && (
        <Callout tone="warning" compact>
          <span>{`${rows.find((r) => r.id === boardWarning.stepId)?.title}: ${boardWarning.message}`}</span>{' '}
          {boardWarning.missingProviderId && (
            <Button
              tier="link"
              size="sm"
              onClick={() => turnOnMissingProvider(boardWarning.missingProviderId, boardWarning.stepId)}
            >
              {`Add ${boardWarning.missingProviderTitle}`}
            </Button>
          )}
        </Callout>
      )}

      {effectiveView === 'board' ? (
        <Suspense fallback={<LoadingState message="Loading workflow board..." />}>
          <WorkflowBoardEditor
            baseKey={baseKey}
            baseWf={baseWf}
            rows={rows}
            readOnly={readOnly}
            customTools={customTools}
            customSteps={customSteps}
            selectedId={selectedId}
            onSelectId={setSelectedId}
            onCommitRows={commitRows}
            canUndo={history.past.length > 0}
            canRedo={history.future.length > 0}
            onUndo={handleUndo}
            onRedo={handleRedo}
            onResetPositions={readOnly ? null : handleResetToLoaded}
          />
        </Suspense>
      ) : (
      <div className="af-wf-editor-grid">
        <section className="af-wf-steps-panel" aria-label="Workflow steps">
          <div className="af-wf-steps-head">
            <h2>Steps</h2>
            {!readOnly && (
              <span className="af-wf-steps-hint">
                Drag to reorder. Drop a step on another one to put it under it.
              </span>
            )}
          </div>

          <div className="af-wf-steps-list" role="list" ref={stepListRef}>
            {rows.map((row) => {
              const rowKind = String(row.kind || '').toLowerCase();
              const baseSec = rowKind === '' ? baseById.get(row.id) : null;
              const nestedWf = rowKind === 'workflow' && row.workflow_id ? wfById.get(row.workflow_id) : null;
              const isCur = selectedRow?.id === row.id;
              const guides = guideMap.get(row.id)?.guides || [];
              const warn = row.enabled ? warningByStepId.get(row.id) : null;
              const isNestedBox = rowKind === 'workflow' || baseSec?.kind === 'workflow';
              const previewOpen = Boolean(expandedNested[row.id]);

              return (
                <div
                  key={row.id}
                  role="listitem"
                  draggable={!readOnly}
                  onDragStart={() => setDraggedId(row.id)}
                  onDragOver={(e) => {
                    if (!readOnly) e.preventDefault();
                  }}
                  onDrop={() => handleDropOnStep(row.id)}
                  className={`af-erow${isCur ? ' is-cur' : ''}${!row.enabled ? ' is-off' : ''}${warn ? ' has-warn' : ''}${isNestedBox ? ' af-erow--nested' : ''}`}
                >
                  <div className="af-erow-top">
                    {!readOnly && (
                      <span className="af-erow-grip" aria-hidden="true">
                        <i className="bi bi-grip-vertical" />
                      </span>
                    )}
                    <TreeGuides guides={guides} stem={Boolean(guideMap.get(row.id)?.hasChildren)} />

                    <button
                      type="button"
                      className="af-erow-select"
                      aria-current={isCur ? 'true' : undefined}
                      onClick={() => setSelectedId(row.id)}
                    >
                      <span className="af-erow-title">{row.title}</span>
                      {rowKind === 'manual' && <span className="af-badge">By hand</span>}
                      {rowKind === 'custom' && <span className="af-ct-yours">Yours</span>}
                      {isNestedBox && (
                        <span className="af-badge af-badge--nested">
                          <NestedLayersIcon size={12} />
                          <span>
                            {rowKind === 'workflow' && nestedWf
                              ? `Workflow (${nestedWf.steps?.length || 0} lessons)`
                              : 'Workflow'}
                          </span>
                        </span>
                      )}
                      {warn && (
                        <span className="af-erow-warn-line">
                          <i className="bi bi-exclamation-triangle" aria-hidden="true" />
                          <span>{warn.message}</span>
                        </span>
                      )}
                    </button>

                    {rowKind === 'workflow' && nestedWf && (
                      <button
                        type="button"
                        className="af-rail-row-chev"
                        aria-expanded={previewOpen}
                        aria-label={`${previewOpen ? 'Hide' : 'Show'} lessons in ${row.title}`}
                        onClick={() =>
                          setExpandedNested((prev) => ({ ...prev, [row.id]: !prev[row.id] }))
                        }
                      >
                        <i className={`bi bi-chevron-${previewOpen ? 'up' : 'down'}`} aria-hidden="true" />
                      </button>
                    )}

                    {!readOnly && (rowKind === '' ? (
                      <button
                        type="button"
                        role="switch"
                        aria-checked={row.enabled}
                        aria-label={`Include ${row.title}`}
                        className={`af-switch${row.enabled ? ' is-on' : ''}`}
                        onClick={() => toggleStep(row.id, !row.enabled)}
                      >
                        <span className="af-switch-thumb" />
                      </button>
                    ) : (
                      <Button
                        tier="link"
                        size="sm"
                        aria-label={`Remove ${row.title}`}
                        onClick={() => removeCustomStep(row.id)}
                      >
                        Remove
                      </Button>
                    ))}
                  </div>

                  {rowKind === 'workflow' && nestedWf && previewOpen && (
                    <div className="af-erow-nested-preview" aria-label={`Lessons inside ${nestedWf.name}`}>
                      <div className="af-erow-nested-head">
                        <span>{`Read-only preview of ${nestedWf.name}`}</span>
                        <Button
                          tier="link"
                          size="sm"
                          onClick={() => onOpenEditor?.(nestedWf.id)}
                        >
                          Open this workflow
                        </Button>
                      </div>
                      <ul className="af-erow-nested-list">
                        {(nestedWf.steps || []).map((st) => {
                          const label =
                            st.title ||
                            WORKFLOWS[nestedWf.base]?.sections?.find((s) => s.id === st.id)?.title ||
                            (st.kind === 'workflow' && st.workflow_id ? wfById.get(st.workflow_id)?.name : null) ||
                            st.id;
                          return <li key={st.id}>{label}</li>;
                        })}
                      </ul>
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          {!readOnly && (
            <div className="af-wf-steps-foot">
              <div className="af-wf-steps-foot-btns">
                <Button
                  tier="secondary"
                  size="sm"
                  disabled={disabledRegularSteps.length === 0}
                  onClick={() => setAddPanel((v) => (v === 'builtin' ? null : 'builtin'))}
                >
                  Add a built-in step
                </Button>
                <Button
                  tier="secondary"
                  size="sm"
                  onClick={handleAddManualStep}
                >
                  Add a step by hand
                </Button>
                {customToolsEnabled && (
                  <Button
                    tier="secondary"
                    size="sm"
                    onClick={() => setAddPanel((v) => (v === 'custom' ? null : 'custom'))}
                  >
                    Your own step
                  </Button>
                )}
                <Button
                  tier="secondary"
                  size="sm"
                  onClick={() => setAddPanel((v) => (v === 'workflow' ? null : 'workflow'))}
                >
                  Add another workflow
                </Button>
              </div>

              {addPanel === 'custom' && customToolsEnabled && (
                <div className="af-wf-add-wf-list" aria-label="Add your own step">
                  <div className="af-wf-add-wf-item">
                    <div className="af-wf-add-wf-copy">
                      <strong>New empty step</strong>
                      <span>Start a custom step for your own tools</span>
                    </div>
                    <Button tier="secondary" size="sm" onClick={() => handleAddOwnStep(null)}>
                      Add
                    </Button>
                  </div>
                  {customSteps.map((tmpl) => (
                    <div key={tmpl.id} className="af-wf-add-wf-item">
                      <div className="af-wf-add-wf-copy">
                        <strong>{tmpl.title}</strong>
                        <span>{tmpl.note || `${Array.isArray(tmpl.tools) ? tmpl.tools.length : 0} tools (copies from Library)`}</span>
                      </div>
                      <Button tier="secondary" size="sm" onClick={() => handleAddOwnStep(tmpl)}>
                        Add copy
                      </Button>
                    </div>
                  ))}
                </div>
              )}

              {addPanel === 'builtin' && disabledRegularSteps.length > 0 && (
                <div className="af-wf-add-picker">
                  {disabledRegularSteps.map((s) => (
                    <Button
                      key={s.id}
                      tier="secondary"
                      size="sm"
                      onClick={() => {
                        toggleStep(s.id, true);
                        showAddedStep(s.id);
                      }}
                    >
                      {s.title}
                    </Button>
                  ))}
                </div>
              )}

              {addPanel === 'workflow' && (
                <div className="af-wf-add-wf-list" aria-label="Add another workflow">
                  {disabledBuiltInNestedSteps.map((s) => (
                    <div key={s.id} className="af-wf-add-wf-item">
                      <div className="af-wf-add-wf-copy">
                        <strong>{s.title}</strong>
                        <span>Built-in handoff to child targets</span>
                      </div>
                      <Button
                        tier="secondary"
                        size="sm"
                        onClick={() => {
                          toggleStep(s.id, true);
                          showAddedStep(s.id);
                        }}
                      >
                        Add
                      </Button>
                    </div>
                  ))}

                  {workflowCandidates.length === 0 ? (
                    <p className="af-wf-insp-note">
                      No other custom workflows yet. Clone a workflow first to place it inside this one.
                    </p>
                  ) : (
                    workflowCandidates.map(({ wf, reason }) => (
                      <div
                        key={wf.id}
                        className={`af-wf-add-wf-item${reason ? ' is-disabled' : ''}`}
                      >
                        <div className="af-wf-add-wf-copy">
                          <strong>{wf.name}</strong>
                          <span>
                            {reason || `${wf.steps?.length || 0} lessons · runs on this same target`}
                          </span>
                        </div>
                        <Button
                          tier="secondary"
                          size="sm"
                          disabled={Boolean(reason)}
                          onClick={() => handleAddNestedWorkflow(wf)}
                        >
                          Add
                        </Button>
                      </div>
                    ))
                  )}
                </div>
              )}
            </div>
          )}
        </section>

        <aside className="af-wf-inspector" aria-label="Step details">
          {selectedRow && (
            <>
              <div className="af-wf-insp-head">
                <h2>{selectedRow.title}</h2>
                {!readOnly && (
                  <div className="af-wf-insp-move">
                    <Button
                      tier="secondary"
                      size="sm"
                      disabled={selectedIdx <= 0}
                      onClick={() => moveStepBy(selectedRow.id, -1)}
                    >
                      Move up
                    </Button>
                    <Button
                      tier="secondary"
                      size="sm"
                      disabled={selectedIdx < 0 || selectedIdx >= rows.length - 1}
                      onClick={() => moveStepBy(selectedRow.id, 1)}
                    >
                      Move down
                    </Button>
                  </div>
                )}
              </div>

              {selectedWarning && (
                <Callout tone="warning" compact>
                  <div className="af-wf-warn-fix">
                    <span>{selectedWarning.message}</span>
                    {!readOnly && selectedWarning.missingProviderId && (
                      <Button
                        tier="secondary"
                        size="sm"
                        onClick={() =>
                          turnOnMissingProvider(
                            selectedWarning.missingProviderId,
                            selectedRow.id
                          )
                        }
                      >
                        {`Turn on ${selectedWarning.missingProviderTitle}`}
                      </Button>
                    )}
                  </div>
                </Callout>
              )}

              <div className="af-wf-insp-kv">
                <div className="af-wf-insp-row">
                  <label htmlFor="wf-step-parent" className="af-wf-insp-label">
                    Sits under
                  </label>
                  {readOnly ? (
                    <span className="af-wf-insp-val">
                      {selectedRow.parent
                        ? rows.find((r) => r.id === selectedRow.parent)?.title || selectedRow.parent
                        : 'Nothing, it is a main step'}
                    </span>
                  ) : (
                    <select
                      id="wf-step-parent"
                      aria-label="Move under"
                      className="af-input af-wf-select"
                      value={selectedRow.parent || ''}
                      onChange={(e) => setStepParent(selectedRow.id, e.target.value || null)}
                    >
                      <option value="">Nothing, it is a main step</option>
                      {validParentsForSelected.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.title}
                        </option>
                      ))}
                    </select>
                  )}
                </div>

                {selectedBaseSec && (
                  <>
                    <div className="af-wf-insp-row">
                      <span className="af-wf-insp-label">Needs</span>
                      <div className="af-wf-insp-val">
                        {selectedNeedsMeta ? (
                          <>
                            <div>{selectedNeedsMeta.label}</div>
                            {selectedNeedsProviders.length > 0 && (
                              <div className="af-wf-insp-sub">
                                {`Found by ${selectedNeedsProviders.map((p) => p.title).join(', ')}.`}
                              </div>
                            )}
                          </>
                        ) : (
                          <span>Nothing, always open</span>
                        )}
                      </div>
                    </div>

                    <div className="af-wf-insp-row">
                      <span className="af-wf-insp-label">Gives</span>
                      <span className="af-wf-insp-val">
                        {selectedGivesLabels.length > 0
                          ? selectedGivesLabels.join(', ')
                          : selectedBaseSec.headlineMetric?.unit || 'Results'}
                      </span>
                    </div>
                  </>
                )}

                {selectedKind === 'manual' && (
                  <div className="af-wf-insp-row">
                    <span className="af-wf-insp-label">Type</span>
                    <span className="af-wf-insp-val">Step by hand (finished with Mark as done)</span>
                  </div>
                )}

                {selectedKind === 'workflow' && (
                  <div className="af-wf-insp-row">
                    <span className="af-wf-insp-label">Workflow</span>
                    <div className="af-wf-insp-val">
                      <div>{selectedNestedWf?.name || selectedRow.workflow_id}</div>
                      {selectedNestedWf && (
                        <Button
                          tier="secondary"
                          size="sm"
                          onClick={() => onOpenEditor?.(selectedNestedWf.id)}
                        >
                          Open this workflow
                        </Button>
                      )}
                    </div>
                  </div>
                )}
              </div>

              {!readOnly && (
                <div className="af-wf-insp-field">
                  <label htmlFor="wf-step-title" className="af-wf-insp-label">
                    Step title
                  </label>
                  <input
                    id="wf-step-title"
                    type="text"
                    maxLength={36}
                    className="af-input"
                    value={selectedRow.title}
                    onChange={(e) => setStepTitle(selectedRow.id, e.target.value)}
                  />
                </div>
              )}

              {(selectedKind === 'manual' || selectedKind === 'custom') && (() => {
                const effCat = isValidLessonCategory(selectedRow.category)
                  ? selectedRow.category
                  : defaultCategoryForBase(baseKey);
                const catMeta = categoryInfo(effCat);
                return (
                  <div className="af-wf-insp-field">
                    <label htmlFor="wf-step-category" className="af-wf-insp-label">
                      Category
                    </label>
                    <select
                      id="wf-step-category"
                      aria-label="Category"
                      className="af-input af-wf-select"
                      disabled={readOnly}
                      value={effCat}
                      onChange={(e) => setStepCategory(selectedRow.id, e.target.value)}
                    >
                      {LESSON_CATEGORY_LIST.map((c) => (
                        <option key={c.key} value={c.key}>{c.name}</option>
                      ))}
                    </select>
                    {catMeta && <span className="af-wf-insp-note">{catMeta.meaning}</span>}
                  </div>
                );
              })()}

              {(selectedKind === 'manual' || selectedKind === 'custom') && (
                <div className="af-wf-insp-field">
                  <label htmlFor="wf-step-note" className="af-wf-insp-label">
                    {selectedKind === 'custom' ? 'Step note (plain text)' : 'Instructions (plain text)'}
                  </label>
                  <textarea
                    id="wf-step-note"
                    rows={selectedKind === 'custom' ? 3 : 5}
                    maxLength={MAX_MANUAL_NOTE_LEN}
                    disabled={readOnly}
                    className="af-input af-wf-note-input"
                    placeholder={selectedKind === 'custom' ? 'Optional note about what this step checks.' : 'Write what to check by hand.'}
                    value={selectedRow.note || ''}
                    onChange={(e) => setStepNote(selectedRow.id, e.target.value)}
                  />
                  <span className="af-wf-insp-note">
                    {`${(selectedRow.note || '').length} / ${MAX_MANUAL_NOTE_LEN} characters. Shown as plain text (no Markdown, HTML, or links).`}
                  </span>
                </div>
              )}

              {customToolsEnabled && (selectedKind === 'custom' || selectedKind === '') && (() => {
                const field = selectedKind === 'custom' ? 'tools' : 'own_tools';
                const attached = Array.isArray(selectedRow[field]) ? selectedRow[field] : [];
                const attachedIds = new Set(attached.map((t) => t.tool_id));
                const fittingChoices = customTools.filter(
                  (t) => toolFitsWorkflow(t, baseKey) && !attachedIds.has(t.id)
                );
                return (
                  <div className="af-wf-insp-field" data-testid="editor-own-tools">
                    <div className="af-wf-insp-label">Your own tools in this step</div>
                    {attached.length > 0 && (
                      <div className="d-flex flex-column gap-2">
                        {attached.map((ref) => {
                          const tObj = toolById.get(ref.tool_id);
                          return (
                            <div key={ref.tool_id} className="af-ct-editor-tool">
                              <div className="af-ct-editor-tool-head">
                                <span className="af-ct-editor-tool-name">
                                  <span>{tObj?.spec?.name || tObj?.slug || ref.tool_id}</span>
                                  <span className="af-ct-yours">Yours</span>
                                </span>
                                {!readOnly && (
                                  <Button
                                    tier="link"
                                    size="sm"
                                    onClick={() => removeCustomToolFromStep(selectedRow.id, ref.tool_id)}
                                  >
                                    Remove
                                  </Button>
                                )}
                              </div>
                              <OwnToolSettings
                                tool={tObj}
                                settings={ref.settings}
                                readOnly={readOnly}
                                onChange={(key, val) =>
                                  updateCustomToolSettingInStep(selectedRow.id, ref.tool_id, key, val)
                                }
                              />
                            </div>
                          );
                        })}
                      </div>
                    )}
                    {!readOnly && (
                      <select
                        aria-label="Add your own tool"
                        className="af-input af-wf-select"
                        value=""
                        disabled={fittingChoices.length === 0}
                        onChange={(e) => {
                          if (e.target.value) addCustomToolToStep(selectedRow.id, e.target.value);
                        }}
                      >
                        <option value="">
                          {fittingChoices.length > 0
                            ? 'Add your own tool...'
                            : `No more tools fit ${baseLabel} workflows`}
                        </option>
                        {fittingChoices.map((t) => (
                          <option key={t.id} value={t.id}>
                            {t.spec?.name || t.slug}
                          </option>
                        ))}
                      </select>
                    )}
                  </div>
                );
              })()}

              {selectedTools.length > 0 && (
                <div className="af-wf-insp-field">
                  <div className="af-wf-insp-label">Tools in this step</div>
                  <div className="af-wf-tools-list">
                    {selectedTools.map((tool) => {
                      const isChecked = !(selectedRow.off_tools || []).includes(tool.key);
                      return (
                        <label key={tool.key} className="af-wf-tool-check">
                          <input
                            type="checkbox"
                            disabled={readOnly}
                            checked={isChecked}
                            onChange={(e) =>
                              toggleToolInStep(selectedRow.id, tool.key, e.target.checked)
                            }
                          />
                          <span>{tool.name}</span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              )}

              {childWorkflowBase && (
                <div className="af-wf-insp-field">
                  <label htmlFor="wf-child-uses" className="af-wf-insp-label">
                    Uses
                  </label>
                  <select
                    id="wf-child-uses"
                    className="af-input af-wf-select"
                    disabled={readOnly}
                    value={selectedRow.workflow_id || ''}
                    onChange={(e) => setStepChildWorkflow(selectedRow.id, e.target.value || null)}
                  >
                    <option value="">
                      {`${childWorkflowBase === 'wildcard' ? 'Wildcard' : 'URL'} (default)`}
                    </option>
                    {matchingChildWorkflows.map(({ wf, reason }) => (
                      <option key={wf.id} value={wf.id} disabled={Boolean(reason)}>
                        {reason ? `${wf.name} (${reason})` : wf.name}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {!isBaseView && (
                <div className="af-wf-insp-name">
                  <label htmlFor="wf-name-input" className="af-wf-insp-label">
                    Workflow name
                  </label>
                  <input
                    id="wf-name-input"
                    type="text"
                    maxLength={60}
                    disabled={readOnly}
                    className="af-input"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                  <p className="af-wf-insp-note">
                    {`Works on ${baseLabel.toLowerCase()} targets. You can choose this workflow when you add one, or switch an existing target to it.`}
                    {baseKey === 'wildcard'
                      ? ' Auto scan skips the steps and tools you turn off and keeps the standard order.'
                      : ''}
                  </p>
                </div>
              )}
            </>
          )}
        </aside>
      </div>
      )}
    </div>
  );
}
