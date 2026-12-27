import React, { useEffect, useMemo, useState } from 'react';
import { Button, Callout, TreeGuides, useTypedForm, useUnsavedGuard } from '../components/ui';
import { showToast } from '../components/ui/ToastProvider';
import { TARGET_TYPES } from '../data/targetTypes';
import { TOOL_NAMES } from '../data/toolNames';
import { WORKFLOWS } from './sections';
import { dataKeyMeta, sectionGivesKeys } from './sections/dataKeys';
import { computeTreeGuides, placementsFor, providersForDataKey } from './sections/derive';
import {
  buildDefaultStepsFromBase,
  buildWorkflowExportPayload,
  validateCustomWorkflowDraft,
} from './sections/customWorkflow';
import { useWorkspace } from './WorkspaceContext';

function downloadWorkflowJson(draft) {
  const payload = buildWorkflowExportPayload(draft);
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
 * Board 8: Custom workflow editor (#/workflows/<id>) and read-only base viewer (#/workflows/base-<key>).
 * Supports step toggles, drag-and-drop + keyboard reorder/nesting, per-tool checkboxes,
 * child workflow "Uses" selector, missing-dependency 1-click fix, and JSON export.
 */
export default function WorkflowEditorPage({ workflowId, onBack, onOpenEditor }) {
  const ws = useWorkspace();
  const customWorkflows = useMemo(
    () => (Array.isArray(ws.customWorkflows) ? ws.customWorkflows : []),
    [ws.customWorkflows]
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
  const [showAddStep, setShowAddStep] = useState(false);
  const [showAddWorkflow, setShowAddWorkflow] = useState(false);

  // Hydrate editor rows from saved workflow or base workflow.
  useEffect(() => {
    if (!baseWf) return;
    if (isBaseView) {
      const rec = TARGET_TYPES.find((t) => t.workflow === baseWf.workflow);
      loadName(rec ? rec.label : baseWf.workflow);
      const defaults = buildDefaultStepsFromBase(baseWf.workflow).map((s) => ({
        ...s,
        enabled: true,
      }));
      loadRows(defaults);
      setSelectedId(defaults[0]?.id || null);
      return;
    }
    if (!savedWf) return;

    loadName(savedWf.name || '');
    const savedMap = new Map((savedWf.steps || []).map((s, idx) => [s.id, { ...s, order: idx }]));
    const baseById = new Map(baseWf.sections.map((s) => [s.id, s]));

    // Enabled steps in their saved order, followed by disabled base steps in base order
    // (or interleaved cleanly: keep enabled in exact saved order, disabled right after).
    const enabledList = [];
    for (const s of savedWf.steps || []) {
      const baseSec = baseById.get(s.id);
      if (!baseSec) continue;
      enabledList.push({
        id: baseSec.id,
        parent: s.parent || null,
        title: s.title || baseSec.title,
        off_tools: Array.isArray(s.off_tools) ? [...s.off_tools] : [],
        workflow_id: s.workflow_id || null,
        enabled: true,
      });
    }
    const disabledList = baseWf.sections
      .filter((s) => !savedMap.has(s.id))
      .map((s) => ({
        id: s.id,
        parent: s.parent || null,
        title: s.title,
        off_tools: [],
        workflow_id: null,
        enabled: false,
      }));

    // Merge into display list keeping original order when nothing was reordered,
    // or enabled first + disabled available under switches.
    const merged = [];
    let enabledCursor = 0;
    const emitted = new Set();
    for (const baseSec of baseWf.sections) {
      if (savedMap.has(baseSec.id)) {
        if (enabledCursor < enabledList.length) {
          const item = enabledList[enabledCursor++];
          merged.push(item);
          emitted.add(item.id);
        }
      } else {
        const dis = disabledList.find((d) => d.id === baseSec.id);
        if (dis && !emitted.has(dis.id)) {
          merged.push(dis);
          emitted.add(dis.id);
        }
      }
    }
    while (enabledCursor < enabledList.length) {
      const item = enabledList[enabledCursor++];
      if (!emitted.has(item.id)) {
        merged.push(item);
        emitted.add(item.id);
      }
    }

    loadRows(merged);
    setSelectedId((prev) => (prev && merged.some((r) => r.id === prev) ? prev : merged[0]?.id || null));
  }, [baseWf, isBaseView, savedWf, loadName, loadRows]);

  const baseById = useMemo(
    () => new Map((baseWf?.sections || []).map((s) => [s.id, s])),
    [baseWf]
  );

  const enabledSteps = useMemo(
    () =>
      rows
        .filter((r) => r.enabled)
        .map((r) => ({
          id: r.id,
          parent: r.parent || null,
          title: r.title,
          off_tools: r.off_tools || [],
          workflow_id: r.workflow_id || null,
        })),
    [rows]
  );

  const validation = useMemo(
    () => (baseKey ? validateCustomWorkflowDraft(baseKey, enabledSteps, name) : { valid: false, errors: [], warnings: [] }),
    [baseKey, enabledSteps, name]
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
    setSaving(true);
    setSaveError('');
    try {
      const stepsPayload = enabledSteps.map((s) => {
        const baseSec = baseById.get(s.id);
        const entry = { id: s.id, parent: s.parent || null };
        if (s.title && baseSec && s.title.trim() !== baseSec.title) {
          entry.title = s.title.trim();
        }
        if (Array.isArray(s.off_tools) && s.off_tools.length > 0) {
          entry.off_tools = s.off_tools;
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
  const selectedBaseSec = selectedRow ? baseById.get(selectedRow.id) : null;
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

  const turnOnMissingProvider = (providerId, beforeStepId) => {
    if (readOnly || !providerId) return;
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
    for (let i = 0; i < selectedIdx; i++) {
      const r = rows[i];
      if (!r.enabled) continue;
      const d = r.parent && depths.has(r.parent) ? depths.get(r.parent) + 1 : 1;
      depths.set(r.id, d);
      if (d < 3) out.push(r);
    }
    return out;
  }, [rows, selectedRow, selectedIdx]);

  const disabledRegularSteps = rows.filter(
    (r) => !r.enabled && baseById.get(r.id)?.kind !== 'workflow'
  );
  const workflowStepOptions = rows.filter(
    (r) => !r.enabled && baseById.get(r.id)?.kind === 'workflow'
  );
  const canAddWholeWorkflow = baseKey === 'company' || baseKey === 'wildcard';

  const selectedTools = useMemo(() => {
    if (!selectedBaseSec) return [];
    const out = [];
    const seen = new Set();
    for (const p of placementsFor(selectedBaseSec, { includeSteps: true })) {
      // Parts of one pipeline card (consolidate, then probe) always run together.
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
    ? customWorkflows.filter((w) => w.base === childWorkflowBase && w.id !== savedWf?.id)
    : [];

  // Below every hook: the workflows can arrive after the page has opened.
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
    <div className="af-wf-page">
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
              : `Cloned from ${baseLabel}. ${enabledSteps.length} of ${rows.length} steps on. The original never changes.`}
          </p>
        </div>

        <div className="af-wf-editor-actions">
          <Button
            tier="secondary"
            size="lg"
            onClick={() => downloadWorkflowJson({ name, base: baseKey, steps: enabledSteps })}
          >
            Export
          </Button>
          {isBaseView ? (
            <Button
              tier="primary"
              size="lg"
              busy={saving}
              busyLabel="Cloning\u2026"
              onClick={handleCloneFromBaseView}
            >
              Clone
            </Button>
          ) : (
            <Button
              tier="primary"
              size="lg"
              busy={saving}
              busyLabel="Saving\u2026"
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

          <div className="af-wf-steps-list" role="list">
            {rows.map((row) => {
              const baseSec = baseById.get(row.id);
              const isCur = selectedRow?.id === row.id;
              const guides = guideMap.get(row.id)?.guides || [];
              const warn = row.enabled ? warningByStepId.get(row.id) : null;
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
                  className={`af-erow${isCur ? ' is-cur' : ''}${!row.enabled ? ' is-off' : ''}${warn ? ' has-warn' : ''}`}
                >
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
                    {baseSec?.kind === 'workflow' && (
                      <span className="af-badge">Workflow</span>
                    )}
                    {warn && (
                      <span className="af-erow-warn-line">
                        <i className="bi bi-exclamation-triangle" aria-hidden="true" />
                        <span>{warn.message}</span>
                      </span>
                    )}
                  </button>

                  {!readOnly && (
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
                  onClick={() => {
                    setShowAddStep((v) => !v);
                    setShowAddWorkflow(false);
                  }}
                >
                  Add a step
                </Button>
                {canAddWholeWorkflow && (
                  <Button
                    tier="secondary"
                    size="sm"
                    disabled={workflowStepOptions.length === 0}
                    onClick={() => {
                      setShowAddWorkflow((v) => !v);
                      setShowAddStep(false);
                    }}
                  >
                    Add a whole workflow
                  </Button>
                )}
              </div>

              {showAddStep && disabledRegularSteps.length > 0 && (
                <div className="af-wf-add-picker">
                  {disabledRegularSteps.map((s) => (
                    <Button
                      key={s.id}
                      tier="secondary"
                      size="sm"
                      onClick={() => {
                        toggleStep(s.id, true);
                        setSelectedId(s.id);
                        setShowAddStep(false);
                      }}
                    >
                      {s.title}
                    </Button>
                  ))}
                </div>
              )}

              {showAddWorkflow && workflowStepOptions.length > 0 && (
                <div className="af-wf-add-picker">
                  {workflowStepOptions.map((s) => (
                    <Button
                      key={s.id}
                      tier="secondary"
                      size="sm"
                      onClick={() => {
                        toggleStep(s.id, true);
                        setSelectedId(s.id);
                        setShowAddWorkflow(false);
                      }}
                    >
                      {s.title}
                    </Button>
                  ))}
                </div>
              )}
            </div>
          )}
        </section>

        <aside className="af-wf-inspector" aria-label="Step details">
          {selectedRow && selectedBaseSec && (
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
                    {matchingChildWorkflows.map((w) => (
                      <option key={w.id} value={w.id}>
                        {w.name}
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
    </div>
  );
}
