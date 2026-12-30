import React, { useMemo, useRef, useState } from 'react';
import { AppModal, Button, Callout, TreeGuides, confirmDialog } from '../components/ui';
import { showToast } from '../components/ui/ToastProvider';
import { useAuth } from '../contexts/AuthContext';
import { PLANNED_TARGET_TYPES, TARGET_TYPES } from '../data/targetTypes';
import { countOf, formatCount } from '../utils/formatters';
import { WORKFLOWS, getSection } from './sections';
import { givesLabel } from './shared/customToolHelpers';
import {
  buildDefaultStepsFromBase,
  buildWorkflowExportPayload,
  parseImportedWorkflowJson,
} from './sections/customWorkflow';
import NewWorkflowModal from './NewWorkflowModal';
import { useWorkspace } from './WorkspaceContext';

const BASE_PREVIEWS = {
  company: {
    footer: '11 steps · opens the Wildcard and URL workflows',
    preview: [
      { label: 'ASN and network ranges', child: 'Live web servers (on-prem)' },
      { label: 'Consolidate root domains', child: 'Wildcard workflow', isWorkflow: true },
      { label: 'Full attack surface', child: null },
    ],
  },
  wildcard: {
    footer: '10 steps · opens the URL workflow',
    preview: [
      { label: 'Subdomain scraping', child: null },
      { label: 'Consolidate and probe, round 1', child: 'Brute force' },
      { label: 'Decision point', child: 'URL workflow', isWorkflow: true },
    ],
  },
  url: {
    footer: '24 steps · ends with a threat model',
    preview: [
      { label: 'Starting point', child: null },
      { label: 'Target URL endpoints', child: 'Hidden vectors: chunking' },
      { label: 'Consolidate attack vectors', child: 'Cross-site scripting' },
    ],
  },
};

function downloadWorkflowJson(wf, allCustomWorkflows, allCustomTools = []) {
  const payload = buildWorkflowExportPayload(wf, allCustomWorkflows, allCustomTools);
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const slug = String(wf.name || 'workflow')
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
 * Board 7: Workflows catalog page (#/workflows).
 * Lists Ready to use base methodologies, Yours (saved custom workflows),
 * Under construction planned types, and JSON workflow import/export.
 */
export default function WorkflowsPage({ onOpenEditor }) {
  const ws = useWorkspace();
  const { isAdmin, customToolsEnabled } = useAuth();
  const customWorkflows = useMemo(
    () => (Array.isArray(ws.customWorkflows) ? ws.customWorkflows : []),
    [ws.customWorkflows]
  );
  const customTools = useMemo(
    () => (Array.isArray(ws.customTools) ? ws.customTools : []),
    [ws.customTools]
  );

  const fileInputRef = useRef(null);
  const [creating, setCreating] = useState(false);
  const [cloningBase, setCloningBase] = useState(null);
  const [importing, setImporting] = useState(false);
  const [importNotice, setImportNotice] = useState('');
  const [importError, setImportError] = useState('');
  const [pendingV3Import, setPendingV3Import] = useState(null); // { text, parsed }

  const handleClone = async (baseKey, baseLabel) => {
    if (cloningBase) return;
    setCloningBase(baseKey);
    setImportError('');
    try {
      const steps = buildDefaultStepsFromBase(baseKey).map((s) => ({
        id: s.id,
        parent: s.parent,
      }));
      const res = await fetch('/api/workflows', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: `${baseLabel} copy`,
          base: baseKey,
          steps,
        }),
      });
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(text || `Clone failed (${res.status})`);
      }
      const created = await res.json();
      await ws.fetchCustomWorkflows?.();
      showToast({ variant: 'success', title: `Cloned ${baseLabel} workflow` });
      onOpenEditor?.(created.id);
    } catch (err) {
      setImportError(err?.message || 'Could not clone workflow.');
    } finally {
      setCloningBase(null);
    }
  };

  const handleDelete = async (wf) => {
    const ok = await confirmDialog({
      title: `Delete "${wf.name}"?`,
      message:
        wf.usage_count > 0
          ? `${formatCount(wf.usage_count)} ${wf.usage_count === 1 ? 'target uses' : 'targets use'} this workflow. Deleting it switches them back to the default workflow. No scan results are deleted.`
          : 'This removes the custom workflow. No scan results are deleted.',
      confirmLabel: 'Delete workflow',
      cancelText: 'Cancel',
      variant: 'danger',
    });
    if (!ok) return;
    try {
      const res = await fetch(`/api/workflows/${wf.id}`, { method: 'DELETE' });
      if (!res.ok) {
        let msg = '';
        const ct = res.headers?.get?.('content-type') || '';
        if (ct.includes('application/json')) {
          const errData = await res.json().catch(() => null);
          msg = errData?.message || '';
        } else {
          msg = await res.text().catch(() => '');
        }
        throw new Error(msg || `Delete failed (${res.status})`);
      }
      await Promise.all([ws.fetchCustomWorkflows?.(), ws.fetchScopeTargets?.()]);
      showToast({ variant: 'success', title: `Deleted "${wf.name}"` });
    } catch (err) {
      showToast({ variant: 'danger', title: err?.message || 'Could not delete workflow' });
    }
  };

  const executeImportRequest = async (text, parsed) => {
    setImporting(true);
    setImportError('');
    setImportNotice('');
    try {
      const res = await fetch('/api/workflows/import', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: text,
      });
      if (!res.ok) {
        const msg = await res.text().catch(() => '');
        throw new Error(msg || `Import failed (${res.status})`);
      }
      const data = await res.json();
      const created = data?.workflow || data;
      const importedCount = Array.isArray(data?.workflows) ? data.workflows.length : 1;
      await Promise.all([ws.fetchCustomWorkflows?.(), ws.fetchCustomTools?.()]);

      const dropped = Array.isArray(data?.dropped_ids) ? data.dropped_ids : parsed.droppedIds;
      const resetIds = Array.isArray(data?.reset_child_ids) ? data.reset_child_ids : parsed.resetChildIds;
      const changes = [];
      if (dropped.length > 0) {
        changes.push(`Dropped unknown step IDs: ${dropped.join(', ')}.`);
      }
      if (resetIds.length > 0) {
        const titles = resetIds.map((id) => getSection(parsed.draft.base, id)?.title || id);
        changes.push(`The child workflow is not on this install, so these steps use the default: ${titles.join(', ')}.`);
      }
      if (changes.length > 0) {
        const notice = [`Imported "${created.name}".`, ...changes].join(' ');
        setImportNotice(notice);
        showToast({ variant: 'warning', title: notice });
      } else {
        showToast({
          variant: 'success',
          title: importedCount > 1
            ? `Imported "${created.name}" and ${importedCount - 1} nested ${importedCount - 1 === 1 ? 'workflow' : 'workflows'}`
            : `Imported "${created.name}"`,
        });
      }
      setPendingV3Import(null);
      onOpenEditor?.(created.id);
    } catch (err) {
      setImportError(err?.message || 'Could not import workflow.');
    } finally {
      setImporting(false);
    }
  };

  const handleImportFile = async (e) => {
    const file = e.target.files?.[0];
    if (e.target) e.target.value = '';
    if (!file) return;

    setImportError('');
    setImportNotice('');
    try {
      const text = await file.text();
      const parsed = parseImportedWorkflowJson(text, customWorkflows);
      if (!parsed.ok) {
        setImportError(parsed.error);
        return;
      }

      // Version 3 files carrying custom tools show every image, command, and gives BEFORE anything is saved or pulled.
      if (Array.isArray(parsed.bundledTools) && parsed.bundledTools.length > 0) {
        setPendingV3Import({ text, parsed });
        return;
      }

      await executeImportRequest(text, parsed);
    } catch (err) {
      setImportError(err?.message || 'Could not import workflow.');
    }
  };

  const baseLabelOf = (baseKey) => {
    const rec = TARGET_TYPES.find((t) => t.workflow === baseKey);
    return rec ? rec.label : baseKey;
  };

  return (
    <div className="af-wf-page">
      <header className="af-wf-head">
        <div>
          <h1 id="af-section-title" tabIndex={-1}>
            Workflows
          </h1>
          <p className="af-wf-lead">
            Each workflow is one bug bounty methodology. Use it as it is, clone it and make it yours, start an empty one, or place it inside another one.
          </p>
        </div>
        <div className="af-wf-editor-actions">
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json"
            className="visually-hidden"
            aria-label="Choose workflow JSON file to import"
            onChange={handleImportFile}
          />
          <Button tier="primary" size="lg" onClick={() => setCreating(true)}>
            New workflow
          </Button>
          <Button
            tier="secondary"
            size="lg"
            busy={importing}
            busyLabel="Importing…"
            onClick={() => fileInputRef.current?.click()}
          >
            Import a workflow
          </Button>
          {customToolsEnabled && (
            <a className="af-ui-btn af-ui-btn--secondary af-ui-btn--lg" href="#/library">
              Library
            </a>
          )}
        </div>
      </header>

      {importError && (
        <Callout tone="danger" compact>
          {importError}
        </Callout>
      )}
      {importNotice && (
        <Callout tone="warning" compact>
          {importNotice}
        </Callout>
      )}

      <section className="af-wf-section" aria-label="Ready to use">
        <h2>Ready to use</h2>
        <div className="af-wf-grid">
          {TARGET_TYPES.map((rec) => {
            const wfKey = rec.workflow;
            const meta = BASE_PREVIEWS[wfKey];
            return (
              <article key={rec.id} className="af-wfcard">
                <div className="af-wfcard-head">
                  <h3>{rec.label}</h3>
                  <p className="af-wfcard-desc">{rec.oneLine}</p>
                </div>

                {meta && (
                  <div className="af-wfcard-tree" aria-hidden="true">
                    {meta.preview.map((row) => (
                      <div key={row.label} className="af-wfcard-tree-group">
                        <div className="af-wfcard-tree-parent">{row.label}</div>
                        {row.child && (
                          <div className="af-wfcard-tree-child">
                            <TreeGuides guides={['e']} />
                            <span>{row.child}</span>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                <div className="af-wfcard-meta">{meta?.footer || ''}</div>

                <div className="af-wfcard-actions">
                  <Button
                    tier="secondary"
                    size="sm"
                    onClick={() => onOpenEditor?.(`base-${wfKey}`)}
                  >
                    View steps
                  </Button>
                  <Button
                    tier="secondary"
                    size="sm"
                    busy={cloningBase === wfKey}
                    busyLabel="Cloning…"
                    onClick={() => handleClone(wfKey, rec.label)}
                  >
                    Clone
                  </Button>
                </div>
              </article>
            );
          })}
        </div>
      </section>

      <section className="af-wf-section" aria-label="Yours">
        <h2>Yours</h2>
        {customWorkflows.length === 0 ? (
          <div className="af-wf-empty">
            No custom workflows yet. Start a new one, clone one above, or import a workflow JSON file.
          </div>
        ) : (
          <div className="af-wf-yours">
            {customWorkflows.map((wf) => {
              const totalBaseSteps = WORKFLOWS[wf.base]?.sections?.length || 0;
              const onCount = Array.isArray(wf.steps) ? wf.steps.length : 0;
              // Steps by hand and nested workflows are not part of the original's step count.
              const stepsText = onCount === 0 || wf.steps.some((s) => s.kind)
                ? countOf(onCount, 'steps')
                : `${onCount} of ${totalBaseSteps} steps`;
              const usedText =
                wf.usage_count === 1
                  ? 'used by 1 target'
                  : `used by ${countOf(wf.usage_count || 0, 'targets')}`;
              return (
                <div key={wf.id} className="af-wf-row">
                  <div className="af-wf-row-main">
                    <div className="af-wf-row-name">{wf.name}</div>
                    <div className="af-wf-row-sub">
                      {`For ${baseLabelOf(wf.base)} targets · ${stepsText} · ${usedText}`}
                      {Array.isArray(wf.used_in) && wf.used_in.length > 0
                        ? ` · inside ${wf.used_in.join(', ')}`
                        : ''}
                    </div>
                  </div>
                  <div className="af-wf-row-actions">
                    <Button
                      tier="secondary"
                      size="sm"
                      onClick={() => onOpenEditor?.(wf.id)}
                    >
                      {wf.can_edit !== false ? 'Edit' : 'View'}
                    </Button>
                    <Button
                      tier="secondary"
                      size="sm"
                      onClick={() => downloadWorkflowJson(wf, customWorkflows, customTools)}
                    >
                      Export
                    </Button>
                    {wf.can_edit !== false && (
                      <Button
                        tier="link"
                        size="sm"
                        onClick={() => handleDelete(wf)}
                      >
                        Delete
                      </Button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      <section className="af-wf-section" aria-label="Under construction">
        <h2>Under construction</h2>
        <div className="af-wf-soon-grid">
          {PLANNED_TARGET_TYPES.map((rec) => (
            <article key={rec.id} className="af-wfcard af-wfcard--soon">
              <h3>{rec.label}</h3>
              <p className="af-wfcard-desc">{rec.oneLine}</p>
              <div className="af-wfcard-soon-foot">
                <span className="af-typecard-soon">Under construction</span>
              </div>
            </article>
          ))}
        </div>
      </section>

      <NewWorkflowModal
        show={creating}
        onHide={() => setCreating(false)}
        onCreated={(id) => {
          setCreating(false);
          onOpenEditor?.(id);
        }}
      />

      <AppModal
        show={Boolean(pendingV3Import)}
        onHide={() => !importing && setPendingV3Import(null)}
        title={`Review tools in "${pendingV3Import?.parsed?.draft?.name || 'workflow'}"`}
        size="lg"
        footer={
          <div className="d-flex gap-2 justify-content-end">
            <Button tier="secondary" size="md" disabled={importing} onClick={() => setPendingV3Import(null)}>
              Cancel
            </Button>
            <Button
              tier="primary"
              size="md"
              busy={importing}
              busyLabel="Importing..."
              disabled={importing || !customToolsEnabled || !isAdmin}
              onClick={() => pendingV3Import && executeImportRequest(pendingV3Import.text, pendingV3Import.parsed)}
            >
              Import workflow
            </Button>
          </div>
        }
      >
        {pendingV3Import && (
          <div className="d-flex flex-column gap-3">
            <p className="af-ct-muted">
              Nothing has been saved or pulled yet. Check every image, command, and output below before importing. Existing tools with different settings are never overwritten.
            </p>
            {(!customToolsEnabled || !isAdmin) && (
              <Callout tone="danger" compact>
                {!customToolsEnabled
                  ? 'Custom tools are disabled on this installation (ARS0N_CUSTOM_TOOLS=1 is required).'
                  : 'Only an admin can import a workflow that includes custom tools.'}
              </Callout>
            )}
            <div className="af-v3-tool-list" data-testid="v3-import-tool-preview">
              {pendingV3Import.parsed.bundledTools.map((tool) => (
                <div key={tool.id || tool.name} className="af-v3-tool-card">
                  <div className="af-v3-tool-card-head">
                    <span>{tool.name}</span>
                    <span className="af-ct-yours">{`Gives: ${givesLabel(tool.gives)}`}</span>
                  </div>
                  <div className="af-v3-tool-kv">{`Image: ${tool.image || '(missing)'}`}</div>
                  <div className="af-v3-tool-kv">{`Command: ${[tool.program, tool.command].filter(Boolean).join(' ') || '(missing)'}`}</div>
                  {tool.settingsText && <div className="af-v3-tool-kv">{`Settings: ${tool.settingsText}`}</div>}
                </div>
              ))}
            </div>
          </div>
        )}
      </AppModal>
    </div>
  );
}
