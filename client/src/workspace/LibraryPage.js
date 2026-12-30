import React, { useMemo, useState } from 'react';
import { AppModal, Button, Callout, confirmDialog } from '../components/ui';
import { showToast } from '../components/ui/ToastProvider';
import { useAuth } from '../contexts/AuthContext';
import { TOOL_NAMES } from '../data/toolNames';
import { WORKFLOWS } from './sections';
import { useWorkspace } from './WorkspaceContext';
import {
  downloadToolYaml,
  formatImageSize,
  givesLabel,
  shortDigest,
  takesLabel,
} from './shared/customToolHelpers';

/**
 * Library page (#/library): browse built-in and user-added Steps and Tools,
 * search both, mark user-added items with "Yours", export tools as YAML,
 * and manage custom tools and custom step templates (admin only for mutations).
 */
export default function LibraryPage({ onAddTool, onEditTool }) {
  const ws = useWorkspace();
  const { isAdmin, customToolsEnabled } = useAuth();
  const customTools = useMemo(
    () => (Array.isArray(ws.customTools) ? ws.customTools : []),
    [ws.customTools]
  );
  const customSteps = useMemo(
    () => (Array.isArray(ws.customSteps) ? ws.customSteps : []),
    [ws.customSteps]
  );

  const [tab, setTab] = useState('tools'); // 'tools' | 'steps'
  const [query, setQuery] = useState('');
  const [actionError, setActionError] = useState('');
  const [stepModalOpen, setStepModalOpen] = useState(false);
  const [editingStep, setEditingStep] = useState(null);
  const [stepTitle, setStepTitle] = useState('');
  const [stepNote, setStepNote] = useState('');
  const [stepToolIds, setStepToolIds] = useState([]);
  const [savingStep, setSavingStep] = useState(false);

  const toolById = useMemo(
    () => new Map(customTools.map((t) => [t.id, t])),
    [customTools]
  );

  const q = query.trim().toLowerCase();

  const builtInSteps = useMemo(() => {
    const out = [];
    for (const [wfKey, wf] of Object.entries(WORKFLOWS)) {
      for (const sec of wf.sections || []) {
        out.push({
          id: `${wfKey}/${sec.id}`,
          workflow: wfKey,
          title: sec.title,
          summary: sec.summary || '',
        });
      }
    }
    return out;
  }, []);

  const builtInTools = useMemo(
    () =>
      Object.entries(TOOL_NAMES).map(([key, rec]) => ({
        key,
        name: rec.name || key,
        oneLine: rec.oneLine || rec.summary || '',
      })),
    []
  );

  const filteredCustomTools = useMemo(() => {
    if (!q) return customTools;
    return customTools.filter((t) => {
      const s = t.spec || {};
      return (
        String(s.name || t.slug).toLowerCase().includes(q) ||
        String(s.about || '').toLowerCase().includes(q) ||
        String(s.takes || '').toLowerCase().includes(q) ||
        String(s.gives || '').toLowerCase().includes(q)
      );
    });
  }, [customTools, q]);

  const filteredBuiltInTools = useMemo(() => {
    if (!q) return builtInTools;
    return builtInTools.filter(
      (t) => t.name.toLowerCase().includes(q) || t.oneLine.toLowerCase().includes(q)
    );
  }, [builtInTools, q]);

  const filteredCustomSteps = useMemo(() => {
    if (!q) return customSteps;
    return customSteps.filter(
      (st) =>
        String(st.title || '').toLowerCase().includes(q) ||
        String(st.note || '').toLowerCase().includes(q)
    );
  }, [customSteps, q]);

  const filteredBuiltInSteps = useMemo(() => {
    if (!q) return builtInSteps;
    return builtInSteps.filter(
      (st) =>
        st.title.toLowerCase().includes(q) ||
        st.summary.toLowerCase().includes(q) ||
        st.workflow.toLowerCase().includes(q)
    );
  }, [builtInSteps, q]);

  if (!customToolsEnabled) {
    return (
      <div className="af-ct-page">
        <h1 id="af-section-title" tabIndex={-1}>Library is turned off</h1>
        <p className="af-ct-muted">Set ARS0N_CUSTOM_TOOLS=1 on this installation to use the custom tool library.</p>
      </div>
    );
  }

  const handleDeleteTool = async (tool) => {
    setActionError('');
    const sizeText = formatImageSize(tool.spec?.size_bytes);
    const ok = await confirmDialog({
      title: `Delete "${tool.spec?.name || tool.slug}"?`,
      message: sizeText
        ? `This removes the tool from your library. Past runs stay in target history. The Docker image (${sizeText}) stays on your computer.`
        : 'This removes the tool from your library. Past runs stay in target history. Its Docker image stays on your computer.',
      confirmLabel: 'Delete tool',
      cancelText: 'Cancel',
      variant: 'danger',
    });
    if (!ok) return;
    try {
      const res = await fetch(`/api/custom-tools/${encodeURIComponent(tool.id)}`, {
        method: 'DELETE',
      });
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        throw new Error(body?.message || `Could not delete tool (${res.status})`);
      }
      await ws.fetchCustomTools?.();
      showToast({ variant: 'success', title: `Deleted "${tool.spec?.name || tool.slug}"` });
    } catch (err) {
      setActionError(err?.message || 'Could not delete tool.');
    }
  };

  const openStepModal = (step = null) => {
    setEditingStep(step);
    setStepTitle(step?.title || '');
    setStepNote(step?.note || '');
    setStepToolIds(Array.isArray(step?.tools) ? step.tools.map((t) => t.tool_id) : []);
    setStepModalOpen(true);
  };

  const handleSaveStepTemplate = async () => {
    if (!stepTitle.trim() || savingStep) return;
    setSavingStep(true);
    setActionError('');
    try {
      const payload = {
        title: stepTitle.trim(),
        note: stepNote.trim(),
        tools: stepToolIds.map((id) => ({ tool_id: id })),
      };
      const url = editingStep
        ? `/api/custom-steps/${encodeURIComponent(editingStep.id)}`
        : '/api/custom-steps';
      const res = await fetch(url, {
        method: editingStep ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        throw new Error(body?.message || `Save failed (${res.status})`);
      }
      await ws.fetchCustomSteps?.();
      setStepModalOpen(false);
      showToast({ variant: 'success', title: editingStep ? 'Updated library step' : 'Added step to library' });
    } catch (err) {
      setActionError(err?.message || 'Could not save step template.');
    } finally {
      setSavingStep(false);
    }
  };

  const handleDeleteStepTemplate = async (step) => {
    const ok = await confirmDialog({
      title: `Delete "${step.title}"?`,
      message: 'Workflows that already copied this step keep their own copy.',
      confirmLabel: 'Delete step',
      cancelText: 'Cancel',
      variant: 'danger',
    });
    if (!ok) return;
    try {
      const res = await fetch(`/api/custom-steps/${encodeURIComponent(step.id)}`, {
        method: 'DELETE',
      });
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        throw new Error(body?.message || `Delete failed (${res.status})`);
      }
      await ws.fetchCustomSteps?.();
      showToast({ variant: 'success', title: `Deleted "${step.title}"` });
    } catch (err) {
      setActionError(err?.message || 'Could not delete step template.');
    }
  };

  return (
    <div className="af-ct-page">
      <div className="af-ct-head">
        <div>
          <h1 id="af-section-title" tabIndex={-1}>Library</h1>
          <p className="af-ct-muted">
            Built-in steps and tools, plus the ones you added.
          </p>
        </div>
        {isAdmin && (
          <div className="af-ct-head-actions">
            <Button tier="secondary" size="md" onClick={() => openStepModal(null)}>
              New library step
            </Button>
            <Button tier="primary" size="md" onClick={() => onAddTool?.()}>
              Add your own tool
            </Button>
          </div>
        )}
      </div>

      {actionError && <Callout tone="danger" compact>{actionError}</Callout>}

      <div className="af-lib-toolbar">
        <div className="af-lib-tabs" role="tablist" aria-label="Library sections">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'tools'}
            className={`af-lib-tab${tab === 'tools' ? ' is-active' : ''}`}
            onClick={() => setTab('tools')}
          >
            {`Tools (${customTools.length + builtInTools.length})`}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'steps'}
            className={`af-lib-tab${tab === 'steps' ? ' is-active' : ''}`}
            onClick={() => setTab('steps')}
          >
            {`Steps (${customSteps.length + builtInSteps.length})`}
          </button>
        </div>

        <input
          type="search"
          aria-label="Search library"
          className="af-ct-input af-lib-search"
          placeholder={tab === 'tools' ? 'Find a tool...' : 'Find a step...'}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>

      {tab === 'tools' ? (
        <>
          <section className="af-lib-section" aria-label="Your tools">
            <div className="af-lib-section-head">
              <h2>Your tools</h2>
            </div>
            {filteredCustomTools.length === 0 ? (
              <p className="af-ct-muted">
                {customTools.length === 0
                  ? 'No custom tools yet. Add one from any public Docker Hub, GitHub or Quay image.'
                  : 'No custom tools match your search.'}
              </p>
            ) : (
              <div className="af-lib-grid">
                {filteredCustomTools.map((tool) => {
                  const spec = tool.spec || {};
                  const dig = shortDigest(tool.image);
                  return (
                    <article key={tool.id} className="af-lib-card">
                      <div className="af-lib-card-top">
                        <h3 className="af-lib-card-title">{spec.name || tool.slug}</h3>
                        <span className="af-ct-yours">Yours</span>
                      </div>
                      {spec.about && <p className="af-lib-card-about">{spec.about}</p>}
                      <div className="af-lib-card-meta">
                        <span>{`${takesLabel(spec.takes)} -> ${givesLabel(spec.gives)}`}</span>
                        {dig && <span>{dig}</span>}
                        <span>{`v${tool.version || 1}`}</span>
                      </div>
                      <div className="af-lib-card-actions">
                        <Button tier="secondary" size="sm" onClick={() => downloadToolYaml(tool)}>
                          Export file
                        </Button>
                        {isAdmin && (
                          <>
                            <Button tier="secondary" size="sm" onClick={() => onEditTool?.(tool.id)}>
                              Edit
                            </Button>
                            <Button tier="link" size="sm" onClick={() => handleDeleteTool(tool)}>
                              Delete
                            </Button>
                          </>
                        )}
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </section>

          <section className="af-lib-section" aria-label="Built-in tools">
            <div className="af-lib-section-head">
              <h2>Built-in tools</h2>
            </div>
            <div className="af-lib-grid">
              {filteredBuiltInTools.map((tool) => (
                <article key={tool.key} className="af-lib-card">
                  <div className="af-lib-card-top">
                    <h3 className="af-lib-card-title">{tool.name}</h3>
                  </div>
                  {tool.oneLine && <p className="af-lib-card-about">{tool.oneLine}</p>}
                </article>
              ))}
            </div>
          </section>
        </>
      ) : (
        <>
          <section className="af-lib-section" aria-label="Your steps">
            <div className="af-lib-section-head">
              <h2>Your steps</h2>
            </div>
            {filteredCustomSteps.length === 0 ? (
              <p className="af-ct-muted">
                {customSteps.length === 0
                  ? 'No saved step templates yet. Adding a library step to a workflow makes an independent copy.'
                  : 'No custom steps match your search.'}
              </p>
            ) : (
              <div className="af-lib-grid">
                {filteredCustomSteps.map((st) => (
                  <article key={st.id} className="af-lib-card">
                    <div className="af-lib-card-top">
                      <h3 className="af-lib-card-title">{st.title}</h3>
                      <span className="af-ct-yours">Yours</span>
                    </div>
                    {st.note && <p className="af-lib-card-about">{st.note}</p>}
                    <div className="af-lib-card-meta">
                      <span>{`${Array.isArray(st.tools) ? st.tools.length : 0} tools`}</span>
                      {Array.isArray(st.tools) && st.tools.length > 0 && (
                        <span>
                          {st.tools
                            .map((t) => toolById.get(t.tool_id)?.spec?.name || 'tool')
                            .join(', ')}
                        </span>
                      )}
                    </div>
                    {isAdmin && (
                      <div className="af-lib-card-actions">
                        <Button tier="secondary" size="sm" onClick={() => openStepModal(st)}>
                          Edit
                        </Button>
                        <Button tier="link" size="sm" onClick={() => handleDeleteStepTemplate(st)}>
                          Delete
                        </Button>
                      </div>
                    )}
                  </article>
                ))}
              </div>
            )}
          </section>

          <section className="af-lib-section" aria-label="Built-in steps">
            <div className="af-lib-section-head">
              <h2>Built-in steps</h2>
            </div>
            <div className="af-lib-grid">
              {filteredBuiltInSteps.map((st) => (
                <article key={st.id} className="af-lib-card">
                  <div className="af-lib-card-top">
                    <h3 className="af-lib-card-title">{st.title}</h3>
                  </div>
                  {st.summary && <p className="af-lib-card-about">{st.summary}</p>}
                  <div className="af-lib-card-meta">
                    <span>{st.workflow}</span>
                  </div>
                </article>
              ))}
            </div>
          </section>
        </>
      )}

      <AppModal
        show={stepModalOpen}
        onHide={() => !savingStep && setStepModalOpen(false)}
        title={editingStep ? `Edit "${editingStep.title}"` : 'New library step'}
        size="md"
        footer={
          <div className="d-flex gap-2">
            <Button
              tier="primary"
              size="md"
              busy={savingStep}
              busyLabel="Saving..."
              disabled={!stepTitle.trim() || savingStep}
              onClick={handleSaveStepTemplate}
            >
              {editingStep ? 'Save step' : 'Add to library'}
            </Button>
            <Button tier="link" size="md" disabled={savingStep} onClick={() => setStepModalOpen(false)}>
              Cancel
            </Button>
          </div>
        }
      >
        <div className="d-flex flex-column gap-3">
          <p className="af-ct-muted">
            Library steps are templates. Adding one to a workflow copies it, so editing it here never changes workflows already in use.
          </p>
          <label className="af-ct-field">
            Step title
            <input
              type="text"
              className="af-ct-input"
              maxLength={36}
              placeholder="Certificate names"
              value={stepTitle}
              onChange={(e) => setStepTitle(e.target.value)}
            />
          </label>
          <label className="af-ct-field">
            Note (plain text)
            <textarea
              rows={3}
              className="af-ct-textarea"
              maxLength={2000}
              placeholder="What this step checks and when to run it."
              value={stepNote}
              onChange={(e) => setStepNote(e.target.value)}
            />
          </label>
          <div>
            <span className="af-ct-pre-label">Tools in this step</span>
            {customTools.length === 0 ? (
              <p className="af-ct-muted">Add a custom tool first to include it in this step.</p>
            ) : (
              <div className="d-flex flex-column gap-2 mt-1">
                {customTools.map((t) => {
                  const checked = stepToolIds.includes(t.id);
                  return (
                    <label key={t.id} className="af-ct-radio-label">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={(e) =>
                          setStepToolIds((prev) =>
                            e.target.checked
                              ? [...prev, t.id]
                              : prev.filter((id) => id !== t.id)
                          )
                        }
                      />
                      <span>{t.spec?.name || t.slug}</span>
                    </label>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </AppModal>
    </div>
  );
}
