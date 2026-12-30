import React, { useEffect, useState } from 'react';
import { AppModal, Button, Callout } from '../components/ui';
import { TARGET_TYPES } from '../data/targetTypes';
import { useWorkspace } from './WorkspaceContext';

const MAX_NAME = 60;

/** Asks for a name and a target type, and creates a workflow without any steps. */
export default function NewWorkflowModal({ show, onHide, onCreated }) {
  const ws = useWorkspace();
  const activeBase = TARGET_TYPES.find((t) => t.id === ws.activeTarget?.type)?.workflow || TARGET_TYPES[0].workflow;
  const [name, setName] = useState('');
  const [base, setBase] = useState(activeBase);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!show) return;
    setName('');
    setBase(activeBase);
    setError('');
    // Only opening the window starts over. A target that changes behind it must not clear the name.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [show]);

  const trimmed = name.trim();

  const create = async (event) => {
    event?.preventDefault();
    if (saving || !trimmed) return;
    setSaving(true);
    setError('');
    try {
      const res = await fetch('/api/workflows', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: trimmed, base, steps: [] }),
      });
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(text || `Could not create the workflow (${res.status})`);
      }
      const created = await res.json();
      await ws.fetchCustomWorkflows?.();
      onCreated?.(created.id);
    } catch (err) {
      setError(err?.message || 'Could not create the workflow.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <AppModal
      show={show}
      onHide={onHide}
      size="md"
      title="New workflow"
      lead="It starts empty. You add the steps on the board."
      dirty={Boolean(trimmed)}
      footerActions={({ requestClose }) => (
        <>
          <Button
            tier="primary"
            size="lg"
            busy={saving}
            busyLabel="Creating…"
            disabled={saving || !trimmed}
            onClick={create}
          >
            Create workflow
          </Button>
          <Button tier="link" size="lg" disabled={saving} onClick={requestClose}>
            Cancel
          </Button>
        </>
      )}
    >
      <form className="af-form-stack" onSubmit={create}>
        <label className="af-ct-field">
          Name
          <input
            type="text"
            className="af-ct-input"
            value={name}
            maxLength={MAX_NAME}
            onChange={(e) => setName(e.target.value)}
          />
        </label>

        <fieldset className="af-wf-kind">
          <legend>Which targets is it for?</legend>
          <div className="af-wf-kind-cards">
            {TARGET_TYPES.map((rec) => (
              <label key={rec.id} className="af-typecard">
                <input
                  type="radio"
                  name="new-workflow-base"
                  className="visually-hidden"
                  value={rec.workflow}
                  checked={base === rec.workflow}
                  onChange={() => setBase(rec.workflow)}
                />
                <span className="af-typecard-nm">{rec.label}</span>
                <span className="af-typecard-ds">{rec.oneLine}</span>
              </label>
            ))}
          </div>
          <p className="af-ct-muted">You can&apos;t change this later.</p>
        </fieldset>

        {error && (
          <Callout tone="danger" compact>
            {error}
          </Callout>
        )}
      </form>
    </AppModal>
  );
}
