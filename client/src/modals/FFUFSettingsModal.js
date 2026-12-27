import React, { useCallback, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  ConfigureToolSheet,
  SettingsPane,
  useConfigDraft,
} from '../components/ui';

const HIDDEN_GROUPS = new Set(['Framework', 'Refused']);

const isRefused = (meta) => meta?.kind === 'unsupported';

function FFUFSettingsModal({ show, handleClose, activeTarget }) {
  const [docs, setDocs] = useState({});
  const [meta, setMeta] = useState({});
  const [groups, setGroups] = useState([]);
  const [overrides, setOverrides] = useState({});
  const [stepCount, setStepCount] = useState(0);
  const [note, setNote] = useState('');
  const [carried, setCarried] = useState({});

  const draft = useConfigDraft({
    show,
    load: async () => {
      if (!activeTarget) return { values: {}, defaults: {} };
      const res = await fetch(`/api/fuzz/${activeTarget.id}/settings`).catch((err) => {
        throw new Error(`Could not load the ffuf settings: ${err.message}`);
      });
      if (!res.ok) {
        throw new Error('Could not load the ffuf settings for this target.');
      }
      const data = await res.json();
      setDocs(data.options || {});
      setMeta(data.meta || {});
      setGroups(data.groups || []);
      setOverrides(data.step_overrides || {});
      setStepCount(data.step_count || 0);
      setNote(data.note || '');

      const asText = {};
      const keep = {};
      Object.entries(data.settings || {}).forEach(([k, v]) => {
        const grp = (data.meta || {})[k]?.group;
        if (!grp || HIDDEN_GROUPS.has(grp)) {
          keep[k] = v;
          return;
        }
        asText[k] = typeof v === 'boolean' ? v : String(v);
      });
      setCarried(keep);
      return { values: asText, defaults: {} };
    },
    save: async ({ values }) => {
      if (!activeTarget) return { ok: false, error: 'No active target selected.' };
      const payload = { ...carried };
      Object.entries(values || {}).forEach(([key, raw]) => {
        const kind = meta[key]?.kind;
        if (isRefused(meta[key])) return;
        if (kind === 'bool') {
          if (raw === true || raw === false) payload[key] = raw;
          return;
        }
        const text = String(raw ?? '').trim();
        if (text === '') return;
        payload[key] = kind === 'int' ? Number(text) : text;
      });

      const res = await fetch(`/api/fuzz/${activeTarget.id}/settings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ settings: payload, replace: true }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        return { ok: false, error: data.message || 'Could not save these settings.' };
      }
      return {
        ok: true,
        notice: data.warning || 'Saved. Every ffuf step that does not set these itself now uses them.',
        noticeTone: data.warning ? 'warning' : 'success',
      };
    },
  });

  const values = draft.values || {};

  const keysInGroup = useCallback(
    (group) =>
      Object.keys(meta)
        .filter((k) => meta[k].group === group)
        .sort((a, b) => (meta[a].label || a).localeCompare(meta[b].label || b)),
    [meta]
  );

  const visibleGroups = useMemo(
    () => groups.filter((g) => !HIDDEN_GROUPS.has(g) && keysInGroup(g).length > 0),
    [groups, keysInGroup]
  );

  const setCounts = useMemo(() => {
    const counts = {};
    Object.keys(values).forEach((key) => {
      const v = values[key];
      const isSet = typeof v === 'boolean' ? v : String(v ?? '').trim() !== '';
      if (!isSet) return;
      const grp = meta[key]?.group;
      if (grp) counts[grp] = (counts[grp] || 0) + 1;
    });
    return counts;
  }, [values, meta]);

  const totalSet = Object.values(setCounts).reduce((a, b) => a + b, 0);
  const totalOptions = visibleGroups.reduce((n, g) => n + keysInGroup(g).length, 0);

  const renderControl = (key) => {
    const m = meta[key] || {};
    const doc = docs[key] || '';
    const overriddenBy = overrides[key] || [];
    const refused = isRefused(m);

    let control;
    if (refused) {
      control = <Form.Control size="sm" disabled value="not available" readOnly />;
    } else if (m.kind === 'bool') {
      control = (
        <Form.Check
          type="switch"
          id={`ffuf-setting-${key}`}
          checked={values[key] === true}
          label={values[key] === true ? 'On' : (m.placeholder ? `Default: ${m.placeholder}` : 'Off')}
          onChange={(e) => draft.setValue(key, e.target.checked ? true : undefined)}
        />
      );
    } else if (m.kind === 'enum') {
      control = (
        <Form.Select
          id={`ffuf-setting-${key}`}
          size="sm"
          value={values[key] ?? ''}
          onChange={(e) => draft.setValue(key, e.target.value || undefined)}
        >
          <option value="">{m.placeholder ? `Default: ${m.placeholder}` : 'Not set'}</option>
          {(m.choices || []).map((c) => (
            <option key={c} value={c}>{c}</option>
          ))}
        </Form.Select>
      );
    } else {
      control = (
        <Form.Control
          id={`ffuf-setting-${key}`}
          size="sm"
          className={m.kind === 'int' ? 'af-tabular' : undefined}
          type={m.kind === 'int' ? 'number' : 'text'}
          min={m.kind === 'int' ? 0 : undefined}
          placeholder={m.placeholder || 'not set'}
          value={values[key] ?? ''}
          onChange={(e) => draft.setValue(key, e.target.value)}
        />
      );
    }

    return (
      <div key={key} className="af-option-field">
        <div className="af-option-label-row">
          <Form.Label htmlFor={`ffuf-setting-${key}`} className="af-option-label">
            {m.label || key}
          </Form.Label>
          {m.flag && <code className="af-option-flag">{m.flag}</code>}
          <code className="af-option-flag">{key}</code>
          {overriddenBy.length > 0 && (
            <span className="af-a2-badge is-warning">
              Overridden by {overriddenBy.length === 1 ? 'step' : 'steps'} {overriddenBy.join(', ')}
            </span>
          )}
        </div>
        {control}
        {doc && <div className="af-option-help">{doc}</div>}
      </div>
    );
  };

  const settingsGroups = visibleGroups.map((group) => ({
    key: group,
    title: group,
    setCount: setCounts[group] || 0,
    content: keysInGroup(group).map(renderControl),
  }));

  const leadParts = [
    activeTarget?.scope_target,
    stepCount > 0 ? `${stepCount} ffuf ${stepCount === 1 ? 'step' : 'steps'} in flow` : 'Flow-wide defaults',
  ].filter(Boolean);

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="lg"
      title="ffuf tool settings"
      lead={leadParts.join(' \u00b7 ')}
      tabs={[
        {
          key: 'options',
          kind: 'options',
          label: 'Options',
          count: totalSet > 0 ? `${totalSet} set` : undefined,
          render: () => (
            <div className="d-flex flex-column gap-3">
              {note && <div className="af-option-help">{note}</div>}
              <SettingsPane groups={settingsGroups} />
            </div>
          ),
        },
      ]}
      draft={draft}
      saveDisabled={!activeTarget}
      metaText={`${totalSet} of ${totalOptions} options set`}
    />
  );
}

export default FFUFSettingsModal;
