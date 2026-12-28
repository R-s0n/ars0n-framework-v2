import React, { useCallback, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  Button,
  Callout,
  ConfigureToolSheet,
  FormField,
  PickerTable,
  SegmentedControl,
  SettingsPane,
  useConfigDraft,
} from '../components/ui';
import { countOf, formatCount } from '../utils/formatters';

const MODE_HELP = {
  GET: 'Candidates go in the query string. Every GET endpoint lands here.',
  POST: 'Candidates go in a form-encoded body. Body endpoints land here when nothing said otherwise.',
  JSON: 'Candidates go in a JSON body, with Content-Type: application/json.',
  XML: 'Candidates go in an XML body. Arjun cannot run this mode without an --include template, so one is always sent.',
};

const MODE_FIELDS = [
  { key: 'threads', label: 'Threads', type: 'number' },
  { key: 'delay', label: 'Delay (s)', type: 'number' },
  { key: 'timeout', label: 'Timeout (s)', type: 'number' },
  {
    key: 'chunkSize',
    label: 'Chunk size',
    type: 'number',
    help: 'How many parameters are tried in one request. Only for GET. Other methods always use 500.',
  },
  { key: 'wordlist', label: 'Wordlist path', type: 'text', help: 'A file inside the Arjun container.' },
  {
    key: 'stableDetection',
    label: 'Stable detection',
    type: 'bool',
    help: 'Sends one request at a time and waits 3 to 9 seconds between them. Use it when the answers change from request to request.',
  },
];

const DEFAULT_CONFIG = {
  headers: [],
  threads: 5,
  delay: 0,
  timeout: 10,
  chunkSize: 500,
  wordlist: '',
  stableDetection: false,
  jsonOutput: true,
  includeParams: '',
  excludeParams: '',
  includeScripts: false,
  xmlTemplate: '<root>$arjun$</root>',
  verbs: {},
};

export const ArjunConfigModal = ({ show, handleClose, activeTarget }) => {
  const [preview, setPreview] = useState(null);
  const [mode, setMode] = useState('GET');
  const [inspectId, setInspectId] = useState(null);

  const targetId = activeTarget?.id;

  const fetchPreview = useCallback(async () => {
    if (!targetId) return null;
    const res = await fetch(`/api/param-enum/${targetId}/preview?tool=arjun&all=true`);
    if (!res.ok) return null;
    const data = await res.json();
    setPreview(data);
    return data;
  }, [targetId]);

  const draft = useConfigDraft({
    show,
    fieldTab: {
      includeScripts: 'targets',
      modeOverrides: 'targets',
    },
    load: async () => {
      if (!targetId) {
        return { values: { ...DEFAULT_CONFIG, modeOverrides: {} }, defaults: { ...DEFAULT_CONFIG, modeOverrides: {} } };
      }
      const [cfgRes, prevData] = await Promise.all([
        fetch(`/api/arjun-config/${targetId}`).catch(() => null),
        fetchPreview().catch(() => null),
      ]);
      if (!cfgRes?.ok) throw new Error('Could not load the Arjun settings for this target.');
      const savedCfg = await cfgRes.json();
      const mergedCfg = { ...DEFAULT_CONFIG, ...(savedCfg && typeof savedCfg === 'object' ? savedCfg : {}) };

      const enabledIds = new Set();
      const modeMap = {};
      (prevData?.passes || []).forEach((p) => {
        (p.requests || []).forEach((r) => {
          if (r.enabled) enabledIds.add(String(r.endpoint_id));
          modeMap[String(r.endpoint_id)] = r.mode || r.auto_mode || p.mode;
        });
      });

      return {
        values: { ...mergedCfg, modeOverrides: modeMap },
        defaults: { ...DEFAULT_CONFIG, modeOverrides: modeMap },
        selection: enabledIds,
      };
    },
    save: async ({ values, selection }, previous) => {
      if (!targetId) return { ok: false, error: 'No active target selected.' };

      const prevSel = previous.selection || new Set();
      const toEnable = [...selection].filter((id) => !prevSel.has(id));
      const toDisable = [...prevSel].filter((id) => !selection.has(id));

      // 1. Batched selection updates (at most two requests: enable + disable) per BUILD-SPEC 3.9.4
      if (toEnable.length > 0) {
        const res = await fetch(`/api/param-enum/${targetId}/selection`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tool: 'arjun',
            include_scripts: Boolean(values.includeScripts),
            endpoint_ids: toEnable,
            enabled: true,
          }),
        });
        if (!res.ok) return { ok: false, error: 'Could not save enabled endpoints.' };
      }

      if (toDisable.length > 0) {
        const res = await fetch(`/api/param-enum/${targetId}/selection`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tool: 'arjun',
            include_scripts: Boolean(values.includeScripts),
            endpoint_ids: toDisable,
            enabled: false,
          }),
        });
        if (!res.ok) return { ok: false, error: 'Could not save disabled endpoints.' };
      }

      // Batched mode moves grouped by target mode
      const prevModes = previous.values?.modeOverrides || {};
      const nextModes = values.modeOverrides || {};
      const movesByMode = new Map();
      Object.entries(nextModes).forEach(([epId, nextMode]) => {
        if (prevModes[epId] !== nextMode) {
          if (!movesByMode.has(nextMode)) movesByMode.set(nextMode, []);
          movesByMode.get(nextMode).push(epId);
        }
      });
      for (const [targetMode, epIds] of movesByMode.entries()) {
        const res = await fetch(`/api/param-enum/${targetId}/selection`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tool: 'arjun',
            include_scripts: Boolean(values.includeScripts),
            endpoint_ids: epIds,
            mode: targetMode,
          }),
        });
        if (!res.ok) return { ok: false, error: `Could not move endpoints to ${targetMode || 'automatic'}.` };
      }

      // 2. Settings POST
      const { modeOverrides: _ignored, ...configPayload } = values;
      const cfgRes = await fetch(`/api/arjun-config/${targetId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(configPayload),
      });
      if (!cfgRes.ok) {
        return { ok: false, selectionSaved: true, error: 'Targets saved. Settings could not be saved.' };
      }
      return { ok: true };
    },
  });

  const config = draft.values?.xmlTemplate !== undefined ? draft.values : { ...DEFAULT_CONFIG, modeOverrides: {} };
  const modeOverrides = config.modeOverrides || {};

  const allPasses = preview?.passes || [];
  // A mode has one pass per host, so that a host's credentials go to that host only.
  const modes = [...new Set(allPasses.map((p) => p.mode))];
  const shownMode = modes.includes(mode) ? mode : modes[0];
  const passesHere = useMemo(
    () => (preview?.passes || []).filter((p) => p.mode === shownMode),
    [preview, shownMode]
  );
  const rows = useMemo(() => passesHere.flatMap((p) => p.requests || []), [passesHere]);
  const inspected = rows.find((r) => String(r.endpoint_id) === String(inspectId)) || rows[0] || null;
  const pass = passesHere.find((p) => (p.requests || []).includes(inspected)) || passesHere[0] || null;

  const setVerbOverride = (verbKey, fieldKey, value) => {
    const verbs = { ...(config.verbs || {}) };
    const cur = { ...(verbs[verbKey] || {}) };
    if (value === undefined) delete cur[fieldKey];
    else cur[fieldKey] = value;
    if (Object.keys(cur).length === 0) delete verbs[verbKey];
    else verbs[verbKey] = cur;
    draft.setValue('verbs', verbs);
  };

  const setEndpointMode = (endpointId, nextMode) => {
    draft.setValue('modeOverrides', { ...modeOverrides, [String(endpointId)]: nextMode });
  };

  const handleModeSelectionChange = useCallback(
    (nextModeSelection) => {
      const modeIds = new Set(rows.map((r) => String(r.endpoint_id)));
      draft.setSelection((prev) => {
        const merged = new Set();
        for (const id of prev) {
          if (!modeIds.has(id)) merged.add(id);
        }
        for (const id of nextModeSelection) {
          merged.add(String(id));
        }
        return merged;
      });
    },
    [rows, draft]
  );

  const modeSelectedSet = useMemo(() => {
    const out = new Set();
    rows.forEach((r) => {
      const id = String(r.endpoint_id);
      if (draft.selection.has(id)) out.add(id);
    });
    return out;
  }, [rows, draft.selection]);

  const pickerColumns = useMemo(
    () => [
      { key: 'method', label: 'Method', type: 'text', mono: true, accessor: (r) => r.method || 'GET' },
      { key: 'path', label: 'Path', type: 'url', accessor: (r) => r.path || r.url },
      {
        key: 'mode',
        label: 'Mode',
        type: 'text',
        accessor: (r) => modeOverrides[String(r.endpoint_id)] ?? r.mode,
        render: (r) => {
          const curMode = modeOverrides[String(r.endpoint_id)] ?? r.mode;
          const moved = curMode !== r.auto_mode;
          return (
            <span className="d-inline-flex align-items-center gap-2">
              <span className="af-mono">{curMode || `Auto (${r.auto_mode})`}</span>
              {moved && <span className="af-a2-badge is-info">moved</span>}
              <Button
                tier="link"
                size="sm"
                onClick={(e) => {
                  e.stopPropagation();
                  setInspectId(r.endpoint_id);
                }}
              >
                Inspect
              </Button>
            </span>
          );
        },
      },
    ],
    [modeOverrides]
  );

  const renderVerbFields = (verbKey) => {
    const override = (config.verbs && config.verbs[verbKey]) || {};
    return MODE_FIELDS.map((f) => {
      const isSet = override[f.key] !== undefined;
      return (
        <FormField
          key={`${verbKey}-${f.key}`}
          label={f.label}
          htmlFor={`arjun-${verbKey}-${f.key}`}
          hint={f.help}
        >
          <div className="d-flex align-items-center gap-2">
            {f.type === 'bool' ? (
              <Form.Select
                id={`arjun-${verbKey}-${f.key}`}
                size="sm"
                value={isSet ? String(override[f.key]) : ''}
                onChange={(e) =>
                  setVerbOverride(verbKey, f.key, e.target.value === '' ? undefined : e.target.value === 'true')
                }
              >
                <option value="">Inherited ({String(Boolean(config[f.key]))})</option>
                <option value="true">On</option>
                <option value="false">Off</option>
              </Form.Select>
            ) : (
              <Form.Control
                id={`arjun-${verbKey}-${f.key}`}
                size="sm"
                type={f.type}
                placeholder={`Inherited (${config[f.key] === '' ? 'default' : config[f.key]})`}
                value={isSet ? override[f.key] : ''}
                onChange={(e) => {
                  const raw = e.target.value;
                  if (raw === '') setVerbOverride(verbKey, f.key, undefined);
                  else setVerbOverride(verbKey, f.key, f.type === 'number' ? parseInt(raw, 10) || 0 : raw);
                }}
              />
            )}
            {isSet && (
              <Button tier="link" size="sm" onClick={() => setVerbOverride(verbKey, f.key, undefined)}>
                Reset
              </Button>
            )}
          </div>
        </FormField>
      );
    });
  };

  const tabs = [
    {
      key: 'targets',
      kind: 'targets',
      label: 'Targets',
      count: draft.selection.size,
      render: () => (
        <div className="d-flex flex-column gap-3">
          <div className="d-flex align-items-center justify-content-between flex-wrap gap-3">
            <Form.Check
              type="switch"
              id="arjun-include-scripts"
              label="Include JavaScript bundles"
              checked={Boolean(config.includeScripts)}
              onChange={(e) => draft.setValue('includeScripts', e.target.checked)}
            />
            {allPasses.length > 0 && (
              <SegmentedControl
                ariaLabel="Arjun request mode"
                value={mode}
                onChange={(m) => {
                  setMode(m);
                  setInspectId(null);
                }}
                options={modes.map((m) => ({
                  value: m,
                  label: `${m} (${allPasses
                    .filter((p) => p.mode === m)
                    .reduce((n, p) => n + (p.endpoint_count || 0), 0)})`,
                }))}
              />
            )}
          </div>

          {preview?.note && <Callout tone="info" compact>{preview.note}</Callout>}
          {!preview || !preview.total ? (
            <Callout tone="info" compact>
              No valid endpoints yet. Parameter enumeration runs against endpoints Validate confirmed
              as real, so run <strong>Consolidate</strong> and <strong>Investigate</strong> first.
            </Callout>
          ) : (
            <>
              <div className="af-option-help">{MODE_HELP[mode]}</div>

              <PickerTable
                tableId={`arjun-targets-${mode}`}
                noun={{ one: 'endpoint', many: 'endpoints' }}
                rows={rows}
                columns={pickerColumns}
                rowKey={(r) => r.endpoint_id}
                selection={modeSelectedSet}
                onSelectionChange={handleModeSelectionChange}
                groupByHost
                maxHeight="36vh"
                empty={{
                  title: `No endpoints in ${mode} mode`,
                  description: 'Move an endpoint here from another mode if it accepts this encoding.',
                }}
              />

              {inspected && (
                <div className="af-a2-card">
                  <div className="d-flex align-items-start justify-content-between gap-3 flex-wrap">
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <code className="af-mono" style={{ fontSize: 'var(--font-size-13)', overflowWrap: 'anywhere' }}>
                        {inspected.url}
                      </code>
                      <div className="af-option-note mt-1">
                        Categorised automatically as <strong>{inspected.auto_mode}</strong>
                        {!draft.selection.has(String(inspected.endpoint_id)) && ' · not selected for scanning'}
                      </div>
                    </div>
                    <div style={{ minWidth: '12rem' }}>
                      <Form.Select
                        size="sm"
                        aria-label="Endpoint mode"
                        value={modeOverrides[String(inspected.endpoint_id)] ?? inspected.mode}
                        onChange={(e) => setEndpointMode(inspected.endpoint_id, e.target.value)}
                      >
                        {['GET', 'POST', 'JSON', 'XML'].map((m) => (
                          <option key={m} value={m}>{m}</option>
                        ))}
                        <option value="">Automatic ({inspected.auto_mode})</option>
                      </Form.Select>
                    </div>
                  </div>

                  <div className="af-a2-strip-label mt-2">Request Arjun will send</div>
                  <pre className="af-a2-pre">{inspected.raw}</pre>

                  {pass?.command && (
                    <>
                      <div className="af-a2-strip-label mt-2">Command for this pass</div>
                      <pre className="af-a2-pre">{pass.command}</pre>
                    </>
                  )}
                  {pass?.note && <div className="af-option-note">{pass.note}</div>}
                  {preview.disclaimer && <div className="af-option-note">{preview.disclaimer}</div>}
                </div>
              )}
            </>
          )}
        </div>
      ),
    },
    {
      key: 'options',
      kind: 'options',
      label: 'Options',
      render: () => (
        <SettingsPane
          groups={[
            {
              key: 'shared',
              title: 'Shared defaults',
              content: (
                <>
                  <FormField label="Threads" htmlFor="arjun-shared-threads">
                    <Form.Control
                      id="arjun-shared-threads"
                      size="sm"
                      type="number"
                      className="af-tabular"
                      value={config.threads ?? 5}
                      onChange={(e) => draft.setValue('threads', parseInt(e.target.value, 10) || 1)}
                    />
                  </FormField>
                  <FormField label="Delay (s)" htmlFor="arjun-shared-delay">
                    <Form.Control
                      id="arjun-shared-delay"
                      size="sm"
                      type="number"
                      className="af-tabular"
                      value={config.delay ?? 0}
                      onChange={(e) => draft.setValue('delay', parseInt(e.target.value, 10) || 0)}
                    />
                  </FormField>
                  <FormField label="Timeout (s)" htmlFor="arjun-shared-timeout">
                    <Form.Control
                      id="arjun-shared-timeout"
                      size="sm"
                      type="number"
                      className="af-tabular"
                      value={config.timeout ?? 10}
                      onChange={(e) => draft.setValue('timeout', parseInt(e.target.value, 10) || 1)}
                    />
                  </FormField>
                  <FormField label="Chunk size" htmlFor="arjun-shared-chunk" hint="Applies to GET mode only; Arjun forces 500 for non-GET.">
                    <Form.Control
                      id="arjun-shared-chunk"
                      size="sm"
                      type="number"
                      className="af-tabular"
                      value={config.chunkSize ?? 500}
                      onChange={(e) => draft.setValue('chunkSize', parseInt(e.target.value, 10) || 500)}
                    />
                  </FormField>
                  <FormField label="Wordlist path" htmlFor="arjun-shared-wordlist" hint="Inside the arjun container.">
                    <Form.Control
                      id="arjun-shared-wordlist"
                      size="sm"
                      value={config.wordlist || ''}
                      onChange={(e) => draft.setValue('wordlist', e.target.value)}
                    />
                  </FormField>
                  <FormField label="XML template" htmlFor="arjun-xml-template" hint="Must contain $arjun$.">
                    <Form.Control
                      id="arjun-xml-template"
                      size="sm"
                      className="af-mono"
                      value={config.xmlTemplate || ''}
                      onChange={(e) => draft.setValue('xmlTemplate', e.target.value)}
                    />
                  </FormField>
                  <FormField label="Stable detection">
                    <Form.Check
                      type="switch"
                      id="arjun-shared-stable"
                      label="Force 1 thread with 3-9s delay per request"
                      checked={Boolean(config.stableDetection)}
                      onChange={(e) => draft.setValue('stableDetection', e.target.checked)}
                    />
                  </FormField>
                </>
              ),
            },
            {
              key: 'get-overrides',
              title: 'GET mode overrides',
              advanced: true,
              content: renderVerbFields('GET'),
            },
            {
              key: 'post-overrides',
              title: 'Body mode overrides (POST, JSON, XML)',
              advanced: true,
              content: renderVerbFields('POST'),
            },
          ]}
        />
      ),
    },
  ];

  const leadParts = [activeTarget?.scope_target, 'Parameter discovery'].filter(Boolean);

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="xl"
      title="Configure Arjun"
      lead={leadParts.join(' \u00b7 ')}
      tabs={tabs}
      // The save can switch on script endpoints, so rows and ticks are read again together.
      draft={{
        ...draft,
        save: async () => {
          const ok = await draft.save();
          if (ok) draft.reload();
          return ok;
        },
      }}
      saveLabel={`Save (${formatCount(draft.selection.size)} ${draft.selection.size === 1 ? 'endpoint' : 'endpoints'})`}
      metaText={countOf(draft.selection.size, 'endpoints selected')}
    />
  );
};

export default ArjunConfigModal;
