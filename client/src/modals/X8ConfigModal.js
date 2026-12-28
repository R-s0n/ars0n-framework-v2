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

const PLACES = ['query', 'body', 'headers', 'cookies'];

const PLACE_HELP = {
  query: 'Candidates go in the query string. x8 does this by default for GET; a body verb sent here carries --invert.',
  body: 'Candidates go in the request body. x8 does this by default for POST, PUT, PATCH and DELETE; a GET sent here carries --invert.',
  headers: 'Header discovery. Candidates become request header names. x8 removes Content-Length and Host itself.',
  cookies: 'Candidates go into the Cookie header. A separate pass, never automatic.',
};

const PLACE_FIELDS = [
  { key: 'workers', label: 'Workers (-W)', type: 'number', help: 'Concurrent URL checks. x8 default is 1.' },
  { key: 'requestsPerUrl', label: 'Requests/URL (-c)', type: 'number', help: 'Concurrent requests within one URL.' },
  { key: 'delay', label: 'Delay (ms)', type: 'number' },
  { key: 'timeout', label: 'Timeout (s)', type: 'number' },
  { key: 'learnRequests', label: 'Learn requests', type: 'number', help: 'Requests spent learning normal variation.' },
  { key: 'maxParamsPerRequest', label: 'Max params/request', type: 'number', help: 'Blank uses x8 per-place caps: 256 query, 64 headers, 512 body.' },
  { key: 'wordlist', label: 'Wordlist path', type: 'text', help: 'Path inside the x8 container.' },
  { key: 'verify', label: 'Verify hits', type: 'bool' },
  { key: 'reflectedOnly', label: 'Reflected only', type: 'bool', help: 'Disables page comparison, x8 primary detector.' },
  { key: 'strict', label: 'Strict', type: 'bool', help: 'Only report parameters that changed a different part of the page.' },
  { key: 'followRedirects', label: 'Follow redirects', type: 'bool', help: 'Tests a GET address that redirects on the page it leads to, when that is in scope and on the same host.' },
];

const SHARED_ONLY_FIELDS = [
  { key: 'disableCustomParameters', label: 'Disable custom parameters', type: 'bool', help: 'Skip built-in admin/debug/env/test probes.' },
  { key: 'mimicBrowser', label: 'Mimic browser', type: 'bool', help: 'Adds default browser headers.' },
  { key: 'disableColors', label: 'Disable colours', type: 'bool', help: 'Keeps ANSI escapes out of stored output.' },
];

const PLACE_WORDLIST = {
  query: '/app/wordlists/param-names.txt',
  body: '/app/wordlists/param-names.txt',
  headers: '/app/wordlists/ffuf-headers.txt',
  cookies: '/app/wordlists/ffuf-cookies.txt',
};

const DEFAULT_CONFIG = {
  headers: [],
  bodyType: 'json',
  bodyTemplate: '',
  wordlist: '',
  workers: 10,
  requestsPerUrl: 1,
  delay: 0,
  timeout: 15,
  learnRequests: 9,
  maxParamsPerRequest: 0,
  verify: true,
  reflectedOnly: false,
  strict: false,
  followRedirects: false,
  disableColors: true,
  disableCustomParameters: false,
  mimicBrowser: false,
  includeScripts: false,
  places: {},
};

const headerEntries = (headers) =>
  (headers || []).map((h) => {
    const keys = Object.keys(h || {});
    const lower = keys.map((k) => k.toLowerCase());
    if (keys.length === 2 && lower.includes('value') && (lower.includes('key') || lower.includes('name'))) {
      const nameKey = keys[lower.indexOf(lower.includes('key') ? 'key' : 'name')];
      const valueKey = keys[lower.indexOf('value')];
      return { name: h[nameKey] || '', value: h[valueKey] || '' };
    }
    const first = keys[0] || '';
    return { name: first, value: first ? h[first] : '' };
  });

const entriesToHeaders = (entries) =>
  (entries || []).filter((e) => e.name.trim() !== '').map((e) => ({ [e.name.trim()]: e.value }));

export const X8ConfigModal = ({ show, handleClose, activeTarget }) => {
  const [preview, setPreview] = useState(null);
  const [place, setPlace] = useState('query');
  const [overridePlace, setOverridePlace] = useState('query');
  const [inspectId, setInspectId] = useState(null);

  const targetId = activeTarget?.id;

  const fetchPreview = useCallback(async () => {
    if (!targetId) return null;
    const res = await fetch(`/api/param-enum/${targetId}/preview?tool=x8&all=true`);
    if (!res.ok) return null;
    const data = await res.json();
    setPreview(data);
    return data;
  }, [targetId]);

  const draft = useConfigDraft({
    show,
    fieldTab: { includeScripts: 'targets', placeOverrides: 'targets' },
    load: async () => {
      if (!targetId) {
        return {
          values: { ...DEFAULT_CONFIG, headerRows: [], placeOverrides: {} },
          defaults: { ...DEFAULT_CONFIG, headerRows: [], placeOverrides: {} },
        };
      }
      const [cfgRes, prevData] = await Promise.all([
        fetch(`/api/x8-config/${targetId}`).catch(() => null),
        fetchPreview().catch(() => null),
      ]);
      if (!cfgRes?.ok) throw new Error('Could not load the x8 settings for this target.');
      const savedCfg = await cfgRes.json();
      const mergedCfg = { ...DEFAULT_CONFIG, ...(savedCfg && typeof savedCfg === 'object' ? savedCfg : {}) };

      const enabledIds = new Set();
      const placeMap = {};
      (prevData?.passes || []).forEach((p) => {
        const cleanPlace = (p.mode || '').replace('!', '');
        (p.requests || []).forEach((r) => {
          if (r.enabled) enabledIds.add(String(r.endpoint_id));
          placeMap[String(r.endpoint_id)] = r.mode || r.auto_mode || cleanPlace;
        });
      });

      return {
        values: { ...mergedCfg, headerRows: headerEntries(mergedCfg.headers), placeOverrides: placeMap },
        defaults: { ...DEFAULT_CONFIG, headerRows: [], placeOverrides: placeMap },
        selection: enabledIds,
      };
    },
    save: async ({ values, selection }, previous) => {
      if (!targetId) return { ok: false, error: 'No active target selected.' };

      const prevSel = previous.selection || new Set();
      const toEnable = [...selection].filter((id) => !prevSel.has(id));
      const toDisable = [...prevSel].filter((id) => !selection.has(id));

      // 1. Batched selection requests per BUILD-SPEC 3.9.4
      if (toEnable.length > 0) {
        const res = await fetch(`/api/param-enum/${targetId}/selection`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tool: 'x8',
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
            tool: 'x8',
            include_scripts: Boolean(values.includeScripts),
            endpoint_ids: toDisable,
            enabled: false,
          }),
        });
        if (!res.ok) return { ok: false, error: 'Could not save disabled endpoints.' };
      }

      const prevPlaces = previous.values?.placeOverrides || {};
      const nextPlaces = values.placeOverrides || {};
      const movesByPlace = new Map();
      Object.entries(nextPlaces).forEach(([epId, nextPlace]) => {
        if (prevPlaces[epId] !== nextPlace) {
          if (!movesByPlace.has(nextPlace)) movesByPlace.set(nextPlace, []);
          movesByPlace.get(nextPlace).push(epId);
        }
      });
      for (const [targetPlace, epIds] of movesByPlace.entries()) {
        const res = await fetch(`/api/param-enum/${targetId}/selection`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tool: 'x8',
            include_scripts: Boolean(values.includeScripts),
            endpoint_ids: epIds,
            mode: targetPlace,
          }),
        });
        if (!res.ok) return { ok: false, error: `Could not move endpoints to ${targetPlace || 'automatic'}.` };
      }

      // 2. Settings POST
      const { headerRows, placeOverrides: _ignored, ...rest } = values;
      const payload = { ...rest, headers: entriesToHeaders(headerRows) };
      const cfgRes = await fetch(`/api/x8-config/${targetId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!cfgRes.ok) {
        return { ok: false, selectionSaved: true, error: 'Targets saved. Settings could not be saved.' };
      }
      return { ok: true };
    },
  });

  const config = draft.values?.bodyType !== undefined
    ? draft.values
    : { ...DEFAULT_CONFIG, headerRows: [], placeOverrides: {} };
  const headerRows = Array.isArray(config.headerRows) ? config.headerRows : [];
  const placeOverrides = config.placeOverrides || {};

  const passesHere = useMemo(
    () => (preview?.passes || []).filter((p) => (p.mode || '').replace('!', '') === place),
    [preview, place]
  );
  const rows = useMemo(() => passesHere.flatMap((p) => p.requests || []), [passesHere]);
  const inspected = rows.find((r) => String(r.endpoint_id) === String(inspectId)) || rows[0] || null;
  const inspectedPass = inspected
    ? passesHere.find((p) => (p.requests || []).some((r) => r.endpoint_id === inspected.endpoint_id))
    : passesHere[0];

  const countFor = (p) =>
    (preview?.passes || [])
      .filter((x) => (x.mode || '').replace('!', '') === p)
      .reduce((n, x) => n + (x.endpoint_count || 0), 0);

  const handlePlaceSelectionChange = useCallback(
    (nextPlaceSelection) => {
      const placeIds = new Set(rows.map((r) => String(r.endpoint_id)));
      draft.setSelection((prev) => {
        const merged = new Set();
        for (const id of prev) {
          if (!placeIds.has(id)) merged.add(id);
        }
        for (const id of nextPlaceSelection) merged.add(String(id));
        return merged;
      });
    },
    [rows, draft]
  );

  const placeSelectedSet = useMemo(() => {
    const out = new Set();
    rows.forEach((r) => {
      const id = String(r.endpoint_id);
      if (draft.selection.has(id)) out.add(id);
    });
    return out;
  }, [rows, draft.selection]);

  const setPlaceFieldOverride = (targetPlace, key, value) => {
    const places = { ...(config.places || {}) };
    const cur = { ...(places[targetPlace] || {}) };
    if (value === undefined) delete cur[key];
    else cur[key] = value;
    if (Object.keys(cur).length === 0) delete places[targetPlace];
    else places[targetPlace] = cur;
    draft.setValue('places', places);
  };

  const pickerColumns = useMemo(
    () => [
      { key: 'method', label: 'Method', type: 'text', mono: true, accessor: (r) => r.method || 'GET' },
      { key: 'path', label: 'Path', type: 'url', accessor: (r) => r.path || r.url },
      {
        key: 'place',
        label: 'Place',
        type: 'text',
        accessor: (r) => placeOverrides[String(r.endpoint_id)] ?? r.mode,
        render: (r) => {
          const cur = placeOverrides[String(r.endpoint_id)] ?? r.mode;
          return (
            <span className="d-inline-flex align-items-center gap-2">
              <span className="af-mono">{cur || `Auto (${r.auto_mode})`}</span>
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
    [placeOverrides]
  );

  const curOverride = (config.places && config.places[overridePlace]) || {};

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
              id="x8-include-scripts"
              label="Include JavaScript bundles"
              checked={Boolean(config.includeScripts)}
              onChange={(e) => draft.setValue('includeScripts', e.target.checked)}
            />
            <SegmentedControl
              ariaLabel="x8 injection place"
              value={place}
              onChange={(p) => {
                setPlace(p);
                setInspectId(null);
              }}
              options={PLACES.map((p) => ({
                value: p,
                label: `${p} (${countFor(p)})`,
              }))}
            />
          </div>

          {preview?.note && <Callout tone="info" compact>{preview.note}</Callout>}
          {!preview || !preview.total ? (
            <Callout tone="info" compact>
              No valid endpoints yet. Parameter enumeration runs against endpoints Validate confirmed
              as real, so run <strong>Consolidate</strong> and <strong>Investigate</strong> first.
            </Callout>
          ) : (
            <>
              <div className="af-option-help">{PLACE_HELP[place]}</div>

              <PickerTable
                tableId={`x8-targets-${place}`}
                noun={{ one: 'endpoint', many: 'endpoints' }}
                rows={rows}
                columns={pickerColumns}
                rowKey={(r) => r.endpoint_id}
                selection={placeSelectedSet}
                onSelectionChange={handlePlaceSelectionChange}
                groupByHost
                maxHeight="36vh"
                empty={{
                  title: `No endpoints in ${place} place`,
                  description: 'Move an endpoint here from another place to test this injection surface.',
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
                      </div>
                    </div>
                    <div style={{ minWidth: '12rem' }}>
                      <Form.Select
                        size="sm"
                        aria-label="Endpoint injection place"
                        value={placeOverrides[String(inspected.endpoint_id)] ?? inspected.mode}
                        onChange={(e) =>
                          draft.setValue('placeOverrides', {
                            ...placeOverrides,
                            [String(inspected.endpoint_id)]: e.target.value,
                          })
                        }
                      >
                        {PLACES.map((p) => (
                          <option key={p} value={p}>{p}</option>
                        ))}
                        <option value="">Automatic ({inspected.auto_mode})</option>
                      </Form.Select>
                    </div>
                  </div>
                  <div className="af-a2-strip-label mt-2">Request x8 will send</div>
                  <pre className="af-a2-pre">{inspected.raw}</pre>
                  {inspectedPass?.command && (
                    <>
                      <div className="af-a2-strip-label mt-2">Command for this pass</div>
                      <pre className="af-a2-pre">{inspectedPass.command}</pre>
                    </>
                  )}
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
              key: 'headers',
              title: 'Request headers',
              fullWidth: true,
              content: (
                <div className="d-flex flex-column gap-2">
                  <div className="af-option-help">
                    Sent with every pass as <code className="af-mono">-H</code>. Pass session cookies
                    in a header named <code className="af-mono">Cookie</code>. They go only to the
                    target's own host and its subdomains.
                  </div>
                  {headerRows.map((row, i) => (
                    <div key={i} className="d-flex gap-2 align-items-center">
                      <Form.Control
                        size="sm"
                        style={{ maxWidth: '16rem' }}
                        placeholder="Authorization"
                        value={row.name}
                        onChange={(e) => {
                          const next = headerRows.map((r, idx) => (idx === i ? { ...r, name: e.target.value } : r));
                          draft.setValue('headerRows', next);
                        }}
                      />
                      <Form.Control
                        size="sm"
                        placeholder="Bearer eyJ..."
                        value={row.value}
                        onChange={(e) => {
                          const next = headerRows.map((r, idx) => (idx === i ? { ...r, value: e.target.value } : r));
                          draft.setValue('headerRows', next);
                        }}
                      />
                      <Button
                        tier="ghost"
                        size="sm"
                        icon="bi-x-lg"
                        aria-label={`Remove header ${row.name || i + 1}`}
                        onClick={() => draft.setValue('headerRows', headerRows.filter((_, idx) => idx !== i))}
                      />
                    </div>
                  ))}
                  <div>
                    <Button
                      tier="secondary"
                      size="sm"
                      onClick={() => draft.setValue('headerRows', [...headerRows, { name: '', value: '' }])}
                    >
                      Add header
                    </Button>
                  </div>
                </div>
              ),
            },
            {
              key: 'shared',
              title: 'Shared settings',
              content: (
                <>
                  {[...PLACE_FIELDS, ...SHARED_ONLY_FIELDS].map((f) => (
                    <FormField key={`shared-${f.key}`} label={f.label} htmlFor={`x8-shared-${f.key}`} hint={f.help}>
                      {f.type === 'bool' ? (
                        <Form.Check
                          type="switch"
                          id={`x8-shared-${f.key}`}
                          label={config[f.key] ? 'On' : 'Off'}
                          checked={Boolean(config[f.key])}
                          onChange={(e) => draft.setValue(f.key, e.target.checked)}
                        />
                      ) : (
                        <Form.Control
                          id={`x8-shared-${f.key}`}
                          size="sm"
                          type={f.type}
                          placeholder={f.key === 'wordlist' ? PLACE_WORDLIST[place] : 'x8 default'}
                          value={config[f.key] ?? ''}
                          onChange={(e) => {
                            const raw = e.target.value;
                            draft.setValue(
                              f.key,
                              f.type === 'number' ? (raw === '' ? 0 : parseInt(raw, 10) || 0) : raw
                            );
                          }}
                        />
                      )}
                    </FormField>
                  ))}
                  <FormField label="Body encoding (-t)" htmlFor="x8-body-type" hint="Used only for the body place.">
                    <Form.Select
                      id="x8-body-type"
                      size="sm"
                      value={config.bodyType || 'json'}
                      onChange={(e) => draft.setValue('bodyType', e.target.value)}
                    >
                      <option value="json">json</option>
                      <option value="urlencoded">urlencoded</option>
                    </Form.Select>
                  </FormField>
                  <FormField label="Body template (-b)" htmlFor="x8-body-template" hint="Must contain {%s} for nested wrapper objects.">
                    <Form.Control
                      id="x8-body-template"
                      size="sm"
                      className="af-mono"
                      placeholder={'{"data":{%s}}'}
                      value={config.bodyTemplate || ''}
                      onChange={(e) => draft.setValue('bodyTemplate', e.target.value)}
                    />
                  </FormField>
                </>
              ),
            },
            {
              key: 'overrides',
              title: 'Per-place overrides',
              advanced: true,
              fullWidth: true,
              content: (
                <div className="d-flex flex-column gap-3">
                  <SegmentedControl
                    ariaLabel="Override place"
                    value={overridePlace}
                    onChange={setOverridePlace}
                    options={PLACES.map((p) => ({ value: p, label: p }))}
                  />
                  <div className="af-settings-grid">
                    {PLACE_FIELDS.map((f) => {
                      const isSet = curOverride[f.key] !== undefined;
                      return (
                        <FormField key={`ovr-${overridePlace}-${f.key}`} label={f.label} htmlFor={`x8-ovr-${overridePlace}-${f.key}`}>
                          <div className="d-flex align-items-center gap-2">
                            {f.type === 'bool' ? (
                              <Form.Select
                                id={`x8-ovr-${overridePlace}-${f.key}`}
                                size="sm"
                                value={isSet ? String(curOverride[f.key]) : ''}
                                onChange={(e) =>
                                  setPlaceFieldOverride(
                                    overridePlace,
                                    f.key,
                                    e.target.value === '' ? undefined : e.target.value === 'true'
                                  )
                                }
                              >
                                <option value="">Inherited ({String(Boolean(config[f.key]))})</option>
                                <option value="true">On</option>
                                <option value="false">Off</option>
                              </Form.Select>
                            ) : (
                              <Form.Control
                                id={`x8-ovr-${overridePlace}-${f.key}`}
                                size="sm"
                                type={f.type}
                                placeholder={`Inherited (${config[f.key] || 'default'})`}
                                value={isSet ? curOverride[f.key] : ''}
                                onChange={(e) => {
                                  const raw = e.target.value;
                                  if (raw === '') setPlaceFieldOverride(overridePlace, f.key, undefined);
                                  else setPlaceFieldOverride(overridePlace, f.key, f.type === 'number' ? parseInt(raw, 10) || 0 : raw);
                                }}
                              />
                            )}
                            {isSet && (
                              <Button tier="link" size="sm" onClick={() => setPlaceFieldOverride(overridePlace, f.key, undefined)}>
                                Reset
                              </Button>
                            )}
                          </div>
                        </FormField>
                      );
                    })}
                    {overridePlace === 'body' && (
                      <>
                        <FormField label="Body encoding (-t)" htmlFor="x8-ovr-body-bodyType">
                          <div className="d-flex align-items-center gap-2">
                            <Form.Select
                              id="x8-ovr-body-bodyType"
                              size="sm"
                              value={curOverride.bodyType ?? ''}
                              onChange={(e) => setPlaceFieldOverride('body', 'bodyType', e.target.value || undefined)}
                            >
                              <option value="">Inherited ({config.bodyType || 'json'})</option>
                              <option value="json">json</option>
                              <option value="urlencoded">urlencoded</option>
                            </Form.Select>
                            {curOverride.bodyType !== undefined && (
                              <Button tier="link" size="sm" onClick={() => setPlaceFieldOverride('body', 'bodyType', undefined)}>
                                Reset
                              </Button>
                            )}
                          </div>
                        </FormField>
                        <FormField label="Body template (-b)" htmlFor="x8-ovr-body-bodyTemplate" hint="Must contain {%s}. Ignored without it.">
                          <div className="d-flex align-items-center gap-2">
                            <Form.Control
                              id="x8-ovr-body-bodyTemplate"
                              size="sm"
                              className="af-mono"
                              placeholder={`Inherited (${config.bodyTemplate || 'default'})`}
                              value={curOverride.bodyTemplate ?? ''}
                              onChange={(e) => setPlaceFieldOverride('body', 'bodyTemplate', e.target.value || undefined)}
                            />
                            {curOverride.bodyTemplate !== undefined && (
                              <Button tier="link" size="sm" onClick={() => setPlaceFieldOverride('body', 'bodyTemplate', undefined)}>
                                Reset
                              </Button>
                            )}
                          </div>
                        </FormField>
                      </>
                    )}
                  </div>
                </div>
              ),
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
      title="Configure x8"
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

export default X8ConfigModal;
