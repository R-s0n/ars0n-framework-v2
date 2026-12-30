import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  Button,
  Callout,
  ConfigureToolSheet,
  FormField,
  PickerTable,
  SettingsPane,
  Spin,
  useConfigDraft,
} from '../components/ui';
import { formatCount, nounFor } from '../utils/formatters';

const PRESET_BLURBS = {
  passive: 'Read-only. No load, no payloads, no deliberate blocks. The quietest thing that still answers something.',
  safe: 'Full characterisation with zero payloads and zero sustained load.',
  standard: 'The default. Every test, at default depth and default budgets.',
  thorough: 'Every test at greater depth: more samples, wider payload and prefix lists, and the budget that needs. Expect deliberate blocks against your egress IP.',
};

const GROUP_ORDER = [
  'Gates', 'Baseline', 'Passive', 'Routing', 'Scanner Hazards',
  'Protocol', 'Security Controls', 'Load',
];

function humanise(key) {
  return key.replace(/_/g, ' ');
}

function countLoadTests(preset) {
  return Object.entries(preset?.tests || {})
    .filter(([id, block]) => id.startsWith('load_') && block?.enabled).length;
}

function formatDuration(seconds) {
  if (!seconds && seconds !== 0) return '-';
  if (seconds < 60) return `${seconds}s`;
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return s ? `${m}m ${s}s` : `${m}m`;
}

function deepMerge(base, overlay) {
  const out = Array.isArray(base) ? [...base] : { ...base };
  Object.keys(overlay || {}).forEach((k) => {
    const v = overlay[k];
    if (
      v && typeof v === 'object' && !Array.isArray(v) &&
      out[k] && typeof out[k] === 'object' && !Array.isArray(out[k])
    ) {
      out[k] = deepMerge(out[k], v);
    } else {
      out[k] = v;
    }
  });
  return out;
}

// What the limits do to a run. A limit never keeps the probe from starting.
export function probeLimits(config, estimate, endpointCount) {
  const { request_budget: requests = 0, wall_clock_seconds: seconds = 0, trip_budget: blocks = 0 } = config?.global || {};
  const need = estimate?.requests || 0;
  const time = estimate?.seconds || 0;
  const needBlocks = estimate?.trips_required || 0;
  const notes = [];
  if (need > requests) {
    notes.push(`The probe stops at ${formatCount(requests)} requests per endpoint. The selected tests need about ${formatCount(need)}, so the last ones are left out.`);
  }
  if (time > seconds) {
    notes.push(`The probe stops after ${formatDuration(seconds)} per endpoint. The selected tests need about ${formatDuration(time)}, so the last ones are left out.`);
  }
  if (needBlocks > 0 && blocks < Math.max(endpointCount, 1)) {
    notes.push(`${needBlocks} of the selected tests only measure something when they get blocked. ${blocks > 0
      ? `With a trip budget of ${blocks} they run on the first ${blocks} of the ${endpointCount} endpoints only.`
      : 'With a trip budget of 0 they are left out.'}`);
  }
  return {
    notes,
    totalRequests: Math.min(need, requests) * endpointCount,
    totalSeconds: Math.min(time, seconds) * endpointCount,
  };
}

export const WAFProbeConfigModal = ({ show, handleClose, activeTarget, onSaved, onRunNow }) => {
  const [schema, setSchema] = useState(null);
  const [estimate, setEstimate] = useState(null);
  const [estimating, setEstimating] = useState(false);
  const [tripLedger, setTripLedger] = useState(null);
  const [testSearch, setTestSearch] = useState('');
  const [candidates, setCandidates] = useState([]);
  const [candidateMeta, setCandidateMeta] = useState(null);
  const [showStatic, setShowStatic] = useState(false);

  const registry = useMemo(() => schema?.registry || [], [schema]);

  const draft = useConfigDraft({
    show,
    load: async () => {
      if (!activeTarget) return { values: {}, defaults: {} };
      const schemaRes = await fetch('/api/waf-probe/config-schema');
      if (!schemaRes.ok) {
        throw new Error(
          'The probe container is not reachable, so its configuration schema could not be loaded. Start the framework and try again.'
        );
      }
      const schemaData = await schemaRes.json();
      setSchema(schemaData);

      const cfgRes = await fetch(`/api/waf-probe/config/${activeTarget.id}`);
      if (!cfgRes.ok) throw new Error('Could not load the probe settings for this target.');
      const saved = await cfgRes.json();
      const base = JSON.parse(JSON.stringify(schemaData.defaults));
      const merged = saved && Object.keys(saved).length ? deepMerge(base, saved) : JSON.parse(JSON.stringify(base));
      merged.target = merged.target || {};
      merged.target.url = activeTarget.scope_target || merged.target.url || '';
      merged.targets = Array.isArray(merged.targets) ? merged.targets : [];
      base.target = { ...(base.target || {}), url: merged.target.url };
      base.targets = [];

      const [ledgerRes, candRes] = await Promise.all([
        fetch('/api/waf-probe/trip-ledger').catch(() => null),
        fetch(`/api/manual-crawl/probe-candidates/${activeTarget.id}`).catch(() => null),
      ]);
      if (ledgerRes?.ok) setTripLedger(await ledgerRes.json());
      if (candRes?.ok) {
        const data = await candRes.json();
        setCandidates(data.candidates || []);
        setCandidateMeta({
          total: data.total || 0,
          hostCount: data.host_count || 0,
          dynamicHostCount: data.dynamic_host_count || 0,
          note: data.note || '',
        });
      }

      return {
        values: { config: merged },
        defaults: { config: base },
        selection: new Set(merged.targets.map((t) => t.url)),
      };
    },
    save: async ({ values }) => {
      if (!activeTarget || !values?.config) return { ok: false, error: 'Configuration not loaded.' };
      const res = await fetch(`/api/waf-probe/config/${activeTarget.id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(values.config),
      });
      if (!res.ok) {
        const msg = await res.text().catch(() => '');
        return { ok: false, error: msg || 'Failed to save configuration.' };
      }
      onSaved?.(values.config);
      return { ok: true };
    },
  });

  const config = draft.values?.config || null;

  useEffect(() => {
    if (!config || !activeTarget || !show) return undefined;
    let cancelled = false;
    const timer = setTimeout(async () => {
      setEstimating(true);
      try {
        const res = await fetch(`/api/waf-probe/dry-run/${activeTarget.id}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: config.target?.url || '', config }),
        });
        if (!cancelled && res.ok) {
          const data = await res.json();
          setEstimate(data.estimate ? { ...data.estimate, problems: data.problems || [] } : null);
        }
      } catch {
        if (!cancelled) setEstimate(null);
      } finally {
        if (!cancelled) setEstimating(false);
      }
    }, 500);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [config, activeTarget, show]);

  const patchConfig = useCallback(
    (mutator, markModified = true) => {
      draft.setValue('config', (prev) => {
        if (!prev) return prev;
        const next = JSON.parse(JSON.stringify(prev));
        mutator(next);
        if (markModified) next.preset_modified = true;
        return next;
      });
    },
    [draft]
  );

  const setGlobal = (key, value) => patchConfig((c) => { c.global[key] = value; });
  const setTest = (id, key, value) => patchConfig((c) => {
    c.tests[id] = c.tests[id] || {};
    c.tests[id][key] = value;
  });

  const applyPreset = (name) => {
    if (!schema?.presets?.[name]) return;
    draft.setValue('config', (prev) => {
      const preset = JSON.parse(JSON.stringify(schema.presets[name]));
      preset.target = prev ? prev.target : preset.target;
      preset.targets = prev ? prev.targets : [];
      preset.preset = name;
      preset.preset_modified = false;
      return preset;
    });
  };

  const selectedTargets = useMemo(() => config?.targets || [], [config]);
  const selectedUrls = useMemo(() => new Set(selectedTargets.map((t) => t.url)), [selectedTargets]);

  const syncSelection = useCallback(
    (nextUrlSet) => {
      draft.setSelection(nextUrlSet);
      patchConfig((c) => {
        const existingMap = new Map((c.targets || []).map((t) => [t.url, t]));
        const candMap = new Map(candidates.map((cand) => [cand.url, cand]));
        const ordered = [];
        for (const t of c.targets || []) {
          if (nextUrlSet.has(t.url)) ordered.push(t);
        }
        for (const url of nextUrlSet) {
          if (!existingMap.has(url)) {
            const cand = candMap.get(url);
            ordered.push({ url, label: cand?.host || url, host: cand?.host || '' });
          }
        }
        c.targets = ordered;
      }, false);
    },
    [draft, patchConfig, candidates]
  );

  const selectOnePerHost = () => {
    const byHost = new Map();
    candidates.forEach((c) => {
      if (c.is_static) return;
      if (!byHost.has(c.host)) byHost.set(c.host, c);
    });
    syncSelection(new Set([...byHost.values()].map((c) => c.url)));
  };

  const setTargetLabel = (url, label) => {
    patchConfig((c) => {
      c.targets = (c.targets || []).map((t) => (t.url === url ? { ...t, label } : t));
    }, false);
  };

  const visibleCandidates = useMemo(
    () => (showStatic ? candidates : candidates.filter((c) => !c.is_static)),
    [candidates, showStatic]
  );

  const groupedTests = useMemo(() => {
    const out = {};
    const q = testSearch.trim().toLowerCase();
    registry.forEach((meta) => {
      if (q && !`${meta.name} ${meta.id} ${meta.question}`.toLowerCase().includes(q)) return;
      (out[meta.group] = out[meta.group] || []).push(meta);
    });
    return out;
  }, [registry, testSearch]);

  const problems = estimate?.problems || [];
  const noTargets = selectedTargets.length === 0;
  const limits = probeLimits(config, estimate, selectedTargets.length);

  const candidateColumns = useMemo(
    () => [
      { key: 'endpoint', label: 'Endpoint', type: 'url', accessor: (c) => c.endpoint || c.url },
      { key: 'method', label: 'Method', type: 'text', mono: true, accessor: (c) => c.method || 'GET' },
      {
        key: 'tags',
        label: 'Kind',
        type: 'tags',
        accessor: (c) => [c.is_direct ? 'direct' : null, c.is_static ? 'static' : null].filter(Boolean),
      },
      { key: 'request_count', label: 'Requests', type: 'count', accessor: (c) => c.request_count ?? 0 },
    ],
    []
  );

  const strip = config ? (
    <div className="d-flex flex-column gap-2">
      <div className="af-config-strip">
        <span className="af-a2-badge is-info">
          {config.preset}{config.preset_modified ? ' (modified)' : ''}
        </span>
        {estimating ? (
          <span className="d-inline-flex align-items-center gap-2">
            <Spin size={12} /> Estimating...
          </span>
        ) : estimate ? (
          <>
            <span><strong>{formatDuration(estimate.seconds)}</strong> per endpoint</span>
            <span>{'\u00b7'}</span>
            <span><strong>{formatCount(estimate.requests)}</strong> requests each</span>
            <span>{'\u00b7'}</span>
            <span><strong>{estimate.tests_enabled}</strong> of {registry.length} tests</span>
            <span>{'\u00b7'}</span>
            <span><strong>{estimate.peak_concurrency}</strong> peak concurrency</span>
            {selectedTargets.length > 0 && (
              <>
                <span>{'\u00b7'}</span>
                <span>
                  <strong>{selectedTargets.length} endpoints</strong> ({formatDuration(limits.totalSeconds)}, {formatCount(limits.totalRequests)} requests total)
                </span>
              </>
            )}
          </>
        ) : (
          <span>Cost estimate unavailable.</span>
        )}
      </div>

      {problems.map((p, i) => (
        <Callout key={i} tone="warning" compact>{p}</Callout>
      ))}
      {limits.notes.map((note) => (
        <Callout key={note} tone="info" compact>{note}</Callout>
      ))}
    </div>
  ) : null;

  const tabs = config && schema ? [
    {
      key: 'targets',
      kind: 'targets',
      label: 'Targets',
      count: selectedTargets.length,
      render: () => (
        <div className="d-flex flex-column gap-3">
          <div className="af-option-help">
            Pick one endpoint for each application. They are probed one at a time, so the measured speed and limits stay accurate.
            {candidateMeta ? ` ${candidateMeta.total} endpoints to choose from.` : ''}
          </div>
          {candidateMeta?.note && <Callout tone="info" compact>{candidateMeta.note}</Callout>}

          {noTargets && (
            <Callout tone="info" compact>
              No endpoints selected, so this will probe the scope target root (<code className="af-mono">{config.target?.url}</code>) as a single scan.
            </Callout>
          )}

          {selectedTargets.length > 0 && (
            <div className="af-a2-card">
              <div className="af-a2-strip-label">Selected probe order ({selectedTargets.length})</div>
              {selectedTargets.map((t, i) => (
                <div key={t.url} className="d-flex align-items-center gap-2">
                  <span className="af-a2-badge is-muted af-tabular">{i + 1}</span>
                  <Form.Control
                    size="sm"
                    style={{ maxWidth: '14rem' }}
                    value={t.label || ''}
                    placeholder={t.host}
                    aria-label={`Label for ${t.url}`}
                    onChange={(e) => setTargetLabel(t.url, e.target.value)}
                  />
                  <span className="af-mono text-truncate" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)', flex: 1 }} title={t.url}>
                    {t.url}
                  </span>
                  <Button
                    tier="ghost"
                    size="sm"
                    icon="bi-x-lg"
                    aria-label={`Remove ${t.url}`}
                    onClick={() => {
                      const next = new Set(selectedUrls);
                      next.delete(t.url);
                      syncSelection(next);
                    }}
                  />
                </div>
              ))}
            </div>
          )}

          <PickerTable
            tableId="waf-probe-candidates"
            noun={{ one: 'endpoint', many: 'endpoints' }}
            rows={visibleCandidates}
            columns={candidateColumns}
            rowKey={(c) => c.url}
            selection={selectedUrls}
            onSelectionChange={syncSelection}
            groupByHost
            extraToolbar={
              <>
                <Button tier="secondary" size="sm" onClick={selectOnePerHost} disabled={!candidates.length}>
                  One per host
                </Button>
                <Form.Check
                  type="switch"
                  id="waf-show-static"
                  label="Show static assets"
                  checked={showStatic}
                  onChange={(e) => setShowStatic(e.target.checked)}
                />
              </>
            }
            empty={{
              title: 'No crawl endpoints returned 200 yet',
              description: 'Run a manual crawl first, or save with no endpoints selected to probe the scope target root.',
            }}
          />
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
              key: 'presets',
              title: 'Presets',
              fullWidth: true,
              content: (
                <div className="af-a2-tile-grid">
                  {Object.keys(schema.presets || {}).map((name) => {
                    const p = schema.presets[name];
                    const selected = config.preset === name;
                    const loadCount = countLoadTests(p);
                    return (
                      <button
                        key={name}
                        type="button"
                        onClick={() => applyPreset(name)}
                        className="af-a2-card text-start"
                        style={{
                          cursor: 'pointer',
                          borderColor: selected ? 'var(--red-tint)' : undefined,
                          backgroundColor: selected ? 'var(--surface-raised)' : undefined,
                        }}
                      >
                        <strong className="text-capitalize" style={{ fontSize: 'var(--font-size-14)' }}>{name}</strong>
                        <div className="af-option-note">{PRESET_BLURBS[name]}</div>
                        <div className="af-mono" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text)' }}>
                          {p.global.request_budget} req {'\u00b7'} {formatDuration(p.global.wall_clock_seconds)} {'\u00b7'} {p.global.trip_budget} trips
                        </div>
                        {loadCount > 0 && (
                          <span className="af-a2-badge is-warning">includes {loadCount} load tests</span>
                        )}
                      </button>
                    );
                  })}
                </div>
              ),
            },
            {
              key: 'limits',
              title: 'Limits',
              content: (
                <>
                  <FormField label="Request budget" htmlFor="waf-req-budget" hint="For each endpoint. The probe stops when it is used up and lists the tests it left out.">
                    <Form.Control id="waf-req-budget" type="number" min={25} max={20000} className="af-tabular" value={config.global.request_budget} onChange={(e) => setGlobal('request_budget', Number(e.target.value))} />
                  </FormField>
                  <FormField label="Wall clock (seconds)" htmlFor="waf-wall-clock" hint="For each endpoint. The probe stops when the time is up and lists the tests it left out.">
                    <Form.Control id="waf-wall-clock" type="number" min={30} max={1800} className="af-tabular" value={config.global.wall_clock_seconds} onChange={(e) => setGlobal('wall_clock_seconds', Number(e.target.value))} />
                  </FormField>
                  <FormField label="Max concurrency" htmlFor="waf-max-conc" hint="Global ceiling overriding per-test concurrency.">
                    <Form.Control id="waf-max-conc" type="number" min={1} max={64} className="af-tabular" value={config.global.max_concurrency} onChange={(e) => setGlobal('max_concurrency', Number(e.target.value))} />
                  </FormField>
                  <FormField label="Max request rate (req/s)" htmlFor="waf-max-rps" hint="Hard offered-rate ceiling.">
                    <Form.Control id="waf-max-rps" type="number" min={0.5} max={50} step={0.5} className="af-tabular" value={config.global.max_rps} onChange={(e) => setGlobal('max_rps', Number(e.target.value))} />
                  </FormField>
                  <FormField label="Trip budget" htmlFor="waf-trip-budget" hint="Deliberate blocks allowed in the whole run, shared by its endpoints.">
                    <Form.Control id="waf-trip-budget" type="number" min={0} max={50} className="af-tabular" value={config.global.trip_budget} onChange={(e) => setGlobal('trip_budget', Number(e.target.value))} />
                  </FormField>
                  <FormField label="Backend timeout (seconds)" htmlFor="waf-go-timeout" hint="Must exceed wall clock by at least 90s.">
                    <Form.Control id="waf-go-timeout" type="number" min={60} max={2400} className="af-tabular" value={config.global.go_context_timeout_seconds} onChange={(e) => setGlobal('go_context_timeout_seconds', Number(e.target.value))} />
                  </FormField>
                  <FormField label="Characterisation rate (req/s)" htmlFor="waf-char-rps" hint="Offered rate for concurrent characterisation.">
                    <Form.Control id="waf-char-rps" type="number" min={0.2} max={20} step={0.1} className="af-tabular" value={config.global.characterisation_rps} onChange={(e) => setGlobal('characterisation_rps', Number(e.target.value))} />
                  </FormField>
                  <FormField label="Phase cooldown (ms)" htmlFor="waf-cooldown" hint="Pause between phases.">
                    <Form.Control id="waf-cooldown" type="number" min={0} max={60000} step={500} className="af-tabular" value={config.global.cooldown_between_phases_ms} onChange={(e) => setGlobal('cooldown_between_phases_ms', Number(e.target.value))} />
                  </FormField>
                </>
              ),
            },
            {
              key: 'abort-rules',
              title: 'Abort rules',
              fullWidth: true,
              content: (
                <div className="d-flex flex-column gap-3">
                  <div className="d-flex align-items-center gap-2 flex-wrap">
                    <span className={`af-a2-badge ${tripLedger?.trips_24h ? 'is-warning' : 'is-muted'}`}>
                      {tripLedger ? tripLedger.trips_24h : '?'} {nounFor(tripLedger?.trips_24h, 'blocks')} from this IP address in the last 24 hours
                    </span>
                    <span className="af-option-note">
                      This run may spend up to {config.global.trip_budget} more.
                    </span>
                  </div>
                  {(config.global.abort_rules || []).map((rule, i) => (
                    <div key={rule.id} className="d-flex align-items-center gap-3 flex-wrap">
                      <Form.Check
                        type="switch"
                        id={`abort-${rule.id}`}
                        checked={Boolean(rule.enabled)}
                        onChange={(e) => patchConfig((c) => { c.global.abort_rules[i].enabled = e.target.checked; })}
                        label={rule.label || rule.id}
                      />
                      {rule.threshold !== undefined && (
                        <Form.Control
                          size="sm"
                          type="number"
                          step="0.1"
                          style={{ maxWidth: '7rem' }}
                          aria-label={`${rule.label || rule.id} threshold`}
                          value={rule.threshold}
                          onChange={(e) => patchConfig((c) => { c.global.abort_rules[i].threshold = Number(e.target.value); })}
                        />
                      )}
                      <span className="af-a2-badge is-muted">{rule.action}</span>
                    </div>
                  ))}
                </div>
              ),
            },
            {
              key: 'attribution',
              title: 'Attribution',
              content: (
                <>
                  <FormField label="Attribution header" htmlFor="waf-attr-header" hint="Sent on every request so you can point at your own traffic.">
                    <div className="d-flex flex-column gap-2">
                      <Form.Check
                        type="switch"
                        id="attr-header-toggle"
                        label="Include header"
                        checked={config.global.attribution_header_enabled !== false}
                        onChange={(e) => setGlobal('attribution_header_enabled', e.target.checked)}
                      />
                      <Form.Control
                        id="waf-attr-header"
                        size="sm"
                        value={config.global.attribution_header || ''}
                        disabled={config.global.attribution_header_enabled === false}
                        onChange={(e) => setGlobal('attribution_header', e.target.value)}
                      />
                    </div>
                  </FormField>
                  <FormField label="User-Agent" htmlFor="waf-attr-ua" hint="Stable identifying UA except on the persona arm.">
                    <div className="d-flex flex-column gap-2">
                      <Form.Check
                        type="switch"
                        id="attr-ua-toggle"
                        label="Custom User-Agent"
                        checked={Boolean(config.global.user_agent_enabled)}
                        onChange={(e) => setGlobal('user_agent_enabled', e.target.checked)}
                      />
                      <Form.Control
                        id="waf-attr-ua"
                        size="sm"
                        value={config.global.user_agent || ''}
                        disabled={!config.global.user_agent_enabled}
                        onChange={(e) => setGlobal('user_agent', e.target.value)}
                      />
                    </div>
                  </FormField>
                  <FormField label="Marker prefix" htmlFor="waf-attr-prefix" hint="Embedded in generated probe tokens.">
                    <div className="d-flex flex-column gap-2">
                      <Form.Check
                        type="switch"
                        id="attr-prefix-toggle"
                        label="Custom prefix"
                        checked={Boolean(config.global.probe_token_prefix_enabled)}
                        onChange={(e) => setGlobal('probe_token_prefix_enabled', e.target.checked)}
                      />
                      <Form.Control
                        id="waf-attr-prefix"
                        size="sm"
                        value={config.global.probe_token_prefix || ''}
                        disabled={!config.global.probe_token_prefix_enabled}
                        onChange={(e) => setGlobal('probe_token_prefix', e.target.value)}
                      />
                    </div>
                  </FormField>
                </>
              ),
            },
            {
              key: 'tests',
              title: `Individual tests (${registry.filter((m) => config.tests[m.id]?.enabled).length}/${registry.length})`,
              advanced: true,
              fullWidth: true,
              content: (
                <div className="d-flex flex-column gap-3">
                  <Form.Control
                    size="sm"
                    placeholder="Filter tests..."
                    value={testSearch}
                    onChange={(e) => setTestSearch(e.target.value)}
                  />
                  {GROUP_ORDER.filter((g) => groupedTests[g]).map((group) => (
                    <details key={group} className="af-a2-card" open>
                      <summary style={{ cursor: 'pointer', fontSize: 'var(--font-size-13)', fontWeight: 'var(--font-weight-semibold)' }}>
                        {group} ({groupedTests[group].filter((m) => config.tests[m.id]?.enabled).length} of {groupedTests[group].length} enabled)
                      </summary>
                      <div className="d-flex flex-column gap-3 mt-3">
                        {groupedTests[group].map((meta) => {
                          const block = config.tests[meta.id] || {};
                          const knobs = Object.keys(block).filter((k) => k !== 'enabled');
                          return (
                            <div key={meta.id} className="d-flex flex-column gap-1 pb-2" style={{ borderBottom: '1px solid var(--border-hairline)' }}>
                              <div className="d-flex align-items-center gap-2 flex-wrap">
                                <Form.Check
                                  type="switch"
                                  id={`test-${meta.id}`}
                                  checked={Boolean(block.enabled)}
                                  disabled={meta.locked}
                                  label={meta.name}
                                  onChange={(e) => setTest(meta.id, 'enabled', e.target.checked)}
                                />
                                <span className="af-a2-badge is-muted">{meta.cost} req {'\u00b7'} {meta.seconds}s</span>
                                {meta.locked && <span className="af-a2-badge is-muted">always on</span>}
                              </div>
                              <div className="af-option-note">{meta.question}</div>
                              {block.enabled && knobs.length > 0 && (
                                <div className="d-flex flex-wrap gap-2 mt-1">
                                  {knobs.map((key) => {
                                    const val = block[key];
                                    if (typeof val === 'boolean') {
                                      return (
                                        <Form.Check
                                          key={key}
                                          type="switch"
                                          id={`knob-${meta.id}-${key}`}
                                          label={humanise(key)}
                                          checked={val}
                                          onChange={(e) => setTest(meta.id, key, e.target.checked)}
                                        />
                                      );
                                    }
                                    if (typeof val === 'number') {
                                      return (
                                        <FormField key={key} label={humanise(key)} htmlFor={`knob-${meta.id}-${key}`}>
                                          <Form.Control
                                            id={`knob-${meta.id}-${key}`}
                                            size="sm"
                                            type="number"
                                            step={Number.isInteger(val) ? 1 : 0.1}
                                            style={{ maxWidth: '8rem' }}
                                            value={val}
                                            onChange={(e) => setTest(meta.id, key, Number(e.target.value))}
                                          />
                                        </FormField>
                                      );
                                    }
                                    if (Array.isArray(val)) {
                                      return (
                                        <FormField key={key} label={humanise(key)} htmlFor={`knob-${meta.id}-${key}`}>
                                          <Form.Control
                                            id={`knob-${meta.id}-${key}`}
                                            size="sm"
                                            value={val.join(', ')}
                                            onChange={(e) =>
                                              setTest(meta.id, key, e.target.value.split(',').map((s) => s.trim()).filter(Boolean))
                                            }
                                          />
                                        </FormField>
                                      );
                                    }
                                    if (typeof val === 'string') {
                                      return (
                                        <FormField key={key} label={humanise(key)} htmlFor={`knob-${meta.id}-${key}`}>
                                          <Form.Control
                                            id={`knob-${meta.id}-${key}`}
                                            size="sm"
                                            value={val}
                                            onChange={(e) => setTest(meta.id, key, e.target.value)}
                                          />
                                        </FormField>
                                      );
                                    }
                                    return null;
                                  })}
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    </details>
                  ))}
                </div>
              ),
            },
          ]}
        />
      ),
    },
  ] : [];

  const leadParts = [activeTarget?.scope_target, 'Routing and WAF probe'].filter(Boolean);
  const scanLabel = selectedTargets.length > 1
    ? `Save and scan (${selectedTargets.length})`
    : 'Save and scan';

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="xl"
      title="Configure Routing and WAF probe"
      lead={leadParts.join(' \u00b7 ')}
      tabs={tabs}
      strip={strip}
      draft={draft}
      saveDisabled={!config}
      onSaveAndScan={
        onRunNow
          ? () => {
              onRunNow(config);
              handleClose();
            }
          : null
      }
      saveAndScanLabel={scanLabel}
      saveAndScanDisabled={!config || problems.length > 0}
      metaText={
        problems.length > 0
          ? 'Resolve the warnings above before running.'
          : noTargets
            ? 'One scan against the scope target root'
            : `${selectedTargets.length} ${selectedTargets.length === 1 ? 'endpoint' : 'endpoints'} \u00b7 about ${formatDuration(limits.totalSeconds)}`
      }
    />
  );
};

export default WAFProbeConfigModal;
