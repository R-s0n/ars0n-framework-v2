import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { Form } from 'react-bootstrap';
import {
  Button,
  Callout,
  ConfigureToolSheet,
  LoadingState,
  PickerTable,
  SettingsPane,
  useConfigDraft,
} from '../components/ui';

export const SELECTION_KEYS = ['vectors', 'selected', 'eligible', 'total', 'scan_will_run'];

export const assertSelectionShape = (body) => {
  if (!body || typeof body !== 'object') return 'The selection endpoint returned no object.';
  if (!Array.isArray(body.vectors)) {
    const keys = Object.keys(body).sort().join(', ') || 'none';
    return `The selection endpoint returned no vectors array. Keys received: ${keys}. Expected ${SELECTION_KEYS.join(', ')}.`;
  }
  return '';
};

export const domainOf = (url) => {
  const raw = String(url || '').trim();
  if (!raw) return 'unknown host';
  try {
    return new URL(raw.includes('://') ? raw : `https://${raw}`).host || 'unknown host';
  } catch {
    return raw.split('/')[0] || 'unknown host';
  }
};

export const matchesSearch = (v, term) => {
  const q = String(term || '').trim().toLowerCase();
  if (!q) return true;
  return [v.url, v.method, v.parameters, v.insertion_point, domainOf(v.url)].some((f) =>
    String(f || '').toLowerCase().includes(q)
  );
};

export const groupByDomain = (vectors, term) => {
  const byHost = new Map();
  (vectors || []).forEach((v) => {
    const host = domainOf(v.url);
    if (!byHost.has(host)) byHost.set(host, []);
    byHost.get(host).push(v);
  });
  return [...byHost.keys()].sort().map((domain) => {
    const items = byHost.get(domain);
    return {
      domain,
      items,
      shown: items.filter((v) => matchesSearch(v, term)),
      selected: items.filter((v) => v.selected).length,
      eligible: items.filter((v) => v.eligible).length,
    };
  });
};

export const problemsByField = (validation) => {
  const out = {};
  const push = (p, level) => {
    if (!p || !p.field) return;
    if (!out[p.field]) out[p.field] = [];
    out[p.field].push({ ...p, level });
  };
  ((validation && validation.errors) || []).forEach((p) => push(p, 'error'));
  ((validation && validation.warnings) || []).forEach((p) => push(p, 'warning'));
  return out;
};

export const RISK_ORDER = ['R0', 'R1', 'R2', 'R3'];

export const riskChoicesFor = (c, stored) => {
  const rank = (r) => {
    const i = RISK_ORDER.indexOf(r);
    return i < 0 ? RISK_ORDER.length : i;
  };
  const set = new Set((c && c.risks) || []);
  if (stored) set.add(stored);
  return [...set].sort((a, b) => rank(a) - rank(b) || String(a).localeCompare(String(b)));
};

// Every class stores its own depth, so changing only the default would change nothing. The classes
// still on the old default follow it, where they have probes at the new depth.
export const withDefaultDepth = (cfg, classes, tier) => {
  const next = { ...cfg.classes };
  classes.forEach((c) => {
    const cs = next[c.key];
    if (cs && cs.tier === cfg.tier && c.tiers.includes(tier)) next[c.key] = { ...cs, tier };
  });
  return { ...cfg, tier, classes: next };
};

export const renewalSeconds = (n) => `${Math.round(Number(n) || 0)}s`;

export const renewalUsableOptions = (gate) => ((gate && gate.options) || []).filter((o) => o.usable);

export const renewalGateSentence = (gate) => {
  if (!gate || !gate.evaluated) {
    return 'The framework could not check if this session can be renewed, so automatic renewal is not available. Reload the page to try again.';
  }
  return gate.reason || '';
};

export const renewalForSave = (renewal, gate) => {
  const r = renewal || {};
  const stillAllowed = !!renewalUsableOptions(gate).find((o) => o.token_id === r.token_id);
  return {
    enabled: !!r.enabled && !!(gate && gate.evaluated && gate.offerable) && stillAllowed,
    token_id: r.token_id || '',
    interval_seconds: Number(r.interval_seconds) || 0,
  };
};

export const renewalWasRevoked = (renewal, gate) =>
  !!(renewal && renewal.enabled) && !renewalForSave(renewal, gate).enabled;

const RENEWAL_PROVABLE_CODES = new Set(['never_proven', 'proof_stale', 'proof_broken']);

export const renewalProofAction = (option) => {
  if (!option || option.usable) return null;
  if (!RENEWAL_PROVABLE_CODES.has(option.code)) return null;
  return {
    tokenId: option.token_id,
    label: option.code === 'never_proven' ? 'Test the renewal now' : 'Test the renewal again',
    what:
      option.code === 'never_proven'
        ? `Runs the recorded login for ${option.name || option.token_id} once and shows here if a new session came back that works.`
        : `Runs the recorded login for ${option.name || option.token_id} once more, because the last test is too old or a later renewal failed. The result is shown here.`,
  };
};

export const renewalProofSentence = (proof) => {
  if (!proof) return '';
  const detail = proof.detail || '';
  if (!proof.attempted) return `Nothing was sent. ${detail}`.trim();
  if (proof.proven) return `The renewal works. ${detail}`.trim();
  return `The test did not show that the new session works, so automatic renewal stays off. ${detail}`.trim();
};

const Problems = ({ index, field }) => {
  const rows = (index && index[field]) || [];
  if (!rows.length) return null;
  return (
    <div style={{ fontSize: 'var(--font-size-12)', marginTop: 'var(--space-1)' }}>
      {rows.map((p, i) => (
        <div
          key={`${p.code}-${i}`}
          style={{ color: p.level === 'error' ? 'var(--danger-text)' : 'var(--warning-text)' }}
        >
          {p.message}
        </div>
      ))}
    </div>
  );
};

const NumberField = ({ label, field, value, step, onChange, index, help }) => (
  <div className="af-option-field">
    <label className="af-option-label" htmlFor={`triage-${field}`}>
      {label}
    </label>
    <Form.Control
      id={`triage-${field}`}
      type="number"
      size="sm"
      step={step || 1}
      value={value === undefined || value === null ? '' : value}
      onChange={(e) => onChange(e.target.value === '' ? 0 : Number(e.target.value))}
      aria-label={label}
    />
    {help && <div className="af-option-hint">{help}</div>}
    <Problems index={index} field={field} />
  </div>
);

// One of the two switches for requests that may change data, with what it leaves out.
const WriteSwitch = ({ id, label, help, checked, count, onChange }) => (
  <div>
    <Form.Check
      type="switch"
      id={id}
      label={label}
      checked={checked}
      onChange={(e) => onChange(e.target.checked)}
    />
    <div className="af-option-hint">
      {help}
      {count === 0 && ' None of the chosen inputs needs this.'}
      {count > 0 && ` ${count} of the chosen inputs ${count === 1 ? 'is' : 'are'} ${
        checked ? 'tested this way.' : 'left out because this is off.'}`}
    </div>
  </div>
);

const newPayloadID = (existing) => {
  const used = new Set((existing || []).map((p) => p.id));
  let n = existing ? existing.length + 1 : 1;
  while (used.has(`cp-${n}`)) n += 1;
  return `cp-${n}`;
};

const PayloadEditor = ({ payload, index, vocabulary, check, fieldIndex, onChange, onRemove }) => {
  const classes = (vocabulary && vocabulary.classes) || [];
  const info = classes.find((c) => c.key === payload.class);
  const modes = (vocabulary && vocabulary.detection_modes) || [];
  const mode = modes.find((m) => m.mode === (payload.detection && payload.detection.mode));
  const field = `custom_payloads[${index}]`;
  const set = (patch) => onChange({ ...payload, ...patch });
  const setDetection = (patch) => set({ detection: { ...(payload.detection || {}), ...patch } });

  return (
    <div
      className="p-3 d-flex flex-column gap-3"
      style={{
        background: 'var(--surface-panel)',
        border: '1px solid var(--border-subtle)',
        borderRadius: 'var(--radius-md)',
      }}
    >
      <div className="d-flex justify-content-between align-items-center gap-2">
        <div className="d-flex align-items-center gap-2">
          <Form.Check
            type="switch"
            id={`cp-enabled-${payload.id}`}
            checked={!!payload.enabled}
            onChange={(e) => set({ enabled: e.target.checked })}
            aria-label={`Enable payload ${payload.id}`}
          />
          <span style={{ fontSize: 'var(--font-size-14)', fontWeight: 600, color: 'var(--text)' }}>
            {payload.id}
          </span>
          {check && check.probe_id && (
            <code className="af-mono" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
              {check.probe_id}
            </code>
          )}
        </div>
        <Button tier="link" size="sm" onClick={onRemove}>
          Remove
        </Button>
      </div>

      <div className="af-settings-grid">
        <div className="af-option-field">
          <label className="af-option-label" htmlFor={`cp-class-${payload.id}`}>
            Attack class
          </label>
          <Form.Select
            id={`cp-class-${payload.id}`}
            size="sm"
            value={payload.class || ''}
            onChange={(e) => set({ class: e.target.value, points: [] })}
            aria-label={`Attack class for ${payload.id}`}
          >
            <option value="">Choose one class</option>
            {classes.map((c) => (
              <option key={c.key} value={c.key}>
                {c.name} ({c.probe_count} probes)
              </option>
            ))}
          </Form.Select>
          <Problems index={fieldIndex} field={`${field}.class`} />
        </div>

        <div className="af-option-field">
          <label className="af-option-label" htmlFor={`cp-label-${payload.id}`}>
            Label
          </label>
          <Form.Control
            id={`cp-label-${payload.id}`}
            size="sm"
            value={payload.label || ''}
            onChange={(e) => set({ label: e.target.value })}
            aria-label={`Label for ${payload.id}`}
          />
        </div>
      </div>

      <div className="af-option-field">
        <label className="af-option-label" htmlFor={`cp-bytes-${payload.id}`}>
          Payload
        </label>
        <Form.Control
          id={`cp-bytes-${payload.id}`}
          as="textarea"
          rows={2}
          size="sm"
          value={payload.payload || ''}
          onChange={(e) => set({ payload: e.target.value })}
          aria-label={`Payload bytes for ${payload.id}`}
        />
        <Problems index={fieldIndex} field={`${field}.payload`} />
      </div>

      <div className="d-flex gap-3 flex-wrap">
        <div className="af-option-field" style={{ minWidth: '8rem' }}>
          <label className="af-option-label" htmlFor={`cp-enc-${payload.id}`}>Encoding</label>
          <Form.Select
            id={`cp-enc-${payload.id}`}
            size="sm"
            value={payload.encoding || 'utf8'}
            onChange={(e) => set({ encoding: e.target.value })}
            aria-label={`Encoding for ${payload.id}`}
          >
            {((vocabulary && vocabulary.encodings) || []).map((e) => (
              <option key={e} value={e}>{e}</option>
            ))}
          </Form.Select>
        </div>

        <div className="af-option-field" style={{ minWidth: '10rem' }}>
          <label className="af-option-label" htmlFor={`cp-encoder-${payload.id}`}>Encoder</label>
          <Form.Select
            id={`cp-encoder-${payload.id}`}
            size="sm"
            value={payload.encoder || ''}
            onChange={(e) => set({ encoder: e.target.value })}
            aria-label={`Encoder for ${payload.id}`}
          >
            {((vocabulary && vocabulary.encoders) || []).map((e) => (
              <option key={e || 'default'} value={e}>{e || "the slot's default"}</option>
            ))}
          </Form.Select>
        </div>

        <div className="af-option-field" style={{ minWidth: '8rem' }}>
          <label className="af-option-label" htmlFor={`cp-marker-${payload.id}`}>Marker</label>
          <Form.Select
            id={`cp-marker-${payload.id}`}
            size="sm"
            value={payload.marker_pos || (payload.detection?.mode === 'reflect' ? 'prefix' : 'none')}
            onChange={(e) => set({ marker_pos: e.target.value })}
            aria-label={`Marker position for ${payload.id}`}
          >
            {((vocabulary && vocabulary.marker_positions) || []).map((m) => (
              <option key={m} value={m}>{m}</option>
            ))}
          </Form.Select>
          <Problems index={fieldIndex} field={`${field}.marker_pos`} />
        </div>

        <div className="af-option-field" style={{ minWidth: '8rem' }}>
          <label className="af-option-label" htmlFor={`cp-tier-${payload.id}`}>Tier</label>
          <Form.Select
            id={`cp-tier-${payload.id}`}
            size="sm"
            value={payload.tier || ''}
            onChange={(e) => set({ tier: e.target.value })}
            aria-label={`Tier for ${payload.id}`}
          >
            <option value="">opt_in</option>
            {((vocabulary && vocabulary.tiers) || []).map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </Form.Select>
          <Problems index={fieldIndex} field={`${field}.tier`} />
        </div>

        <div className="af-option-field" style={{ minWidth: '7rem' }}>
          <label className="af-option-label" htmlFor={`cp-risk-${payload.id}`}>Risk</label>
          <Form.Select
            id={`cp-risk-${payload.id}`}
            size="sm"
            value={payload.risk || ''}
            onChange={(e) => set({ risk: e.target.value })}
            aria-label={`Risk for ${payload.id}`}
          >
            <option value="">R1</option>
            {((vocabulary && vocabulary.risks) || []).map((r) => (
              <option key={r} value={r}>{r}</option>
            ))}
          </Form.Select>
          <Problems index={fieldIndex} field={`${field}.risk`} />
        </div>
      </div>

      <div className="af-option-field">
        <span className="af-option-label">Insertion points</span>
        <div className="d-flex gap-3 flex-wrap">
          {((vocabulary && vocabulary.slot_kinds) || []).map((k) => {
            const why = info && info.unreachable ? info.unreachable[k] : '';
            return (
              <Form.Check
                key={k}
                type="checkbox"
                id={`cp-point-${payload.id}-${k}`}
                label={k}
                disabled={!info || !!why}
                title={why || ''}
                checked={(payload.points || []).includes(k)}
                onChange={(e) =>
                  set({
                    points: e.target.checked
                      ? [...(payload.points || []), k]
                      : (payload.points || []).filter((p) => p !== k),
                  })
                }
              />
            );
          })}
        </div>
        <Problems index={fieldIndex} field={`${field}.points`} />
      </div>

      <div className="d-flex gap-3 flex-wrap">
        <div className="af-option-field flex-grow-1" style={{ minWidth: '16rem' }}>
          <label className="af-option-label" htmlFor={`cp-det-${payload.id}`}>
            How a hit is told from a miss
          </label>
          <Form.Select
            id={`cp-det-${payload.id}`}
            size="sm"
            value={(payload.detection && payload.detection.mode) || ''}
            onChange={(e) => setDetection({ mode: e.target.value })}
            aria-label={`Detection mode for ${payload.id}`}
          >
            <option value="">Choose one</option>
            {modes.map((m) => (
              <option key={m.mode} value={m.mode}>{m.label}</option>
            ))}
          </Form.Select>
          <Problems index={fieldIndex} field={`${field}.detection.mode`} />
        </div>

        {mode && mode.requires === 'pattern' && (
          <div className="af-option-field flex-grow-1" style={{ minWidth: '14rem' }}>
            <label className="af-option-label" htmlFor={`cp-pat-${payload.id}`}>Pattern</label>
            <Form.Control
              id={`cp-pat-${payload.id}`}
              size="sm"
              value={(payload.detection && payload.detection.pattern) || ''}
              onChange={(e) => setDetection({ pattern: e.target.value })}
              aria-label={`Detection pattern for ${payload.id}`}
            />
            <Problems index={fieldIndex} field={`${field}.detection.pattern`} />
          </div>
        )}
        {mode && mode.requires === 'statuses' && (
          <div className="af-option-field" style={{ minWidth: '12rem' }}>
            <label className="af-option-label" htmlFor={`cp-stat-${payload.id}`}>Statuses</label>
            <Form.Control
              id={`cp-stat-${payload.id}`}
              size="sm"
              placeholder="500, 503"
              value={((payload.detection && payload.detection.statuses) || []).join(', ')}
              onChange={(e) =>
                setDetection({
                  statuses: e.target.value
                    .split(',')
                    .map((s) => Number(s.trim()))
                    .filter((n) => !Number.isNaN(n) && n !== 0),
                })
              }
              aria-label={`Detection statuses for ${payload.id}`}
            />
            <Problems index={fieldIndex} field={`${field}.detection.statuses`} />
          </div>
        )}
        {mode && mode.requires === 'delay_ms' && (
          <div className="af-option-field" style={{ minWidth: '10rem' }}>
            <label className="af-option-label" htmlFor={`cp-delay-${payload.id}`}>Delay (ms)</label>
            <Form.Control
              id={`cp-delay-${payload.id}`}
              type="number"
              size="sm"
              value={(payload.detection && payload.detection.delay_ms) || 0}
              onChange={(e) => setDetection({ delay_ms: Number(e.target.value) })}
              aria-label={`Detection delay for ${payload.id}`}
            />
            <Problems index={fieldIndex} field={`${field}.detection.delay_ms`} />
          </div>
        )}
      </div>

      <Problems index={fieldIndex} field={`${field}.id`} />

      {check && check.delivery && check.delivery.length > 0 && (
        <div className="pt-2 d-flex flex-column gap-1" style={{ borderTop: '1px solid var(--border-hairline)' }}>
          {check.delivery.map((d, i) => (
            <div key={`${d.point}-${d.media}-${i}`} style={{ fontSize: 'var(--font-size-12)' }}>
              <span style={{ color: 'var(--text-secondary)' }}>
                {d.point}{d.media ? ` (${d.media})` : ''} via {d.encoder || 'default'}:
              </span>{' '}
              <span style={{ color: d.proven ? 'var(--success-text)' : 'var(--warning-text)' }}>
                {d.proven
                  ? `arrives ${d.survived}`
                  : `${d.survived || 'not delivered'}${d.detail ? `, ${d.detail}` : ''}`}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

const SessionRenewalSection = ({ gate, value, onChange, fieldIndex, onProve, proving, proof }) => {
  const renewal = value || {};
  const usable = renewalUsableOptions(gate);
  const offerable = !!(gate && gate.evaluated && gate.offerable && usable.length > 0);
  const refused = ((gate && gate.options) || []).filter((o) => !o.usable);

  const storedId = renewal.token_id || '';
  const storedIsUsable = !!usable.find((o) => o.token_id === storedId);
  const selectedId = storedIsUsable ? storedId : (usable[0] && usable[0].token_id) || storedId;
  const selected = ((gate && gate.options) || []).find((o) => o.token_id === selectedId) || null;
  const enabled = offerable && !!renewal.enabled && storedIsUsable;

  return (
    <div className="d-flex flex-column gap-2">
      <Form.Check
        type="switch"
        id="session-renewal-enabled"
        label="Renew the session automatically during a run"
        disabled={!offerable}
        checked={enabled}
        onChange={(e) =>
          onChange({
            enabled: e.target.checked,
            token_id: e.target.checked ? selectedId : renewal.token_id || '',
            interval_seconds: renewal.interval_seconds || 0,
          })
        }
        aria-label="Renew the session automatically during a run"
      />

      {renewalWasRevoked(renewal, gate) && (
        <Callout tone="warning" compact>
          Automatic renewal is no longer allowed, so it is shown off. Saving keeps it off.
        </Callout>
      )}

      <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
        {renewalGateSentence(gate)}
      </div>

      {gate && gate.run_estimate_basis && (
        <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-tertiary)' }}>
          Expected length of the run: {gate.run_estimate_basis}.
        </div>
      )}

      {proof && (
        <div
          data-testid={`refresh-proof-${proof.token_id}`}
          data-proof-code={proof.code}
          className="p-2"
          style={{
            fontSize: 'var(--font-size-13)',
            color: proof.proven ? 'var(--success-text)' : 'var(--warning-text)',
            border: `1px solid ${proof.proven ? 'var(--success-icon)' : 'var(--warning-icon)'}`,
            borderRadius: 'var(--radius-sm)',
            background: proof.proven ? 'var(--success-bg)' : 'var(--warning-bg)',
          }}
        >
          {renewalProofSentence(proof)}
          {proof.mint_hosts && proof.mint_hosts.length > 0 && (
            <div style={{ color: 'var(--text-secondary)', fontSize: 'var(--font-size-12)' }}>
              The new session comes from {proof.mint_hosts.join(', ')}
              {proof.mint_in_scope ? ', which is in scope' : ', which is out of scope'}.
            </div>
          )}
        </div>
      )}

      <Problems index={fieldIndex} field="session_renewal.enabled" />

      {offerable && (
        <div className="af-settings-grid mt-1">
          <div className="af-option-field">
            <label className="af-option-label" htmlFor="session-renewal-token">
              Credential to renew
            </label>
            <Form.Select
              id="session-renewal-token"
              size="sm"
              value={selectedId}
              aria-label="Credential to renew"
              onChange={(e) => onChange({ ...renewal, token_id: e.target.value })}
            >
              {usable.map((o) => (
                <option key={o.token_id} value={o.token_id}>
                  {o.name || o.token_id} ({o.carrier})
                </option>
              ))}
            </Form.Select>
            {storedId && !storedIsUsable && (
              <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--warning-text)' }}>
                The credential you selected before can no longer be renewed. The list below says why.
              </div>
            )}
            <Problems index={fieldIndex} field="session_renewal.token_id" />
          </div>

          <NumberField
            label="Renew every (seconds)"
            field="session_renewal.interval_seconds"
            value={renewal.interval_seconds || 0}
            index={fieldIndex}
            onChange={(v) => onChange({ ...renewal, interval_seconds: v })}
            help="0 uses the measured lifetime of the session."
          />
        </div>
      )}

      {selected && selected.usable && (
        <div
          className="p-3 d-flex flex-column gap-1"
          style={{
            border: '1px solid var(--border-hairline)',
            borderRadius: 'var(--radius-sm)',
            background: 'var(--surface-panel)',
          }}
        >
          <div style={{ fontSize: 'var(--font-size-14)', color: 'var(--text)', fontWeight: 600 }}>
            {selected.name || selected.token_id}
            <span style={{ color: 'var(--text-secondary)', fontWeight: 400 }}>
              {' '}({selected.carrier}{selected.kind ? `, ${selected.kind}` : ''})
            </span>
          </div>
          <div style={{ fontSize: 'var(--font-size-13)' }}>
            <span style={{ color: 'var(--text-secondary)' }}>Measured lifetime: </span>
            <span style={{ color: selected.ttl_known ? 'var(--success-text)' : 'var(--warning-text)' }}>
              {selected.ttl_display}
            </span>
          </div>
          {selected.survives_why && (
            <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
              {selected.survives_known
                ? `Without renewal: ${selected.survives_why}.`
                : `It is not known if the session lasts for the whole run: ${selected.survives_why}.`}
            </div>
          )}
          <div style={{ fontSize: 'var(--font-size-13)' }}>
            {(renewal.interval_seconds || 0) > 0 ? (
              <span style={{ color: 'var(--text-secondary)' }}>
                Renewed every {renewalSeconds(renewal.interval_seconds)}, as you set it.
              </span>
            ) : selected.interval_known ? (
              <span style={{ color: 'var(--text-secondary)' }}>
                Renewed every {renewalSeconds(selected.interval_seconds)}: {selected.interval_basis}.
              </span>
            ) : (
              <span style={{ color: 'var(--warning-text)' }}>
                Enter a time above, because no lifetime was measured: {selected.interval_basis}.
              </span>
            )}
          </div>
          {selected.proof_window_basis && (
            <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-tertiary)' }}>
              Last test: {selected.reason}
            </div>
          )}
          {(selected.warnings || []).map((wmsg, i) => (
            <div key={`renewal-warn-${i}`} style={{ fontSize: 'var(--font-size-12)', color: 'var(--warning-text)' }}>
              {wmsg}
            </div>
          ))}
        </div>
      )}

      {refused.length > 0 && (
        <div className="d-flex flex-column gap-2 mt-1">
          <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
            Not available for renewal:
          </div>
          {refused.map((o) => {
            const action = renewalProofAction(o);
            return (
              <div
                key={o.token_id}
                className="p-2 d-flex flex-column gap-1"
                style={{
                  borderTop: '1px solid var(--border-hairline)',
                  fontSize: 'var(--font-size-13)',
                }}
              >
                <div>
                  <span style={{ color: 'var(--text)', fontWeight: 600 }}>{o.name || o.token_id}</span>{' '}
                  <span style={{ color: 'var(--text-secondary)' }}>
                    ({o.carrier}) lifetime {o.ttl_display}
                  </span>
                </div>
                <div style={{ color: 'var(--warning-text)' }}>{o.reason}</div>
                {action && (
                  <div className="d-flex flex-column gap-1 align-items-start mt-1">
                    <Button
                      tier="secondary"
                      size="sm"
                      disabled={!!proving}
                      onClick={() => onProve && onProve(o.token_id)}
                    >
                      {proving === o.token_id ? 'Testing...' : action.label}
                    </Button>
                    <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                      {action.what}
                    </div>
                  </div>
                )}
                {(o.warnings || []).map((wmsg, i) => (
                  <div key={`refused-warn-${o.token_id}-${i}`} style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                    {wmsg}
                  </div>
                ))}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};

/**
 * Tab 1: EndpointSelection rendered on PickerTable grouped by domain.
 * Supports controlled (batched on Save) mode inside AttackVectorConfigureModal,
 * and standalone mode for isolated callers.
 */
export const EndpointSelection = ({
  targetId,
  data: controlledData = null,
  loading: controlledLoading = false,
  error: controlledError = '',
  reading: controlledReading = '',
  selectedKeys: controlledSelectedKeys = null,
  onSelectionChange: controlledOnSelectionChange = null,
  onReload = null,
}) => {
  const isControlled = Boolean(controlledOnSelectionChange);
  const [localData, setLocalData] = useState(null);
  const [localLoading, setLocalLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [localError, setLocalError] = useState('');
  const [localReading, setLocalReading] = useState('');

  const loadLocal = useCallback(async () => {
    if (isControlled || !targetId) return;
    setLocalLoading(true);
    setLocalError('');
    try {
      const res = await fetch(`/api/attack-vectors/${targetId}/selection`);
      if (!res.ok) {
        setLocalError(`Could not load the endpoint list (HTTP ${res.status}).`);
        setLocalData(null);
        return;
      }
      const body = await res.json();
      const bad = assertSelectionShape(body);
      if (bad) {
        setLocalError(bad);
        setLocalData(null);
        return;
      }
      setLocalData(body);
    } catch (err) {
      setLocalError(`Could not load the endpoint list: ${err.message}`);
    } finally {
      setLocalLoading(false);
    }
  }, [isControlled, targetId]);

  useEffect(() => {
    if (!isControlled) loadLocal();
  }, [isControlled, loadLocal]);

  const data = isControlled ? controlledData : localData;
  const loading = isControlled ? controlledLoading : localLoading;
  const error = isControlled ? controlledError : localError;
  const reading = isControlled ? controlledReading : localReading;

  const postDirect = async (body) => {
    setBusy(true);
    setLocalError('');
    try {
      const res = await fetch(`/api/attack-vectors/${targetId}/selection`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        setLocalError(`Could not save the selection (HTTP ${res.status}).`);
        return;
      }
      const reply = await res.json();
      setLocalReading(reply.reading || '');
      await loadLocal();
    } catch (err) {
      setLocalError(`Could not save the selection: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const vectors = useMemo(() => (data && data.vectors) || [], [data]);

  const selectedSet = useMemo(() => {
    if (isControlled && controlledSelectedKeys instanceof Set) return controlledSelectedKeys;
    return new Set(vectors.filter((v) => v.selected).map((v) => String(v.vector_id)));
  }, [isControlled, controlledSelectedKeys, vectors]);

  const domainCounts = useMemo(() => {
    const map = new Map();
    vectors.forEach((v) => {
      const host = domainOf(v.url);
      if (!map.has(host)) map.set(host, []);
      map.get(host).push(v);
    });
    return map;
  }, [vectors]);

  const applySelection = (nextSet, opMeta = null) => {
    if (isControlled) {
      controlledOnSelectionChange(nextSet, opMeta);
      return;
    }
    if (opMeta && opMeta.kind === 'all') {
      postDirect({ all: true, enabled: opMeta.enabled });
      return;
    }
    if (opMeta && opMeta.kind === 'group') {
      postDirect({ vector_ids: opMeta.vector_ids, enabled: opMeta.enabled });
      return;
    }
    const added = [...nextSet].filter((id) => !selectedSet.has(id));
    const removed = [...selectedSet].filter((id) => !nextSet.has(id));
    if (added.length > 0) postDirect({ vector_ids: added, enabled: true });
    else if (removed.length > 0) postDirect({ vector_ids: removed, enabled: false });
  };

  if (loading && !data) {
    return <LoadingState label="Loading endpoints..." />;
  }

  if (error && !data) {
    return (
      <Callout tone="danger" action={onReload ? { label: 'Retry', onClick: onReload } : null}>
        {error}
      </Callout>
    );
  }

  if (!data || !data.total) {
    return (
      <Callout tone="info">
        No attack vectors yet for this target. Consolidate endpoints and build the attack vector
        table first, and every vector it produces is selected for Investigate by default.
      </Callout>
    );
  }

  const switchedOff = data.total - data.selected;
  const gap = data.selected_but_unreachable || 0;

  return (
    <div className="d-flex flex-column gap-3">
      <div
        className="p-3 d-flex flex-column gap-2"
        style={{
          background: 'var(--surface-panel)',
          border: '1px solid var(--border-hairline)',
          borderRadius: 'var(--radius-md)',
        }}
      >
        <div className="d-flex align-items-baseline gap-2 flex-wrap">
          <span
            className="af-tabular"
            style={{ fontSize: 'var(--font-size-20)', fontWeight: 600, color: 'var(--text)' }}
          >
            {data.eligible}
          </span>
          <span style={{ fontSize: 'var(--font-size-14)', color: 'var(--text)' }}>
            {data.scan_will_run || `of ${data.total} vectors will be scanned`}
          </span>
        </div>
        <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
          <span>
            {data.selected} of {data.total} selected
            {switchedOff > 0 ? `, ${switchedOff} switched off here.` : '.'}
          </span>{' '}
          {gap > 0 ? (
            <span style={{ color: 'var(--warning-text)' }}>
              {gap} selected {gap === 1 ? 'vector' : 'vectors'} will not be sent. Each one below says why.
            </span>
          ) : (
            <span>Every selected vector will be sent.</span>
          )}
        </div>
        {reading && (
          <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
            {reading}
          </div>
        )}
      </div>

      {error && <Callout tone="danger" compact>{error}</Callout>}

      <PickerTable
        tableId="attack-vector-endpoints"
        noun={{ one: 'endpoint', many: 'endpoints' }}
        rows={vectors}
        rowKey={(v) => String(v.vector_id)}
        selection={selectedSet}
        onSelectionChange={(next) => applySelection(next)}
        searchPlaceholder="Filter by host, path, parameter or method"
        searchLabel="Filter endpoints"
        rowCheckboxLabel={(v) => `${v.method} ${v.url} ${v.insertion_point}`}
        tbodyTestId="endpoint-rows"
        extraToolbar={
          <div className="d-flex align-items-center gap-2">
            <Button
              tier="link"
              size="sm"
              disabled={busy}
              onClick={() =>
                applySelection(
                  new Set(vectors.map((v) => String(v.vector_id))),
                  { kind: 'all', enabled: true }
                )
              }
            >
              Select all
            </Button>
            <Button
              tier="link"
              size="sm"
              disabled={busy}
              onClick={() => applySelection(new Set(), { kind: 'all', enabled: false })}
            >
              None
            </Button>
          </div>
        }
        groupBy={{
          key: (v) => domainOf(v.url),
          checkbox: false,
          label: (domain, shownRows) => {
            const items = domainCounts.get(domain) || shownRows;
            const hostSelected = items.filter((v) => selectedSet.has(String(v.vector_id))).length;
            const ids = items.map((v) => String(v.vector_id));
            return (
              <div className="d-flex align-items-center gap-2 flex-wrap w-100">
                <span className="af-mono" style={{ fontSize: 'var(--font-size-13)', fontWeight: 600, color: 'var(--text)' }}>
                  {domain}
                </span>
                <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                  {hostSelected} of {items.length} selected
                </span>
                <span
                  className="ms-auto d-inline-flex align-items-center gap-2"
                  onClick={(e) => e.stopPropagation()}
                >
                  <Button
                    tier="link"
                    size="sm"
                    disabled={busy}
                    onClick={() => {
                      const next = new Set(selectedSet);
                      ids.forEach((id) => next.add(id));
                      applySelection(next, { kind: 'group', vector_ids: ids, enabled: true });
                    }}
                  >
                    All
                  </Button>
                  <Button
                    tier="link"
                    size="sm"
                    disabled={busy}
                    onClick={() => {
                      const next = new Set(selectedSet);
                      ids.forEach((id) => next.delete(id));
                      applySelection(next, { kind: 'group', vector_ids: ids, enabled: false });
                    }}
                  >
                    None
                  </Button>
                </span>
              </div>
            );
          },
        }}
        columns={[
          {
            key: 'endpoint',
            label: 'Endpoint',
            type: 'text',
            accessor: (v) => `${v.method} ${v.url} ${v.insertion_point} ${v.parameters || ''}`,
            render: (v) => (
              <div className="d-flex flex-column gap-1" style={{ minWidth: 0 }}>
                <div className="d-flex align-items-baseline gap-2 flex-wrap">
                  <span
                    className="af-mono"
                    style={{
                      fontSize: 'var(--font-size-12)',
                      padding: '0 var(--space-1)',
                      border: '1px solid var(--border-subtle)',
                      borderRadius: 'var(--radius-sm)',
                      color: 'var(--text-secondary)',
                    }}
                  >
                    {v.method}
                  </span>
                  <span className="af-mono" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)', wordBreak: 'break-all' }}>
                    {v.url}
                  </span>
                </div>
                <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                  {v.insertion_point}
                  {v.parameters ? `: ${v.parameters}` : ''}
                  {v.reason && (
                    <span
                      style={{
                        color: v.deselected_by_operator ? 'var(--text-secondary)' : 'var(--warning-text)',
                      }}
                    >
                      {' '}{v.reason}
                    </span>
                  )}
                </div>
              </div>
            ),
          },
        ]}
      />
    </div>
  );
};

/**
 * Tab 2: InvestigateSettings rendered via SettingsPane headed blocks.
 * Supports controlled mode from AttackVectorConfigureModal or standalone mode.
 */
export const InvestigateSettings = ({
  targetId,
  onEnabledCount,
  registerSave,
  controlled = null,
}) => {
  const [localCfg, setLocalCfg] = useState(null);
  const [localVocabulary, setLocalVocabulary] = useState(null);
  const [localValidation, setLocalValidation] = useState(null);
  const [localRetired, setLocalRetired] = useState([]);
  const [localRenewalGate, setLocalRenewalGate] = useState(null);
  const [localWriteInputs, setLocalWriteInputs] = useState(null);
  const [localLoading, setLocalLoading] = useState(false);
  const [localSaving, setLocalSaving] = useState(false);
  const [localError, setLocalError] = useState('');
  const [localSaved, setLocalSaved] = useState(false);
  const [localProving, setLocalProving] = useState('');
  const [localProof, setLocalProof] = useState(null);

  const isControlled = Boolean(controlled);

  const loadLocal = useCallback(async () => {
    if (isControlled || !targetId) return;
    setLocalLoading(true);
    setLocalError('');
    try {
      const res = await fetch(`/api/triage/${targetId}/settings`);
      if (!res.ok) {
        setLocalError(`Could not load the Investigate settings (HTTP ${res.status}).`);
        return;
      }
      const body = await res.json();
      setLocalCfg(body.settings || null);
      setLocalVocabulary(body.vocabulary || null);
      setLocalValidation(body.validation || null);
      setLocalRetired(body.retired_classes || []);
      setLocalRenewalGate(body.renewal_gate || null);
      setLocalWriteInputs(body.write_inputs || null);
    } catch (err) {
      setLocalError(`Could not load the Investigate settings: ${err.message}`);
    } finally {
      setLocalLoading(false);
    }
  }, [isControlled, targetId]);

  useEffect(() => {
    if (!isControlled) loadLocal();
  }, [isControlled, loadLocal]);

  const cfg = isControlled ? controlled.cfg : localCfg;
  const setCfg = isControlled ? controlled.setCfg : setLocalCfg;
  const vocabulary = isControlled ? controlled.vocabulary : localVocabulary;
  const validation = isControlled ? controlled.validation : localValidation;
  const retired = isControlled ? controlled.retired : localRetired;
  const renewalGate = isControlled ? controlled.renewalGate : localRenewalGate;
  const writeInputs = (isControlled ? controlled.writeInputs : localWriteInputs) || {};
  const loading = isControlled ? controlled.loading : localLoading;
  const error = isControlled ? controlled.error : localError;
  const proving = isControlled ? controlled.proving : localProving;
  const refreshProof = isControlled ? controlled.refreshProof : localProof;

  const proveRefreshLocal = useCallback(
    async (tokenId) => {
      if (!cfg || !tokenId) return;
      setLocalProving(tokenId);
      setLocalError('');
      setLocalProof(null);
      try {
        const res = await fetch(`/api/triage/${targetId}/settings`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            settings: { ...cfg, session_renewal: renewalForSave(cfg.session_renewal, renewalGate) },
            prove_refresh: { token_id: tokenId },
          }),
        });
        const body = await res.json().catch(() => null);
        if (body && body.refresh_proof) setLocalProof(body.refresh_proof);
        if (body && body.renewal_gate) setLocalRenewalGate(body.renewal_gate);
        if (body && body.validation) setLocalValidation(body.validation);
        if (!res.ok && !(body && body.refresh_proof)) {
          setLocalError(
            (body && (body.message || body.error)) ||
              `The refresh could not be attempted (HTTP ${res.status}).`
          );
        }
      } catch (err) {
        setLocalError(`The refresh could not be attempted: ${err.message}`);
      } finally {
        setLocalProving('');
      }
    },
    [cfg, targetId, renewalGate]
  );

  const proveRefresh = isControlled ? controlled.proveRefresh : proveRefreshLocal;

  const saveLocal = useCallback(async () => {
    if (!localCfg) return;
    setLocalSaving(true);
    setLocalError('');
    setLocalSaved(false);
    try {
      const res = await fetch(`/api/triage/${targetId}/settings`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          settings: {
            ...localCfg,
            session_renewal: renewalForSave(localCfg.session_renewal, localRenewalGate),
          },
        }),
      });
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        setLocalValidation((body && body.validation) || null);
        if (body && body.renewal_gate) setLocalRenewalGate(body.renewal_gate);
        setLocalError(
          (body && (body.message || body.error)) || `The settings were refused (HTTP ${res.status}).`
        );
        return;
      }
      setLocalCfg(body.settings || localCfg);
      setLocalValidation(body.validation || null);
      setLocalRetired(body.retired_classes || []);
      setLocalRenewalGate(body.renewal_gate || null);
      setLocalSaved(true);
    } catch (err) {
      setLocalError(`Could not save the Investigate settings: ${err.message}`);
    } finally {
      setLocalSaving(false);
    }
  }, [localCfg, targetId, localRenewalGate]);

  useEffect(() => {
    if (!isControlled && registerSave) {
      registerSave({ save: saveLocal, saving: localSaving, ready: !!localCfg });
    }
  }, [isControlled, registerSave, saveLocal, localSaving, localCfg]);

  const enabledCount =
    validation && validation.enabled_classes ? validation.enabled_classes.length : 0;
  useEffect(() => {
    if (onEnabledCount) onEnabledCount(enabledCount);
  }, [onEnabledCount, enabledCount]);

  const fieldIndex = useMemo(() => problemsByField(validation), [validation]);
  const payloadChecks = useMemo(() => {
    const out = {};
    ((validation && validation.payloads) || []).forEach((p) => {
      out[p.index] = p;
    });
    return out;
  }, [validation]);

  if (loading && !cfg) {
    return <LoadingState label="Loading investigation settings..." />;
  }
  if (!cfg) {
    return <Callout tone="danger">{error || 'No settings.'}</Callout>;
  }

  const classes = (vocabulary && vocabulary.classes) || [];
  const setClass = (key, patch) =>
    setCfg({
      ...cfg,
      classes: { ...cfg.classes, [key]: { ...(cfg.classes[key] || {}), ...patch } },
    });
  const setPacing = (patch) => setCfg({ ...cfg, pacing: { ...cfg.pacing, ...patch } });
  const setOOB = (patch) => setCfg({ ...cfg, oob: { ...cfg.oob, ...patch } });
  const setRenewal = (next) =>
    setCfg({
      ...cfg,
      session_renewal: {
        enabled: !!next.enabled,
        token_id: next.token_id || '',
        interval_seconds: Number(next.interval_seconds) || 0,
      },
    });
  const payloads = cfg.custom_payloads || [];
  const setPayloads = (next) => setCfg({ ...cfg, custom_payloads: next });

  return (
    <div className="d-flex flex-column gap-3">
      {!isControlled && error && <Callout tone="danger" compact>{error}</Callout>}
      {!isControlled && localSaved && !error && (
        <Callout tone="success" compact>
          Saved. {enabledCount} {enabledCount === 1 ? 'class' : 'classes'} will run.
        </Callout>
      )}
      {retired.length > 0 && (
        <Callout tone="info" compact>
          Removed from this document because nothing would run them: {retired.join(', ')}.
        </Callout>
      )}

      <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
        Investigate runs its two reflection passes first and then the classifiers configured here.
      </div>

      <SettingsPane
        groups={[
          {
            key: 'classes',
            title: 'Attack classes',
            meta: `${enabledCount} of ${classes.length} classes enabled.`,
            fullWidth: true,
            content: (
              <div className="d-flex flex-column gap-3">
                <div className="d-flex align-items-end gap-3 flex-wrap">
                  <div className="af-option-field" style={{ minWidth: '10rem' }}>
                    <label className="af-option-label" htmlFor="triage-default-depth">
                      Default depth
                    </label>
                    <Form.Select
                      id="triage-default-depth"
                      size="sm"
                      value={cfg.tier || ''}
                      onChange={(e) => setCfg(withDefaultDepth(cfg, classes, e.target.value))}
                      aria-label="Default depth"
                    >
                      {((vocabulary && vocabulary.tiers) || []).map((t) => (
                        <option key={t} value={t}>{t}</option>
                      ))}
                    </Form.Select>
                    <div className="af-field-hint">
                      Reduced is quick and finds plain bugs. Full sends every test and takes much longer.
                    </div>
                    <Problems index={fieldIndex} field="tier" />
                  </div>
                </div>

                <Problems index={fieldIndex} field="classes" />

                <div className="d-flex flex-column">
                  {classes.map((c) => {
                    const cs = cfg.classes[c.key] || {};
                    const riskChoices = riskChoicesFor(c, cs.max_risk);
                    return (
                      <div
                        key={c.key}
                        className="d-flex align-items-center gap-2 flex-wrap py-2"
                        style={{ borderTop: '1px solid var(--border-hairline)' }}
                      >
                        <Form.Check
                          type="switch"
                          id={`class-${c.key}`}
                          checked={!!cs.enabled}
                          onChange={(e) => setClass(c.key, { enabled: e.target.checked })}
                          aria-label={`Enable ${c.name}`}
                        />
                        <span style={{ fontSize: 'var(--font-size-14)', fontWeight: 600, minWidth: '6.5rem', color: 'var(--text)' }}>
                          {c.name}
                        </span>
                        <span style={{ fontSize: 'var(--font-size-12)', minWidth: '5rem', color: 'var(--text-secondary)' }}>
                          {c.probe_count} probes
                        </span>
                        {c.tiers.length > 1 ? (
                          <Form.Select
                            size="sm"
                            style={{ width: 'auto' }}
                            value={cs.tier || ''}
                            onChange={(e) => setClass(c.key, { tier: e.target.value })}
                            aria-label={`Depth for ${c.name}`}
                          >
                            {c.tiers.map((t) => (
                              <option key={t} value={t}>{t}</option>
                            ))}
                          </Form.Select>
                        ) : (
                          <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                            {c.tiers[0] || 'no tier'}
                          </span>
                        )}
                        {riskChoices.length > 1 ? (
                          <Form.Select
                            size="sm"
                            style={{ width: 'auto' }}
                            value={cs.max_risk || ''}
                            onChange={(e) => setClass(c.key, { max_risk: e.target.value })}
                            aria-label={`Maximum risk for ${c.name}`}
                          >
                            {riskChoices.map((r) => (
                              <option key={r} value={r}>up to {r}</option>
                            ))}
                          </Form.Select>
                        ) : (
                          <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                            {riskChoices.length ? `up to ${riskChoices[0]}` : 'no risk tier'}
                          </span>
                        )}
                        <span className="d-flex gap-1 flex-wrap">
                          {(c.points || []).map((p) => (
                            <span
                              key={p}
                              className="af-mono"
                              style={{
                                fontSize: 'var(--font-size-12)',
                                padding: '0 var(--space-1)',
                                border: '1px solid var(--border-subtle)',
                                borderRadius: 'var(--radius-sm)',
                                color: 'var(--text-secondary)',
                              }}
                            >
                              {p}
                            </span>
                          ))}
                          {Object.keys(c.unreachable || {}).map((p) => (
                            <span
                              key={p}
                              className="af-mono"
                              style={{
                                fontSize: 'var(--font-size-12)',
                                padding: '0 var(--space-1)',
                                border: '1px solid var(--border-hairline)',
                                borderRadius: 'var(--radius-sm)',
                                color: 'var(--text-tertiary)',
                              }}
                              title={c.unreachable[p]}
                            >
                              not in {p}
                            </span>
                          ))}
                        </span>
                        <Problems index={fieldIndex} field={`classes.${c.key}.tier`} />
                        <Problems index={fieldIndex} field={`classes.${c.key}.max_risk`} />
                      </div>
                    );
                  })}
                </div>
              </div>
            ),
          },
          {
            key: 'writes',
            title: 'Requests that change data',
            fullWidth: true,
            content: (
              <>
                <WriteSwitch
                  id="triage-allow-writes"
                  label="Also test POST, PUT and PATCH (this writes to the target)"
                  help="Each check sends the request many times with changed values, so expect many new or changed records. A POST that only reads, such as a search, is always tested."
                  checked={!!cfg.pacing.allow_writes}
                  count={writeInputs.writes}
                  onChange={(on) => setPacing({ allow_writes: on })}
                />
                <WriteSwitch
                  id="triage-allow-deletes"
                  label="Also test DELETE (this deletes data on the target)"
                  help="The recorded DELETE requests are sent for real, so the objects they name are gone afterwards."
                  checked={!!cfg.pacing.allow_deletes}
                  count={writeInputs.deletes}
                  onChange={(on) => setPacing({ allow_deletes: on })}
                />
              </>
            ),
          },
          {
            key: 'pacing',
            title: 'Pacing',
            content: (
              <>
                <NumberField
                  label="Requests per second"
                  field="pacing.requests_per_second"
                  step="0.01"
                  value={cfg.pacing.requests_per_second}
                  index={fieldIndex}
                  onChange={(v) => setPacing({ requests_per_second: v })}
                />

                <NumberField
                  label="Probes per slot"
                  field="pacing.per_slot_probes"
                  value={cfg.pacing.per_slot_probes}
                  index={fieldIndex}
                  onChange={(v) => setPacing({ per_slot_probes: v })}
                />
                <NumberField
                  label="Probes per run"
                  field="pacing.per_run_probes"
                  value={cfg.pacing.per_run_probes}
                  index={fieldIndex}
                  onChange={(v) => setPacing({ per_run_probes: v })}
                />

                <div style={{ gridColumn: '1 / -1' }}>
                  <Form.Check
                    type="switch"
                    id="respect-target-budget"
                    label="Use the rate measured by the WAF probe when it is lower"
                    checked={!!cfg.pacing.respect_target_budget}
                    onChange={(e) => setPacing({ respect_target_budget: e.target.checked })}
                  />
                  <Problems index={fieldIndex} field="pacing.respect_target_budget" />
                </div>
              </>
            ),
          },
          {
            key: 'session-renewal',
            title: 'Session renewal',
            fullWidth: true,
            content: (
              <SessionRenewalSection
                gate={renewalGate}
                value={cfg.session_renewal}
                onChange={setRenewal}
                fieldIndex={fieldIndex}
                onProve={proveRefresh}
                proving={proving}
                proof={refreshProof}
              />
            ),
          },
          {
            key: 'oob',
            title: 'Out-of-band callbacks',
            content: (
              <>
                <div className="af-option-field">
                  <label className="af-option-label" htmlFor="triage-oob-mode">Collaborator</label>
                  <Form.Select
                    id="triage-oob-mode"
                    size="sm"
                    value={cfg.oob.mode || ''}
                    onChange={(e) => setOOB({ mode: e.target.value })}
                    aria-label="Collaborator mode"
                  >
                    {((vocabulary && vocabulary.oob_modes) || []).map((m) => (
                      <option key={m || 'none'} value={m}>{m || 'none'}</option>
                    ))}
                  </Form.Select>
                  <Problems index={fieldIndex} field="oob.mode" />
                </div>
                <div className="af-option-field">
                  <label className="af-option-label" htmlFor="triage-oob-base">Base host</label>
                  <Form.Control
                    id="triage-oob-base"
                    size="sm"
                    value={cfg.oob.base || ''}
                    onChange={(e) => setOOB({ base: e.target.value })}
                    aria-label="Collaborator base host"
                  />
                  <Problems index={fieldIndex} field="oob.base" />
                </div>
                <NumberField
                  label="Grace (seconds)"
                  field="oob.grace_seconds"
                  value={cfg.oob.grace_seconds}
                  index={fieldIndex}
                  onChange={(v) => setOOB({ grace_seconds: v })}
                />
                <div className="d-flex align-items-center">
                  <Form.Check
                    type="switch"
                    id="oob-serves-content"
                    label="The collaborator serves content"
                    checked={!!cfg.oob.serves_content}
                    onChange={(e) => setOOB({ serves_content: e.target.checked })}
                  />
                </div>
              </>
            ),
          },
          {
            key: 'payloads',
            title: 'Your payloads',
            setCount: payloads.length,
            fullWidth: true,
            content: (
              <div className="d-flex flex-column gap-3">
                <div className="d-flex justify-content-between align-items-center gap-2">
                  <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                    A payload belongs to exactly one class and declares how a hit is told from a miss.
                  </div>
                  <Button
                    tier="secondary"
                    size="sm"
                    onClick={() =>
                      setPayloads([
                        ...payloads,
                        {
                          id: newPayloadID(payloads),
                          class: '',
                          label: '',
                          payload: '',
                          encoding: 'utf8',
                          points: [],
                          encoder: '',
                          tier: '',
                          risk: '',
                          // Empty follows the detection: only "reflect" needs the marker.
                          marker_pos: '',
                          detection: { mode: '' },
                          enabled: true,
                          notes: '',
                        },
                      ])
                    }
                  >
                    Add payload
                  </Button>
                </div>
                {payloads.map((p, i) => (
                  <PayloadEditor
                    key={p.id || i}
                    payload={p}
                    index={i}
                    vocabulary={vocabulary}
                    check={payloadChecks[i]}
                    fieldIndex={fieldIndex}
                    onChange={(next) => setPayloads(payloads.map((x, j) => (j === i ? next : x)))}
                    onRemove={() => setPayloads(payloads.filter((x, j) => j !== i))}
                  />
                ))}
              </div>
            ),
          },
        ]}
      />

      {validation && (validation.registry_violations || []).length > 0 && (
        <Callout tone="danger" compact>
          {validation.registry_violations.length} of the built-in probes can affect each other, so a
          run cannot start. Update the app.
        </Callout>
      )}
      {validation && (validation.isolation_checks_not_run || []).length > 0 && (
        <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-tertiary)' }}>
          {validation.isolation_checks_not_run.length} isolation checks are not implemented yet, so
          they have not passed.
        </div>
      )}
    </div>
  );
};

function AttackVectorConfigureModal({ show, handleClose, activeTarget }) {
  const targetId = activeTarget && activeTarget.id;

  const [selectionData, setSelectionData] = useState(null);
  const [selectionError, setSelectionError] = useState('');
  const [reading, setReading] = useState('');

  const [vocabulary, setVocabulary] = useState(null);
  const [validation, setValidation] = useState(null);
  const [retired, setRetired] = useState([]);
  const [renewalGate, setRenewalGate] = useState(null);
  const [writeInputs, setWriteInputs] = useState(null);
  const [settingsError, setSettingsError] = useState('');
  const [proving, setProving] = useState('');
  const [refreshProof, setRefreshProof] = useState(null);

  const pendingOpsRef = useRef([]);

  const draft = useConfigDraft({
    show,
    selectionTab: 'targets',
    fieldTab: { cfg: 'options' },
    load: async () => {
      if (!targetId) {
        setSelectionData(null);
        setSelectionError('');
        setSettingsError('');
        return { values: { cfg: null }, defaults: { cfg: null }, selection: new Set() };
      }
      pendingOpsRef.current = [];
      setSelectionError('');
      setSettingsError('');
      setReading('');
      setRefreshProof(null);

      const [selRes, setRes] = await Promise.all([
        fetch(`/api/attack-vectors/${targetId}/selection`).catch((err) => ({ __err: err })),
        fetch(`/api/triage/${targetId}/settings`).catch((err) => ({ __err: err })),
      ]);

      let selSet = new Set();
      if (selRes.__err) {
        setSelectionData(null);
        setSelectionError(`Could not load the endpoint list: ${selRes.__err.message}`);
      } else if (!selRes.ok) {
        setSelectionData(null);
        setSelectionError(`Could not load the endpoint list (HTTP ${selRes.status}).`);
      } else {
        const body = await selRes.json();
        const bad = assertSelectionShape(body);
        if (bad) {
          setSelectionData(null);
          setSelectionError(bad);
        } else {
          setSelectionData(body);
          selSet = new Set(
            (body.vectors || []).filter((v) => v.selected).map((v) => String(v.vector_id))
          );
        }
      }

      let cfg = null;
      let defaultsCfg = null;
      if (setRes.__err) {
        setSettingsError(`Could not load the Investigate settings: ${setRes.__err.message}`);
      } else if (!setRes.ok) {
        setSettingsError(`Could not load the Investigate settings (HTTP ${setRes.status}).`);
      } else {
        const body = await setRes.json();
        cfg = body.settings || null;
        defaultsCfg = body.defaults || cfg;
        setVocabulary(body.vocabulary || null);
        setValidation(body.validation || null);
        setRetired(body.retired_classes || []);
        setRenewalGate(body.renewal_gate || null);
        setWriteInputs(body.write_inputs || null);
      }

      return {
        values: { cfg },
        defaults: { cfg: defaultsCfg },
        selection: selSet,
      };
    },
    countOptions: () => {
      const classes = (vocabulary && vocabulary.classes) || [];
      const enabledCount =
        validation && validation.enabled_classes ? validation.enabled_classes.length : 0;
      return { setCount: enabledCount, optionCount: classes.length };
    },
    save: async ({ values, selection }, previous) => {
      if (!targetId) return { ok: false, error: 'No active target.' };
      const prevSel = previous.selection instanceof Set ? previous.selection : new Set();
      const ops = pendingOpsRef.current;
      const selChanged =
        ops.length > 0 ||
        selection.size !== prevSel.size ||
        [...selection].some((id) => !prevSel.has(id));

      let selectionSaved = false;
      let latestReading = '';

      // 1. Batched selection first (BUILD-SPEC 3.9.4 #2 & #3)
      if (selChanged && selectionData) {
        const url = `/api/attack-vectors/${targetId}/selection`;
        const postSel = async (body) => {
          const r = await fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
          });
          if (!r.ok) return { ok: false, status: r.status };
          const reply = await r.json().catch(() => ({}));
          if (reply.reading) latestReading = reply.reading;
          return { ok: true, reply };
        };

        const lastOp = ops[ops.length - 1];
        if (ops.length === 1 && lastOp?.kind === 'all') {
          const res = await postSel({ all: true, enabled: lastOp.enabled });
          if (!res.ok) return { ok: false, error: `Could not save the selection (HTTP ${res.status}).` };
        } else if (ops.length === 1 && lastOp?.kind === 'group') {
          const res = await postSel({ vector_ids: lastOp.vector_ids, enabled: lastOp.enabled });
          if (!res.ok) return { ok: false, error: `Could not save the selection (HTTP ${res.status}).` };
        } else {
          const toEnable = [...selection].filter((id) => !prevSel.has(id));
          const toDisable = [...prevSel].filter((id) => !selection.has(id));
          if (toEnable.length > 0) {
            const res = await postSel({ vector_ids: toEnable, enabled: true });
            if (!res.ok) return { ok: false, error: `Could not save the selection (HTTP ${res.status}).` };
          }
          if (toDisable.length > 0) {
            const res = await postSel({ vector_ids: toDisable, enabled: false });
            if (!res.ok) return { ok: false, error: `Could not save the selection (HTTP ${res.status}).` };
          }
        }
        pendingOpsRef.current = [];
        selectionSaved = true;
        if (latestReading) setReading(latestReading);

        // Reload selection from server to refresh server counts/reasons
        const refreshed = await fetch(url).catch(() => null);
        if (refreshed && refreshed.ok) {
          const nextBody = await refreshed.json().catch(() => null);
          if (nextBody && !assertSelectionShape(nextBody)) {
            setSelectionData(nextBody);
          }
        }
      }

      // 2. PUT whole triage settings document (if loaded and either settings changed or no selection change was made)
      const cfg = values?.cfg;
      const cfgChanged = JSON.stringify(cfg) !== JSON.stringify(previous.values?.cfg);
      if (cfg && (cfgChanged || !selChanged)) {
        const res = await fetch(`/api/triage/${targetId}/settings`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            settings: {
              ...cfg,
              session_renewal: renewalForSave(cfg.session_renewal, renewalGate),
            },
          }),
        });
        const body = await res.json().catch(() => null);
        if (!res.ok) {
          setValidation((body && body.validation) || null);
          if (body && body.renewal_gate) setRenewalGate(body.renewal_gate);
          const msg =
            (body && (body.message || body.error)) ||
            `The settings were refused (HTTP ${res.status}).`;
          return {
            ok: false,
            selectionSaved,
            error: selectionSaved ? `Targets saved. Settings were refused: ${msg}` : msg,
          };
        }
        setValidation((body && body.validation) || null);
        setRetired((body && body.retired_classes) || []);
        setRenewalGate((body && body.renewal_gate) || null);
        const enabledNow =
          body && body.validation && body.validation.enabled_classes
            ? body.validation.enabled_classes.length
            : 0;
        return {
          ok: true,
          values: body && body.settings ? { cfg: body.settings } : undefined,
          notice: `Saved. ${enabledNow} ${enabledNow === 1 ? 'class' : 'classes'} will run.`,
        };
      }

      return {
        ok: true,
        notice: latestReading || 'Saved. The next scan uses these settings.',
      };
    },
  });

  const proveRefresh = useCallback(
    async (tokenId) => {
      const cfg = draft.values?.cfg;
      if (!cfg || !tokenId || !targetId) return;
      setProving(tokenId);
      draft.setSaveError('');
      setRefreshProof(null);
      try {
        const res = await fetch(`/api/triage/${targetId}/settings`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            settings: {
              ...cfg,
              session_renewal: renewalForSave(cfg.session_renewal, renewalGate),
            },
            prove_refresh: { token_id: tokenId },
          }),
        });
        const body = await res.json().catch(() => null);
        if (body && body.refresh_proof) setRefreshProof(body.refresh_proof);
        if (body && body.renewal_gate) setRenewalGate(body.renewal_gate);
        if (body && body.validation) setValidation(body.validation);
        if (!res.ok && !(body && body.refresh_proof)) {
          draft.setSaveError(
            (body && (body.message || body.error)) ||
              `The refresh could not be attempted (HTTP ${res.status}).`
          );
        }
      } catch (err) {
        draft.setSaveError(`The refresh could not be attempted: ${err.message}`);
      } finally {
        setProving('');
      }
    },
    [draft, targetId, renewalGate]
  );

  const handleSelectionChange = (nextSet, opMeta) => {
    if (opMeta) {
      pendingOpsRef.current = [...pendingOpsRef.current, opMeta];
    } else {
      pendingOpsRef.current = [];
    }
    draft.setSelection(nextSet);
  };

  const tabs = !targetId
    ? [
        {
          key: 'targets',
          kind: 'targets',
          label: 'Targets',
          render: () => <Callout tone="info">No active target.</Callout>,
        },
      ]
    : [
        {
          key: 'targets',
          kind: 'targets',
          label: 'Targets',
          count: selectionData ? draft.selection.size : undefined,
          render: () => (
            <EndpointSelection
              targetId={targetId}
              data={selectionData}
              loading={draft.status === 'loading'}
              error={selectionError}
              reading={reading}
              selectedKeys={draft.selection}
              onSelectionChange={handleSelectionChange}
              onReload={draft.reload}
            />
          ),
        },
        {
          key: 'options',
          kind: 'options',
          label: 'Options',
          render: () => (
            <InvestigateSettings
              targetId={targetId}
              controlled={{
                cfg: draft.values?.cfg,
                setCfg: (nextCfg) => draft.setValue('cfg', nextCfg),
                vocabulary,
                validation,
                retired,
                writeInputs,
                renewalGate,
                loading: draft.status === 'loading',
                error: settingsError,
                proving,
                refreshProof,
                proveRefresh,
              }}
            />
          ),
        },
      ];

  const lead = activeTarget?.scope_target
    ? `${activeTarget.scope_target} \u00b7 Consolidate attack vectors`
    : 'Consolidate attack vectors';

  const footerMeta = reading || undefined;

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="xl"
      title="Configure attack vector investigation"
      lead={lead}
      tabs={tabs}
      draft={draft}
      metaText={footerMeta}
      saveDisabled={!targetId}
    />
  );
}

export default AttackVectorConfigureModal;
