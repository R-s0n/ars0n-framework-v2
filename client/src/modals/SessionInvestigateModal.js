import React, { useState, useEffect, useCallback } from 'react';
import { Form, Row, Col } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  Spin,
} from '../components/ui';
import { countOf, nounFor } from '../utils/formatters';
import { TTL_UNKNOWN, summariseSessionTtl } from '../utils/sessionCardHelpers';

export { TTL_UNKNOWN, summariseSessionTtl };

export function provenanceTone(provenance) {
  switch (String(provenance || '').toLowerCase()) {
    case 'parsed': return 'success';
    case 'probed': return 'success';
    case 'observed': return 'info';
    case 'declared': return 'warning';
    default: return 'secondary';
  }
}

const PROVENANCE_WORD = {
  parsed: 'Parsed',
  probed: 'Probed',
  observed: 'Observed',
  declared: 'Declared',
  unknown: 'Not measured',
};

export function refreshTone(status) {
  switch (String(status || '').toLowerCase()) {
    case 'proven': return 'success';
    case 'available': return 'info';
    case 'mint_out_of_scope': return 'warning';
    default: return 'secondary';
  }
}

const REFRESH_WORD = {
  proven: 'Proven',
  available: 'Found, but never tried',
  mint_out_of_scope: 'Issued by a host that is not in scope',
  not_observed: 'None observed',
  not_characterised: 'Not examined yet',
};

const REFRESH_MECHANISM_WORD = {
  oauth_refresh_token: 'OAuth refresh token',
  token_endpoint: 'Token endpoint',
  auth_flow_replay: 'Replay of a recorded auth flow',
  silent_renew_endpoint: 'Silent renew endpoint',
  server_reissue_on_use: 'Server reissues on use',
};

const SURVIVES_WORD = { yes: 'Yes', no: 'No', unknown: 'Unknown' };

function toneClass(tone) {
  switch (tone) {
    case 'success': return 'is-success';
    case 'danger': return 'is-danger';
    case 'warning': return 'is-warning';
    case 'info': return 'is-info';
    default: return 'is-muted';
  }
}

function survivesTone(answer) {
  switch (String(answer || '').toLowerCase()) {
    case 'yes': return 'success';
    case 'no': return 'danger';
    default: return 'secondary';
  }
}

export const DURATION_MEASURED = 'measured';
export const DURATION_BOUNDED = 'bounded';
export const DURATION_WORD = 'word';

export function durationShape(value, known) {
  if (!/\d/.test(String(value == null ? '' : value))) return DURATION_WORD;
  return known ? DURATION_MEASURED : DURATION_BOUNDED;
}

const DURATION_CLASS = {
  [DURATION_MEASURED]: 'af-a2-tile-value af-mono',
  [DURATION_BOUNDED]: 'af-a2-tile-value is-warning af-mono',
  [DURATION_WORD]: 'af-tag',
};

// The server sends a word for a time that is not known in capitals, for example NO SESSION.
const durationText = (value) => {
  const text = String(value == null ? '' : value);
  return durationShape(text) === DURATION_WORD ? text.charAt(0).toUpperCase() + text.slice(1).toLowerCase() : text;
};

function Duration({ value, known, testid }) {
  const shape = durationShape(value, known);
  return (
    <span
      data-testid={testid}
      data-ttl-known={known ? 'true' : 'false'}
      data-ttl-shape={shape}
      className={DURATION_CLASS[shape]}
      style={shape === DURATION_BOUNDED ? { color: 'var(--warning-icon)' } : undefined}
    >
      {durationText(value)}
    </span>
  );
}

export const WIRE_READ = 'read';
export const WIRE_NOT_READ = 'not_read';

function countOrUnknown(v) {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

export function wireReading(report) {
  const w = (report && report.wire) || null;
  const counts = (report && report.counts) || {};
  if (!w || !w.known) {
    return {
      state: WIRE_NOT_READ,
      known: false,
      host: (w && w.host) || '',
      sources: [],
      onWire: null,
      fresh: null,
      expired: null,
      exhausted: false,
      note: '',
      why: (w && w.why_not_known)
        || (report
          ? 'this report does not say what a scan sends'
          : 'nothing has been loaded yet'),
    };
  }
  return {
    state: WIRE_READ,
    known: true,
    host: w.host || '',
    sources: Array.isArray(w.sources) ? w.sources : [],
    onWire: countOrUnknown(counts.on_wire),
    fresh: countOrUnknown(w.fresh),
    expired: countOrUnknown(w.expired),
    exhausted: Boolean(w.exhausted),
    note: w.note || '',
    why: '',
  };
}

export const ON_WIRE_YES = 'yes';
export const ON_WIRE_NO = 'no';
export const ON_WIRE_UNKNOWN = 'unknown';

export function credentialOnWire(credential, wireKnown) {
  if (!wireKnown) {
    return {
      answer: ON_WIRE_UNKNOWN,
      word: 'Unknown',
      tone: 'secondary',
      note: 'what a scan sends could not be read',
    };
  }
  const c = credential || {};
  return c.on_the_wire
    ? { answer: ON_WIRE_YES, word: 'Yes', tone: 'success', note: c.wire_note || '' }
    : { answer: ON_WIRE_NO, word: 'No', tone: 'secondary', note: c.wire_note || '' };
}

const SOURCE_WORD = {
  session_tokens: 'the Session Manager',
  manual_crawl_captures: 'browser sessions that the manual crawl captured',
};

function WirePanel({ wire }) {
  return (
    <div
      data-testid="wire-reading"
      data-wire-known={wire.known ? 'true' : 'false'}
      className="af-a2-card"
      style={wire.known ? undefined : { borderColor: 'var(--warning-icon)' }}
    >
      <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)', fontWeight: 'var(--font-weight-semibold)' }}>
        What a scan sends
      </div>

      {wire.known ? (
        <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)' }}>
          <span className="af-mono fw-bold" data-testid="wire-on-wire">
            {wire.onWire === null ? TTL_UNKNOWN : wire.onWire}
          </span>
          {wire.onWire === null
            ? ': it is not known how many credentials a scan would send to '
            : ` ${nounFor(wire.onWire, 'credentials')} would be sent to `}
          <span className="af-mono">{wire.host || 'this target'}</span>.
          <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
            {wire.sources.length > 0 && (
              <>Read from {wire.sources.map((s) => SOURCE_WORD[s] || s).join(', ')}. </>
            )}
            {wire.fresh === null
              ? 'The number of usable credentials is unknown. '
              : `${countOf(wire.fresh, 'usable credentials')}. `}
            {wire.expired === null
              ? 'The number of expired ones is unknown.'
              : `${wire.expired} rejected because they had expired.`}
          </div>
          {wire.exhausted && (
            <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--warning-text)' }}>
              There was a usable credential for this host, but there is none now.
            </div>
          )}
          {wire.note && (
            <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>{wire.note}</div>
          )}
        </div>
      ) : (
        <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--warning-text)' }}>
          Not known: {wire.why}.
          <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
            So there is no number here, and it does not mean zero. The list below only has the
            credentials of the Session Manager. A scan uses the newest captured credential, so it
            can send one that is not in this list.
          </div>
        </div>
      )}
    </div>
  );
}

function Field({ label, children }) {
  return (
    <div className="mb-2">
      <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)', fontWeight: 'var(--font-weight-semibold)' }}>
        {label}
      </div>
      <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)' }}>{children}</div>
    </div>
  );
}

const CLAIMS_COLUMNS = [
  { key: 'name', label: 'Claim', type: 'text', sortable: false, accessor: (r) => r.name },
  { key: 'value', label: 'Value', type: 'text', mono: true, wrap: true, sortable: false, accessor: (r) => r.value },
  { key: 'note', label: 'Meaning', type: 'text', wrap: true, sortable: false, accessor: (r) => r.note },
];

function CredentialPanel({ credential, runLabel, runSource, wireKnown }) {
  const c = credential;
  const provenance = String(c.ttl_provenance || 'unknown').toLowerCase();
  const onWire = credentialOnWire(c, wireKnown);

  return (
    <div
      data-testid={`credential-${c.token_id}`}
      className="af-a2-card"
      style={c.governs ? { borderColor: 'var(--border-control)' } : undefined}
    >
      <div className="d-flex flex-wrap align-items-center gap-2">
        <strong style={{ color: 'var(--text)' }} data-governs={c.governs ? 'true' : undefined}>
          {c.name}
        </strong>
        <span className="af-a2-badge is-muted">{c.kind_label || c.kind}</span>
        <span className="af-a2-badge is-muted">{c.carrier}</span>
        {c.governs && <span className="af-tag">Governs the scan</span>}
        {c.sendable
          ? <span className="af-a2-badge is-success">Sent by scans</span>
          : <span className="af-a2-badge is-muted">Not sent</span>}
        {!c.measured && <span className="af-a2-badge is-muted">Not examined yet</span>}
        {c.source_label && (
          <span className="af-a2-badge is-muted" data-testid={`source-${c.token_id}`}>
            {c.source_label}
          </span>
        )}
        {c.stored === false && <span className="af-a2-badge is-muted">Not in the Session Manager</span>}
      </div>

      {!c.sendable && c.not_sendable_reason && (
        <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--warning-text)' }}>
          Not sent: {c.not_sendable_reason}
        </div>
      )}

      <div
        style={{ fontSize: 'var(--font-size-13)' }}
        data-testid={`onwire-${c.token_id}`}
        data-on-wire={onWire.answer}
      >
        <span style={{ color: 'var(--text-secondary)' }}>What a scan sends: </span>
        <span className={`af-a2-badge ${toneClass(onWire.tone)}`}>{onWire.word}</span>
        {onWire.note && (
          <span className="ms-2" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
            {onWire.note}
          </span>
        )}
        {wireKnown && c.wire_expiry_source && (
          <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
            A scan reads its expiry from {c.wire_expiry_source}
            {c.wire_expires_at ? `: ${c.wire_expires_at}` : ''}.
          </div>
        )}
        {c.observed_at && (
          <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
            Captured or saved at {c.observed_at}.
          </div>
        )}
      </div>

      {c.declared_disagrees && (
        <Callout tone="warning" compact>{c.declared_disagreement}</Callout>
      )}

      <Row className="g-3">
        <Col md={4}>
          <Field label="Lifetime">
            <div className="d-flex align-items-center gap-2 flex-wrap">
              <Duration value={c.ttl_short} known={Boolean(c.ttl_known)} testid={`ttl-${c.token_id}`} />
              <span className={`af-a2-badge ${toneClass(provenanceTone(provenance))}`}>
                {PROVENANCE_WORD[provenance] || provenance}
              </span>
            </div>
            <div className="mt-1" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
              {c.ttl_known ? c.ttl_provenance_label : 'no lifetime has been measured for this credential'}
            </div>
            {c.ttl_evidence && (
              <div className="mt-1" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                {c.ttl_evidence}
              </div>
            )}
          </Field>

          {c.ttl_floor_known && (
            <Field label="Seen in use for">
              <span className="af-mono">at least {c.ttl_floor_short}</span>
              <div className="mt-1" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                Seen in captured traffic. The real life can be longer.{' '}
                {countOf(c.observed_samples, 'different values')} in {countOf(c.observed_requests, 'requests')}.
                {c.observed_evidence ? ` ${c.observed_evidence}` : ''}
              </div>
            </Field>
          )}
        </Col>

        <Col md={4}>
          <Field label="Expiry">
            <div className="af-mono">{c.expiry_display}</div>
            <div className="mt-1" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
              {c.expiry_style_label}
            </div>
            {c.expiry_evidence && (
              <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                {c.expiry_evidence}
              </div>
            )}
          </Field>
          <Field label="Life left">
            <span className={c.remaining_known ? 'af-mono' : undefined} style={c.remaining_known ? undefined : { color: 'var(--text-secondary)' }}>
              {durationText(c.remaining_short)}
            </span>
          </Field>
          {c.rotation_known && (
            <Field label="New value every">
              <span className="af-mono">{c.rotation_short}</span>
              <div className="mt-1" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                How often a new value appeared in captured traffic. The old value may live longer than that.
              </div>
            </Field>
          )}
        </Col>

        <Col md={4}>
          <Field label="Value">
            <div
              data-testid={`value-${c.token_id}`}
              className="af-a2-pre"
              style={{ maxHeight: '9rem', userSelect: 'text' }}
            >
              {c.value || 'no value'}
            </div>
            <div className="mt-1" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
              fingerprint <span className="af-mono">{c.fingerprint}</span>, {c.value_length} bytes{c.scheme ? `, prefixed with "${c.scheme} " when it is sent` : ''}.
            </div>
          </Field>
          <Field label="Renewal">
            <span
              data-testid={`refresh-${c.token_id}`}
              className={`af-a2-badge ${toneClass(refreshTone(c.refresh && c.refresh.status))}`}
            >
              {REFRESH_WORD[c.refresh && c.refresh.status] || (c.refresh && c.refresh.status) || 'None observed'}
            </span>
            {c.refresh && c.refresh.mechanism && (
              <div className="mt-1">{REFRESH_MECHANISM_WORD[c.refresh.mechanism] || c.refresh.mechanism}</div>
            )}
            {c.refresh && c.refresh.mint_host && (
              <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                issued by {c.refresh.mint_host}
                {c.refresh.mint_in_scope ? ', inside this engagement' : ', outside this engagement'}
              </div>
            )}
            {c.refresh && Array.isArray(c.refresh.evidence) && c.refresh.evidence.map((e, i) => (
              <div key={i} style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>{e}</div>
            ))}
          </Field>
          {c.survives && (
            <Field label="Survives the run">
              <span data-testid={`survives-${c.token_id}`} data-answer={c.survives.answer}>
                <span className={`af-a2-badge ${toneClass(survivesTone(c.survives.answer))}`}>
                  {SURVIVES_WORD[c.survives.answer] || c.survives.answer}
                </span>
                <span className="ms-2" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                  {c.survives.why}
                </span>
              </span>
              {runLabel && (
                <div data-run-source={runSource} style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                  for {runLabel}
                </div>
              )}
            </Field>
          )}
        </Col>
      </Row>

      {Array.isArray(c.claims) && c.claims.length > 0 && (
        <div className="mt-2">
          <div className="mb-1" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)', fontWeight: 'var(--font-weight-semibold)' }}>
            What the credential says about itself
          </div>
          <DataTable
            tableId={`session-claims-${c.token_id}`}
            noun={{ one: 'claim', many: 'claims' }}
            rows={c.claims}
            columns={CLAIMS_COLUMNS}
            columnCap={3}
            filter={false}
            rowKey={(claim) => claim.name}
          />
        </div>
      )}

      {c.kind_evidence && (
        <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
          How we know what it is: {c.kind_evidence}
        </div>
      )}

      {Array.isArray(c.warnings) && c.warnings.map((warning, i) => (
        <div key={i} style={{ fontSize: 'var(--font-size-12)', color: 'var(--warning-text)' }}>
          {warning}
        </div>
      ))}
    </div>
  );
}

export const RUN_LENGTH_MEASURED = 'measured';
export const RUN_LENGTH_OPERATOR = 'operator';
export const RUN_LENGTH_UNKNOWN = 'unknown';

export function runLengthFromServer(report, gate) {
  const reported = Number(report && report.default_run_minutes);
  if (Number.isFinite(reported) && reported > 0) {
    return {
      minutes: Math.ceil(reported),
      known: true,
      source: RUN_LENGTH_MEASURED,
      basis: (report && report.run_length_basis) || '',
    };
  }
  const seconds = Number(gate && gate.evaluated && gate.run_estimate_seconds);
  if (Number.isFinite(seconds) && seconds > 0) {
    return {
      minutes: Math.ceil(seconds / 60),
      known: true,
      source: RUN_LENGTH_MEASURED,
      basis: (gate && gate.run_estimate_basis) || '',
    };
  }
  return { minutes: 0, known: false, source: RUN_LENGTH_UNKNOWN, basis: '' };
}

export function runLengthQuestion(measured, useOperatorFigure, operatorMinutes) {
  const typed = Math.floor(Number(operatorMinutes));
  const typedOK = Number.isFinite(typed) && typed > 0;

  if (useOperatorFigure || !measured.known) {
    return {
      minutes: typedOK ? typed : 0,
      known: typedOK,
      source: typedOK ? RUN_LENGTH_OPERATOR : RUN_LENGTH_UNKNOWN,
      label: typedOK
        ? `a ${typed} minute run, which is your number and not a measurement`
        : 'the length of the run is unknown. Enter one to see which credentials last that long',
      measuredUnavailable: !measured.known,
    };
  }
  return {
    minutes: measured.minutes,
    known: true,
    source: RUN_LENGTH_MEASURED,
    label: `the configured Investigate run${measured.basis ? `: ${measured.basis}` : ''}`,
    measuredUnavailable: false,
  };
}

const SessionInvestigateModal = ({ show, handleClose, scopeTargetId, scopeTargetUrl }) => {
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [renewalGate, setRenewalGate] = useState(null);
  const [runLengthError, setRunLengthError] = useState('');
  const [useOwnFigure, setUseOwnFigure] = useState(false);
  const [ownMinutes, setOwnMinutes] = useState('');

  const loadRunLength = useCallback(async () => {
    if (!scopeTargetId) return;
    try {
      const res = await fetch(`/api/triage/${scopeTargetId}/settings`);
      if (!res.ok) throw new Error(`status ${res.status}`);
      const body = await res.json();
      const gate = (body && body.renewal_gate) || null;
      setRenewalGate(gate);
      setRunLengthError(
        gate && gate.evaluated && Number(gate.run_estimate_seconds) > 0
          ? ''
          : 'the Investigate settings have no estimate'
      );
    } catch (e) {
      setRenewalGate(null);
      setRunLengthError(`the settings could not be read: ${e.message}`);
    }
  }, [scopeTargetId]);

  const load = useCallback(async (minutes, reprofile) => {
    if (!scopeTargetId) return;
    setLoading(true);
    setError('');
    try {
      const n = Number(minutes);
      const query = Number.isInteger(n) && n > 0 ? `?run_minutes=${n}` : '';
      const url = `/api/session-tokens/target/${scopeTargetId}/investigate${reprofile ? '' : query}`;
      const res = reprofile
        ? await fetch(`/api/session-tokens/target/${scopeTargetId}/investigate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ reprofile: true, run_minutes: Number.isInteger(n) && n > 0 ? n : undefined }),
          })
        : await fetch(url);
      if (!res.ok) {
        const detail = res.text ? await res.text() : '';
        throw new Error(String(detail || `status ${res.status}`).trim());
      }
      setReport(await res.json());
    } catch (e) {
      setError(`The credentials could not be examined: ${e.message}`);
      setReport(null);
    } finally {
      setLoading(false);
    }
  }, [scopeTargetId]);

  useEffect(() => {
    if (show && scopeTargetId) {
      loadRunLength();
      load(0, false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [show, scopeTargetId]);

  const measuredRun = runLengthFromServer(report, renewalGate);
  const question = runLengthQuestion(measuredRun, useOwnFigure, ownMinutes);
  const askAgain = () => load(question.known ? question.minutes : 0, false);

  const tile = summariseSessionTtl(report);
  const wire = wireReading(report);
  const targetHost = (() => {
    try {
      return scopeTargetUrl ? new URL(scopeTargetUrl).hostname : '';
    } catch {
      return scopeTargetUrl || '';
    }
  })();

  const credentials = (report && Array.isArray(report.credentials)) ? report.credentials : [];
  const notes = (report && Array.isArray(report.notes)) ? report.notes : [];

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      size="xl"
      title="Session lifetime"
      lead={targetHost ? `${targetHost} \u00b7 how long each credential lives and which ones a scan sends` : 'How long each credential lives and which ones a scan sends'}
      headerActions={
        <>
          <Button
            tier="ghost"
            size="sm"
            icon="bi-arrow-clockwise"
            aria-label="Refresh view"
            title="Refresh view"
            disabled={loading}
            onClick={askAgain}
          />
          <Button
            tier="secondary"
            size="sm"
            disabled={loading}
            onClick={() => load(question.known ? question.minutes : 0, true)}
          >
            Re-measure
          </Button>
        </>
      }
      closeInFooter
      footerMeta={report ? `${credentials.length} credential${credentials.length === 1 ? '' : 's'}` : undefined}
    >
      {!scopeTargetId ? (
        <div className="text-center py-5" style={{ color: 'var(--text-secondary)' }}>
          Select a target first.
        </div>
      ) : (
        <div className="d-flex flex-column gap-3">
          <p className="mb-0" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
            The credentials of this application, how long each one lives, and how that is known. A lifetime
            that is read from the credential itself is a measurement. One that a person typed in is only a
            claim, and one from captured traffic is a lower limit. UNKNOWN means that nobody has measured
            it, not that it is long.
          </p>

          {error && <Callout tone="danger" compact>{error}</Callout>}

          <div className="af-a2-strip">
            <div>
              <div className="af-a2-strip-label">Session TTL</div>
              <Duration value={tile.value} known={tile.known} testid="tile-ttl" />
              {tile.state === 'measured_partial' && (
                <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--warning-text)' }}>
                  Upper limit, not a lifetime
                </div>
              )}
              <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>{tile.detail}</div>
            </div>

            <div className="flex-grow-1" style={{ minWidth: '18rem', fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
              {tile.explain}
              {report && report.governing && (
                <div className="mt-1">{report.governing.why_this_one}</div>
              )}
            </div>

            <div style={{ minWidth: '17rem' }}>
              <div className="af-a2-strip-label mb-1">Does it last for</div>
              <Form.Check
                type="radio"
                id="session-investigate-run-measured"
                name="session-investigate-run"
                style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}
                label={measuredRun.known
                  ? `the configured Investigate run (${measuredRun.minutes} minutes)`
                  : 'the configured Investigate run (unknown)'}
                disabled={!measuredRun.known}
                checked={!useOwnFigure && measuredRun.known}
                onChange={() => {
                  setUseOwnFigure(false);
                  load(measuredRun.minutes, false);
                }}
              />
              <Form.Check
                type="radio"
                id="session-investigate-run-own"
                name="session-investigate-run"
                style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}
                label="another length"
                checked={useOwnFigure || !measuredRun.known}
                onChange={() => setUseOwnFigure(true)}
              />
              {(useOwnFigure || !measuredRun.known) && (
                <div className="d-flex align-items-center gap-2 mt-1">
                  <Form.Control
                    id="session-investigate-run-minutes"
                    type="number"
                    min={1}
                    size="sm"
                    style={{ width: '5.5rem' }}
                    value={ownMinutes}
                    placeholder="minutes"
                    aria-label="Length of the run in minutes"
                    onChange={(e) => setOwnMinutes(e.target.value)}
                    onBlur={askAgain}
                  />
                  <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                    minutes
                  </span>
                </div>
              )}
              <div
                data-testid="run-length-basis"
                data-run-source={question.source}
                style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}
              >
                {question.label}
              </div>
              {!measuredRun.known && runLengthError && (
                <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--warning-text)' }}>
                  The length of the configured run is unknown: {runLengthError}. Enter a length
                  instead.
                </div>
              )}
            </div>
          </div>

          {report && <WirePanel wire={wire} />}

          {loading && !report && (
            <div className="d-flex justify-content-center py-5">
              <Spin size={24} />
            </div>
          )}

          {notes.length > 0 && (
            <div className="d-flex flex-column gap-1">
              {notes.map((n, i) => (
                <div key={i} style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                  {n}
                </div>
              ))}
            </div>
          )}

          {credentials.map((cred) => (
            <CredentialPanel
              key={cred.token_id}
              credential={cred}
              runLabel={question.label}
              runSource={question.source}
              wireKnown={wire.known}
            />
          ))}
        </div>
      )}
    </AppModal>
  );
};

export default SessionInvestigateModal;
