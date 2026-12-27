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
  available: 'Mechanism found, never exercised',
  mint_out_of_scope: 'Mint host is out of scope',
  not_observed: 'None observed',
  not_characterised: 'Not characterised yet',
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
  [DURATION_WORD]: 'af-a2-badge is-muted text-uppercase',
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
      {value}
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
          ? "this report carries no reading of the runner's credential source"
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
      note: "the runner's credential source was not consulted, so whether this one goes out was not read",
    };
  }
  const c = credential || {};
  return c.on_the_wire
    ? { answer: ON_WIRE_YES, word: 'Yes', tone: 'success', note: c.wire_note || '' }
    : { answer: ON_WIRE_NO, word: 'No', tone: 'secondary', note: c.wire_note || '' };
}

const SOURCE_WORD = {
  session_tokens: 'stored in the Session Manager',
  manual_crawl_captures: 'captured from a real browser session',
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
        What a scan would actually send
      </div>

      {wire.known ? (
        <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)' }}>
          <span className="af-mono fw-bold" data-testid="wire-on-wire">
            {wire.onWire === null ? TTL_UNKNOWN : wire.onWire}
          </span>
          {wire.onWire === null
            ? ' is how many credentials would go out to '
            : ` ${nounFor(wire.onWire, 'credentials')} would be sent to `}
          <span className="af-mono">{wire.host || 'this target'}</span>,
          asked of the runner&apos;s own credential source rather than of the stored list.
          <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
            {wire.sources.length > 0 && (
              <>Consulted: {wire.sources.map((s) => SOURCE_WORD[s] || s).join(', ')}. </>
            )}
            {wire.fresh === null
              ? 'How many candidates it held was not reported. '
              : `${countOf(wire.fresh, 'usable credentials')}. `}
            {wire.expired === null
              ? 'How many it rejected as expired was not reported.'
              : `${wire.expired} rejected because their own expiry had passed.`}
          </div>
          {wire.exhausted && (
            <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--warning-text)' }}>
              This source had a usable credential for this host, but it has none now.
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
            That is an absence of a reading and not a count of zero, so no number is shown here.
            Everything below is the stored credentials only, and the runner substitutes the
            freshest captured credential at send time: a credential this list does not show may be
            the one on the wire.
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
  { key: 'note', label: 'Meaning', type: 'text', sortable: false, accessor: (r) => r.note },
];

function CredentialPanel({ credential, runLabel, runSource, wireKnown }) {
  const c = credential;
  const provenance = String(c.ttl_provenance || 'unknown').toLowerCase();
  const onWire = credentialOnWire(c, wireKnown);

  return (
    <div
      data-testid={`credential-${c.token_id}`}
      className="af-a2-card"
      style={c.governs ? { borderColor: 'var(--danger-icon)' } : undefined}
    >
      <div className="d-flex flex-wrap align-items-center gap-2">
        <strong style={{ color: 'var(--text)' }} data-governs={c.governs ? 'true' : undefined}>
          {c.name}
        </strong>
        <span className="af-a2-badge is-muted">{c.kind_label || c.kind}</span>
        <span className="af-a2-badge is-muted">{c.carrier}</span>
        {c.governs && <span className="af-a2-badge is-danger">Governs the scan</span>}
        {c.sendable
          ? <span className="af-a2-badge is-success">Sent by scans</span>
          : <span className="af-a2-badge is-muted">Not sent</span>}
        {!c.measured && <span className="af-a2-badge is-muted">Not characterised</span>}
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
            The runner reads its expiry from {c.wire_expiry_source}
            {c.wire_expires_at ? `: ${c.wire_expires_at}` : ''}.
          </div>
        )}
        {c.observed_at && (
          <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
            The row carrying it was written {c.observed_at}.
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
            <Field label="Observed floor">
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
            <span className={c.remaining_known ? 'af-mono' : 'text-uppercase'} style={c.remaining_known ? undefined : { color: 'var(--text-secondary)' }}>
              {c.remaining_short}
            </span>
          </Field>
          {c.rotation_known && (
            <Field label="Client swapped credential every">
              <span className="af-mono">{c.rotation_short}</span>
              <div className="mt-1" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                How often a new value arrived in captured traffic. This is the client&apos;s habit, not the server&apos;s lifetime.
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
              {c.value || 'this report carries no value for this credential'}
            </div>
            <div className="mt-1" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
              fingerprint <span className="af-mono">{c.fingerprint}</span>, {c.value_length} bytes
              on the wire{c.scheme ? `, prefixed with "${c.scheme} " when it is sent` : ''}.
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
                minted by {c.refresh.mint_host}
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
                  asked about {runLabel}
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
        ? `a ${typed} minute run, which is the figure you asked about and not a measurement`
        : 'no run length: nothing measured one and none was supplied, so the survival question cannot be asked',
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
          : 'the Investigate settings did not carry an estimated run length'
      );
    } catch (e) {
      setRenewalGate(null);
      setRunLengthError(`the configured run length could not be read: ${e.message}`);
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
      setError(`The credentials could not be characterised: ${e.message}`);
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
      lead={targetHost ? `${targetHost} \u00b7 credential lifetimes, provenance, and wire status` : 'Credential lifetimes, provenance, and wire status'}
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
          Select a scope target first.
        </div>
      ) : (
        <div className="d-flex flex-column gap-3">
          <p className="mb-0" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
            What this application hands out as a credential, how long each one lives, and how we know that.
            A lifetime read out of the credential is a measurement; one an operator typed is a claim; one
            inferred from captured traffic is a lower bound. A lifetime nobody measured says UNKNOWN, which
            is not the same as a long one.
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
              <div className="af-a2-strip-label mb-1">Survival is asked about</div>
              <Form.Check
                type="radio"
                id="session-investigate-run-measured"
                name="session-investigate-run"
                style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}
                label={measuredRun.known
                  ? `the configured Investigate run (${measuredRun.minutes} minutes)`
                  : 'the configured Investigate run (UNKNOWN)'}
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
                label="a run length I supply"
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
                    aria-label="Run length I supply, in minutes"
                    onChange={(e) => setOwnMinutes(e.target.value)}
                    onBlur={askAgain}
                  />
                  <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                    minutes, your figure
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
                  The configured run length is UNKNOWN here: {runLengthError}. It is not guessed, so
                  the only run this screen can ask about is one you supply.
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
