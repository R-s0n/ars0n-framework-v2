import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import {
  AppModal,
  Button,
  Callout,
  SegmentedControl,
  Spin,
} from '../components/ui';
import { normalizeTriageStatus, triageCardLine, TRIAGE_FINISHED_AS } from '../utils/triageCardHelpers';
import { formatAbsoluteTime, formatExactTime } from '../utils/formatters';
import { attackClassName } from '../data/attackClasses';
import { insertionPointLabel } from '../workspace/shared/threatHelpers';

export { normalizeTriageStatus, triageCardLine };

const TEXT = 'var(--text)';
const WARNING = 'var(--warning-text)';
const MUTED = 'var(--text-secondary)';
const QUIET = 'var(--text-tertiary)';

const num = (x) => Number(x || 0);
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

export const TRIAGE_STATE_RULES = [
  { state: 'finding', kind: 'positive', unknown: false, label: 'found', meaning: 'The check found this problem. Pointers names the tool to use next.' },
  { state: 'suspicious', kind: 'positive', unknown: false, label: 'possible', meaning: 'There is a sign of this problem, but it is not confirmed.' },
  { state: 'borderline', kind: 'positive', unknown: false, label: 'borderline', meaning: 'The response changed, but not enough to be sure.' },
  { state: 'masked_only', kind: 'positive', unknown: false, label: 'changed where it always varies', meaning: 'Only a part of the response changed that also changes without a test.' },
  { state: 'reordered', kind: 'positive', unknown: false, label: 'reordered', meaning: 'The response has the same content in another order.' },
  { state: 'clean', kind: 'negative', unknown: false, label: 'clean', meaning: 'The requests of this check were sent and nothing was found.' },
  { state: 'not_exploitable', kind: 'negative', unknown: false, label: 'defended', meaning: 'The test reached the application, and a defense stopped it.' },
  { state: 'not_applicable', kind: 'structural', unknown: true, label: 'cannot apply here', meaning: 'This attack is not possible in this input, so nothing was sent.' },
  { state: 'cannot_determine', kind: 'unknown', unknown: true, label: 'could not tell', meaning: 'Something got in the way of the test. The reason says what.' },
  { state: 'not_reachable', kind: 'unknown', unknown: true, label: 'cannot be sent', meaning: 'The test value cannot be sent in this input.' },
  { state: 'not_planned', kind: 'unknown', unknown: true, label: 'no test', meaning: 'There is no test for this input. The reason says why.' },
  { state: 'not_run', kind: 'unknown', unknown: true, label: 'not sent', meaning: 'There is a test, but it was not sent, for example because a limit was reached.' },
  { state: 'not_probed', kind: 'unknown', unknown: true, label: 'held back', meaning: 'The test was not sent, to protect the target or the session.' },
];

const STATE_BY_NAME = Object.fromEntries(TRIAGE_STATE_RULES.map((r) => [r.state, r]));

export const stateRule = (s) => STATE_BY_NAME[String(s || '')] || null;

export const isUnknownState = (s) => {
  const r = stateRule(s);
  return r ? r.unknown : true;
};

export const countsAsClean = (s) => !isUnknownState(s) && String(s) === 'clean';

export const stateKind = (s) => {
  const r = stateRule(s);
  return r ? r.kind : 'unknown';
};

export const stateLabel = (s) => {
  const r = stateRule(s);
  return r ? r.label : `unknown result "${String(s || '')}"`;
};

export const reasonCode = (row) => {
  const v = (row && row.Verdict) || {};
  let s = String(v.Reason || '').trim();
  if (!s) s = String(v.Oracle || '').trim();
  if (!s) return 'unstated';

  for (let depth = 0; depth < 4; depth += 1) {
    const cut = s.indexOf(':');
    const head = (cut === -1 ? s : s.slice(0, cut)).trim();
    const bare = head.replace(/\s*\([^)]*\)\s*$/, '').trim();
    if (/^[a-z][a-z0-9_]*$/.test(bare)) return bare;
    if (cut !== -1 && /^[A-Z][A-Z0-9-]*(#\d+)?$/.test(bare)) {
      s = s.slice(cut + 1).trim();
      continue;
    }
    return 'explained';
  }
  return 'explained';
};

// The word before the sentence, such as "baseline_unstable (status_flap): ", is for the code.
const REASON_HEAD = /^[a-z][a-z0-9_]*(?: \(.*?\))?:\s+/;

export const reasonText = (row) => {
  const v = (row && row.Verdict) || {};
  const s = String(v.Reason || '').trim()
    .replace(/^[A-Z][A-Z0-9-]*(#\d+)?:\s*/, '')
    .replace(REASON_HEAD, '')
    .trim();
  if (s) return s.charAt(0).toUpperCase() + s.slice(1);
  if (v.Oracle) return `Recognized by the rule ${v.Oracle}.`;
  return 'No reason was recorded.';
};

const REASON_WORDS = {
  explained: 'Other reasons',
  unstated: 'No reason recorded',
  deselected: 'Switched off for Investigate',
  is_credential: 'Part of the sign-in',
  not_applicable: 'Cannot apply here',
  path_template_unresolved: 'No real value for the path',
  cancelled: 'Run cancelled',
  run_stopped: 'Run stopped early',
  page_set_aside: 'Page stopped answering',
  probe_budget_exhausted: 'Limit of requests per run reached',
  slot_budget: 'Limit of requests per input reached',
  not_reached: 'Run ended before this was tested',
  baseline_unstable: 'Normal response keeps changing',
  too_volatile: 'Normal response keeps changing',
  write_not_allowed: 'May change data',
  session_expired: 'Session ended',
  session_expired_at_conclusion: 'Session ended during the test',
  no_credential_held: 'No session',
  no_credential_held_at_conclusion: 'No session',
  host_waf_abandoned: 'Site blocked the run',
  encoder_cannot_reach_slot: 'Test value does not fit in this input',
  risk_ceiling: 'Not allowed by the settings',
  rate_limited: 'Too many requests',
  no_oob_endpoint: 'Needs a callback server',
  no_collaborator: 'Needs a callback server',
  no_content_collaborator: 'Needs a callback server that serves content',
  no_reflection: 'Value does not come back',
  decode_depth_unknown: 'Not clear how the value is decoded',
  framework_undetermined: 'Template engine not known',
  parser_error: 'Error message in the response',
  boolean_differential: 'True and false get different responses',
  no_body: 'No body to change',
};

export const reasonWords = (code) => {
  if (REASON_WORDS[code]) return REASON_WORDS[code];
  const words = String(code || '').replace(/_/g, ' ').trim();
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : REASON_WORDS.unstated;
};

// A slot key is "kind:name", for example "query:id".
export const inputLabel = (slotKey) => {
  const raw = String(slotKey || '');
  const cut = raw.indexOf(':');
  if (cut < 0) return raw || 'Unknown input';
  return `${insertionPointLabel(raw.slice(0, cut))}: ${raw.slice(cut + 1)}`;
};

const OUTCOME_RANK = { fired: 0, not_known: 1, not_applicable: 2, clean: 3 };

const OUTCOME_TAG = {
  fired: 'af-tag is-warning',
  not_known: 'af-tag',
  not_applicable: 'af-tag is-quiet',
  clean: 'af-tag is-quiet',
};

const rowOutcome = (row) => {
  if (num(row && row.UnprovenProbes) > 0) return 'not_known';
  const state = row && row.Verdict && row.Verdict.State;
  const kind = stateKind(state);
  if (kind === 'positive') return 'fired';
  if (kind === 'structural') return 'not_applicable';
  if (isUnknownState(state)) return 'not_known';
  return countsAsClean(state) ? 'clean' : 'not_known';
};

export const rollUpPairs = (verdicts) => {
  const byKey = new Map();
  (verdicts || []).forEach((row) => {
    const v = (row && row.Verdict) || {};
    const key = `${row && row.VectorID}|${v.SlotKey}|${v.Class}`;
    let pair = byKey.get(key);
    if (!pair) {
      pair = {
        key,
        vectorId: String((row && row.VectorID) || ''),
        slotKey: String(v.SlotKey || ''),
        classId: v.Class,
        rows: [],
        outcome: 'clean',
        unprovenProbes: 0,
      };
      byKey.set(key, pair);
    }
    pair.rows.push(row);
    pair.unprovenProbes += num(row && row.UnprovenProbes);
    const o = rowOutcome(row);
    if (OUTCOME_RANK[o] < OUTCOME_RANK[pair.outcome]) pair.outcome = o;
  });
  const out = [...byKey.values()];
  out.forEach((p) => { p.concluded = p.outcome === 'fired' || p.outcome === 'clean'; });
  return out;
};

const NOT_COMPLETED_WORDS = {
  running: 'it is still going',
  incomplete: 'it stopped before the end',
  cancelled: 'it was cancelled',
  error: 'it failed',
};

export const blockingReasons = (coverage) => {
  const c = coverage || {};
  const out = [];
  const add = (key, text, why) => out.push({ key, text, why });

  const status = String(c.RunStatus || '');
  const err = String(c.RunError || '').trim();
  if (status !== 'completed' || c.RunCancelRequested || err) {
    const parts = [];
    if (status !== 'completed') {
      parts.push(NOT_COMPLETED_WORDS[status] || (status ? `it has the status ${status}` : 'its status was not saved'));
    }
    if (c.RunCancelRequested && status !== 'cancelled') parts.push('it was cancelled');
    // The window shows the whole text once, above this list.
    if (err) parts.push(`it reported: ${err.split(/(?<=[.!?])\s/)[0].replace(/\.$/, '')}`);
    add(
      'run_not_certifying',
      `The run does not count as finished: ${parts.join(', ')}.`,
      'Only a run that finished without a problem can count as clean.'
    );
  }

  if (num(c.EligiblePairs) === 0 || num(c.VerdictRows) === 0) {
    add(
      'no_verdicts',
      `Nothing was tested: ${plural(num(c.EligiblePairs), 'question', 'questions')}, ${plural(num(c.VerdictRows), 'result', 'results')}.`,
      'No results is not a clean result.'
    );
  }

  const unmeasured = num(c.EligiblePairs) - num(c.RanPairs);
  if (num(c.RanPairs) !== num(c.EligiblePairs)) {
    add(
      'pairs_not_measured',
      `${unmeasured} of ${num(c.EligiblePairs)} questions were never asked.`,
      'They were on the list when the run started, but nothing was sent for them.'
    );
  }

  if (num(c.PairsWithNoVerdict) !== 0) {
    add(
      'pairs_with_no_verdict',
      `${plural(num(c.PairsWithNoVerdict), 'question has', 'questions have')} no result at all.`,
      'The list below does not show them. A crash, a cancelled run or a limit can cause this.'
    );
  }

  if (num(c.UnprovenProbes) !== 0 || num(c.UnprovenPairs) !== 0) {
    add(
      'unproven',
      `${plural(num(c.UnprovenProbes), 'request', 'requests')} for `
      + `${plural(num(c.UnprovenPairs), 'question', 'questions')} did not reach the target as planned.`,
      'They were dropped, changed or refused on the way, so they prove nothing. Start Investigate again to ask them.'
    );
  }

  if (num(c.MissingFidelityRows) !== 0 || num(c.MissingFidelityPairs) !== 0) {
    add(
      'missing_fidelity',
      `${plural(num(c.MissingFidelityRows), 'request record is', 'request records are')} missing, `
      + `for ${plural(num(c.MissingFidelityPairs), 'question', 'questions')}.`,
      'The requests were sent, but the results were lost. This is an error in the framework, not in the target.'
    );
  }

  if (num(c.MissingCoveragePairs) !== 0 || num(c.OrphanCoveragePairs) !== 0 || c.PlanUnrecorded) {
    const parts = [];
    if (num(c.MissingCoveragePairs)) parts.push(`${num(c.MissingCoveragePairs)} are missing from it`);
    if (num(c.OrphanCoveragePairs)) parts.push(`${num(c.OrphanCoveragePairs)} were asked but are not on it`);
    if (c.PlanUnrecorded) parts.push('its size was not saved');
    add(
      'denominator',
      `The list of questions is not complete: ${parts.join(', ')}.`,
      'So the totals above can be too low.'
    );
  }

  if (num(c.CounterDisagreementPairs) !== 0) {
    add(
      'counter_disagreement',
      `${plural(num(c.CounterDisagreementPairs), 'question has', 'questions have')} more request records than the run says it sent.`,
      'So lost records cannot be ruled out.'
    );
  }

  if (num(c.Unknown) !== 0) {
    add(
      'unknown',
      `${num(c.Unknown)} of ${num(c.VerdictRows)} results have no answer.`,
      'The list below gives the reason for each. No answer is not a clean answer.'
    );
  }

  if (num(c.Positive) !== 0) {
    add(
      'positive',
      `${plural(num(c.Positive), 'result is', 'results are')} worth scanning.`,
      'Open Pointers for the evidence and the tool to use.'
    );
  }

  if (num(c.VerdictRows) !== 0 && num(c.Clean) !== num(c.VerdictRows)) {
    add(
      'not_all_clean',
      `${num(c.Clean)} of ${num(c.VerdictRows)} results are clean.`,
      'A target counts as clean only when every question has a clean answer.'
    );
  }

  return out;
};

export const fmt = (n) => String(num(n)).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const pct = (part, whole) => (num(whole) > 0 ? Math.round((num(part) / num(whole)) * 100) : 0);

export const TRIAGE_LEDE = {
  what: 'Which questions Investigate asked about this target, and which have no answer yet.',
  how: 'For every input and every attack class, Investigate asks one question: is a full scan worth '
    + 'it? A scanner such as sqlmap can need more than a thousand requests for one input, and '
    + 'Investigate needs only a few. Pointers lists what is worth scanning.',
};

export const coverageReadout = (status) => {
  if (!status || !status.hasRun) return null;
  const c = status.coverage;
  if (!c) return null;
  const questions = num(c.EligiblePairs);
  const asked = num(c.RanPairs);
  const worthScanning = num(c.Positive);
  const ruledOut = num(c.Clean);
  const probesSent = num(status.probesSent);
  const probesStuck = num(c.UnprovenProbes);
  return {
    questions,
    asked,
    notAskedYet: Math.max(0, questions - asked),
    reached: num(status.completed),
    askedPercent: pct(asked, questions),
    reachedPercent: pct(status.completed, questions),
    worthScanning,
    ruledOut,
    noAnswer: num(c.Unknown),
    nothingCameBack: num(c.PairsWithNoVerdict),
    probesSent,
    probesStuck,
    stuckPairs: num(c.UnprovenPairs),
    stuckPercent: pct(probesStuck, probesSent),
    concluded: worthScanning + ruledOut,
    tooEarly: Boolean(status.running) && worthScanning + ruledOut === 0,
  };
};

// The first sentence of what the run says about itself, for a run that did not answer its plan.
const whyNotComplete = (status) => {
  if (status.status === 'completed') return '';
  const [first] = String(status.error || '').trim().split(/(?<=[.!?])\s/);
  return first || '';
};

// What else the run says about itself, after the sentence that the headline already shows.
export const runNotes = (status) => {
  const all = String((status && status.error) || '').trim();
  const shown = status && !status.running && status.coverage ? whyNotComplete(status) : '';
  return shown && all.startsWith(shown) ? all.slice(shown.length).trim() : all;
};

export const runHeadline = (status) => {
  if (!status || !status.hasRun) {
    return {
      kind: 'no_run',
      title: 'Investigate has not tested this target yet.',
      detail: 'So nothing is known about it: this is a gap in coverage, not a clean result. Start '
        + 'Investigate to test it.',
    };
  }
  const r = coverageReadout(status);
  if (status.running) {
    return {
      kind: 'running',
      title: `Running: ${fmt(status.completed)} of ${fmt(status.planned)} questions reached, `
        + `${fmt(status.probesSent)} requests sent.`,
      detail: status.cancelling
        ? 'The run is being cancelled. Questions that it did not reach are listed as not asked.'
        : '',
    };
  }
  if (status.rendersAsClean) {
    return {
      kind: 'certified',
      title: 'Every question was asked, every request reached the target, and every answer is clean.',
      detail: 'This counts only for the inputs and attack classes that were selected.',
    };
  }
  if (!r) {
    return {
      kind: 'finished',
      title: `The run is ${status.status || 'finished'}, but its coverage could not be read.`,
      detail: 'It is not known how much of this target was tested, and that is not the same as clean.',
    };
  }
  const tail = r.notAskedYet > 0
    ? `${fmt(r.notAskedYet)} of ${fmt(r.questions)} questions not asked`
    : (r.noAnswer > 0 ? `${fmt(r.noAnswer)} without an answer` : 'nothing left open');
  return {
    kind: 'finished',
    title: `${TRIAGE_FINISHED_AS[status.status] || 'Finished'}: ${fmt(r.worthScanning)} worth scanning, `
      + `${fmt(r.ruledOut)} ruled out, ${tail}.`,
    detail: [
      whyNotComplete(status),
      r.worthScanning > 0 ? 'Open Pointers for the evidence and the tool to use.' : '',
    ].filter(Boolean).join(' '),
  };
};

export const renewalReading = (record) => {
  if (!record || typeof record !== 'object') return null;
  const countsKnown = Array.isArray(record.attempts) && Boolean(record.cost) && typeof record.cost === 'object';
  const attempts = Array.isArray(record.attempts) ? record.attempts : [];
  const cost = record.cost || {};
  const logins = num(cost.logins);
  const withdrawn = attempts.filter((a) => a && a.withdrawn);
  const stored = attempts.filter((a) => a && !a.withdrawn && a.stored_new_value).length;
  const refused = attempts.filter((a) => a && !a.withdrawn && !a.attempted).length;

  const base = {
    summary: String(record.summary || ''),
    decision: String(record.decision || ''),
    attempts,
    logins,
    stored,
    refused,
    clamped: Boolean(record.clamped),
    intervalSeconds: num(record.interval_seconds),
    derivedSeconds: num(record.derived_interval_seconds),
  };

  base.extraDecision = base.decision && !base.summary.includes(base.decision) ? base.decision : '';

  if (record.recorded !== true) {
    return {
      ...base,
      kind: 'unrecorded',
      tone: TEXT,
      loud: false,
      title: 'Session renewal: not recorded for this run',
    };
  }
  if (!record.on) {
    return {
      ...base,
      kind: 'off',
      tone: TEXT,
      loud: false,
      title: 'Session renewal: off for this run',
    };
  }
  if (!countsKnown) {
    return {
      ...base,
      kind: 'incomplete',
      tone: TEXT,
      loud: false,
      title: 'Session renewal: on, but the result was not recorded',
    };
  }
  if (withdrawn.length > 0) {
    return {
      ...base,
      kind: 'stopped',
      tone: WARNING,
      loud: true,
      title: 'Session renewal stopped before the run ended',
    };
  }
  if (logins > 0 && stored === 0) {
    return {
      ...base,
      kind: 'failing',
      tone: WARNING,
      loud: true,
      title: `Session renewal failed: ${plural(logins, 'sign-in was', 'sign-ins were')} sent, and none gave a new session`,
    };
  }
  if (logins === 0 && refused > 0) {
    return {
      ...base,
      kind: 'refused',
      tone: WARNING,
      loud: true,
      title: `Session renewal: ${plural(refused, 'renewal was', 'renewals were')} refused before anything was sent`,
    };
  }
  if (logins === 0) {
    return {
      ...base,
      kind: 'idle',
      tone: TEXT,
      loud: false,
      title: 'Session renewal: on, but no sign-in was sent',
    };
  }
  return {
    ...base,
    kind: 'held',
    tone: TEXT,
    loud: false,
    title: `Session renewal: the session was renewed ${plural(stored, 'time', 'times')}`,
  };
};

export const renewalAttemptOutcome = (a) => {
  if (!a) return 'unknown';
  if (a.withdrawn) return 'withdrawn';
  if (!a.attempted) return 'refused';
  if (a.stored_new_value) return 'stored';
  return 'failed';
};

const ATTEMPT_WORDS = {
  withdrawn: 'Stopped',
  refused: 'Not sent',
  stored: 'Renewed',
  failed: 'Failed',
};

export const classLabel = (classId, names) => {
  const n = names && names[String(classId)];
  return n || `class ${classId}`;
};

export const groupByClass = (pairs, names) => {
  const byClass = new Map();
  (pairs || []).forEach((p) => {
    const label = classLabel(p.classId, names);
    let g = byClass.get(label);
    if (!g) {
      g = { label, classId: p.classId, pairs: [], fired: 0, not_known: 0, not_applicable: 0, clean: 0 };
      byClass.set(label, g);
    }
    g.pairs.push(p);
    g[p.outcome] += 1;
  });
  const out = [...byClass.values()];
  out.forEach((g) => {
    const buckets = new Map();
    g.pairs.forEach((p) => {
      p.rows.forEach((row) => {
        const code = reasonCode(row);
        let b = buckets.get(code);
        if (!b) {
          b = { code, rows: [], outcomes: {} };
          buckets.set(code, b);
        }
        b.rows.push({ row, pair: p });
        const o = rowOutcome(row);
        b.outcomes[o] = (b.outcomes[o] || 0) + 1;
      });
    });
    g.buckets = [...buckets.values()].sort(
      (a, b) => b.rows.length - a.rows.length || a.code.localeCompare(b.code)
    );
  });
  return out.sort(
    (a, b) => b.fired - a.fired || b.not_known - a.not_known || a.label.localeCompare(b.label)
  );
};

function Tag({ text, why, className = 'af-tag' }) {
  return <span className={className} title={why || undefined}>{text}</span>;
}

function Figure({ id, n, label, tone, why }) {
  return (
    <div
      data-triage-figure={id}
      data-triage-value={String(num(n))}
      style={{ minWidth: '6.5rem' }}
      title={why || undefined}
    >
      <div className="fw-bold af-mono" style={{ fontSize: 'var(--font-size-20)', color: tone, lineHeight: 1.15 }}>
        {fmt(n)}
      </div>
      <div style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>{label}</div>
    </div>
  );
}

function GroupLabel({ text }) {
  return (
    <div
      className="mb-1"
      style={{
        fontSize: 'var(--font-size-12)',
        fontWeight: 'var(--font-weight-semibold)',
        color: MUTED,
      }}
    >
      {text}
    </div>
  );
}

function TriageRunModal({ show, handleClose, activeTarget }) {
  const [status, setStatus] = useState(null);
  const [statusError, setStatusError] = useState('');
  const [verdicts, setVerdicts] = useState([]);
  const [verdictError, setVerdictError] = useState('');
  const [classNames, setClassNames] = useState({});
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState('');
  const [openClass, setOpenClass] = useState('');
  const [openReason, setOpenReason] = useState('');
  const [outcome, setOutcome] = useState('');
  const [search, setSearch] = useState('');
  const [showWhy, setShowWhy] = useState(false);
  const notes = runNotes(status);

  const targetId = activeTarget && activeTarget.id;

  const readStatus = useCallback(async () => {
    setStatusError('');
    try {
      const res = await fetch(`/api/triage/${targetId}/run/status`);
      if (!res.ok) {
        setStatus(null);
        setStatusError(
          `The state of the run could not be read (HTTP ${res.status}). `
          + 'It is not known how much of this target was tested, and that is not the same as clean.'
        );
      } else {
        setStatus(normalizeTriageStatus(await res.json()));
      }
    } catch (err) {
      setStatus(null);
      setStatusError(
        `The state of the run could not be read: ${err.message}. `
        + 'It is not known how much of this target was tested, and that is not the same as clean.'
      );
    }
  }, [targetId]);

  const load = useCallback(async () => {
    if (!show || !targetId) return;
    setLoading(true);
    setVerdictError('');
    await readStatus();

    try {
      const res = await fetch(`/api/triage/${targetId}/run/verdicts`);
      if (!res.ok) {
        setVerdicts([]);
        setVerdictError(
          `The results could not be read (HTTP ${res.status}). The numbers above are still `
          + 'right. The list below is missing, not empty.'
        );
      } else {
        const body = await res.json();
        setVerdicts(Array.isArray(body.verdicts) ? body.verdicts : []);
      }
    } catch (err) {
      setVerdicts([]);
      setVerdictError(`The results could not be read: ${err.message}.`);
    }
    setLoading(false);
  }, [show, targetId, readStatus]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (!show || !targetId) return undefined;
    let cancelled = false;
    fetch(`/api/triage/${targetId}/settings`)
      .then((res) => (res.ok ? res.json() : null))
      .then((body) => {
        if (cancelled || !body) return;
        const list = (body.vocabulary && body.vocabulary.classes) || [];
        const map = {};
        list.forEach((c) => {
          map[String(c.id)] = c.name || c.key;
        });
        setClassNames(map);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [show, targetId]);

  // The verdicts of a large run are tens of megabytes, so a poll reads the status only. They are read
  // when the window opens, with Refresh, and once when the run ends.
  const running = Boolean(status && status.running);
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && status && !running) load();
    if (status) wasRunning.current = running;
  }, [status, running, load]);
  useEffect(() => {
    if (!show || !targetId || !running) return undefined;
    let pending = false;
    const timer = setInterval(async () => {
      if (pending) return;
      pending = true;
      await readStatus();
      pending = false;
    }, 3000);
    return () => clearInterval(timer);
  }, [show, targetId, running, readStatus]);

  const act = useCallback(async (kind) => {
    if (!targetId) return;
    setBusy(kind);
    try {
      const res = await fetch(`/api/triage/${targetId}/run/cancel`, { method: 'POST' });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        setStatusError(
          body.message || body.error || `The run could not be cancelled (HTTP ${res.status}).`
        );
      }
      await load();
    } catch (err) {
      setStatusError(err.message);
    } finally {
      setBusy('');
    }
  }, [targetId, load]);

  const pairs = useMemo(() => rollUpPairs(verdicts), [verdicts]);
  const groups = useMemo(() => {
    const term = String(search || '').trim().toLowerCase();
    const kept = pairs.filter((p) => {
      if (outcome && p.outcome !== outcome) return false;
      if (!term) return true;
      if (p.slotKey.toLowerCase().includes(term)) return true;
      if (p.vectorId.toLowerCase().includes(term)) return true;
      const code = classLabel(p.classId, classNames);
      if (code.toLowerCase().includes(term) || attackClassName(code).toLowerCase().includes(term)) return true;
      return p.rows.some((r) => reasonCode(r).includes(term)
        || reasonWords(reasonCode(r)).toLowerCase().includes(term)
        || reasonText(r).toLowerCase().includes(term));
    });
    return groupByClass(kept, classNames);
  }, [pairs, classNames, outcome, search]);

  const head = runHeadline(status);
  const coverage = (status && status.coverage) || null;
  const readout = useMemo(() => coverageReadout(status), [status]);
  const renewal = useMemo(() => renewalReading(status && status.sessionRenewal), [status]);
  const reachedPercent = status && status.planned > 0
    ? Math.min(100, Math.round((num(status.completed) / num(status.planned)) * 100))
    : 0;
  const blocking = useMemo(
    () => (status && status.hasRun && !status.rendersAsClean ? blockingReasons(coverage) : []),
    [status, coverage]
  );

  const shownQuestionCount = groups.reduce((n, g) => n + g.pairs.length, 0);

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      size="xl"
      title="Triage coverage"
      headerActions={
        <Button
          tier="ghost"
          size="sm"
          icon="bi-arrow-clockwise"
          aria-label="Refresh triage coverage"
          title="Refresh triage coverage"
          disabled={loading}
          onClick={load}
        />
      }
      closeInFooter
      footerMeta={pairs.length > 0 ? `${fmt(shownQuestionCount)} of ${fmt(pairs.length)} questions` : undefined}
    >
      <div className="d-flex flex-column gap-3">
        <div
          data-triage-head
          className="pb-3"
          style={{ borderBottom: '1px solid var(--border-hairline)' }}
        >
          <div
            data-triage-lede
            className="pb-2 mb-2"
            style={{ borderBottom: '1px solid var(--border-hairline)' }}
          >
            <div className="fw-semibold" style={{ fontSize: 'var(--font-size-14)', color: 'var(--text)' }}>
              {TRIAGE_LEDE.what}
            </div>
            <div style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>{TRIAGE_LEDE.how}</div>
          </div>

          <div data-triage-status={head.kind} className="mb-2">
            <div className="fw-semibold" style={{ fontSize: 'var(--font-size-14)', color: TEXT }}>
              {head.title}
            </div>
            {head.detail && (
              <div style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>{head.detail}</div>
            )}
            {status && status.running && (
              <div className="d-flex align-items-center gap-2 mt-2">
                <Spin size={14} />
                <div
                  style={{
                    height: '6px',
                    flexGrow: 1,
                    maxWidth: '22rem',
                    background: 'var(--progress-track)',
                    borderRadius: 'var(--radius-pill)',
                    overflow: 'hidden',
                  }}
                >
                  <div
                    style={{
                      height: '6px',
                      width: `${Math.min(100, reachedPercent)}%`,
                      background: 'var(--progress-fill)',
                      borderRadius: 'var(--radius-pill)',
                    }}
                  />
                </div>
                <span style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>{`${reachedPercent}%`}</span>
                {status.cancelling ? (
                  <span style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>Cancelling</span>
                ) : (
                  <Button
                    tier="link"
                    size="sm"
                    data-triage-action="cancel"
                    disabled={busy === 'cancel'}
                    onClick={() => act('cancel')}
                  >
                    Cancel
                  </Button>
                )}
              </div>
            )}
            {status && status.hasRun && (
              <div
                className="mt-1"
                style={{ fontSize: 'var(--font-size-12)', color: QUIET }}
                title={status.runId ? `Run ${status.runId}` : undefined}
              >
                {[
                  status.createdAt ? `Started ${formatAbsoluteTime(status.createdAt)}` : '',
                  status.rate ? `at most ${Number(status.rate.perSecond.toFixed(2))} requests per second (from ${status.rate.from})` : '',
                ].filter(Boolean).join(' \u00b7 ')}
              </div>
            )}
            {notes && (
              <div data-triage-notes className="mt-1" style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>
                {notes}
              </div>
            )}
          </div>

          {renewal && (
            <div
              data-triage-renewal={renewal.kind}
              className="mb-2 pb-2"
              style={{ borderBottom: '1px solid var(--border-hairline)' }}
            >
              <div style={{ fontSize: 'var(--font-size-13)', color: renewal.tone, fontWeight: renewal.loud ? 700 : 600 }}>
                {renewal.title}
              </div>
              <div style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>{renewal.summary}</div>
              {renewal.extraDecision && (
                <div data-triage-renewal-decision style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>
                  {renewal.extraDecision}
                </div>
              )}
              {status && status.running && (
                <div data-triage-renewal-partial style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>
                  The run is still going, so this can change.
                </div>
              )}
              {renewal.clamped && (
                <div
                  data-triage-renewal-clamp
                  className="mt-1"
                  style={{ fontSize: 'var(--font-size-12)', color: MUTED }}
                >
                  {`The session was renewed every ${renewal.intervalSeconds}s and not every `
                    + `${renewal.derivedSeconds}s, because that is the shortest time allowed.`}
                </div>
              )}
              {renewal.attempts.length > 0 && (
                <div className="mt-1">
                  {renewal.attempts.map((a, i) => {
                    const attemptOutcome = renewalAttemptOutcome(a);
                    return (
                      <div
                        key={`${String((a && a.at) || i)}-${i}`}
                        data-triage-renewal-attempt={attemptOutcome}
                        style={{
                          fontSize: 'var(--font-size-12)',
                          color: attemptOutcome === 'withdrawn' || attemptOutcome === 'failed' ? WARNING : QUIET,
                        }}
                      >
                        <span title={String((a && a.code) || '') || undefined}>
                          {`${formatExactTime(a && a.at)} \u00b7 ${ATTEMPT_WORDS[attemptOutcome] || 'Unknown'}`}
                        </span>
                        {attemptOutcome === 'stored' && a.before_fingerprint && a.after_fingerprint
                          ? ` (${a.before_fingerprint} to ${a.after_fingerprint})`
                          : ''}
                        {a && a.detail ? `: ${a.detail}` : ''}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {readout && (
            <div className="d-flex flex-wrap mb-2" style={{ columnGap: '2.5rem', rowGap: '0.75rem' }}>
              <div>
                <GroupLabel text="Answers so far" />
                <div className="d-flex flex-wrap gap-3">
                  <Figure
                    id="worth_scanning"
                    n={readout.worthScanning}
                    label="worth scanning"
                    tone={readout.worthScanning > 0 ? TEXT : MUTED}
                    why="Scan these next. Pointers shows the evidence and the tool to use."
                  />
                  <Figure
                    id="ruled_out"
                    n={readout.ruledOut}
                    label="ruled out"
                    tone={QUIET}
                    why="The check found nothing. You can skip a scan for this attack class and this input, not for others."
                  />
                  <Figure
                    id="no_answer"
                    n={readout.noAnswer}
                    label="no answer"
                    tone={MUTED}
                    why="Something got in the way of the test. The list below gives the reason for each."
                  />
                </div>
              </div>
              <div>
                <GroupLabel text="Questions" />
                <div className="d-flex flex-wrap gap-3">
                  <Figure
                    id="asked"
                    n={readout.asked}
                    label={`asked, of ${fmt(readout.questions)}`}
                    tone="var(--text)"
                    why="Investigate sent the requests for these questions."
                  />
                  <Figure
                    id="not_asked_yet"
                    n={readout.notAskedYet}
                    label={status && status.running ? 'not asked yet' : 'never asked'}
                    tone={MUTED}
                    why="These were on the list when the run started, but nothing was sent for them."
                  />
                  {readout.nothingCameBack > 0 && (
                    <Figure
                      id="nothing_back"
                      n={readout.nothingCameBack}
                      label="asked, no result"
                      tone={MUTED}
                      why="The list below does not show these, because they have no result at all."
                    />
                  )}
                </div>
              </div>
            </div>
          )}

          {readout && (
            <div data-triage-honesty className="mb-2" style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>
              {'Only "ruled out" means that the test ran and found nothing. Not asked is not the same as clean.'}
            </div>
          )}

          {readout && readout.tooEarly && (
            <div data-triage-early className="mb-2" style={{ fontSize: 'var(--font-size-13)', color: TEXT }}>
              {readout.askedPercent < 50
                ? `Too early to say: ${fmt(readout.asked)} of ${fmt(readout.questions)} questions `
                  + 'were asked so far, so the two zeros above are not results.'
                : `Still running, with no result yet: ${fmt(readout.asked)} of `
                  + `${fmt(readout.questions)} questions asked.`}
            </div>
          )}

          {readout && readout.probesStuck > 0 && (
            <div data-triage-wire className="mb-2">
              <Callout
                tone="warning"
                compact
                title={`${fmt(readout.probesStuck)} of the ${fmt(readout.probesSent)} requests `
                  + `(${readout.stuckPercent}%) never reached the target.`}
              >
                {'They were dropped, changed or refused on the way, so '
                  + `${plural(readout.stuckPairs, 'question was', 'questions were')} not asked. `
                  + 'Start Investigate again to ask them.'}
              </Callout>
            </div>
          )}

          {blocking.length > 0 && (
            <div>
              <Button
                tier="link"
                size="sm"
                data-triage-why-toggle
                onClick={() => setShowWhy((prev) => !prev)}
              >
                {`${showWhy ? 'Hide' : 'Show'} why this target does not count as clean (${blocking.length})`}
              </Button>
              {showWhy && (
                <ul data-triage-why className="mb-0 ps-3 mt-1">
                  {blocking.map((b) => (
                    <li
                      key={b.key}
                      data-triage-blocking={b.key}
                      style={{ fontSize: 'var(--font-size-12)', color: 'var(--text)' }}
                    >
                      {b.text}
                      <span style={{ color: MUTED }}>{` ${b.why}`}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>

        {statusError && <Callout tone="warning" compact>{statusError}</Callout>}
        {verdictError && <Callout tone="warning" compact>{verdictError}</Callout>}

        {loading && (
          <div className="d-flex justify-content-center py-4">
            <Spin size={22} />
          </div>
        )}

        {!loading && pairs.length > 0 && (
          <div className="d-flex flex-column gap-3">
            <div className="d-flex flex-wrap gap-2 align-items-center">
              <SegmentedControl
                ariaLabel="Filter questions by answer"
                value={outcome}
                onChange={(val) => {
                  setOutcome(val);
                  setOpenReason('');
                }}
                options={[
                  { value: '', label: 'All' },
                  { value: 'fired', label: 'Worth scanning' },
                  { value: 'not_known', label: 'No answer' },
                  { value: 'not_applicable', label: 'Cannot apply here' },
                  { value: 'clean', label: 'Ruled out' },
                ]}
              />
              <input
                type="search"
                className="af-filter-search-input"
                style={{ maxWidth: '18rem', paddingLeft: 'var(--space-3)' }}
                placeholder="Input, attack class or reason"
                aria-label="Search the questions"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <span style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>
                {`${shownQuestionCount} of ${pairs.length} questions shown`}
              </span>
            </div>

            <div className="d-flex flex-column gap-1">
              {groups.map((g) => {
                const open = openClass === g.label;
                return (
                  <div key={g.label}>
                    <div
                      data-triage-class={g.label}
                      data-triage-pairs={g.pairs.length}
                      data-triage-fired={g.fired}
                      data-triage-not-known={g.not_known}
                      data-triage-not-applicable={g.not_applicable}
                      data-triage-clean={g.clean}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setOpenClass(open ? '' : g.label);
                        }
                      }}
                      onClick={() => {
                        setOpenClass(open ? '' : g.label);
                        setOpenReason('');
                      }}
                      className="d-flex flex-wrap align-items-center gap-2 px-2 py-2"
                      style={{
                        cursor: 'pointer',
                        background: open ? 'var(--surface-raised)' : 'transparent',
                        borderRadius: 'var(--radius-sm)',
                      }}
                    >
                      <i
                        className={`bi ${open ? 'bi-chevron-down' : 'bi-chevron-right'}`}
                        aria-hidden="true"
                        style={{ fontSize: 'var(--font-size-12)', color: QUIET }}
                      />
                      <span className="fw-semibold" style={{ fontSize: 'var(--font-size-13)', color: TEXT }}>
                        {attackClassName(g.label)}
                      </span>
                      {attackClassName(g.label) !== g.label && (
                        <span style={{ fontSize: 'var(--font-size-12)', color: QUIET }}>{g.label}</span>
                      )}
                      <span style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>
                        {plural(g.pairs.length, 'question', 'questions')}
                      </span>
                      {g.fired > 0 && (
                        <Tag
                          text={`${g.fired} worth scanning`}
                          className="af-tag is-warning"
                          why="Open Pointers for the evidence and the tool to use."
                        />
                      )}
                      {g.not_known > 0 && (
                        <Tag
                          text={`${g.not_known} no answer`}
                          why="Something got in the way of the test. Open this row to see the reasons."
                        />
                      )}
                      {g.not_applicable > 0 && (
                        <Tag
                          text={`${g.not_applicable} cannot apply here`}
                          className="af-tag is-quiet"
                          why="This attack is not possible in these inputs, so nothing was sent."
                        />
                      )}
                      {g.clean > 0 && (
                        <Tag
                          text={`${g.clean} ruled out`}
                          className="af-tag is-quiet"
                          why="The check found nothing. You can skip a scan for this attack class and these inputs."
                        />
                      )}
                    </div>

                    {open && g.buckets.map((b) => {
                      const bOpen = openReason === `${g.label}|${b.code}`;
                      return (
                        <div key={b.code} className="ps-4">
                          <div
                            data-triage-reason={b.code}
                            role="button"
                            tabIndex={0}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter' || e.key === ' ') {
                                e.preventDefault();
                                setOpenReason(bOpen ? '' : `${g.label}|${b.code}`);
                              }
                            }}
                            onClick={() => setOpenReason(bOpen ? '' : `${g.label}|${b.code}`)}
                            className="d-flex align-items-center gap-2 px-2 py-1"
                            style={{ cursor: 'pointer', fontSize: 'var(--font-size-12)' }}
                          >
                            <i
                              className={`bi ${bOpen ? 'bi-chevron-down' : 'bi-chevron-right'}`}
                              aria-hidden="true"
                              style={{ color: QUIET }}
                            />
                            <span style={{ color: TEXT }}>{reasonWords(b.code)}</span>
                            <span style={{ color: MUTED }}>
                              {plural(b.rows.length, 'result', 'results')}
                            </span>
                          </div>
                          {bOpen && (
                            <div className="ps-3 pb-2" style={{ maxHeight: '50vh', overflowY: 'auto' }}>
                              {b.rows.map((entry, i) => {
                                const v = entry.row.Verdict || {};
                                return (
                                  <div
                                    key={`${entry.pair.key}|${entry.row.Arm}|${i}`}
                                    className="py-2"
                                    style={{ borderTop: '1px solid var(--border-hairline)' }}
                                  >
                                    <div className="d-flex flex-wrap gap-2 align-items-center">
                                      <span className="af-mono" style={{ fontSize: 'var(--font-size-12)', color: TEXT }}>
                                        {inputLabel(entry.pair.slotKey)}
                                      </span>
                                      {entry.row.Arm && (
                                        <span style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>
                                          {`Test ${entry.row.Arm}`}
                                        </span>
                                      )}
                                      <Tag
                                        text={stateLabel(v.State)}
                                        className={OUTCOME_TAG[rowOutcome(entry.row)]}
                                        why={(stateRule(v.State) || {}).meaning
                                          || 'This version does not know this result, so it counts as no answer.'}
                                      />
                                      {num(entry.row.UnprovenProbes) > 0 && (
                                        <Tag
                                          text={`${num(entry.row.UnprovenProbes)} not delivered`}
                                          why="These requests did not reach the target as planned."
                                        />
                                      )}
                                      {!entry.row.DeltaChecked && (
                                        <Tag
                                          text="not compared"
                                          className="af-tag is-quiet"
                                          why="The response was not compared with a normal one, so this page can always answer like this."
                                        />
                                      )}
                                    </div>
                                    <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text)' }}>
                                      {reasonText(entry.row)}
                                    </div>
                                    <div style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>
                                      {`Attack vector ${entry.pair.vectorId || 'not recorded'}`}
                                      {v.Oracle ? ` \u00b7 Rule ${v.Oracle}` : ''}
                                      {v.Grade ? ` \u00b7 Confidence: ${v.Grade}` : ''}
                                    </div>
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {!loading && pairs.length === 0 && !verdictError && (
          <div style={{ fontSize: 'var(--font-size-13)', color: MUTED }}>
            {status && status.hasRun
              ? 'This run has no results yet. No results is not a clean result.'
              : (status && status.note)
                || 'Investigate has not tested this target yet. Start it on the card.'}
          </div>
        )}
      </div>
    </AppModal>
  );
}

export default TriageRunModal;
