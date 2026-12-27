import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import {
  AppModal,
  Button,
  Callout,
  SegmentedControl,
  Spin,
} from '../components/ui';
import { normalizeTriageStatus, triageCardLine } from '../utils/triageCardHelpers';

export { normalizeTriageStatus, triageCardLine };

const ACCENT = 'var(--severity-critical)';
const UNKNOWN = 'var(--severity-high)';
const MUTED = 'var(--text-secondary)';
const QUIET = 'var(--text-tertiary)';

const num = (x) => Number(x || 0);
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

export const TRIAGE_STATE_RULES = [
  { state: 'finding', kind: 'positive', unknown: false, label: 'fired', meaning: "this class's own oracle fired and confirmed; point the tool here" },
  { state: 'suspicious', kind: 'positive', unknown: false, label: 'fired (reduced confidence)', meaning: 'fired at reduced confidence, or a degraded or secondary oracle fired; worth a look, never a clean' },
  { state: 'borderline', kind: 'positive', unknown: false, label: 'borderline', meaning: 'the differential fell between the measured threshold and the floor' },
  { state: 'masked_only', kind: 'positive', unknown: false, label: 'changed where it always varies', meaning: 'the response changed, but only where this endpoint varies anyway' },
  { state: 'reordered', kind: 'positive', unknown: false, label: 'reordered', meaning: 'same bytes, different order' },
  { state: 'clean', kind: 'negative', unknown: false, label: 'clean', meaning: "this class's own probes ran, its own oracle stayed silent, and its clean-preconditions held" },
  { state: 'not_exploitable', kind: 'negative', unknown: false, label: 'defended', meaning: 'tested, the mechanism is reachable, and a named defence stops it' },
  { state: 'not_applicable', kind: 'structural', unknown: true, label: 'cannot apply here', meaning: 'the mechanism cannot exist here; correctly not run, and unknown to every aggregate' },
  { state: 'cannot_determine', kind: 'unknown', unknown: true, label: 'could not determine', meaning: 'something prevented measurement and the reason names what' },
  { state: 'not_reachable', kind: 'unknown', unknown: true, label: 'bytes cannot be delivered', meaning: 'the bytes cannot be delivered to this slot at all' },
  { state: 'not_planned', kind: 'unknown', unknown: true, label: 'no probe derived', meaning: 'no probe was derived, and the reason is named' },
  { state: 'not_run', kind: 'unknown', unknown: true, label: 'not sent', meaning: 'the probe exists and was deliberately not sent: an early exit, an opt-in switch, a budget cap' },
  { state: 'not_probed', kind: 'unknown', unknown: true, label: 'refused on safety grounds', meaning: 'the probe is specified and is refused on safety grounds' },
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
  return r ? r.label : `unrecognised state "${String(s || '')}"`;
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

export const reasonText = (row) => {
  const v = (row && row.Verdict) || {};
  const s = String(v.Reason || '').trim();
  if (s) return s.replace(/^[A-Z][A-Z0-9-]*(#\d+)?:\s*/, '');
  if (v.Oracle) return `The ${v.Oracle} oracle fired. This class records no sentence for it.`;
  return 'No reason was recorded.';
};

const OUTCOME_RANK = { fired: 0, not_known: 1, not_applicable: 2, clean: 3 };

export const OUTCOME_LABEL = {
  fired: 'worth scanning',
  not_known: 'no answer',
  not_applicable: 'cannot apply here',
  clean: 'ruled out',
};

export const OUTCOME_TONE = {
  fired: ACCENT,
  not_known: UNKNOWN,
  not_applicable: MUTED,
  clean: QUIET,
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

export const blockingReasons = (coverage) => {
  const c = coverage || {};
  const out = [];
  const add = (key, text, why) => out.push({ key, text, why });

  const status = String(c.RunStatus || '');
  const err = String(c.RunError || '').trim();
  if (status !== 'completed' || c.RunCancelRequested || err) {
    const parts = [];
    if (status !== 'completed') parts.push(`the run is ${status || 'in an unrecorded state'}`);
    if (c.RunCancelRequested) parts.push('a cancel was requested');
    if (err) parts.push(`the run recorded: ${err}`);
    add(
      'run_not_certifying',
      `The run itself does not certify: ${parts.join('; ')}.`,
      'Only a completed run that was not cancelled and recorded no error may certify anything. '
      + 'A run that stopped early leaves absences, and absences do not disagree with anything.'
    );
  }

  if (num(c.EligiblePairs) === 0 || num(c.VerdictRows) === 0) {
    add(
      'no_verdicts',
      `Nothing was measured: ${num(c.EligiblePairs)} eligible pairs, ${num(c.VerdictRows)} verdict rows.`,
      'An empty set is not clean. It is nothing having been looked at.'
    );
  }

  const unmeasured = num(c.EligiblePairs) - num(c.RanPairs);
  if (num(c.RanPairs) !== num(c.EligiblePairs)) {
    add(
      'pairs_not_measured',
      `${unmeasured} of ${num(c.EligiblePairs)} eligible pairs were never measured.`,
      'The denominator was written before any request went out, so these pairs are known to exist '
      + 'and known not to have been answered.'
    );
  }

  if (num(c.PairsWithNoVerdict) !== 0) {
    add(
      'pairs_with_no_verdict',
      `${num(c.PairsWithNoVerdict)} eligible pairs produced no verdict row at all.`,
      'These pairs have no row in the table below. A crash, a cancellation or a '
      + 'budget cut leaves the pair silent, and silence has been read as clean here before.'
    );
  }

  if (num(c.UnprovenProbes) !== 0 || num(c.UnprovenPairs) !== 0) {
    add(
      'unproven',
      `${plural(num(c.UnprovenProbes), 'probe', 'probes')} across `
      + `${plural(num(c.UnprovenPairs), 'pair', 'pairs')} cannot be shown to have reached the wire as asked.`,
      'Dropped, altered, refused, or never measured. A payload the transport ate asked the '
      + 'application nothing, so no clean drawn from it is worth anything. Re-probe those units.'
    );
  }

  if (num(c.MissingFidelityRows) !== 0 || num(c.MissingFidelityPairs) !== 0) {
    add(
      'missing_fidelity',
      `${plural(num(c.MissingFidelityRows), 'probe record', 'probe records')} this run should hold are missing, `
      + `across ${plural(num(c.MissingFidelityPairs), 'pair', 'pairs')}.`,
      'A measurement that was taken and then LOST. That is a defect in this framework rather than '
      + 'in the target, and re-probing will not fix it.'
    );
  }

  if (num(c.MissingCoveragePairs) !== 0 || num(c.OrphanCoveragePairs) !== 0 || c.PlanUnrecorded) {
    const parts = [];
    if (num(c.MissingCoveragePairs)) parts.push(`${num(c.MissingCoveragePairs)} missing from the denominator`);
    if (num(c.OrphanCoveragePairs)) parts.push(`${num(c.OrphanCoveragePairs)} did work with no coverage row`);
    if (c.PlanUnrecorded) parts.push('the plan size was never written down');
    add(
      'denominator',
      `The denominator itself is short: ${parts.join(', ')}.`,
      'A pair missing from the denominator is not a pair that answered clean. It is a pair that '
      + 'was removed from the question.'
    );
  }

  if (num(c.CounterDisagreementPairs) !== 0) {
    add(
      'counter_disagreement',
      `${plural(num(c.CounterDisagreementPairs), 'pair holds', 'pairs hold')} more probe records than the run says it sent.`,
      'Where the counters disagree the arithmetic that catches a destroyed probe record cannot '
      + 'fire, because the surplus absorbs it first.'
    );
  }

  if (num(c.Unknown) !== 0) {
    add(
      'unknown',
      `${num(c.Unknown)} of ${num(c.VerdictRows)} verdict rows are not known.`,
      'Each one names its own reason below. Not knowing is not clean.'
    );
  }

  if (num(c.Positive) !== 0) {
    add(
      'positive',
      `${plural(num(c.Positive), 'verdict row', 'verdict rows')} fired.`,
      'Something was observed. Open Pointers for the evidence and the tool to point at it.'
    );
  }

  if (num(c.VerdictRows) !== 0 && num(c.Clean) !== num(c.VerdictRows)) {
    add(
      'not_all_clean',
      `${num(c.Clean)} of ${num(c.VerdictRows)} verdict rows are clean.`,
      'A run certifies a target only when every row it holds is clean and every pair it planned '
      + 'produced one.'
    );
  }

  return out;
};

export const fmt = (n) => String(num(n)).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const pct = (part, whole) => (num(whole) > 0 ? Math.round((num(part) / num(whole)) * 100) : 0);

export const TRIAGE_LEDE = {
  what: 'The third phase of Investigate: the cheap pass that decides where to point the '
    + 'expensive scanners.',
  how: 'Investigate runs three phases. Passive reads the traffic already captured, active sends '
    + 'one canary per input, and the classifier pass asks, for every place a payload can go '
    + 'paired with one attack class, whether it is worth a real scan. sqlmap answers one of those '
    + 'questions in about 1,690 requests and 28 minutes, so this answers each with a handful of '
    + 'probes instead. Pointers lists what came back worth scanning. This screen is how much of '
    + 'the question actually got asked.',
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

const FINISHED_AS = {
  completed: 'Finished',
  incomplete: 'Not complete',
  cancelled: 'Cancelled',
  error: 'Failed',
};

// The first sentence of what the run says about itself, for a run that did not answer its plan.
const whyNotComplete = (status) => {
  if (status.status === 'completed') return '';
  const [first] = String(status.error || '').trim().split(/(?<=[.!?])\s/);
  return first || '';
};

export const runHeadline = (status) => {
  if (!status || !status.hasRun) {
    return {
      kind: 'no_run',
      tone: UNKNOWN,
      title: 'No triage run on this target yet.',
      detail: 'Nothing has been asked here, so nothing is known: a gap in coverage, not a clean '
        + 'result. Investigate runs the two reflection passes and then the classifiers configured '
        + 'on the Configure tab.',
    };
  }
  const r = coverageReadout(status);
  if (status.running) {
    return {
      kind: 'running',
      tone: UNKNOWN,
      title: `Running: ${fmt(status.completed)} of ${fmt(status.planned)} questions reached, `
        + `${fmt(status.probesSent)} probes sent.`,
      detail: status.cancelling
        ? 'A cancel was asked for. Every question the run has not reached is written down as not '
          + 'asked, rather than quietly dropped out of the total.'
        : '',
    };
  }
  if (status.rendersAsClean) {
    return {
      kind: 'certified',
      tone: MUTED,
      title: 'Every question was asked, every probe reached the target, and every answer is clean.',
      detail: 'The only shape in which a triage run certifies anything, and deliberately hard to '
        + 'reach. It still says only that THESE classes asked THESE questions of THESE slots.',
    };
  }
  if (!r) {
    return {
      kind: 'finished',
      tone: UNKNOWN,
      title: `The run is ${status.status || 'finished'} and its coverage could not be read.`,
      detail: 'How much of this target was asked about is unknown, which is not the same as clean.',
    };
  }
  const tail = r.notAskedYet > 0
    ? `${fmt(r.notAskedYet)} of ${fmt(r.questions)} questions never asked`
    : (r.noAnswer > 0 ? `${fmt(r.noAnswer)} answers that say nothing either way` : 'nothing left open');
  return {
    kind: 'finished',
    tone: r.worthScanning > 0 ? ACCENT : UNKNOWN,
    title: `${FINISHED_AS[status.status] || 'Finished'}: ${fmt(r.worthScanning)} worth scanning, `
      + `${fmt(r.ruledOut)} ruled out, ${tail}.`,
    detail: [
      whyNotComplete(status),
      r.worthScanning > 0 ? 'Open Pointers for the evidence and the tool to point at each one.' : '',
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
      tone: UNKNOWN,
      loud: false,
      title: 'Session renewal: no record was written for this run',
    };
  }
  if (!record.on) {
    return {
      ...base,
      kind: 'off',
      tone: UNKNOWN,
      loud: false,
      title: 'Session renewal: this run did not renew its session',
    };
  }
  if (!countsKnown) {
    return {
      ...base,
      kind: 'incomplete',
      tone: UNKNOWN,
      loud: false,
      title: 'Session renewal: a schedule ran and this record does not say what it did',
    };
  }
  if (withdrawn.length > 0) {
    return {
      ...base,
      kind: 'stopped',
      tone: ACCENT,
      loud: true,
      title: 'Session renewal: the schedule STOPPED before the run finished',
    };
  }
  if (logins > 0 && stored === 0) {
    return {
      ...base,
      kind: 'failing',
      tone: ACCENT,
      loud: true,
      title: `Session renewal: ${plural(logins, 'login replay', 'login replays')} went to the target `
        + 'and none of them replaced the stored credential',
    };
  }
  if (logins === 0 && refused > 0) {
    return {
      ...base,
      kind: 'refused',
      tone: ACCENT,
      loud: true,
      title: `Session renewal: ${plural(refused, 'renewal was', 'renewals were')} refused before `
        + 'anything was sent, and no login was replayed',
    };
  }
  if (logins === 0) {
    return {
      ...base,
      kind: 'idle',
      tone: UNKNOWN,
      loud: false,
      title: 'Session renewal: a schedule was set and no login was replayed',
    };
  }
  return {
    ...base,
    kind: 'held',
    tone: MUTED,
    loud: false,
    title: `Session renewal: ${plural(stored, 'login replay', 'login replays')} replaced the stored credential`,
  };
};

export const renewalAttemptOutcome = (a) => {
  if (!a) return 'unknown';
  if (a.withdrawn) return 'withdrawn';
  if (!a.attempted) return 'refused';
  if (a.stored_new_value) return 'stored';
  return 'failed';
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

function Chip({ text, why, tone }) {
  return (
    <span
      title={why || undefined}
      style={{
        display: 'inline-block',
        fontSize: 'var(--font-size-12)',
        lineHeight: 1.5,
        padding: '0 0.45em',
        borderRadius: 'var(--radius-sm)',
        border: `1px solid ${tone}`,
        color: tone,
        whiteSpace: 'nowrap',
      }}
    >
      {text}
    </span>
  );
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

  const targetId = activeTarget && activeTarget.id;

  const readStatus = useCallback(async () => {
    setStatusError('');
    try {
      const res = await fetch(`/api/triage/${targetId}/run/status`);
      if (!res.ok) {
        setStatus(null);
        setStatusError(
          `The triage run status could not be read (HTTP ${res.status}). `
          + 'How much of this target was measured is unknown, which is not the same as clean.'
        );
      } else {
        setStatus(normalizeTriageStatus(await res.json()));
      }
    } catch (err) {
      setStatus(null);
      setStatusError(
        `The triage run status could not be read: ${err.message}. `
        + 'How much of this target was measured is unknown, which is not the same as clean.'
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
          `The verdicts could not be read (HTTP ${res.status}). The counts above `
          + 'still stand; the breakdown below is missing, not empty.'
        );
      } else {
        const body = await res.json();
        setVerdicts(Array.isArray(body.verdicts) ? body.verdicts : []);
      }
    } catch (err) {
      setVerdicts([]);
      setVerdictError(`The verdicts could not be read: ${err.message}.`);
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
          body.message || body.error || `The classifier pass could not be cancelled (HTTP ${res.status}).`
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
      if (classLabel(p.classId, classNames).toLowerCase().includes(term)) return true;
      return p.rows.some((r) => reasonCode(r).includes(term) || reasonText(r).toLowerCase().includes(term));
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
          style={{ borderBottom: `2px solid ${head.tone}` }}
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
            <div className="fw-semibold" style={{ fontSize: 'var(--font-size-14)', color: head.tone }}>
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
                      background: UNKNOWN,
                      borderRadius: 'var(--radius-pill)',
                    }}
                  />
                </div>
                <span style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>{`${reachedPercent}%`}</span>
                {status.cancelling ? (
                  <span style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>cancelling</span>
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
              <div className="mt-1" style={{ fontSize: 'var(--font-size-12)', color: QUIET }}>
                {`run ${status.runId}`}
                {status.createdAt ? `, started ${status.createdAt}` : ''}
                {status.rate ? `, at most ${Number(status.rate.perSecond.toFixed(2))} requests per second (from ${status.rate.from})` : ''}
                {status.error ? ` \u00b7 the run recorded: ${status.error}` : ''}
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
                  {`The driver decided: ${renewal.extraDecision}`}
                </div>
              )}
              {status && status.running && (
                <div data-triage-renewal-partial style={{ fontSize: 'var(--font-size-12)', color: UNKNOWN }}>
                  This run is still going, so the account above is renewal&apos;s record as it stands
                  and not a final one.
                </div>
              )}
              {renewal.clamped && (
                <div
                  data-triage-renewal-clamp
                  className="mt-1"
                  style={{ fontSize: 'var(--font-size-12)', color: UNKNOWN }}
                >
                  {`The schedule that actually ran is every ${renewal.intervalSeconds}s, clamped up `
                    + `from the ${renewal.derivedSeconds}s that was derived or asked for.`}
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
                          color: attemptOutcome === 'withdrawn' || attemptOutcome === 'failed' ? ACCENT : QUIET,
                        }}
                      >
                        <span className="af-mono">{String((a && a.at) || '')}</span>
                        {` ${attemptOutcome} \u00b7 ${String((a && a.code) || '')}`}
                        {attemptOutcome === 'stored' && a.before_fingerprint && a.after_fingerprint
                          ? ` \u00b7 ${a.before_fingerprint} to ${a.after_fingerprint}`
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
                    tone={readout.worthScanning > 0 ? ACCENT : MUTED}
                    why="Point a real scanner here. Pointers carries the evidence and names the tool for each one."
                  />
                  <Figure
                    id="ruled_out"
                    n={readout.ruledOut}
                    label="ruled out"
                    tone={QUIET}
                    why="This class put its probes to this slot and nothing came back. Safe to skip, for this class and this slot only."
                  />
                  <Figure
                    id="no_answer"
                    n={readout.noAnswer}
                    label="no answer either way"
                    tone={UNKNOWN}
                    why="Something stopped the measurement, and each one names its own reason in the breakdown below."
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
                    why="Questions where the measurement actually happened."
                  />
                  <Figure
                    id="not_asked_yet"
                    n={readout.notAskedYet}
                    label={status && status.running ? 'not asked yet' : 'never asked'}
                    tone={UNKNOWN}
                    why="Counted before the first request went out, so these are known to exist and known not to have been answered."
                  />
                  {readout.nothingCameBack > 0 && (
                    <Figure
                      id="nothing_back"
                      n={readout.nothingCameBack}
                      label="asked, nothing came back"
                      tone={UNKNOWN}
                      why="These have nothing at all in the breakdown below to represent them."
                    />
                  )}
                </div>
              </div>
            </div>
          )}

          {readout && (
            <div data-triage-honesty className="mb-2" style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>
              {'Only "ruled out" means we looked and found nothing. Not asked is not the same as nothing there.'}
            </div>
          )}

          {readout && readout.tooEarly && (
            <div data-triage-early className="mb-2" style={{ fontSize: 'var(--font-size-13)', color: UNKNOWN }}>
              {readout.askedPercent < 50
                ? `Too early to mean anything: ${fmt(readout.asked)} of ${fmt(readout.questions)} `
                  + 'questions have been asked so far, so the two zeroes above are not results.'
                : `Still running, and nothing has concluded either way yet: ${fmt(readout.asked)} of `
                  + `${fmt(readout.questions)} questions asked.`}
            </div>
          )}

          {readout && readout.probesStuck > 0 && (
            <div
              data-triage-wire
              className="mb-2 p-2"
              style={{
                fontSize: 'var(--font-size-13)',
                color: 'var(--text)',
                border: `1px solid ${UNKNOWN}`,
                borderRadius: 'var(--radius-sm)',
              }}
            >
              <span className="fw-bold" style={{ color: UNKNOWN }}>
                {`${fmt(readout.probesStuck)} of the ${fmt(readout.probesSent)} probes sent `
                  + `(${readout.stuckPercent}%) never reached the target.`}
              </span>
              {` Dropped, altered or refused before they left, so the questions they carried were `
                + `not asked at all and nothing can be read from them. ${fmt(readout.stuckPairs)} `
                + 'questions are affected and need re-probing.'}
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
                {`${showWhy ? 'Hide' : 'Show'} why none of this is a clean bill of health (${blocking.length})`}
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
                ariaLabel="Filter pairs by outcome"
                value={outcome}
                onChange={(val) => {
                  setOutcome(val);
                  setOpenReason('');
                }}
                options={[
                  { value: '', label: 'Every question' },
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
                placeholder="slot, vector, class or reason"
                aria-label="Search the triage pairs"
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
                        borderLeft: `3px solid ${g.fired ? ACCENT : (g.not_known ? UNKNOWN : QUIET)}`,
                        borderRadius: 'var(--radius-sm)',
                      }}
                    >
                      <span className="fw-semibold" style={{ fontSize: 'var(--font-size-13)', minWidth: '7rem', color: 'var(--text)' }}>
                        {g.label}
                      </span>
                      <span style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>
                        {plural(g.pairs.length, 'question', 'questions')}
                      </span>
                      {g.fired > 0 && (
                        <Chip
                          text={`${g.fired} worth scanning`}
                          tone={ACCENT}
                          why="This class fired here. Open Pointers for the evidence and the tool to point at it."
                        />
                      )}
                      <Chip
                        text={`${g.not_known} no answer`}
                        tone={g.not_known ? UNKNOWN : MUTED}
                        why="The class could not answer these. The reason is named inside, and the reasons are different jobs."
                      />
                      {g.not_applicable > 0 && (
                        <Chip
                          text={`${g.not_applicable} cannot apply here`}
                          tone={MUTED}
                          why="The mechanism cannot exist at this slot. Correctly not asked, and still not a clean."
                        />
                      )}
                      <Chip
                        text={`${g.clean} ruled out`}
                        tone={QUIET}
                        why="Every arm ran, every probe reached the target, and nothing came back. Safe to skip, for this class and this slot only."
                      />
                    </div>

                    {open && g.buckets.map((b) => {
                      const bOpen = openReason === `${g.label}|${b.code}`;
                      const tone = b.outcomes.fired
                        ? ACCENT
                        : (b.outcomes.not_known || b.outcomes.not_applicable ? UNKNOWN : QUIET);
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
                            <code style={{ color: tone }}>{b.code}</code>
                            <span style={{ color: MUTED }}>
                              {plural(b.rows.length, 'verdict row', 'verdict rows')}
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
                                      <code className="af-mono" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text)' }}>
                                        {entry.pair.slotKey || '(no slot)'}
                                      </code>
                                      {entry.row.Arm && (
                                        <span style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>
                                          {`arm ${entry.row.Arm}`}
                                        </span>
                                      )}
                                      <Chip
                                        text={stateLabel(v.State)}
                                        tone={OUTCOME_TONE[rowOutcome(entry.row)]}
                                        why={(stateRule(v.State) || {}).meaning
                                          || 'This state is not in the vocabulary, so it is treated as not known.'}
                                      />
                                      {num(entry.row.UnprovenProbes) > 0 && (
                                        <Chip
                                          text={`${num(entry.row.UnprovenProbes)} unproven`}
                                          tone={UNKNOWN}
                                          why="Probes on this pair cannot be shown to have reached the wire as asked."
                                        />
                                      )}
                                      {!entry.row.DeltaChecked && (
                                        <Chip
                                          text="no baseline compared"
                                          tone={MUTED}
                                          why="Nothing was differenced, so the response may be what this endpoint always does."
                                        />
                                      )}
                                    </div>
                                    <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text)' }}>
                                      {reasonText(entry.row)}
                                    </div>
                                    <div style={{ fontSize: 'var(--font-size-12)', color: MUTED }}>
                                      {`vector ${entry.pair.vectorId || 'unrecorded'}`}
                                      {v.Oracle ? ` \u00b7 oracle ${v.Oracle}` : ''}
                                      {v.Grade ? ` \u00b7 grade ${v.Grade}` : ''}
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
              ? 'Nothing to break down yet: this run has not written a single answer. Nothing '
                + 'measured is not the same as nothing there.'
              : (status && status.note)
                || 'Investigate has never run its classifier pass on this target, so nothing '
                  + 'has been asked of it.'}
          </div>
        )}
      </div>
    </AppModal>
  );
}

export default TriageRunModal;
