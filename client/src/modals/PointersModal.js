import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  AppModal,
  Button,
  Callout,
  DetailDrawer,
  Spin,
} from '../components/ui';
import { formatCount } from '../utils/formatters';

const ACCENT = 'var(--severity-critical)';
const UNKNOWN = 'var(--severity-high)';
const MUTED = 'var(--text-secondary)';

const num = (x) => Number(x || 0);

export const MAX_ROWS = 300;

export const STRENGTH_NOTE = {
  delta_checked: 'The framework sent a test value and compared the response with a normal one. This '
    + 'is the strongest evidence that it collects itself.',
  tool_reported: 'A scanner reported it after a comparison of its own.',
  probe_observed: 'The framework sent a test value and it came back. Nothing was compared, so the '
    + 'endpoint may always answer like this.',
  prior_finding: 'A tool reported this attack vector in an earlier scan. That is a lead, '
    + 'not a measurement of the application today.',
  passive_echo: 'Nothing was sent. The value was found in a response that the crawl had saved, '
    + 'so it is not known whether the application encodes it.',
  unattributed: 'It is not recorded how this was found.',
};

const STRENGTH_WORD = {
  delta_checked: 'compared',
  tool_reported: 'reported by a scanner',
  probe_observed: 'seen in a response',
  prior_finding: 'earlier finding',
  passive_echo: 'captured traffic',
  unattributed: 'source unknown',
};

const SOURCE_WORD = {
  reflection_probe: 'Reflection probe',
  vector_finding: 'Earlier finding',
  triage_verdict: 'Triage',
  authz_model: 'Authorization',
};

const strengthWord = (strength) => STRENGTH_WORD[strength] || strength;

export const strengthTone = (p) => {
  const s = String((p && p.strength) || '');
  if (s === 'delta_checked' || s === 'tool_reported') return ACCENT;
  if (s === 'probe_observed') return UNKNOWN;
  return MUTED;
};

export const ORIGIN_NOTE = {
  captured: 'This is exactly what was sent or what came back.',
  reconstructed: 'The framework built this from the attack vector and the finding. It is not a '
    + 'recording, so send it and read the response before you use it as proof.',
  none: 'Nothing was recorded for this pointer.',
  evidence_snippet: 'The part of the response around the match, not the whole body.',
  evidence_phrase: 'The text that the check found, not a whole response.',
  triage_fidelity_container: 'This is the request as it was sent.',
};

const ORIGIN_WORD = {
  captured: 'recorded',
  reconstructed: 'built by the framework',
  none: 'not recorded',
  evidence_snippet: 'part of the response',
  evidence_phrase: 'text that was found',
  triage_fidelity_container: 'recorded',
  authz_identity_pattern_response: 'recorded',
  idor_candidate_summary: 'summary',
};

export const originNote = (blob) => {
  const b = blob || {};
  if (b.note) return b.note;
  return ORIGIN_NOTE[String(b.origin || 'none')] || ORIGIN_NOTE.none;
};

export const filterPointers = (rows, f) => {
  const q = f || {};
  const term = String(q.search || '').trim().toLowerCase();
  return (rows || []).filter((p) => {
    if (q.attackClass && p.attack_class !== q.attackClass) return false;
    if (q.source && p.source !== q.source) return false;
    if (!term) return true;
    const hay = `${p.url || ''} ${p.parameter || ''} ${p.insertion_point || ''} `
      + `${p.attack_class || ''} ${p.attack_class_label || ''} ${p.method || ''} `
      + `${p.next_tool || ''} ${p.domain || ''} ${p.path || ''}`;
    return hay.toLowerCase().includes(term);
  });
};

export const rankPointers = (rows) => (rows || []).slice()
  .sort((a, b) => num(a && a.rank) - num(b && b.rank));

export const escapeRe = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export const markerTerms = (p) => {
  if (!p) return [];
  const terms = [];
  const param = String(p.parameter || '').trim();
  if (param) terms.push(param);

  let url = null;
  try { url = new URL(String(p.url || '')); } catch { url = null; }

  if (url && param) {
    const v = url.searchParams.get(param);
    if (v) terms.push(v);
  }

  const tmpl = String(p.path || '').split('/');
  const real = url ? String(url.pathname || '').split('/') : [];
  if (tmpl.length > 1 && tmpl.length === real.length) {
    tmpl.forEach((seg, i) => {
      if (!/^\{.+\}$/.test(seg) || !real[i]) return;
      let value = real[i];
      try { value = decodeURIComponent(value); } catch { value = real[i]; }
      terms.push(value);
    });
  }

  return [...new Set(terms.map((t) => String(t)).filter((t) => t.length >= 2))];
};

export const splitOnTerms = (text, terms) => {
  const t = text == null ? '' : String(text);
  const list = (terms || [])
    .filter((x) => typeof x === 'string' && x.length >= 2)
    .sort((a, b) => b.length - a.length);
  if (!t || list.length === 0) return [{ text: t, hit: false }];
  let re;
  try {
    re = new RegExp(list.map(escapeRe).join('|'), 'gi');
  } catch {
    return [{ text: t, hit: false }];
  }
  const out = [];
  let last = 0;
  let m = re.exec(t);
  while (m !== null) {
    if (m[0].length === 0) {
      re.lastIndex += 1;
    } else {
      if (m.index > last) out.push({ text: t.slice(last, m.index), hit: false });
      out.push({ text: m[0], hit: true });
      last = m.index + m[0].length;
    }
    m = re.exec(t);
  }
  if (last < t.length) out.push({ text: t.slice(last), hit: false });
  return out.length ? out : [{ text: t, hit: false }];
};

const TRIAGE_WORD = {
  read: 'finished',
  running: 'still running',
  cancelled: 'cancelled',
  run_error: 'ended with an error',
  read_failed: 'could not be read',
};

export const coverageChips = (coverage) => {
  const c = coverage || {};
  const v = c.vectors || {};
  const r = c.reflection || {};
  const f = c.findings || {};
  const t = c.triage || {};

  const reasons = Object.entries(r.unknown_by_reason || {})
    .sort((a, b) => b[1] - a[1])
    .map(([k, n]) => `${String(k).replace(/_/g, ' ')} ${n}`)
    .join(', ');

  return [
    {
      key: 'vectors',
      text: `${num(v.total)} attack vectors: ${num(v.with_pointer)} with a pointer, `
        + `${num(v.unknown)} without a result`,
      unknown: num(v.unknown) > 0,
      why: 'No source has a result for these attack vectors yet. That is a gap, and does not mean '
        + 'that they are clean.',
    },
    {
      key: 'reflection',
      text: `${num(r.probe_rows)} reflection results: ${num(r.unknown)} unknown`
        + (reasons ? ` (${reasons})` : ''),
      unknown: num(r.unknown) > 0,
      why: 'Unknown means that this input was not tested: it holds a credential that should not be '
        + 'used up, there was an error, or nothing was sent to it.',
    },
    {
      key: 'findings',
      text: `${num(f.rows)} earlier findings: ${num(f.pointers)} kept, `
        + `${num(f.excluded_canary)} from the test application, ${num(f.excluded_dismissed)} dismissed`,
      unknown: false,
      why: f.note || '',
    },
    {
      key: 'triage',
      text: String(t.status || '') === 'no_run_yet'
        ? 'triage: no run yet, 0 results'
        : `triage ${TRIAGE_WORD[t.status] || t.status || 'unknown'}: ${num(t.verdicts)} results, `
          + `${num(t.payload_unproven)} with an uncertain payload`,
      unknown: String(t.status || '') !== 'read' || num(t.payload_unproven) > 0,
      why: t.note || '',
    },
  ];
};

export const emptyState = (coverage) => {
  const c = coverage || {};
  const r = c.reflection || {};
  const f = c.findings || {};
  const t = c.triage || {};
  const probed = num(r.probe_rows);
  const rows = num(f.rows);
  const verdicts = num(t.verdicts);

  if (probed === 0 && rows === 0 && verdicts === 0) {
    return {
      kind: 'never_scanned',
      title: 'Nothing has been scanned on this target yet.',
      detail: 'Run Investigate on the Consolidate Attack Vectors card. An empty list means that '
        + 'nothing was tested yet, not that the target has nothing on it.',
    };
  }

  const parts = [];
  if (probed) parts.push(`${probed} reflection result${probed === 1 ? '' : 's'}`);
  if (rows) parts.push(`${rows} earlier finding${rows === 1 ? '' : 's'}`);
  if (verdicts) parts.push(`${verdicts} triage result${verdicts === 1 ? '' : 's'}`);
  const unknown = num(r.unknown);

  return {
    kind: 'scanned_nothing_found',
    title: `No pointer from ${parts.join(', ')}.`,
    detail: unknown > 0
      ? `${unknown} of the reflection results are unknown, so this is a gap and not a clean result.`
      : 'No source that has run found a lead. The line above shows which sources have not run.',
  };
};

function Chip({ text, why, tone }) {
  return (
    <span
      title={why || undefined}
      style={{
        display: 'inline-block',
        fontSize: 'var(--font-size-12)',
        lineHeight: 1.45,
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

function Highlighted({ text, terms, style }) {
  return (
    <pre className="af-a2-pre" style={style}>
      {splitOnTerms(text, terms).map((run, i) => (run.hit ? (
        <mark key={`h${i}`} className="af-a2-mark">
          {run.text}
        </mark>
      ) : (
        <span key={`t${i}`}>{run.text}</span>
      )))}
    </pre>
  );
}

function Section({ title, children }) {
  return (
    <div className="mb-3">
      <div
        className="mb-1"
        style={{
          fontSize: 'var(--font-size-12)',
          fontWeight: 'var(--font-weight-semibold)',
          color: 'var(--text-secondary)',
        }}
      >
        {title}
      </div>
      {children}
    </div>
  );
}

function PathNode({ label, tone, last, children }) {
  return (
    <div className="d-flex" style={{ gap: '0.6rem' }}>
      <div className="d-flex flex-column align-items-center" style={{ width: '12px', flexShrink: 0 }}>
        <span
          style={{
            width: '9px',
            height: '9px',
            borderRadius: '50%',
            marginTop: '0.3rem',
            background: tone,
            flexShrink: 0,
          }}
        />
        {!last && <span style={{ width: '1px', flexGrow: 1, background: 'var(--border-subtle)' }} />}
      </div>
      <div style={{ paddingBottom: last ? 0 : '0.7rem', minWidth: 0, flexGrow: 1 }}>
        <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>{label}</div>
        <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)', wordBreak: 'break-word' }}>
          {children}
        </div>
      </div>
    </div>
  );
}

export const AttackPath = ({ pointer, path }) => {
  const p = path || {};
  const v = pointer || {};
  const next = p.next || {};
  const attacks = p.possible_attacks || [];
  return (
    <div>
      <PathNode label="Input the attacker controls" tone={ACCENT}>
        {p.entry || 'It is not recorded where the input goes in.'}
        <div className="mt-1 d-flex gap-1 flex-wrap">
          <Chip text={v.insertion_point || 'not recorded'} tone={MUTED} />
          {v.parameter && <Chip text={v.parameter} tone={MUTED} />}
        </div>
      </PathNode>

      <PathNode label="Where it travels" tone={ACCENT}>
        <code className="af-mono" style={{ color: 'var(--text)' }}>{v.method} {v.url}</code>
      </PathNode>

      <PathNode label="Where it lands, and what the evidence shows" tone={ACCENT}>
        {p.reaches || v.rule}
        {!p.deliverable && (
          <div style={{ color: UNKNOWN }}>
            {p.delivery_note || v.delivery_note
              || 'An attacker cannot set this value for a victim, so this only works together with '
                + 'another bug.'}
          </div>
        )}
      </PathNode>

      <PathNode label="What an attacker could do if this is confirmed" tone={UNKNOWN}>
        {attacks.length === 0 ? (
          <span style={{ color: 'var(--text-secondary)' }}>
            There is no list for this kind of attack yet.
          </span>
        ) : (
          <ul className="mb-0 ps-3">
            {attacks.map((a, i) => <li key={`a${i}`}>{a}</li>)}
          </ul>
        )}
      </PathNode>

      <PathNode label="Next step" tone={UNKNOWN} last>
        {next.tool
          ? <strong style={{ color: 'var(--severity-critical)' }}>{next.tool}</strong>
          : <span style={{ color: 'var(--text-secondary)' }}>No tool.</span>}
        {next.reason && <span> {next.reason}</span>}
        {next.vector_id && (
          <div className="mt-1" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
            attack vector {next.vector_id} {'\u00b7'} {next.insertion_point || 'not recorded'}
            {next.parameter ? ` \u00b7 ${next.parameter}` : ''}
          </div>
        )}
      </PathNode>
    </div>
  );
};

function Blob({ title, blob, terms, emptyNote }) {
  const b = blob || {};
  const raw = String(b.raw || '');
  return (
    <Section title={title}>
      <div className="mb-1" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
        <Chip text={ORIGIN_WORD[b.origin || 'none'] || b.origin} tone={b.origin === 'captured' ? ACCENT : UNKNOWN} />
        <span className="ms-2">{originNote(b)}</span>
      </div>
      {raw ? (
        <Highlighted text={raw} terms={terms} style={{ maxHeight: '260px', overflowY: 'auto' }} />
      ) : (
        <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
          {emptyNote}
        </div>
      )}
    </Section>
  );
}

const GUESS_WORD = {
  SEQUENTIAL: 'easy',
  UUID_V1: 'easy',
  OBJECT_ID: 'partly possible',
  UUID_V4: 'not possible',
};

const TIER_TONE = { SEQUENTIAL: ACCENT, UUID_V1: ACCENT, OBJECT_ID: UNKNOWN };

export const IdentityBlock = ({ identity }) => {
  const id = identity || {};
  const tier = String(id.guess_tier || '').toUpperCase();
  return (
    <Section title="The object and the id to swap">
      <div className="d-flex gap-1 flex-wrap mb-1">
        {tier && (
          <Chip
            text={`guessing the id: ${GUESS_WORD[tier] || tier.toLowerCase()}`}
            why={id.guess_note}
            tone={TIER_TONE[tier] || MUTED}
          />
        )}
        {id.id_location && <Chip text={`id in ${id.id_location}`} tone={MUTED} />}
        {id.object_ref && <Chip text={`returns ${id.object_ref}`} tone={MUTED} />}
        {id.id_leaked && (
          <Chip
            text={id.id_leak_source ? `id shown by ${id.id_leak_source}` : 'id shown in another response'}
            why="Another response shows a valid id for this endpoint, so you do not have to guess one."
            tone={ACCENT}
          />
        )}
      </div>

      {id.guess_note && (
        <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>{id.guess_note}</div>
      )}

      {id.known_id_value && (
        <div className="mt-1" style={{ fontSize: 'var(--font-size-13)' }}>
          <span style={{ color: 'var(--text-secondary)' }}>A real id to swap: </span>
          <code className="af-mono" style={{ color: 'var(--text)', wordBreak: 'break-all' }}>{id.known_id_value}</code>
        </div>
      )}

      {id.auth_caveat && (
        <div className="mt-2" style={{ fontSize: 'var(--font-size-13)', color: UNKNOWN }}>
          <strong>Not proven: </strong>{id.auth_caveat}
        </div>
      )}

      {id.operator_action && (
        <div className="mt-2" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)' }}>
          <strong style={{ color: ACCENT }}>Do this: </strong>{id.operator_action}
        </div>
      )}

      {id.ownership_note && (
        <div className="mt-1" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
          {id.ownership_note}
        </div>
      )}
    </Section>
  );
};

export const PointerDetail = ({ detail, loading, error }) => {
  const copy = (text) => {
    if (navigator.clipboard) navigator.clipboard.writeText(text || '');
  };

  if (loading) {
    return (
      <div className="d-flex justify-content-center py-5">
        <Spin size={20} />
      </div>
    );
  }
  if (error) {
    return <Callout tone="danger" compact>{error}</Callout>;
  }
  if (!detail) {
    return (
      <div className="py-5 text-center" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
        Select a pointer to read its evidence.
      </div>
    );
  }

  const p = detail.pointer || {};
  const terms = markerTerms(p);
  const baseline = detail.baseline || {};
  const rule = detail.rule || {};
  const grade = detail.grade || {};
  const repro = detail.reproduction || null;
  const explain = detail.explain || null;
  const reproText = (repro && (repro.curl || repro.raw_request))
    || (detail.request && detail.request.raw) || '';

  return (
    <div>
      <div className="mb-3">
        <div className="d-flex align-items-center gap-2 flex-wrap">
          <strong style={{ color: 'var(--text)', fontSize: 'var(--font-size-16)' }}>
            {p.attack_class_label || p.attack_class}
          </strong>
          <Chip text={strengthWord(p.strength)} why={STRENGTH_NOTE[p.strength]} tone={strengthTone(p)} />
          <Chip
            text={p.delta_checked ? 'compared with a normal response' : 'not compared'}
            why={p.delta_checked
              ? 'A normal request was sent as well, and the two responses were compared.'
              : 'Nothing was compared, so the endpoint may always answer like this.'}
            tone={p.delta_checked ? ACCENT : UNKNOWN}
          />
          <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>rank {p.rank}</span>
        </div>
        <code
          className="af-mono d-block mt-1"
          style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)', wordBreak: 'break-all' }}
        >
          {p.method} {p.url}
        </code>
      </div>

      <Section title="Attack path">
        <AttackPath pointer={p} path={detail.attack_path} />
      </Section>

      {detail.identity && <IdentityBlock identity={detail.identity} />}

      <Blob
        title="Request"
        blob={detail.request}
        terms={terms}
        emptyNote="No request was recorded for this pointer."
      />
      <Blob
        title="Response"
        blob={detail.response}
        terms={terms}
        emptyNote="No response was recorded for this pointer."
      />

      <Section title="Comparison with a normal response">
        <div style={{ fontSize: 'var(--font-size-13)', color: baseline.compared ? 'var(--text)' : UNKNOWN }}>
          {baseline.compared ? 'Compared. ' : 'Not compared. '}
          {baseline.what}
        </div>
      </Section>

      <Section title="What was found">
        <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)' }}>{rule.fired}</div>
        {rule.means && (
          <div className="mt-1" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
            <strong>What it means:</strong> {rule.means}
          </div>
        )}
        {rule.did_not_establish && (
          <div className="mt-1" style={{ fontSize: 'var(--font-size-13)', color: UNKNOWN }}>
            <strong>What it does not prove:</strong> {rule.did_not_establish}
          </div>
        )}
      </Section>

      <Section title="Source and grade">
        <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)' }}>{p.source_detail}</div>
        <div className="mt-1" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
          Grade <code className="af-mono" style={{ color: 'var(--text)' }}>{grade.value || p.grade || 'none'}</code>
          {'. '}{grade.source || p.grade_source}
          {grade.why ? ` ${grade.why}` : ''}
        </div>
        <div className="mt-1" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
          {STRENGTH_NOTE[p.strength] || STRENGTH_NOTE.unattributed}
        </div>
        <div className="mt-1" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
          {p.why_ranked}
        </div>
      </Section>

      {explain && (explain.what_it_proved || explain.what_it_did_not_prove) && (
        <Section title="What the tool proved">
          {explain.what_it_proved && (
            <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)' }}>
              {explain.what_it_proved}
            </div>
          )}
          {explain.what_it_did_not_prove && (
            <div className="mt-1" style={{ fontSize: 'var(--font-size-13)', color: UNKNOWN }}>
              {explain.what_it_did_not_prove}
            </div>
          )}
          {explain.false_positive_looks_like && (
            <div className="mt-1" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
              <strong>A false positive looks like:</strong> {explain.false_positive_looks_like}
            </div>
          )}
        </Section>
      )}

      <Section title="Reproduce by hand">
        {reproText ? (
          <div className="d-flex flex-column gap-2">
            <Highlighted text={reproText} terms={terms} style={{ maxHeight: '200px', overflowY: 'auto' }} />
            <div>
              <Button tier="secondary" size="sm" onClick={() => copy(reproText)}>
                Copy
              </Button>
            </div>
          </div>
        ) : (
          <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
            Nothing was recorded that you could send again.
          </div>
        )}
        {repro && repro.steps && repro.steps.length > 0 && (
          <ul className="mt-2 mb-0 ps-3" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
            {repro.steps.map((s, i) => <li key={`s${i}`}>{s}</li>)}
          </ul>
        )}
        {repro && repro.caveat && (
          <div className="mt-1" style={{ fontSize: 'var(--font-size-12)', color: UNKNOWN }}>{repro.caveat}</div>
        )}
      </Section>
    </div>
  );
};

function PointersModal({ show, handleClose, activeTarget }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const [attackClass, setAttackClass] = useState('');
  const [source, setSource] = useState('');
  const [selected, setSelected] = useState('');
  const [detail, setDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState('');

  const targetId = activeTarget && activeTarget.id;

  const load = useCallback(async () => {
    if (!show || !targetId) return;
    setLoading(true);
    setError('');
    try {
      const res = await fetch(`/api/attack-vectors/${targetId}/pointers`);
      if (!res.ok) {
        setError('Could not load pointers.');
        return;
      }
      setData(await res.json());
    } catch (err) {
      setError(`Could not load pointers: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [show, targetId]);

  useEffect(() => {
    load();
  }, [load]);

  const pointers = useMemo(() => rankPointers((data && data.pointers) || []), [data]);
  const shownAll = useMemo(
    () => filterPointers(pointers, { search, attackClass, source }),
    [pointers, search, attackClass, source]
  );
  const shown = useMemo(() => shownAll.slice(0, MAX_ROWS), [shownAll]);

  useEffect(() => {
    if (shown.length === 0) {
      setSelected('');
      return;
    }
    if (!shown.some((p) => p.id === selected)) setSelected(shown[0].id);
  }, [shown, selected]);

  useEffect(() => {
    let cancelled = false;
    const chosen = pointers.find((p) => p.id === selected);
    if (!chosen || !targetId) {
      setDetail(null);
      return undefined;
    }
    const url = chosen.detail_url
      ? `/api${chosen.detail_url}`
      : `/api/attack-vectors/${targetId}/pointers/${chosen.id}`;
    setDetailLoading(true);
    setDetailError('');
    fetch(url)
      .then(async (res) => {
        if (cancelled) return;
        if (!res.ok) {
          const body = await res.json().catch(() => ({}));
          setDetail(null);
          setDetailError(body.message || 'Could not load this pointer.');
          return;
        }
        const body = await res.json();
        if (!cancelled) setDetail(body);
      })
      .catch((err) => {
        if (!cancelled) setDetailError(err.message);
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selected, pointers, targetId]);

  const counts = (data && data.counts) || {};
  const coverage = (data && data.coverage) || {};
  const labels = ((data && data.vocabulary) || {}).class_labels || {};
  const classOptions = Object.entries(counts.by_attack_class || {}).sort((a, b) => b[1] - a[1]);
  const sourceOptions = Object.entries(counts.by_source || {}).sort((a, b) => b[1] - a[1]);
  const empty = emptyState(coverage);

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      size="xl"
      bodyFlush
      title="Pointers"
      lead="The best places to test next, strongest evidence first"
      headerActions={
        <Button
          tier="ghost"
          size="sm"
          icon="bi-arrow-clockwise"
          aria-label="Refresh pointers"
          title="Refresh pointers"
          disabled={loading}
          onClick={load}
        />
      }
      tools={
        <div data-pointers-coverage="true" className="d-flex flex-column gap-2">
          <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)' }}>
            {coverage.headline || 'There is no result for this target yet.'}
          </div>
          <div className="d-flex flex-wrap gap-2">
            {coverageChips(coverage).map((c) => (
              <Chip
                key={c.key}
                text={c.text}
                why={c.why}
                tone={c.unknown ? UNKNOWN : MUTED}
              />
            ))}
          </div>
        </div>
      }
      closeInFooter
      footerMeta={`${formatCount(shown.length)} of ${formatCount(pointers.length)} pointers`}
    >
      {loading && (
        <div className="d-flex justify-content-center py-5">
          <Spin size={24} />
        </div>
      )}

      {!loading && error && (
        <div className="p-4">
          <Callout tone="danger" compact>{error}</Callout>
        </div>
      )}

      {!loading && !error && (
        <div className="af-a2-split">
          <div className="af-a2-split-list" data-pointers-list="true">
            <div className="p-3 d-flex flex-column gap-2" style={{ borderBottom: '1px solid var(--border-hairline)' }}>
              <input
                type="search"
                data-pointers-search="true"
                className="af-filter-search-input"
                style={{ paddingLeft: 'var(--space-3)' }}
                placeholder="Search url, parameter or tool"
                aria-label="Search pointers"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <div className="d-flex flex-wrap gap-2">
                {classOptions.map(([k, n]) => {
                  const pressed = attackClass === k;
                  return (
                    <button
                      key={k}
                      type="button"
                      className={`af-chip ${pressed ? 'is-active' : ''}`.trim()}
                      aria-pressed={pressed}
                      onClick={() => setAttackClass((prev) => (prev === k ? '' : k))}
                    >
                      <span>{labels[k] || k}</span>
                      <span className="af-num af-cell-muted">{formatCount(n)}</span>
                    </button>
                  );
                })}
                <select
                  className="af-filter-select"
                  aria-label="Source"
                  value={source}
                  onChange={(e) => setSource(e.target.value)}
                >
                  <option value="">Any source</option>
                  {sourceOptions.map(([k, n]) => (
                    <option key={k} value={k}>{SOURCE_WORD[k] || k} ({n})</option>
                  ))}
                </select>
              </div>
              <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                {`${shown.length} of ${pointers.length} pointers`}
              </div>
            </div>

            {pointers.length === 0 ? (
              <div className="p-4 d-flex flex-column gap-2">
                <strong style={{ fontSize: 'var(--font-size-14)' }}>{empty.title}</strong>
                <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                  {empty.detail}
                </div>
              </div>
            ) : shown.length === 0 ? (
              <div className="p-4" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                None of the {pointers.length} pointers match these filters.
              </div>
            ) : (
              <div>
                {shown.map((p) => {
                  const active = p.id === selected;
                  return (
                    <button
                      key={p.id}
                      type="button"
                      data-pointer-id={p.id}
                      className={`af-a2-list-item ${active ? 'is-active' : ''}`.trim()}
                      onClick={() => setSelected(p.id)}
                    >
                      <div className="d-flex align-items-center justify-content-between gap-2">
                        <strong style={{ fontSize: 'var(--font-size-13)' }}>
                          {p.attack_class_label || p.attack_class}
                        </strong>
                        <Chip text={strengthWord(p.strength)} why={STRENGTH_NOTE[p.strength]} tone={strengthTone(p)} />
                      </div>
                      <code
                        className="af-mono"
                        style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)', wordBreak: 'break-all' }}
                      >
                        {p.method} {p.path || p.url}
                      </code>
                      <div className="d-flex align-items-center justify-content-between gap-2" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-tertiary)' }}>
                        <span>{p.insertion_point}{p.parameter ? ` \u00b7 ${p.parameter}` : ''}</span>
                        {p.next_tool && <span>run {p.next_tool}</span>}
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          <div className="af-a2-split-detail" data-pointers-detail="true">
            <DetailDrawer
              open
              width="100%"
              title={detail?.pointer?.attack_class_label || detail?.pointer?.attack_class || 'Pointer evidence'}
              ariaLabel="Pointer evidence"
            >
              <PointerDetail detail={detail} loading={detailLoading} error={detailError} />
            </DetailDrawer>
          </div>
        </div>
      )}
    </AppModal>
  );
}

export default PointersModal;
