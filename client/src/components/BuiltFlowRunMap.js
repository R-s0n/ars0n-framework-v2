import { useMemo } from 'react';
import { HttpStatusCode, StatusPill } from './ui';
import { countOf, formatExactTime } from '../utils/formatters';

// BuiltFlowRunMap: one run of a built flow, step by step in the order it was sent.
//
// This is not RequestFlowChart, because a run is not a tree. A step that ran three times is three
// rows, every row says which condition matched and where the run went next, and a jump backwards is
// shown as a loop.
//
// It draws only what the run recorded. A step of the flow that is not in the trace is listed at the
// end, because "not reached" and "passed" are different facts. Names and statuses are the ones of the
// run and not the ones of the steps as they are now.

// One entry per action the runner can record (server/utils/flowConditions.go: FlowActionContinue,
// FlowActionGoto, FlowActionStop, FlowActionFail, FlowActionRetry). An action outside this set is
// drawn with its own word rather than mapped onto the nearest one, because inventing a meaning for
// an action this file has not met is how a new branch type reads as a plain continue.
const ACTIONS = {
  continue: { word: 'Continue', hint: 'The run went on with the next step.' },
  goto: { word: 'Go to', hint: 'A condition matched and sent the run to another step.' },
  retry: { word: 'Retry', hint: 'A condition asked for this step to be sent again. The next row is the same step.' },
  stop: { word: 'Stop', hint: 'A condition ended the run here. The steps after it were not sent.' },
  fail: {
    word: 'Fail', tone: 'af-rq-error',
    hint: 'A condition ended the run here as failed. The steps after it were not sent.',
  },
};

const OUTCOME_TONES = { completed: 'neutral', stopped: 'neutral', capped: 'warning', failed: 'danger' };
const OUTCOME_WORDS = { completed: 'completed', stopped: 'stopped', capped: 'stopped at a limit', failed: 'failed' };

function actionOf(name) {
  const key = String(name || '').trim().toLowerCase();
  return ACTIONS[key] || null;
}

function formatBytes(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return null;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function formatMs(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return null;
  if (n < 1000) return `${Math.round(n)} ms`;
  return `${(n / 1000).toFixed(1)} s`;
}

function ordinal(n) {
  const num = Number(n);
  if (!Number.isFinite(num)) return String(n);
  const mod100 = num % 100;
  if (mod100 >= 11 && mod100 <= 13) return `${num}th`;
  switch (num % 10) {
    case 1: return `${num}st`;
    case 2: return `${num}nd`;
    case 3: return `${num}rd`;
    default: return `${num}th`;
  }
}

// What the run did after a step, and why. The action is recorded on the step that decided it.
function Decision({ entry, backwards }) {
  const spec = actionOf(entry.action);
  const word = spec ? spec.word : String(entry.action || '').trim();
  const target = String(entry.action_target_name || entry.action_target || '').trim();
  const matched = String(entry.matched_when || '').trim();
  if (!word) return null;
  return (
    <div className="af-rq-line af-rq-meta" title={spec ? spec.hint : undefined}>
      <i className="bi bi-arrow-return-right" aria-hidden="true" />
      <span className={(spec && spec.tone) || 'af-rq-strong'}>{target ? `${word} ${target}` : word}</span>
      {matched
        ? <span className="af-rq-mono" title="The condition that matched this response.">{matched}</span>
        : Number(entry.matched_condition) < 0 && <span>No condition matched</span>}
      {backwards && (
        <span title="This jump goes back to an earlier step, so the flow repeats until one of its limits stops it.">
          <StatusPill label="Loops back" tone="warning" />
        </span>
      )}
    </div>
  );
}

// One step as the run sent it.
function TraceRow({ entry, first, decides, backwards, selected, onSelect }) {
  const sent = entry.sent !== false;
  const status = Number(entry.status) || 0;
  const attempt = Number(entry.attempt) || 1;
  const executions = Number(entry.executions) || 1;
  const listOf = (value) => (Array.isArray(value) ? value : []);
  const captured = listOf(entry.captured);
  const filled = listOf(entry.substituted);
  const stepId = String(entry.step_id || '');
  // The runner says why nothing was sent in refusal, skip_reason or error.
  const notSentReason = String(entry.refusal || entry.skip_reason || entry.error || '').trim();
  const facts = [
    `Step ${entry.step_order}`,
    attempt > 1 && `Attempt ${attempt}`,
    executions > 1 && `${ordinal(executions)} time through`,
    formatMs(entry.time_ms),
    formatBytes(entry.size_bytes),
    captured.length > 0 && `${countOf(captured.length, 'values')} read from the response`,
  ].filter(Boolean);
  return (
    <div
      role={onSelect ? 'button' : undefined}
      tabIndex={onSelect ? 0 : undefined}
      aria-pressed={onSelect ? selected : undefined}
      className={`af-rq-step${selected ? ' is-active' : ''}`}
      onClick={onSelect ? () => onSelect(stepId) : undefined}
      onKeyDown={onSelect ? (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(stepId); }
      } : undefined}
    >
      <span className={`af-rq-seq${first ? ' is-first' : ''}`} title="The place of this step in the run.">
        {entry.sequence}
      </span>
      <div className="af-rq-step-body">
        <div className="af-rq-line is-tight">
          <span className="af-rq-name af-rq-clip">{String(entry.step_name || '').trim() || 'Step without a name'}</span>
          <span className="af-rq-end">
            {sent && status > 0 && <HttpStatusCode code={status} />}
            {sent && status === 0 && <StatusPill label="Sent, no status" tone="warning" />}
            {!sent && <StatusPill label="Not sent" tone="warning" />}
          </span>
        </div>
        <div className="af-rq-line af-rq-meta">
          {facts.map((fact) => <span key={fact}>{fact}</span>)}
          {filled.length > 0 && (
            <span title={filled.join(', ')}>{countOf(filled.length, 'values')} filled in</span>
          )}
        </div>
        {notSentReason && <p className="af-rq-warn">{notSentReason}</p>}
        {entry.message && <p className="af-rq-text">{entry.message}</p>}
        {listOf(entry.condition_problems).map((problem) => <p key={problem} className="af-rq-error">{problem}</p>)}
        {listOf(entry.notes).map((note) => <p key={note} className="af-rq-meta">{note}</p>)}
        {decides && <Decision entry={entry} backwards={backwards} />}
      </div>
    </div>
  );
}

// Is this goto a jump BACKWARDS - that is, does it close a loop?
//
// Read from the goto's OWN declared target, not from whatever card happens to come next. Inferring
// it from the next entry gets the one run that matters wrong: the runner checks its caps at the top
// of the loop and returns WITHOUT appending another entry (flowConditions.go), so when a backwards
// goto spins a step until it exhausts the per-step, max-execution or wall-clock cap, that goto is
// the LAST entry in the trace and has no next. Those capped runs are precisely the ones whose
// finding IS the cycle, so guessing from the next card hides the loop exactly where it is the point.
//
// seenBefore is the strongest signal and needs no step table: if the target has already executed in
// this run, the run is provably returning to where it has been.
function isBackwardsGoto(entry, next, orderById, seenBefore) {
  const spec = actionOf(entry.action);
  if (spec !== ACTIONS.goto) return false;

  const target = String(entry.action_target || '').trim();
  if (target) {
    if (seenBefore) return true;
    const to = Number(orderById.get(target));
    if (Number.isFinite(to)) return to <= Number(entry.step_order);
  }
  // Last resort, for a trace recorded before the runner named its targets.
  return Boolean(next) && Number(next.step_order) <= Number(entry.step_order);
}

// steps is the flow's steps AS THEY ARE NOW, used for one thing only: naming the ones this run does
// not account for. It never supplies a card.
const BuiltFlowRunMap = ({ run, steps, stale, selectedStepId, onSelect }) => {
  const trace = useMemo(
    () => (Array.isArray(run && run.trace) ? run.trace.slice() : [])
      .sort((a, b) => Number(a.sequence) - Number(b.sequence)),
    [run]
  );

  // Steps in the flow that this run's trace says nothing about. On a CURRENT run that means the run
  // never reached them; on a stale one it may also mean they were added after it ran. Both readings
  // are given, because guessing which one applies would be this view inventing history.
  const unreached = useMemo(() => {
    const ran = new Set(trace.map((e) => String(e.step_id)));
    return (Array.isArray(steps) ? steps : [])
      .filter((s) => s && !ran.has(String(s.id)))
      .sort((a, b) => Number(a.step_order) - Number(b.step_order));
  }, [trace, steps]);

  // Step order by step id, so a goto's target can be placed relative to the step that jumped. The
  // trace fills in anything the current step list does not carry, which keeps this working when the
  // steps were not loaded and on a stale run whose target step has since been deleted.
  const orderById = useMemo(() => {
    const m = new Map();
    (Array.isArray(steps) ? steps : []).forEach((s) => {
      if (s && s.id !== undefined && s.id !== null) m.set(String(s.id), Number(s.step_order));
    });
    trace.forEach((e) => {
      const id = String(e.step_id || '');
      if (id && !m.has(id)) m.set(id, Number(e.step_order));
    });
    return m;
  }, [trace, steps]);

  // Steps without conditions always go on to the next one, so their rows do not say it.
  const plainSteps = useMemo(() => new Set(
    (Array.isArray(steps) ? steps : [])
      .filter((s) => s && Array.isArray(s.conditions) && s.conditions.length === 0)
      .map((s) => String(s.id))
  ), [steps]);

  if (!run) return null;

  const started = formatExactTime(run.started_at, { empty: '' });
  const warnings = Array.isArray(run.warnings) ? run.warnings : [];
  const sentCount = Number(run.requests_sent);
  const execCount = Number(run.executions);
  const outcome = String(run.outcome || '').trim().toLowerCase();
  const detail = String(run.stop_detail || run.stop_reason || '').trim();

  // A run can be stored without its steps. That is said in words, because an empty list would read
  // as a flow without steps.
  if (trace.length === 0) {
    return (
      <p className="af-rq-pad af-rq-text">
        {started ? `The run of ${started} recorded no steps` : 'This run recorded no steps'}, so there is
        nothing to draw. {detail}
      </p>
    );
  }

  return (
    <div>
      {stale && (
        <p className="af-rq-note af-rq-warn">
          A step was edited after this run, so the next run can send something else. Run the flow again to
          update the map.
        </p>
      )}
      {warnings.map((warning) => <p key={warning} className="af-rq-note af-rq-warn">{warning}</p>)}

      <div className="af-rq-note af-rq-line af-rq-meta">
        {started && <span title={run.run_id ? `Run ${run.run_id}` : undefined}>Run of {started}</span>}
        {Number.isFinite(sentCount) && <span>{countOf(sentCount, 'requests')} sent</span>}
        {Number.isFinite(execCount) && execCount !== trace.length && (
          <span title="A part of this run was not recorded.">{countOf(execCount, 'steps')} run, {trace.length} recorded</span>
        )}
      </div>

      <div className="af-rq-steps">
        {trace.map((entry, i) => {
          const next = i < trace.length - 1 ? trace[i + 1] : null;
          const target = String(entry.action_target || '').trim();
          const seenBefore = Boolean(target)
            && trace.slice(0, i + 1).some((e) => String(e.step_id || '') === target);
          return (
            <TraceRow
              key={`${entry.sequence}-${entry.step_id}`}
              entry={entry}
              first={i === 0}
              decides={Boolean(entry.matched_when) || String(entry.action || '') !== 'continue'
                || !plainSteps.has(String(entry.step_id))}
              backwards={isBackwardsGoto(entry, next, orderById, seenBefore)}
              selected={Boolean(selectedStepId) && String(selectedStepId) === String(entry.step_id)}
              onSelect={onSelect}
            />
          );
        })}
        <div className="af-rq-step is-end">
          <span className="af-rq-seq is-last" aria-hidden="true"><i className="bi bi-flag" /></span>
          <div className="af-rq-step-body">
            <div className="af-rq-line">
              <StatusPill label={`Run ${OUTCOME_WORDS[outcome] || outcome || 'ended'}`} tone={OUTCOME_TONES[outcome] || 'neutral'} />
            </div>
            {detail && <p className="af-rq-text">{detail}</p>}
          </div>
        </div>
      </div>

      {unreached.length > 0 && (
        <div className="af-rq-rest">
          <h4 className="af-rq-group">Not reached in this run</h4>
          <p className="af-rq-hint af-rq-meta">
            The run went around {unreached.length === 1 ? 'this step' : 'these steps'} or stopped
            first{stale ? `, or ${unreached.length === 1 ? 'it was' : 'they were'} added later` : ''}. Not
            reached does not mean passed.
          </p>
          {unreached.map((step) => (
            <div key={step.id} className="af-rq-hint af-rq-line">
              <span className="af-rq-meta">Step {step.step_order}</span>
              <span className="af-rq-text">{String(step.name || '').trim() || 'Step without a name'}</span>
              {step.enabled === false && <span className="af-tag" title="Turned off, so a run skips it.">Off</span>}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

export default BuiltFlowRunMap;
