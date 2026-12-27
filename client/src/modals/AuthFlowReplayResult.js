import { useState } from 'react';
import { Button, Callout, SecretText } from '../components/ui';

const valueKey = (value) => `${value.host} ${value.name}`;

// A login often sets the same cookie twice: once for the visitor and once for the signed-in user. The last
// one counts.
export function producedValues(steps) {
  const last = new Map();
  steps.forEach((step) => (step.issued || []).forEach((value) => last.set(valueKey(value), value)));
  const values = [...last.values()];
  return [...values.filter((v) => v.role !== 'companion'), ...values.filter((v) => v.role === 'companion')];
}

export default function AuthFlowReplayResult({ steps, flow, scopeTargetId }) {
  const [saved, setSaved] = useState({});

  const save = async (value) => {
    const mark = (state) => setSaved((prev) => ({ ...prev, [valueKey(value)]: state }));
    mark({ busy: true });
    try {
      const res = await fetch(`/api/session-tokens/target/${scopeTargetId}/parse`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          raw: value.header,
          host: value.host,
          auth_flow_id: flow.id,
          // A name of its own, so this does not replace the session of another account.
          name: `${flow.name} (${value.name})`,
        }),
      });
      if (!res.ok) {
        mark({ tone: 'danger', text: (await res.text()) || `Could not save the session (${res.status}).` });
        return;
      }
      const result = await res.json();
      const token = result.tokens[0];
      const said = [`Saved as "${token.name}".`, result.detail];
      const check = await fetch(`/api/session-tokens/${token.id}/validate`, { method: 'POST' });
      const verdict = check.ok ? await check.json() : { detail: 'It could not be checked. Open Refresh sessions to check it.' };
      mark({
        tone: ['active', 'companion'].includes(verdict.status) ? 'success' : 'warning',
        text: [...said, verdict.detail].filter(Boolean).join(' '),
      });
    } catch (e) {
      mark({ tone: 'danger', text: `Could not save the session: ${e.message}` });
    }
  };

  const problem = steps.find((step) => step.login_problem);
  if (problem) {
    return <Callout tone="danger" title="The login did not work.">{problem.login_problem}</Callout>;
  }
  const values = producedValues(steps);
  const names = values.filter((v) => v.role !== 'companion').map((v) => v.name);
  const failed = steps.filter((step) => step.error).map((step) => step.step_order);
  return (
    <>
      {failed.length > 0 && (
        <Callout tone="warning" title={`Something went wrong at step ${failed.join(', ')}.`}>
          The reason is shown at {failed.length === 1 ? 'the' : 'each'} step.
          {names.length === 0 && ' No session came out of this replay.'}
        </Callout>
      )}
      {names.length === 0 ? failed.length === 0 && (
        <Callout tone="warning" title="This login produced no session.">
          No answer set a session cookie or gave out a token. Sign out, then record the login again from the first page.
        </Callout>
      ) : (
        <Callout tone="success" title={`This login produced ${names.join(', ')}.`}>
          Save the session to use it in scans.
        </Callout>
      )}
      {names.length > 0 && values.map((value) => {
        const state = saved[valueKey(value)] || {};
        return (
          <div key={valueKey(value)} className="af-a5-card">
            <div className="af-a5-split-head">
              <div className="af-a5-inline">
                <strong>{value.name}</strong>
                {value.host && <span className="af-a5-hint">on {value.host}</span>}
                {value.role === 'companion' && <span className="af-a5-tag">CSRF or load balancer, not a session</span>}
                <SecretText variant="inline" text={value.value} secretValues={[value.value]} />
                {value.expires_at && <span className="af-a5-hint">until {new Date(value.expires_at).toLocaleString()}</span>}
              </div>
              <Button tier="secondary" size="sm" busy={!!state.busy} disabled={!!state.busy} onClick={() => save(value)}>
                Save as session
              </Button>
            </div>
            {state.text && <Callout tone={state.tone} compact>{state.text}</Callout>}
          </div>
        );
      })}
    </>
  );
}
