import React, { useCallback, useEffect, useState } from 'react';
import { Form } from 'react-bootstrap';
import { Button, Callout, InlineConfirm, Spin } from './ui';
import { formatCount } from '../utils/formatters';
import { throwIfRefused } from '../utils/scanPolling';

function summarizeHosts(hosts) {
  const more = hosts.length > 4 ? ` and ${formatCount(hosts.length - 4)} more` : '';
  return `${formatCount(hosts.length)} recorded ${hosts.length === 1 ? 'host' : 'hosts'}: ${hosts.slice(0, 4).join(', ')}${more}`;
}

const EFFECTS = {
  deny: { label: 'DENY', tone: 'is-danger' },
  auth: { label: 'AUTH', tone: 'is-muted' },
  allow: { label: 'ALLOW', tone: 'is-muted' },
};

// The badge in front of it already says it.
const withoutEffect = (sentence) => String(sentence || '').replace(/^(DENY|ALLOW|AUTH) /, '');

/** The rules that hold for a target: `[scope, load]`. `scope` is null until they are read. */
export function useScopeRules(scopeTargetId) {
  const [scope, setScope] = useState(null);
  const load = useCallback(async () => {
    if (!scopeTargetId) return;
    try {
      const response = await fetch(`/api/scope-rules/${scopeTargetId}`);
      if (!response.ok) return;
      const data = await response.json();
      setScope({ ...data, rules: data.rules || [], inherited_rules: data.inherited_rules || [] });
    } catch {
      // Non-blocking
    }
  }, [scopeTargetId]);
  useEffect(() => setScope(null), [scopeTargetId]);
  return [scope, load];
}

const NAMED_HOSTS = 10;

/** What a URL target covers as long as it has no allow rule, and the switch for its whole domain. */
function UrlCoverage({ covers, addedHosts, busy, onWholeDomain }) {
  const { host, www_host: www, whole_domain: whole, domain, rules_decide: rulesDecide } = covers;
  const added = addedHosts.filter((name) => name !== host && name !== www);
  const more = added.length - NAMED_HOSTS;
  const rows = [
    { label: 'Your target', names: [host] },
    www && { label: www === `www.${host}` ? 'With www' : 'Without www', names: [www] },
    added.length > 0 && { label: 'Opened or allowed', names: added.slice(0, NAMED_HOSTS), more: more > 0 ? `and ${formatCount(more)} more` : '' },
    whole && { label: 'Whole domain', names: [domain], more: 'and every host below it' },
  ].filter(Boolean);
  return (
    <div className="d-flex flex-column gap-2">
      {rulesDecide && (
        <Callout tone="info" compact>
          The allow rules below decide what is in scope. The hosts you opened or allowed and the switch for the
          whole domain do not count until those rules are gone.
        </Callout>
      )}
      {rows.map((row) => (
        <div key={row.label} className="d-flex align-items-start gap-2">
          <span className="af-a2-badge is-muted">{row.label}</span>
          <span style={{ fontSize: 'var(--font-size-13)', wordBreak: 'break-word' }}>
            <span className="af-mono">{row.names.join(', ')}</span>{row.more && ` ${row.more}`}
          </span>
        </div>
      ))}
      {domain && (
        <div>
          <Form.Check
            type="switch"
            id="scope-whole-domain"
            label={`Include the whole domain ${domain}`}
            checked={Boolean(whole)}
            aria-describedby="scope-whole-domain-hint"
            onChange={(e) => !busy && onWholeDomain(e.target.checked)}
          />
          <div id="scope-whole-domain-hint" className="af-field-hint">
            {whole
              ? `Tools may request every host of ${domain}, also the ones that are found later.`
              : `Other hosts of ${domain} wait until you open them while recording or allow them.`}
          </div>
        </div>
      )}
    </div>
  );
}

/**
 * Lists, adds and removes the scope rules of one target. `onChanged` has to read `scope` again.
 * `urlTarget` adds what a URL target covers without a rule.
 */
export default function ScopeRules({ scopeTargetId, scope, onChanged, urlTarget = false }) {
  const [ruleInput, setRuleInput] = useState('');
  const [rulePreview, setRulePreview] = useState(null);
  const [ruleBusy, setRuleBusy] = useState(false);
  const [ruleError, setRuleError] = useState('');
  const [pendingRule, setPendingRule] = useState(null);

  useEffect(() => {
    const typed = ruleInput.trim();
    if (!typed) {
      setRulePreview(null);
      return undefined;
    }
    let cancelled = false;
    const timer = setTimeout(async () => {
      try {
        const res = await fetch('/api/scope-rules/preview', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ scope_target_id: scopeTargetId, typed }),
        });
        const body = await res.json();
        if (!cancelled) setRulePreview(body);
      } catch {
        if (!cancelled) setRulePreview(null);
      }
    }, 300);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [ruleInput, scopeTargetId]);

  const change = async (action) => {
    setRuleBusy(true);
    setRuleError('');
    try {
      if (await action()) await onChanged();
    } catch (err) {
      setRuleError(err.message);
    } finally {
      setRuleBusy(false);
    }
  };

  const submitScopeRule = (typed, confirmed) => change(async () => {
    const res = await fetch('/api/scope-rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope_target_id: scopeTargetId, typed, confirm_wide: confirmed || '' }),
    });
    if (res.status === 428 && !confirmed) {
      const message = await res.text();
      const canonical = (message.match(/confirm_wide exactly as "([^"]+)"/) || [])[1];
      if (!canonical) throw new Error(message);
      setPendingRule({ typed, canonical, message: message.split(' It has not been saved.')[0] });
      return false;
    }
    await throwIfRefused(res);
    setPendingRule(null);
    setRuleInput('');
    setRulePreview(null);
    return true;
  });

  const addScopeRule = () => {
    const typed = ruleInput.trim();
    if (typed) submitScopeRule(typed);
  };

  const removeScopeRule = (ruleId) => change(async () => {
    await throwIfRefused(await fetch(`/api/scope-rules/${ruleId}`, { method: 'DELETE' }));
    return true;
  });

  const setWholeDomain = (on) => change(async () => {
    await throwIfRefused(await fetch(`/api/scope-rules/${scopeTargetId}/whole-domain`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ whole_domain: on }),
    }));
    return true;
  });

  const rules = scope ? [...scope.rules, ...scope.inherited_rules] : [];
  const covers = urlTarget && scope?.target_boundary?.host ? scope.target_boundary : null;
  const small = { fontSize: 'var(--font-size-12)' };

  return (
    <div className="d-flex flex-column gap-2">
      {covers && (
        <UrlCoverage covers={covers} addedHosts={scope.legacy_hosts || []} busy={ruleBusy} onWholeDomain={setWholeDomain} />
      )}
      {scope?.boundary && (!covers || covers.rules_decide) && (
        <div style={{ ...small, color: 'var(--text-secondary)' }}>
          In scope now: <code className="af-mono" style={{ color: 'var(--text)' }}>{scope.boundary}</code>
        </div>
      )}
      {scope && rules.length === 0 && (
        <div style={{ ...small, color: 'var(--text-secondary)' }}>No rules yet.</div>
      )}
      {rules.map((rule) => {
        const effect = EFFECTS[rule.effect] || EFFECTS.allow;
        return (
          <div key={rule.id} className="d-flex align-items-start gap-2">
            <span className={`af-a2-badge ${effect.tone}`}>{effect.label}</span>
            <div className="flex-grow-1">
              <div style={{ fontSize: 'var(--font-size-13)' }}>{withoutEffect(rule.sentence)}{rule.enabled === false && ' (off)'}</div>
              <code className="af-mono" style={{ ...small, color: 'var(--text-secondary)' }}>
                {rule.canonical}
              </code>
              {rule.blast === 'wide' && <span className="af-a2-badge is-warning ms-2">wide</span>}
              {(rule.from || rule.note) && (
                <div style={{ ...small, color: 'var(--text-secondary)' }}>
                  {rule.from ? `Set on ${rule.from}. Change it there.` : rule.note}
                </div>
              )}
            </div>
            {!rule.from && (
              <Button
                tier="ghost"
                size="sm"
                icon="bi-x-lg"
                aria-label={`Remove rule ${rule.canonical}`}
                disabled={ruleBusy}
                onClick={() => removeScopeRule(rule.id)}
              />
            )}
          </div>
        );
      })}

      <div className="d-flex gap-2">
        <input
          type="text"
          className="af-filter-search-input"
          style={{ paddingLeft: 'var(--space-3)' }}
          aria-label="New scope rule"
          placeholder={`e.g. !cdn.example.com, !/logout, !app.example.com/admin${urlTarget ? '' : ', =api.example.com'}`}
          value={ruleInput}
          readOnly={ruleBusy}
          onChange={(e) => {
            setRuleInput(e.target.value);
            setRuleError('');
            setPendingRule(null);
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              if (!ruleBusy) addScopeRule();
            }
          }}
        />
        <Button tier="primary" size="sm" disabled={ruleBusy || !ruleInput.trim()} onClick={addScopeRule}>
          {ruleBusy ? <Spin size={14} /> : 'Add'}
        </Button>
      </div>

      {covers && !covers.rules_decide && (
        <div className="af-field-hint">
          Start a rule with ! to keep tools away. An allow rule replaces everything above. To add a single host, allow
          it in the results of Manual crawling, under Hosts, instead.
        </div>
      )}

      {pendingRule && (
        <InlineConfirm
          open
          tone="primary"
          title="Add this rule anyway?"
          body={pendingRule.message}
          confirmLabel="Add rule"
          pending={ruleBusy}
          onConfirm={() => submitScopeRule(pendingRule.typed, pendingRule.canonical)}
          onCancel={() => {
            setPendingRule(null);
            setRuleError('Not added.');
          }}
        />
      )}

      {ruleError && <div style={{ ...small, color: 'var(--danger-text)' }}>{ruleError}</div>}

      {rulePreview && !rulePreview.ok && (
        <div style={{ ...small, color: 'var(--danger-text)' }}>{rulePreview.error}</div>
      )}
      {rulePreview && rulePreview.ok && !pendingRule && (
        <div style={{ ...small, color: rulePreview.warning ? 'var(--warning-text)' : 'var(--info-text)' }}>
          {rulePreview.rule.sentence}
          {rulePreview.newly_allowed?.length > 0 && (
            <div className="mt-1">Adds {summarizeHosts(rulePreview.newly_allowed)}</div>
          )}
          {rulePreview.newly_denied?.length > 0 && (
            <div className="mt-1" style={{ color: 'var(--warning-text)' }}>
              Removes {summarizeHosts(rulePreview.newly_denied)}
            </div>
          )}
          {rulePreview.warning && <div className="mt-1">{rulePreview.warning}</div>}
        </div>
      )}
    </div>
  );
}
