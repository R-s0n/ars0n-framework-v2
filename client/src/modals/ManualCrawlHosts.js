import React, { useMemo, useState } from 'react';
import { Button, Callout, DataTable } from '../components/ui';
import ScopeRules from '../components/ScopeRules';
import { TOOLS } from '../data/toolNames';
import { countOf, formatCount } from '../utils/formatters';
import { throwIfRefused } from '../utils/scanPolling';

const STATES = {
  own: 'Your target',
  visited: 'You opened it',
  allowed: 'Allowed',
  whole_domain: 'Whole domain',
  rule: 'By a rule',
  sign_in: 'Sign-in only',
  off: 'Off',
  denied: 'Denied by a rule',
  outside_rules: 'Not covered by your allow rules',
  waiting: 'Not in scope yet',
};

const CHOICES = {
  allow: {
    label: 'Allow',
    icon: 'bi-plus-circle',
    body: { in_scope: true },
    done: (one) => (one ? 'is in scope now.' : 'are in scope now.'),
  },
  signIn: {
    label: 'Sign-in only',
    icon: 'bi-key',
    body: { in_scope: false, auth_host: true },
    done: () => 'can be used to sign in. No tool scans there.',
  },
  exclude: {
    label: 'Exclude',
    icon: 'bi-dash-circle',
    body: { in_scope: false, auth_host: false },
    done: (one) => (one ? 'is off. No tool requests it.' : 'are off. No tool requests them.'),
  },
  undo: {
    label: 'Undo my choice',
    icon: 'bi-arrow-counterclockwise',
    body: { clear: true },
    done: (one) => (one ? 'is back to what it was before you decided.' : 'are back to what they were before you decided.'),
  },
};

const undecided = (host) => !host.decided && (host.state === 'waiting' || host.state === 'outside_rules');
const nameOf = (hosts) => (hosts.length === 1 ? hosts[0] : countOf(hosts.length, 'hosts'));

function foundBy(host) {
  const places = (host.found_by || []).map((source) => (source === 'extension' ? 'Browser extension' : TOOLS[source]?.name || source));
  if (host.requests > 0) places.unshift(host.pages_opened > 0 ? 'Opened while recording' : 'Loaded while recording');
  return places.join(', ');
}

const HOST = { key: 'host', label: 'Host', type: 'host', accessor: (h) => h.host };
const REQUESTS = { key: 'requests', label: 'Requests', type: 'count', accessor: (h) => h.requests ?? 0 };
const FOUND_BY = { key: 'found_by', label: 'Found by', type: 'text', accessor: foundBy };
const EXAMPLE = { key: 'example', label: 'Example', type: 'url', accessor: (h) => h.example || '' };

function Section({ title, text, children }) {
  return (
    <section className="d-flex flex-column gap-2">
      <div>
        <h3 style={{ fontSize: 'var(--font-size-14)', fontWeight: 600, margin: 0 }}>{title}</h3>
        {text && <div className="af-option-note">{text}</div>}
      </div>
      {children}
    </section>
  );
}

/** The Hosts tab of the manual crawling results: which hosts the tools may request, and the ones to decide about. */
export default function ManualCrawlHosts({
  scopeTargetId, list, status, error, onReload, scopeRules, onRulesChanged, onFooterMetaChange,
}) {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState(null);
  const [failed, setFailed] = useState('');
  const [stillOut, setStillOut] = useState({});

  const { hosts, boundary, scope } = list;
  const rulesDecide = Boolean(boundary?.rules_decide || scopeRules?.allow_rules_present);

  const post = async (path, body, after) => {
    setBusy(true);
    setNotice(null);
    setFailed('');
    try {
      const response = await fetch(`/api/manual-crawl/hosts/${scopeTargetId}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      await throwIfRefused(response);
      const answer = await response.json();
      after(answer);
      await onReload();
    } catch (err) {
      setFailed(err.message);
    } finally {
      setBusy(false);
    }
  };

  const decide = (chosen, choice) => {
    const names = chosen.map((h) => h.host);
    return post('', { hosts: names, ...choice.body }, (answer) => {
      const out = choice === CHOICES.allow ? (answer.hosts || []).filter((h) => !h.in_scope) : [];
      const outNames = out.map((h) => h.host);
      const done = names.filter((name) => !outNames.includes(name));
      setStillOut((prev) => ({
        ...Object.fromEntries(Object.entries(prev).filter(([name]) => !names.includes(name))),
        ...Object.fromEntries(out.map((h) => [h.host, h.reason])),
      }));
      setNotice({
        tone: out.length > 0 ? 'warning' : 'info',
        text: [
          done.length > 0 && `${nameOf(done)} ${choice.done(done.length === 1)}`,
          out.length === 1 && `${outNames[0]} is still not in scope, because ${out[0].reason}.`,
          out.length > 1 && `${nameOf(outNames)} are still not in scope. The reason stands next to each.`,
        ].filter(Boolean).join(' '),
        // An earlier choice is not brought back by forgetting this one.
        undo: choice !== CHOICES.undo && !chosen.some((h) => h.decided) ? chosen : null,
      });
    });
  };

  const addTargets = (names) => post('/promote', { hosts: names }, (answer) => {
    const refused = Object.entries(answer.failed || {});
    const parts = [
      answer.created_count > 0 && `${countOf(answer.created_count, 'URL targets')} added.`,
      answer.skipped?.length > 0 && `${formatCount(answer.skipped.length)} already in your target list.`,
      ...refused.map(([name, reason]) => `${name} was not added. ${reason}`),
    ].filter(Boolean);
    setNotice({ tone: refused.length > 0 ? 'warning' : 'info', text: parts.join(' ') || 'Nothing to add.' });
  });

  const choicesFor = (h) => {
    if (h.host === boundary?.host || (!boundary && h.state === 'own')) return [];
    return [
      !h.in_scope && h.state !== 'denied' && !rulesDecide && CHOICES.allow,
      h.state !== 'own' && h.state !== 'sign_in' && CHOICES.signIn,
      h.state !== 'off' && h.state !== 'denied' && CHOICES.exclude,
      h.decided && CHOICES.undo,
    ].filter(Boolean);
  };

  const rowActions = (h) => [
    { key: 'copy', label: 'Copy value', icon: 'bi-clipboard', copyText: h.host },
    ...choicesFor(h).map((choice) => ({
      key: choice.label, label: choice.label, icon: choice.icon, disabled: busy, onSelect: () => decide([h], choice),
    })),
    h.state !== 'own' && !h.existing_target_id && {
      key: 'promote', label: 'Add as URL target', icon: 'bi-bullseye', disabled: busy, onSelect: () => addTargets([h.host]),
    },
  ].filter(Boolean);

  const stateColumn = {
    key: 'state',
    label: 'State',
    type: 'text',
    wrap: true,
    accessor: (h) => STATES[h.state] || (h.in_scope ? 'In scope' : STATES.waiting),
    render: (h) => (
      <span className="d-flex flex-column align-items-start gap-1">
        <span className={`af-a2-badge ${h.in_scope ? 'is-success' : 'is-muted'}`}>
          {STATES[h.state] || (h.in_scope ? 'In scope' : STATES.waiting)}
        </span>
        {!h.in_scope && stillOut[h.host] && <span className="af-option-note">Still not in scope, because {stillOut[h.host]}.</span>}
      </span>
    ),
  };
  const allowColumn = {
    key: 'allow',
    label: <span className="visually-hidden">Allow</span>,
    sortable: false,
    hideable: false,
    exportable: false,
    align: 'end',
    accessor: () => '',
    render: (h) => (
      <Button
        tier="secondary"
        size="sm"
        aria-label={`Allow ${h.host}`}
        disabled={busy}
        onClick={(e) => {
          e.stopPropagation();
          decide([h], CHOICES.allow);
        }}
      >
        Allow
      </Button>
    ),
  };

  const [waiting, thirdParty, others] = useMemo(() => [
    hosts.filter((h) => undecided(h) && h.state === 'waiting' && h.same_domain),
    hosts.filter((h) => undecided(h) && !h.same_domain),
    hosts.filter((h) => !undecided(h) || (h.state !== 'waiting' && h.same_domain)),
  ], [hosts]);
  const newTargets = others.filter((h) => h.in_scope && h.state !== 'own' && !h.existing_target_id).map((h) => h.host);

  const table = { rowKey: (h) => h.host, density: 'user', rowActions, copyAccessor: (h) => h.host };
  const rulesCount = (scopeRules?.rules?.length || 0) + (scopeRules?.inherited_rules?.length || 0);

  return (
    <div className="d-flex flex-column gap-3">
      {scope && !rulesDecide && (
        <div className="af-option-note">
          In scope now: <code className="af-mono" style={{ color: 'var(--text)' }}>{scope}</code>
        </div>
      )}
      {rulesDecide && (
        <Callout tone="info" compact>
          Your allow rules decide what is in scope. Allowing a host in this list does not count until those rules
          are gone. Excluding one always does.
        </Callout>
      )}

      <details className="af-a2-card">
        <summary style={{ cursor: 'pointer', fontSize: 'var(--font-size-13)', fontWeight: 'var(--font-weight-semibold)' }}>
          What this target covers, and its scope rules ({formatCount(rulesCount)})
        </summary>
        <div className="mt-3">
          <ScopeRules urlTarget scopeTargetId={scopeTargetId} scope={scopeRules} onChanged={onRulesChanged} />
        </div>
      </details>

      {failed && <Callout tone="danger" compact>{failed}</Callout>}
      {notice && (
        <Callout
          tone={notice.tone}
          compact
          action={notice.undo ? { label: 'Undo', onClick: () => decide(notice.undo, CHOICES.undo), disabled: busy } : null}
        >
          {notice.text}
        </Callout>
      )}

      {waiting.length > 0 && (
        <Section
          title={`Found, not in scope yet (${formatCount(waiting.length)})`}
          text="No tool requests these hosts. Allow the ones that your program includes."
        >
          <DataTable
            {...table}
            tableId="manual-crawl-hosts-waiting"
            noun={{ one: 'host', many: 'hosts' }}
            rows={waiting}
            columns={[HOST, FOUND_BY, EXAMPLE, REQUESTS, allowColumn]}
            selectable
            rowCheckboxLabel={(h) => `Select ${h.host}`}
            bulkActions={(selected, clearSelection) => [CHOICES.allow, CHOICES.signIn, CHOICES.exclude].map((choice) => (
              <Button
                key={choice.label}
                tier="secondary"
                size="sm"
                disabled={busy}
                onClick={() => {
                  clearSelection();
                  decide(selected, choice);
                }}
              >
                {choice.label}
              </Button>
            ))}
            exportFilename="manual-crawl-hosts-waiting"
          />
        </Section>
      )}

      <Section title="Hosts of this target">
        {newTargets.length > 0 && (
          <div>
            <Button tier="secondary" size="sm" disabled={busy} onClick={() => addTargets(newTargets)}>
              Add {countOf(newTargets.length, 'hosts')} in scope as URL targets
            </Button>
          </div>
        )}
        <DataTable
          {...table}
          tableId="manual-crawl-hosts"
          noun={{ one: 'host', many: 'hosts' }}
          rows={others}
          columns={[HOST, stateColumn, REQUESTS, { key: 'endpoints', label: 'Endpoints', type: 'count', accessor: (h) => h.endpoints ?? 0 }, FOUND_BY]}
          status={status}
          error={error}
          onRetry={onReload}
          exportFilename="manual-crawl-hosts"
          onFooterMetaChange={onFooterMetaChange}
          empty={{
            title: 'No hosts recorded yet',
            description: 'Record a session with the browser extension first. The hosts you open are added here.',
          }}
        />
      </Section>

      {thirdParty.length > 0 && (
        <details className="af-a2-card">
          <summary style={{ cursor: 'pointer', fontSize: 'var(--font-size-13)', fontWeight: 'var(--font-weight-semibold)' }}>
            Hosts of other sites ({formatCount(thirdParty.length)})
          </summary>
          <div className="mt-3 d-flex flex-column gap-2">
            <div className="af-option-note">
              They belong to other domains, for example a font service or a payment page. No tool requests them.
              Allow one only if your program names it. To see its requests, record again after that.
            </div>
            <DataTable
              {...table}
              tableId="manual-crawl-hosts-other-sites"
              noun={{ one: 'host', many: 'hosts' }}
              rows={thirdParty}
              columns={[HOST, stateColumn, FOUND_BY, EXAMPLE, REQUESTS]}
              exportFilename="manual-crawl-hosts-other-sites"
            />
          </div>
        </details>
      )}
    </div>
  );
}
