import React, { useEffect, useId, useImperativeHandle, useMemo, useState } from 'react';
import { Button, Callout } from '../../components/ui';
import {
  answerBuckets,
  possessiveCompany,
  splitProgressItem,
  whyWorthYourTime,
} from '../../data/investigateWords';
import { formatCount } from '../../utils/formatters';
import { formatFreshDate } from '../../utils/freshDates';

function formatFinishedDate(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const now = new Date();
  const sameDay =
    d.getFullYear() === now.getFullYear() &&
    d.getMonth() === now.getMonth() &&
    d.getDate() === now.getDate();
  if (sameDay) return 'today';
  return formatFreshDate(iso);
}

function clampPct(done, total) {
  if (!total || total <= 0) return 0;
  return Math.max(0, Math.min(100, Math.round((done / total) * 100)));
}

/**
 * Investigate card inside the Consolidate root domains step (Board 3).
 * Renders three states: Before (confirm one domain), Running (two progress bars + Right now),
 * and Finished (four counts, Start here, What answered, and Choose wildcard targets).
 *
 * `ref.runAgain()` is the row menu's Run again. It asks the question first, and starts with the
 * chosen domain when the question is on screen already.
 */
export default function InvestigateCard({
  companyName = '',
  domainCount = 0,
  candidates = null,
  liveScan = null,
  rawScan = null,
  onStart,
  onOpenChooser,
  startBusy = false,
  ref = null,
}) {
  const customInputId = useId();
  const radioName = useId();

  const suggestions = useMemo(() => {
    const list = Array.isArray(candidates?.suggestions) ? candidates.suggestions : [];
    const seen = new Set();
    const out = [];
    const prevDomain = String(candidates?.confirmed?.domain || '').trim().toLowerCase();

    for (let i = 0; i < list.length && out.length < 2; i += 1) {
      const dom = String(list[i]?.domain || '').trim().toLowerCase();
      if (!dom || seen.has(dom)) continue;
      seen.add(dom);
      const names = Number(list[i]?.names) || 0;
      const note =
        out.length === 0
          ? `Our suggestion: ${formatCount(names)} ${names === 1 ? 'name' : 'names'} in ${possessiveCompany(companyName)} certificates`
          : `${formatCount(names)} ${names === 1 ? 'name' : 'names'} in ${possessiveCompany(companyName)} certificates`;
      out.push({ value: dom, domain: dom, note });
    }

    if (prevDomain && !seen.has(prevDomain)) {
      out.unshift({
        value: prevDomain,
        domain: prevDomain,
        note: 'Used in the last run',
      });
    }
    return out;
  }, [candidates, companyName]);

  const defaultChoice = useMemo(() => {
    const prevDomain = String(candidates?.confirmed?.domain || '').trim().toLowerCase();
    if (prevDomain && suggestions.some((s) => s.value === prevDomain)) {
      return prevDomain;
    }
    if (suggestions.length > 0) {
      return suggestions[0].value;
    }
    return '__other__';
  }, [candidates?.confirmed?.domain, suggestions]);

  const [selectedChoice, setSelectedChoice] = useState(defaultChoice);
  const [customDomain, setCustomDomain] = useState('');
  const [localPickerOpen, setLocalPickerOpen] = useState(false);
  const [submitError, setSubmitError] = useState('');

  useEffect(() => {
    setSelectedChoice(defaultChoice);
  }, [defaultChoice]);

  const isLive = Boolean(
    liveScan?.isLive ||
      rawScan?.status === 'pending' ||
      rawScan?.status === 'running' ||
      rawScan?.status === 'cancelling'
  );

  const run = candidates?.run || null;
  const hasFinishedNewRun = Boolean(
    !isLive &&
      run &&
      !run.legacy &&
      (run.status === 'success' || run.status === 'completed' || run.status === 'cancelled')
  );

  const showPicker = !isLive && (!hasFinishedNewRun || localPickerOpen);

  // Live progress values (prefer live polled rawScan, fall back to candidates.run).
  const rawLabel =
    String(rawScan?.progress_label || liveScan?.phase || run?.progress_label || '').trim();
  // The last step counts only the owners that a registrar held back, not all domains.
  const inOwners = rawLabel.toLowerCase() === 'owners';
  const progressTotal =
    Number(rawScan?.progress_total) ||
    Number(liveScan?.progress?.total) ||
    Number(run?.progress_total) ||
    0;
  const allDomains = Number(candidates?.counts?.all) || Number(domainCount) || 0;
  const totalDomains = inOwners ? allDomains : progressTotal || allDomains;

  const rawDone =
    Number(rawScan?.progress_done ?? liveScan?.progress?.done ?? run?.progress_done ?? 0) || 0;
  const rawItem = String(
    rawScan?.progress_item || liveScan?.currentItem || run?.progress_item || ''
  ).trim();

  const inVisits = rawLabel.toLowerCase() === 'visits';
  const recordsDone =
    inVisits || inOwners ? totalDomains : rawLabel.toLowerCase() === 'public records' ? rawDone : 0;
  const recordsPct = inVisits || inOwners ? 100 : clampPct(recordsDone, totalDomains);
  const visitsDone = inOwners ? totalDomains : inVisits ? rawDone : 0;
  const visitsPct = inOwners ? 100 : inVisits ? clampPct(visitsDone, totalDomains) : 0;

  const rightNow = splitProgressItem(rawItem);

  // Finished view data.
  const counts = candidates?.counts || { theirs: 0, maybe: 0, none: 0, other: 0, unchecked: 0, all: domainCount };
  const checkedCount = Math.max(0, (Number(counts.all) || 0) - (Number(counts.unchecked) || 0));
  const topDomains = useMemo(() => {
    const all = Array.isArray(candidates?.domains) ? candidates.domains : [];
    const theirs = all.filter((d) => d.whose === 'proven' || d.whose === 'likely');
    const high = theirs.filter((d) => (Number(d.points) || 0) >= 40);
    return (high.length > 0 ? high : theirs).slice(0, 4);
  }, [candidates]);

  const answerRows = useMemo(() => answerBuckets(candidates?.answers), [candidates?.answers]);

  let statusText = 'Not run yet';
  if (isLive) {
    statusText = inOwners ? 'Reading owners' : inVisits ? 'Visiting sites' : 'Reading public records';
  } else if (hasFinishedNewRun) {
    const when = formatFinishedDate(run.finished_at);
    const prefix = run.status === 'cancelled' ? 'Stopped early' : when ? `Finished ${when}` : 'Finished';
    statusText = `${prefix}, ${formatCount(checkedCount)} of ${formatCount(counts.all || domainCount)} domains`;
  } else if (run?.legacy) {
    statusText = 'Old run';
  }

  const handleClosePicker = () => {
    setLocalPickerOpen(false);
    setSubmitError('');
  };

  const handleStartClick = async () => {
    setSubmitError('');
    const chosen = selectedChoice === '__other__' ? customDomain.trim() : selectedChoice;
    if (selectedChoice === '__other__' && chosen && /\s/.test(chosen)) {
      setSubmitError('Enter a single domain name, like northwind.example.');
      return;
    }
    setLocalPickerOpen(false);
    await onStart?.(chosen);
  };

  useImperativeHandle(ref, () => ({
    runAgain: () => {
      if (isLive) return undefined;
      if (showPicker) return handleStartClick();
      setLocalPickerOpen(true);
      return undefined;
    },
  }));

  const poss = possessiveCompany(companyName);
  const effectiveCount = Number(counts.all) || Number(domainCount) || 0;

  return (
    <section className="af-inv-card" aria-label="Investigate domains">
      <div className="af-inv-head">
        <h3 className="af-inv-title">Investigate</h3>
        <span className="af-inv-status">{statusText}</span>
      </div>

      {isLive && (
        <div className="af-inv-stages">
          <div className="af-inv-stage">
            <div className="af-inv-stage-head">
              <span className="af-inv-stage-name">Public records</span>
              <span className="af-inv-stage-count">
                {formatCount(recordsDone)} of {formatCount(totalDomains)}
              </span>
            </div>
            <span className="af-inv-track" aria-hidden="true">
              <span className="af-inv-fill" style={{ width: `${recordsPct}%` }} />
            </span>
            <span className="af-inv-stage-note">
              Registration, DNS and certificates. Sends nothing to the sites.
            </span>
          </div>

          <div className="af-inv-stage">
            <div className="af-inv-stage-head">
              <span className="af-inv-stage-name">One visit to each site</span>
              <span className="af-inv-stage-count">
                {formatCount(visitsDone)} of {formatCount(totalDomains)}
              </span>
            </div>
            <span className="af-inv-track" aria-hidden="true">
              <span className="af-inv-fill" style={{ width: `${visitsPct}%` }} />
            </span>
            <span className="af-inv-stage-note">
              Ten sites at once, one visit each. Reads the page, the certificate and where it redirects.
            </span>
          </div>

          {inOwners && (
            <div className="af-inv-stage">
              <div className="af-inv-stage-head">
                <span className="af-inv-stage-name">Registered owners</span>
                <span className="af-inv-stage-count">
                  {formatCount(rawDone)} of {formatCount(progressTotal)}
                </span>
              </div>
              <span className="af-inv-track" aria-hidden="true">
                <span className="af-inv-fill" style={{ width: `${clampPct(rawDone, progressTotal)}%` }} />
              </span>
              <span className="af-inv-stage-note">
                Some registrars answer only a few questions a minute. This waits for them, up to 6 minutes.
              </span>
            </div>
          )}

          {rightNow.hosts && (
            <div className="af-inv-right-now">
              {'Right now: '}
              <span className="af-inv-right-now-hosts">{rightNow.hosts}</span>
              {rightNow.tail}
            </div>
          )}
        </div>
      )}

      {showPicker && (
        <div className="af-inv-stack">
          {run?.legacy && (
            <p className="af-inv-note">
              Run Investigate again to see whose these are.
            </p>
          )}

          <div>
            <h4 className="af-inv-question">{`Which domain is surely ${poss}?`}</h4>
            <p className="af-inv-subcopy">
              The scan reads who owns it. Then it looks for the same owner, certificates and network in all the others.
            </p>
          </div>

          <div
            role="radiogroup"
            aria-label={`Which domain is surely ${poss}?`}
            className="af-inv-radios"
          >
            {suggestions.map((s) => {
              const checked = selectedChoice === s.value;
              return (
                <label
                  key={s.value}
                  className={`af-inv-radio-option${checked ? ' is-selected' : ''}`}
                >
                  <input
                    type="radio"
                    name={radioName}
                    value={s.value}
                    checked={checked}
                    onChange={() => {
                      setSelectedChoice(s.value);
                      setSubmitError('');
                    }}
                    className="af-inv-radio-input"
                  />
                  <span className="af-inv-radio-copy">
                    <span className="af-inv-radio-domain">{s.domain}</span>
                    <span className="af-inv-radio-note">{s.note}</span>
                  </span>
                </label>
              );
            })}

            <label
              className={`af-inv-radio-option${selectedChoice === '__other__' ? ' is-selected' : ''}`}
            >
              <input
                type="radio"
                name={radioName}
                value="__other__"
                checked={selectedChoice === '__other__'}
                onChange={() => {
                  setSelectedChoice('__other__');
                  setSubmitError('');
                }}
                className="af-inv-radio-input"
              />
              <span className="af-inv-radio-copy">
                <span className="af-inv-radio-label">Another domain</span>
                <span className="af-inv-radio-note">Type it in yourself</span>
              </span>
            </label>
          </div>

          {selectedChoice === '__other__' && (
            <div className="af-inv-custom-wrap">
              <label htmlFor={customInputId} className="af-inv-custom-label">
                Confirmed domain (optional)
              </label>
              <input
                id={customInputId}
                type="text"
                className="af-inv-custom-input"
                placeholder="e.g. northwind.example"
                value={customDomain}
                onChange={(e) => {
                  setCustomDomain(e.target.value);
                  setSubmitError('');
                }}
              />
            </div>
          )}

          {submitError && (
            <Callout tone="danger" compact>
              {submitError}
            </Callout>
          )}

          <div className="af-inv-actions">
            <Button
              tier="primary"
              size="lg"
              busy={startBusy}
              busyLabel="Starting…"
              disabled={effectiveCount === 0}
              onClick={handleStartClick}
            >
              {`Investigate ${formatCount(effectiveCount)} ${effectiveCount === 1 ? 'domain' : 'domains'}`}
            </Button>
            {hasFinishedNewRun && (
              <Button tier="link" size="md" onClick={handleClosePicker}>
                Back to summary
              </Button>
            )}
          </div>
        </div>
      )}

      {!isLive && !showPicker && hasFinishedNewRun && (
        <div className="af-inv-stack">
          <div className="af-inv-sums">
            <div>
              <span className="af-inv-sum-num">{formatCount(counts.theirs || 0)}</span>
              <span className="af-inv-sum-label">{poss}</span>
            </div>
            <div>
              <span className="af-inv-sum-num">{formatCount(counts.maybe || 0)}</span>
              <span className="af-inv-sum-label">Maybe</span>
            </div>
            <div>
              <span className="af-inv-sum-num">{formatCount(counts.none || 0)}</span>
              <span className="af-inv-sum-label">No link found</span>
            </div>
            <div>
              <span className="af-inv-sum-num">{formatCount(counts.other || 0)}</span>
              <span className="af-inv-sum-label">Someone else&apos;s</span>
            </div>
          </div>

          <div className="af-inv-cols">
            <div className="af-inv-col">
              <h4 className="af-inv-col-head">Start here</h4>
              {topDomains.length > 0 ? (
                topDomains.map((item) => (
                  <div key={item.domain} className="af-inv-top-row">
                    <span className="af-inv-top-domain">{item.domain}</span>
                    <span className="af-inv-top-why">{whyWorthYourTime(item, companyName)}</span>
                  </div>
                ))
              ) : (
                <p className="af-inv-note">
                  No domain was proven yet. Open the full list to review the Maybe group or confirm another domain.
                </p>
              )}
            </div>

            <div className="af-inv-col">
              <h4 className="af-inv-col-head">What answered</h4>
              {answerRows.map((a) => (
                <div key={a.key} className="af-inv-answer-row">
                  <span>{a.name}</span>
                  <span className="af-inv-track" aria-hidden="true">
                    <span
                      className={`af-inv-fill${a.accent ? '' : ' is-muted'}`}
                      style={{ width: `${a.widthPct}%` }}
                    />
                  </span>
                  <span className="af-inv-answer-count">{formatCount(a.count)}</span>
                </div>
              ))}
            </div>
          </div>

          {(Number(run?.records_missing) > 0 || candidates?.needs_certificate_search) && (
            <div className="af-inv-stack">
              {Number(run?.records_missing) > 0 && (
                <p className="af-inv-note">
                  {`The registered owner could not be read for ${formatCount(run.records_missing)} ${run.records_missing === 1 ? 'domain' : 'domains'}. The rest of the checks still ran.`}
                </p>
              )}
              {candidates?.needs_certificate_search && (
                <p className="af-inv-note">
                  Run CTL again to include certificate history in ownership proof.
                </p>
              )}
            </div>
          )}

          <div className="af-inv-actions">
            <Button tier="primary" size="lg" onClick={onOpenChooser}>
              Choose wildcard targets
            </Button>
            <Button
              tier="secondary"
              size="md"
              onClick={() => setLocalPickerOpen(true)}
            >
              Run again
            </Button>
          </div>
        </div>
      )}
    </section>
  );
}
