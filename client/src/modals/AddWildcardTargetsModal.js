import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { AppModal, Button, Callout } from '../components/ui';
import { showToast } from '../components/ui/ToastProvider';
import {
  SCORE_PARTS,
  confirmHeading,
  frontPageText,
  groupHeading,
  needsConfirmToAdd,
  pointTierOf,
  possessiveCompany,
  primaryProofLine,
  signIconLabel,
  signSentence,
  sourceDisplayName,
  tabDefinitions,
  tabHint,
  tabKeyForWhose,
  whoseLabel,
  whoseTone,
  whyWorthYourTime,
} from '../data/investigateWords';
import { useWildcardCandidates } from '../hooks/useWildcardCandidates';
import { addChildScopeTarget } from '../utils/addChildTarget';
import { formatCount } from '../utils/formatters';
import { useOptionalWorkspace } from '../workspace/WorkspaceContext';

const PAGE_SIZE = 50;

function SignIcon({ says }) {
  const tone = says === 'yes' ? 'is-yes' : says === 'no' ? 'is-no' : 'is-neutral';
  const path =
    says === 'yes'
      ? 'M5 12.5l4.5 4.5L19 7.5'
      : says === 'no'
        ? 'M6 6l12 12M18 6L6 18'
        : 'M6 12h12';
  return (
    <svg
      role="img"
      aria-label={signIconLabel(says)}
      width="18"
      height="18"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.4"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={`af-wc-sign-icon ${tone}`}
    >
      <path d={path} />
    </svg>
  );
}

function buildFallbackCandidates({ consolidatedCompanyDomains, investigateResults, scopeTargets }) {
  const invByDomain = new Map();
  let hasNewFacts = false;
  for (const r of Array.isArray(investigateResults) ? investigateResults : []) {
    if (!r?.domain) continue;
    invByDomain.set(String(r.domain).toLowerCase(), r);
    if (r.records || r.visit) hasNewFacts = true;
  }

  const targetByDomain = new Map();
  for (const t of Array.isArray(scopeTargets) ? scopeTargets : []) {
    if (t?.type === 'Wildcard' && t.scope_target) {
      const bare = String(t.scope_target).toLowerCase().replace(/^\*\./, '');
      if (bare) targetByDomain.set(bare, t.id || 'existing');
    }
  }

  const seen = new Set();
  const domains = [];
  for (const item of Array.isArray(consolidatedCompanyDomains) ? consolidatedCompanyDomains : []) {
    const raw = typeof item === 'string' ? item : item?.domain;
    const domain = String(raw || '').trim().toLowerCase();
    if (!domain || seen.has(domain)) continue;
    seen.add(domain);
    const inv = invByDomain.get(domain) || null;
    domains.push({
      domain,
      whose: 'unchecked',
      signs: [],
      points: 0,
      parts: { names: 0, test_names: 0, forgotten: 0, easy_to_miss: 0, try_now: 0 },
      names_below: 0,
      test_names: 0,
      sample: [],
      front: {
        answer: inv?.visit?.answer || (inv?.http?.status_code ? 'ok' : ''),
        status: inv?.http?.status_code || 0,
        title: inv?.http?.title || '',
        goes_to: inv?.visit?.goes_to || '',
        empty: Boolean(inv?.visit?.empty),
        sign_in: Boolean(inv?.visit?.sign_in),
        copyright_year: inv?.visit?.copyright_year || 0,
      },
      same_page_as: 0,
      found_by: [],
      shodan: [],
      target_id: targetByDomain.get(domain) || null,
    });
  }

  return {
    confirmed: null,
    suggestions: [],
    run: invByDomain.size > 0 && !hasNewFacts ? { status: 'success', legacy: true } : null,
    counts: {
      theirs: 0,
      maybe: 0,
      none: 0,
      other: 0,
      unchecked: domains.length,
      all: domains.length,
    },
    answers: {},
    needs_certificate_search: false,
    domains,
  };
}

function groupKeyForRow(row) {
  const bucket = tabKeyForWhose(row.whose);
  if (bucket === 'theirs') {
    return pointTierOf(row.points);
  }
  return bucket;
}

export default function AddWildcardTargetsModal({
  show,
  handleClose,
  onHide,
  activeTarget: activeTargetProp = null,
  consolidatedCompanyDomains = [],
  scopeTargets = [],
  fetchScopeTargets,
  investigateResults = [],
  candidatesData = null,
}) {
  const closeFn = onHide || handleClose;
  const ws = useOptionalWorkspace();
  const effectiveTarget = activeTargetProp || ws?.activeTarget || null;
  const parentId = effectiveTarget?.type === 'Company' ? effectiveTarget.id : null;
  const companyName = effectiveTarget?.type === 'Company' ? effectiveTarget.scope_target || '' : '';

  const refreshKey = `${consolidatedCompanyDomains.length}|${scopeTargets.length}|${investigateResults.length}`;
  const fetched = useWildcardCandidates(parentId, {
    enabled: Boolean(show && parentId && !candidatesData),
    refreshKey,
  });

  const fallbackData = useMemo(
    () => buildFallbackCandidates({ consolidatedCompanyDomains, investigateResults, scopeTargets }),
    [consolidatedCompanyDomains, investigateResults, scopeTargets]
  );

  const data = candidatesData || fetched.data || fallbackData;

  const [tab, setTab] = useState('theirs');
  const [tabTouched, setTabTouched] = useState(false);
  const [query, setQuery] = useState('');
  const [openDomain, setOpenDomain] = useState('');
  const [askDomain, setAskDomain] = useState('');
  const [addingDomains, setAddingDomains] = useState(() => new Set());
  const [addedDomains, setAddedDomains] = useState(() => new Set());
  const [pageLimits, setPageLimits] = useState({});
  const [error, setError] = useState('');

  // Pick a sensible initial tab whenever fresh candidate data arrives (unless the user clicked a tab).
  useEffect(() => {
    if (!show || tabTouched) return;
    const theirsCount = Number(data?.counts?.theirs) || 0;
    const maybeCount = Number(data?.counts?.maybe) || 0;
    if (theirsCount > 0) {
      setTab('theirs');
    } else if (maybeCount > 0) {
      setTab('maybe');
    } else {
      setTab('all');
    }
  }, [show, tabTouched, data?.counts?.theirs, data?.counts?.maybe]);

  const existingWildcardSet = useMemo(() => {
    const set = new Set();
    for (const target of Array.isArray(scopeTargets) ? scopeTargets : []) {
      if (target && target.type === 'Wildcard' && target.scope_target) {
        const lower = target.scope_target.toLowerCase();
        set.add(lower);
        if (lower.startsWith('*.')) set.add(lower.slice(2));
      }
    }
    return set;
  }, [scopeTargets]);

  const handleAddDomain = useCallback(
    async (domain) => {
      if (addingDomains.has(domain) || addedDomains.has(domain)) return;
      setAddingDomains((prev) => new Set([...prev, domain]));
      setAskDomain((cur) => (cur === domain ? '' : cur));
      setError('');
      try {
        const added = await addChildScopeTarget({
          parentId,
          type: 'Wildcard',
          value: `*.${domain}`,
        });
        setAddedDomains((prev) => new Set([...prev, domain]));
        showToast(
          added
            ? { variant: 'success', title: `Added *.${domain} as target` }
            : { variant: 'info', title: `*.${domain} is already a target` }
        );
        try {
          await fetchScopeTargets?.();
        } catch {
          // Non-fatal refresh error
        }
      } catch (err) {
        setError(`Could not add ${domain}: ${err.message}`);
      } finally {
        setAddingDomains((prev) => {
          const next = new Set(prev);
          next.delete(domain);
          return next;
        });
      }
    },
    [addingDomains, addedDomains, fetchScopeTargets, parentId]
  );

  const domains = useMemo(
    () => (Array.isArray(data?.domains) ? data.domains : []),
    [data]
  );

  const counts = useMemo(
    () =>
      data?.counts || {
        theirs: 0,
        maybe: 0,
        none: 0,
        other: 0,
        unchecked: domains.length,
        all: domains.length,
      },
    [data?.counts, domains.length]
  );

  const tabs = useMemo(() => tabDefinitions(companyName, counts), [companyName, counts]);

  const groupedSections = useMemo(() => {
    const wantedGroups =
      tab === 'all'
        ? ['start', 'worth', 'little', 'maybe', 'none', 'other', 'unchecked']
        : tab === 'theirs'
          ? ['start', 'worth', 'little']
          : [tab];

    const needle = query.trim().toLowerCase();
    const buckets = new Map(wantedGroups.map((g) => [g, []]));

    for (const row of domains) {
      const gKey = groupKeyForRow(row);
      if (!buckets.has(gKey)) continue;
      if (needle) {
        const haystack = [
          row.domain,
          whyWorthYourTime(row, companyName),
          primaryProofLine(row, companyName),
          frontPageText(row.front),
          ...(Array.isArray(row.signs) ? row.signs.map((s) => `${s.value || ''} ${signSentence(s, companyName)}`) : []),
          ...(Array.isArray(row.sample) ? row.sample : []),
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(needle)) continue;
      }
      buckets.get(gKey).push(row);
    }

    const out = [];
    for (const gKey of wantedGroups) {
      const rows = buckets.get(gKey) || [];
      if (rows.length === 0) continue;
      const meta = groupHeading(gKey, rows.length, companyName);
      out.push({ id: gKey, ...meta, rows });
    }
    return out;
  }, [domains, tab, query, companyName]);

  const startHereCount = useMemo(
    () =>
      domains.filter(
        (d) => (d.whose === 'proven' || d.whose === 'likely') && (Number(d.points) || 0) >= 40
      ).length,
    [domains]
  );

  const totalAddedCount = useMemo(() => {
    let n = 0;
    for (const d of domains) {
      if (d.target_id || addedDomains.has(d.domain) || existingWildcardSet.has(d.domain.toLowerCase())) {
        n += 1;
      }
    }
    return n;
  }, [domains, addedDomains, existingWildcardSet]);

  const poss = possessiveCompany(companyName);
  const hasRealClassification = Boolean(data?.run && !data.run.legacy);
  const lead = hasRealClassification
    ? `${formatCount(counts.theirs || 0)} of ${formatCount(counts.all || 0)} domains are ${poss}.${
        tab === 'theirs' && startHereCount > 0
          ? ` Start with ${startHereCount === 1 ? 'this one' : `these ${formatCount(startHereCount)}`}.`
          : ''
      }`
    : `${formatCount(counts.all || 0)} consolidated root ${counts.all === 1 ? 'domain' : 'domains'}.`;

  const footerMeta =
    totalAddedCount > 0
      ? `${formatCount(totalAddedCount)} ${totalAddedCount === 1 ? 'target' : 'targets'} added`
      : 'No target added yet';

  const handleSelectTab = (nextTab) => {
    setTab(nextTab);
    setTabTouched(true);
    setOpenDomain('');
    setAskDomain('');
  };

  const handleShowMore = (groupId) => {
    setPageLimits((prev) => ({
      ...prev,
      [groupId]: (prev[groupId] || PAGE_SIZE) + PAGE_SIZE,
    }));
  };

  const handleHide = () => {
    setAddingDomains(new Set());
    setAddedDomains(new Set());
    setOpenDomain('');
    setAskDomain('');
    setQuery('');
    setTabTouched(false);
    setPageLimits({});
    setError('');
    closeFn?.();
  };

  return (
    <AppModal
      show={show}
      onHide={handleHide}
      size="xl"
      title="Choose wildcard targets"
      lead={lead}
      bodyFlush
      footerMeta={footerMeta}
      footerActions={({ requestClose }) => (
        <Button tier="primary" size="lg" onClick={requestClose}>
          Done
        </Button>
      )}
    >
      <div className="af-wc-shell">
        <div className="af-wc-top">
          <div role="group" aria-label="Whose domains to show" className="af-wc-tabs">
            {tabs.map((t) => {
              const active = tab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  aria-pressed={active}
                  className={`af-wc-tab${active ? ' is-active' : ''}`}
                  onClick={() => handleSelectTab(t.id)}
                >
                  <span className="af-wc-tab-num">{formatCount(t.count)}</span>
                  <span className="af-wc-tab-name">{t.name}</span>
                </button>
              );
            })}
          </div>

          <div className="af-wc-toolbar">
            <label className="af-wc-search">
              <svg
                aria-hidden="true"
                width="17"
                height="17"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                className="af-wc-search-icon"
              >
                <circle cx="11" cy="11" r="7" />
                <path d="M20 20l-4-4" />
              </svg>
              <input
                type="search"
                aria-label="Find a domain"
                placeholder="Find a domain"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                className="af-wc-search-input"
              />
            </label>
            <span className="af-wc-hint">{tabHint(tab, companyName)}</span>
          </div>
        </div>

        {(error || fetched.error || data?.run?.legacy || (!data?.run && domains.length > 0) || (data?.needs_certificate_search && hasRealClassification)) && (
          <div className="af-wc-banner-wrap">
            {error && (
              <Callout tone="danger" compact>
                {error}
              </Callout>
            )}
            {fetched.error && !error && (
              <Callout tone="warning" compact>
                {fetched.error}
              </Callout>
            )}
            {data?.run?.legacy && (
              <p className="af-wc-note">
                Run Investigate again to see whose these are.
              </p>
            )}
            {!data?.run && domains.length > 0 && (
              <p className="af-wc-note">
                Run Investigate to see whose these are and which to start with.
              </p>
            )}
            {data?.needs_certificate_search && hasRealClassification && (
              <p className="af-wc-note">
                Run CTL again to include certificate history in ownership proof.
              </p>
            )}
          </div>
        )}

        {fetched.loading && domains.length === 0 ? (
          <div className="af-wc-empty">Loading domains...</div>
        ) : groupedSections.length === 0 ? (
          <div className="af-wc-empty">
            {domains.length === 0
              ? 'No consolidated domains yet. Run the company domain discovery tools and consolidate the results first.'
              : query.trim()
                ? `No domains match "${query.trim()}".`
                : 'No domains in this group.'}
          </div>
        ) : (
          groupedSections.map((group) => {
            const visibleLimit = pageLimits[group.id] || PAGE_SIZE;
            const visibleRows = group.rows.slice(0, visibleLimit);
            const remaining = group.rows.length - visibleRows.length;
            const nextBatch = Math.min(PAGE_SIZE, remaining);

            return (
              <section key={group.id} className="af-wc-group" aria-label={group.name}>
                <div className="af-wc-group-head">
                  <h3 className={`af-wc-group-title${group.accent ? ' is-accent' : ''}`}>
                    {group.name}
                  </h3>
                  <span className="af-wc-group-sub">{group.sub}</span>
                </div>

                <div className="af-wc-col-head" aria-hidden="true">
                  <span className="af-wc-col-points">Points</span>
                  <span className="af-wc-col-domain">Domain, and why it&apos;s worth your time</span>
                  <span className="af-wc-col-whose">Is it theirs?</span>
                  <span className="af-wc-col-front">Front page</span>
                  <span className="af-wc-col-actions" />
                </div>

                {visibleRows.map((row) => {
                  const isAdded = Boolean(
                    row.target_id ||
                      addedDomains.has(row.domain) ||
                      existingWildcardSet.has(row.domain.toLowerCase())
                  );
                  const isAdding = addingDomains.has(row.domain);
                  const isOpen = openDomain === row.domain;
                  const isAsking = askDomain === row.domain;
                  const points = Number(row.points) || 0;
                  const pointsWidth = points > 0 ? Math.max(4, Math.min(100, points)) : 0;
                  const tone = whoseTone(row.whose);
                  const samples = Array.isArray(row.sample) ? row.sample : [];
                  const extraNames = Math.max(0, (Number(row.names_below) || 0) - samples.length);
                  const signs = Array.isArray(row.signs) ? row.signs : [];
                  const sources = Array.isArray(row.found_by)
                    ? row.found_by.map(sourceDisplayName)
                    : [];

                  const onAddClick = () => {
                    if (needsConfirmToAdd(row.whose)) {
                      setAskDomain(row.domain);
                    } else {
                      handleAddDomain(row.domain);
                    }
                  };

                  return (
                    <div
                      key={row.domain}
                      className={`af-wc-row-wrap${isOpen ? ' is-open' : ''}`}
                      data-domain={row.domain}
                    >
                      <div className="af-wc-row">
                        <div className="af-wc-col-points">
                          <span className="af-wc-points-num">
                            {points}
                            <span className="af-wc-narrow-unit"> points</span>
                          </span>
                          <span className="af-wc-points-track" aria-hidden="true">
                            <span
                              className="af-wc-points-fill"
                              style={{ width: `${pointsWidth}%` }}
                            />
                          </span>
                        </div>

                        <div className="af-wc-col-domain">
                          <span className="af-wc-domain-name">{row.domain}</span>
                          <span className="af-wc-domain-why">
                            {whyWorthYourTime(row, companyName)}
                          </span>
                        </div>

                        <div className="af-wc-col-whose">
                          <span className={`af-wc-whose-label is-${tone}`}>
                            {whoseLabel(row.whose)}
                          </span>
                          <span className="af-wc-whose-proof">
                            {primaryProofLine(row, companyName)}
                          </span>
                        </div>

                        <div className="af-wc-col-front">{frontPageText(row.front)}</div>

                        <div className="af-wc-col-actions">
                          {isAdded ? (
                            <span className="af-wc-added">
                              <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none">
                                <circle cx="12" cy="12" r="12" fill="var(--done)" />
                                <path
                                  d="M7 12.4l3.4 3.4L17.2 9"
                                  stroke="var(--done-fg)"
                                  strokeWidth="2.8"
                                  strokeLinecap="round"
                                  strokeLinejoin="round"
                                />
                              </svg>
                              Added
                            </span>
                          ) : !isAsking ? (
                            <Button
                              tier="secondary"
                              size="md"
                              busy={isAdding}
                              busyLabel="Adding…"
                              disabled={isAdding}
                              aria-label={`Add ${row.domain} as a wildcard target`}
                              onClick={onAddClick}
                            >
                              Add
                            </Button>
                          ) : null}

                          <button
                            type="button"
                            className="af-wc-expand-btn"
                            aria-expanded={isOpen}
                            aria-label={`Details of ${row.domain}`}
                            onClick={() => setOpenDomain(isOpen ? '' : row.domain)}
                          >
                            <svg
                              aria-hidden="true"
                              width="18"
                              height="18"
                              viewBox="0 0 24 24"
                              fill="none"
                              stroke="currentColor"
                              strokeWidth="2"
                              strokeLinecap="round"
                              strokeLinejoin="round"
                            >
                              <path d={isOpen ? 'M6 15l6-6 6 6' : 'M6 9l6 6 6-6'} />
                            </svg>
                          </button>
                        </div>
                      </div>

                      {isAsking && (
                        <div role="alert" className="af-wc-confirm">
                          <div className="af-wc-confirm-copy">
                            <span className="af-wc-confirm-head">
                              {confirmHeading(row.whose, companyName)}
                            </span>
                            <span className="af-wc-confirm-body">
                              Only add it if you know that you&apos;re allowed to test it.
                            </span>
                          </div>
                          <div className="af-wc-confirm-actions">
                            <Button
                              tier="secondary"
                              size="md"
                              busy={isAdding}
                              busyLabel="Adding…"
                              onClick={() => handleAddDomain(row.domain)}
                            >
                              Add anyway
                            </Button>
                            <Button
                              tier="primary"
                              size="md"
                              onClick={() => setAskDomain('')}
                            >
                              Don&apos;t add
                            </Button>
                          </div>
                        </div>
                      )}

                      {isOpen && (
                        <div className="af-wc-details">
                          <div className="af-wc-detail-col">
                            <h4 className="af-wc-detail-head">Is it theirs?</h4>
                            {signs.length > 0 ? (
                              signs.map((s, idx) => (
                                <div key={`${s.code}-${idx}`} className="af-wc-sign-row">
                                  <SignIcon says={s.says} />
                                  <span
                                    className={`af-wc-sign-text${s.says === 'neutral' ? ' is-neutral' : ''}`}
                                  >
                                    {signSentence(s, companyName)}
                                  </span>
                                </div>
                              ))
                            ) : (
                              <span className="af-wc-sample-muted">
                                {row.whose === 'unchecked'
                                  ? 'Not checked yet. Run Investigate to collect registration and site facts.'
                                  : 'No ownership signs were recorded for this domain.'}
                              </span>
                            )}
                            {sources.length > 0 && (
                              <div className="af-wc-sources">
                                {`Found by: ${sources.join(', ')}`}
                              </div>
                            )}
                          </div>

                          <div className="af-wc-detail-col">
                            <h4 className="af-wc-detail-head">
                              {`Is it worth your time? ${points} ${points === 1 ? 'point' : 'points'}`}
                            </h4>
                            {SCORE_PARTS.map((part) => {
                              const got = Number(row.parts?.[part.key]) || 0;
                              const width = Math.max(0, Math.min(100, Math.round((got / part.max) * 100)));
                              return (
                                <div
                                  key={part.key}
                                  className={`af-wc-part-row${got === 0 ? ' is-zero' : ''}`}
                                >
                                  <span>{part.label}</span>
                                  <span className="af-wc-part-track" aria-hidden="true">
                                    <span
                                      className="af-wc-part-fill"
                                      style={{ width: `${width}%` }}
                                    />
                                  </span>
                                  <span className="af-wc-part-score">
                                    {`${got} of ${part.max}`}
                                  </span>
                                </div>
                              );
                            })}
                          </div>

                          <div className="af-wc-detail-col">
                            <h4 className="af-wc-detail-head">
                              {samples.length > 0 ? 'Names below it, for example' : 'Names below it'}
                            </h4>
                            {samples.length > 0 ? (
                              <>
                                {samples.map((sub) => (
                                  <span key={sub} className="af-wc-sample-item">
                                    {sub}
                                  </span>
                                ))}
                                {extraNames > 0 && (
                                  <span className="af-wc-sample-muted">
                                    {`and ${formatCount(extraNames)} more`}
                                  </span>
                                )}
                              </>
                            ) : (
                              <span className="af-wc-sample-muted">No other names known</span>
                            )}
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}

                {remaining > 0 && (
                  <div className="af-wc-more-bar">
                    <Button
                      tier="secondary"
                      size="md"
                      onClick={() => handleShowMore(group.id)}
                    >
                      {`Show ${nextBatch} more`}
                    </Button>
                    <span className="af-wc-group-sub">
                      {`${formatCount(remaining)} more in ${group.name}`}
                    </span>
                  </div>
                )}
              </section>
            );
          })
        )}
      </div>
    </AppModal>
  );
}
