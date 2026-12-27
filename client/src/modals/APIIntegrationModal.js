import React, { useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  PickerTable,
  SegmentedControl,
} from '../components/ui';
import { formatCount } from '../utils/formatters';

function extractScopeTargets(programData, includedData = []) {
  const targets = [];
  const relationships = programData?.relationships || {};
  const scopeRefs = relationships?.structured_scopes?.data || [];

  let structuredScopes = [];
  if (includedData && includedData.length > 0) {
    structuredScopes = includedData.filter((item) => item.type === 'structured-scope');
  } else if (scopeRefs.length > 0 && scopeRefs[0]?.attributes) {
    structuredScopes = scopeRefs;
  }

  for (const scope of structuredScopes) {
    const attrs = scope?.attributes || {};
    if (!attrs.eligible_for_submission) continue;
    const assetType = attrs.asset_type || '';
    const assetIdentifier = attrs.asset_identifier || '';
    if (!assetIdentifier) continue;

    if (assetType === 'WILDCARD') {
      targets.push({ type: 'Wildcard', scope_target: assetIdentifier, mode: 'Passive', active: false });
    } else if (assetType === 'URL') {
      const url =
        assetIdentifier.startsWith('http://') || assetIdentifier.startsWith('https://')
          ? assetIdentifier
          : `https://${assetIdentifier}`;
      targets.push({ type: 'URL', scope_target: url, mode: 'Passive', active: false });
    }
  }
  return targets;
}

function Stepper({ step }) {
  const steps = [
    { id: 1, label: 'Choose programs' },
    { id: 2, label: 'Review' },
  ];
  return (
    <ol className="af-stepper" aria-label="Import progress">
      {steps.map((s, idx) => {
        const done = step > s.id;
        const active = step === s.id;
        return (
          <React.Fragment key={s.id}>
            <li
              className={`af-stepper-item${active ? ' is-active' : ''}${done ? ' is-done' : ''}`}
              aria-current={active ? 'step' : undefined}
            >
              <span className="af-stepper-num">
                {done ? <i className="bi bi-check2" aria-hidden="true" /> : s.id}
              </span>
              <span>{s.label}</span>
            </li>
            {idx < steps.length - 1 && (
              <li className="af-stepper-sep" aria-hidden="true">/</li>
            )}
          </React.Fragment>
        );
      })}
    </ol>
  );
}

export default function APIIntegrationModal({
  show,
  handleClose,
  onHide,
  onSuccess,
  showBackButton = false,
  onBackClick = null,
}) {
  const closeFn = onHide || handleClose;

  const [apiKey, setApiKey] = useState('');
  const [isTestingKey, setIsTestingKey] = useState(false);
  const [keyTestResult, setKeyTestResult] = useState(null);
  const [isKeyValid, setIsKeyValid] = useState(false);

  const [searchMode, setSearchMode] = useState('name');
  const [programName, setProgramName] = useState('');
  const [isSearching, setIsSearching] = useState(false);
  const [searchError, setSearchError] = useState('');

  const [randomCriteria, setRandomCriteria] = useState({
    offersBounty: 'any',
    acceptsSubmissions: 'yes',
  });
  const [isLoadingRandom, setIsLoadingRandom] = useState(false);

  const [programs, setPrograms] = useState([]);
  const [programsPage, setProgramsPage] = useState(1);
  const [hasMorePrograms, setHasMorePrograms] = useState(false);
  const [isLoadingPrograms, setIsLoadingPrograms] = useState(false);
  const [selectedPrograms, setSelectedPrograms] = useState(() => new Set());
  const [bountyFilter, setBountyFilter] = useState('');
  const [submissionsFilter, setSubmissionsFilter] = useState('');

  const [step, setStep] = useState(1);
  const [parsedTargets, setParsedTargets] = useState([]);
  const [selectedTargets, setSelectedTargets] = useState(() => new Set());
  const [isImporting, setIsImporting] = useState(false);
  const [importResult, setImportResult] = useState(null);

  const openReviewStep = (targets) => {
    const unique = Array.from(new Map(targets.map((t) => [t.scope_target, t])).values());
    const withIds = unique.map((t, idx) => ({ ...t, id: `target-${idx}` }));
    setParsedTargets(withIds);
    setSelectedTargets(new Set(withIds.map((t) => t.id)));
    setStep(2);
  };

  const testApiKey = async () => {
    if (!apiKey.trim()) {
      setKeyTestResult({ success: false, message: 'Enter an API key.' });
      return;
    }
    if (!apiKey.includes(':')) {
      setKeyTestResult({ success: false, message: 'Invalid format. Use username:token.' });
      return;
    }
    setIsTestingKey(true);
    setKeyTestResult(null);
    try {
      const response = await fetch('/api/api/hackerone/test-key', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key: apiKey }),
      });
      const data = await response.json();
      if (data.success) {
        setKeyTestResult({ success: true, message: 'API key is valid.' });
        setIsKeyValid(true);
      } else {
        setKeyTestResult({ success: false, message: data.message || 'Invalid API credentials.' });
        setIsKeyValid(false);
      }
    } catch (error) {
      setKeyTestResult({ success: false, message: `Connection error: ${error.message}` });
      setIsKeyValid(false);
    } finally {
      setIsTestingKey(false);
    }
  };

  const searchByProgramName = async () => {
    if (!programName.trim() || !isKeyValid) return;
    setIsSearching(true);
    setSearchError('');
    try {
      let response = await fetch(
        `/api/api/hackerone/program?handle=${encodeURIComponent(programName.trim())}`,
        { headers: { 'X-HackerOne-API-Key': apiKey } }
      );
      if (response.status === 404) {
        const searchName = programName.trim().toLowerCase();
        const programsResponse = await fetch('/api/api/hackerone/programs?page[size]=100', {
          headers: { 'X-HackerOne-API-Key': apiKey },
        });
        if (programsResponse.status === 200) {
          const programsData = await programsResponse.json();
          const matched = (programsData.data || []).find(
            (p) =>
              p.attributes?.handle?.toLowerCase() === searchName ||
              p.attributes?.name?.toLowerCase() === searchName
          );
          if (matched) {
            response = await fetch(
              `/api/api/hackerone/program?handle=${encodeURIComponent(matched.attributes.handle)}`,
              { headers: { 'X-HackerOne-API-Key': apiKey } }
            );
          } else {
            setSearchError(`Program "${programName}" not found.`);
            return;
          }
        } else {
          setSearchError(`Program "${programName}" not found.`);
          return;
        }
      }
      if (response.status === 200) {
        const data = await response.json();
        const targets = extractScopeTargets(data.data || data, data.included || []);
        if (targets.length === 0) {
          setSearchError('No eligible scope targets found for this program.');
        } else {
          openReviewStep(targets);
        }
      } else {
        setSearchError(`API error: HTTP ${response.status}`);
      }
    } catch (err) {
      setSearchError(err.message);
    } finally {
      setIsSearching(false);
    }
  };

  const fetchRandomProgram = async () => {
    if (!isKeyValid) return;
    setIsLoadingRandom(true);
    setSearchError('');
    try {
      const response = await fetch('/api/api/hackerone/programs?page[size]=100', {
        headers: { 'X-HackerOne-API-Key': apiKey },
      });
      if (response.status !== 200) {
        setSearchError(`API error: HTTP ${response.status}`);
        return;
      }
      const data = await response.json();
      let eligible = data.data || [];
      if (randomCriteria.offersBounty === 'yes') {
        eligible = eligible.filter((p) => p.attributes?.offers_bounties === true);
      } else if (randomCriteria.offersBounty === 'no') {
        eligible = eligible.filter((p) => p.attributes?.offers_bounties === false);
      }
      if (randomCriteria.acceptsSubmissions === 'yes') {
        eligible = eligible.filter((p) => p.attributes?.submission_state === 'open');
      }
      if (eligible.length === 0) {
        setSearchError('No programs match your criteria.');
        return;
      }
      const randomProgram = eligible[Math.floor(Math.random() * eligible.length)];
      const handle = randomProgram.attributes?.handle;
      const detailResponse = await fetch(
        `/api/api/hackerone/program?handle=${encodeURIComponent(handle)}`,
        { headers: { 'X-HackerOne-API-Key': apiKey } }
      );
      if (detailResponse.status === 200) {
        const detailData = await detailResponse.json();
        const targets = extractScopeTargets(detailData.data || detailData, detailData.included || []);
        if (targets.length === 0) {
          setSearchError('Selected program has no eligible scope targets. Try again.');
        } else {
          openReviewStep(targets);
        }
      }
    } catch (err) {
      setSearchError(err.message);
    } finally {
      setIsLoadingRandom(false);
    }
  };

  const fetchProgramsPage = async (pageNum, append = false) => {
    if (!isKeyValid) return;
    setIsLoadingPrograms(true);
    setSearchError('');
    try {
      const response = await fetch(
        `/api/api/hackerone/programs?page[number]=${pageNum}&page[size]=100`,
        { headers: { 'X-HackerOne-API-Key': apiKey } }
      );
      if (response.status !== 200) {
        setSearchError(`API error: HTTP ${response.status}`);
        return;
      }
      const data = await response.json();
      const batch = data.data || [];
      setPrograms((prev) => (append ? [...prev, ...batch] : batch));
      setProgramsPage(pageNum);
      setHasMorePrograms(batch.length === 100);
    } catch (err) {
      setSearchError(err.message);
    } finally {
      setIsLoadingPrograms(false);
    }
  };

  const handleLoadSelectedPrograms = async () => {
    if (selectedPrograms.size === 0) return;
    setIsLoadingPrograms(true);
    setSearchError('');
    try {
      const allTargets = [];
      const selectedList = programs.filter((p) => selectedPrograms.has(String(p.id)));
      for (const program of selectedList) {
        const handle = program.attributes?.handle;
        if (!handle) continue;
        // eslint-disable-next-line no-await-in-loop
        const response = await fetch(
          `/api/api/hackerone/program?handle=${encodeURIComponent(handle)}`,
          { headers: { 'X-HackerOne-API-Key': apiKey } }
        );
        if (response.status === 200) {
          // eslint-disable-next-line no-await-in-loop
          const data = await response.json();
          allTargets.push(...extractScopeTargets(data.data || data, data.included || []));
        }
      }
      if (allTargets.length === 0) {
        setSearchError('No eligible scope targets found in the selected programs.');
      } else {
        openReviewStep(allTargets);
      }
    } catch (err) {
      setSearchError(err.message);
    } finally {
      setIsLoadingPrograms(false);
    }
  };

  const handleConfirmImport = async () => {
    const targetsToImport = parsedTargets.filter((t) => selectedTargets.has(t.id));
    if (targetsToImport.length === 0) return;
    setIsImporting(true);
    setSearchError('');
    setImportResult(null);
    try {
      let successCount = 0;
      let failCount = 0;
      let existingCount = 0;
      const errors = [];
      for (const target of targetsToImport) {
        try {
          const { id, ...payload } = target;
          // eslint-disable-next-line no-await-in-loop
          const response = await fetch('/api/scopetarget/add', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          });
          if (response.ok) successCount += 1;
          else if (response.status === 409) existingCount += 1;
          else {
            failCount += 1;
            // eslint-disable-next-line no-await-in-loop
            errors.push(`${target.scope_target}: ${(await response.text()) || response.status}`);
          }
        } catch (err) {
          failCount += 1;
          errors.push(`${target.scope_target}: ${err.message}`);
        }
      }
      setImportResult({
        total: targetsToImport.length,
        success: successCount,
        existing: existingCount,
        failed: failCount,
        errors: errors.slice(0, 5),
      });
      setStep(1);
      setParsedTargets([]);
      setSelectedTargets(new Set());
      onSuccess?.({ imported_targets: successCount });
    } catch (err) {
      setSearchError(`Import failed: ${err.message}`);
    } finally {
      setIsImporting(false);
    }
  };

  const handleReset = () => {
    setProgramName('');
    setSearchError('');
    setPrograms([]);
    setProgramsPage(1);
    setHasMorePrograms(false);
    setSelectedPrograms(new Set());
    setBountyFilter('');
    setSubmissionsFilter('');
    setStep(1);
    setParsedTargets([]);
    setSelectedTargets(new Set());
    setImportResult(null);
  };

  const handleModalClose = () => {
    if (isImporting) return;
    handleReset();
    setSearchMode('name');
    setApiKey('');
    setIsKeyValid(false);
    setKeyTestResult(null);
    closeFn?.();
  };

  const filteredPrograms = useMemo(() => {
    return programs.filter((p) => {
      if (bountyFilter === 'yes' && !p.attributes?.offers_bounties) return false;
      if (bountyFilter === 'no' && p.attributes?.offers_bounties) return false;
      if (submissionsFilter === 'open' && p.attributes?.submission_state !== 'open') return false;
      if (submissionsFilter === 'closed' && p.attributes?.submission_state === 'open') return false;
      return true;
    });
  }, [programs, bountyFilter, submissionsFilter]);

  const programFacets = useMemo(
    () => [
      {
        key: 'bounty',
        label: 'Offers bounty',
        kind: 'select',
        value: bountyFilter,
        onChange: setBountyFilter,
        options: [
          { value: '', label: 'Any bounty' },
          { value: 'yes', label: 'Offers bounty' },
          { value: 'no', label: 'No bounty' },
        ],
      },
      {
        key: 'submissions',
        label: 'Accepts submissions',
        kind: 'select',
        value: submissionsFilter,
        onChange: setSubmissionsFilter,
        options: [
          { value: '', label: 'Any submission state' },
          { value: 'open', label: 'Open' },
          { value: 'closed', label: 'Closed' },
        ],
      },
    ],
    [bountyFilter, submissionsFilter]
  );

  const programColumns = useMemo(
    () => [
      {
        key: 'name',
        label: 'Program',
        accessor: (p) => p.attributes?.name || '',
        searchValue: (p) => `${p.attributes?.name || ''} ${p.attributes?.handle || ''}`,
        render: (p) => (
          <div>
            <div>{p.attributes?.name}</div>
            <div className="af-a5-hint">@{p.attributes?.handle}</div>
          </div>
        ),
      },
      {
        key: 'bounty',
        label: 'Offers bounty',
        accessor: (p) => (p.attributes?.offers_bounties ? 'Yes' : 'No'),
        render: (p) => (
          <span className={`af-a5-tag${p.attributes?.offers_bounties ? ' is-success' : ''}`}>
            {p.attributes?.offers_bounties ? 'Yes' : 'No'}
          </span>
        ),
      },
      {
        key: 'submissions',
        label: 'Submissions',
        accessor: (p) => (p.attributes?.submission_state === 'open' ? 'Open' : 'Closed'),
        render: (p) => (
          <span className={`af-a5-tag${p.attributes?.submission_state === 'open' ? ' is-success' : ''}`}>
            {p.attributes?.submission_state === 'open' ? 'Open' : 'Closed'}
          </span>
        ),
      },
    ],
    []
  );

  const reviewColumns = useMemo(
    () => [
      { key: 'scope_target', label: 'Scope target', type: 'text', mono: true },
      {
        key: 'type',
        label: 'Type',
        render: (t) => <span className="af-a5-tag">{t.type}</span>,
      },
    ],
    []
  );

  const selectedCount = step === 2 ? selectedTargets.size : selectedPrograms.size;
  const footerMeta =
    step === 2
      ? `${formatCount(selectedTargets.size)} selected`
      : searchMode === 'browse' && selectedPrograms.size > 0
        ? `${formatCount(selectedPrograms.size)} programs selected`
        : 'HackerOne API';

  return (
    <AppModal
      show={show}
      onHide={handleModalClose}
      size="lg"
      title="Connect HackerOne"
      lead="Import eligible Wildcard and URL targets directly from HackerOne programs."
      tools={<Stepper step={step} />}
      footerMeta={footerMeta}
      footerActions={
        step === 2 ? (
          <>
            <Button
              tier="primary"
              size="lg"
              busy={isImporting}
              busyLabel="Importing…"
              disabled={selectedTargets.size === 0 || isImporting}
              onClick={handleConfirmImport}
            >
              Import {formatCount(selectedTargets.size)} {selectedTargets.size === 1 ? 'target' : 'targets'}
            </Button>
            <Button
              tier="secondary"
              size="lg"
              disabled={isImporting}
              onClick={() => {
                setStep(1);
                setParsedTargets([]);
                setSelectedTargets(new Set());
              }}
            >
              Back
            </Button>
            <Button tier="link" size="lg" disabled={isImporting} onClick={handleModalClose}>
              Cancel
            </Button>
          </>
        ) : (
          <>
            {searchMode === 'browse' && programs.length > 0 && (
              <Button
                tier="primary"
                size="lg"
                busy={isLoadingPrograms}
                busyLabel="Loading scope…"
                disabled={selectedPrograms.size === 0 || isLoadingPrograms}
                onClick={handleLoadSelectedPrograms}
              >
                Review {formatCount(selectedPrograms.size)} {selectedPrograms.size === 1 ? 'program' : 'programs'}
              </Button>
            )}
            {showBackButton && onBackClick && (
              <Button tier="secondary" size="lg" onClick={onBackClick}>
                Back
              </Button>
            )}
            <Button tier="link" size="lg" onClick={handleModalClose}>
              Cancel
            </Button>
          </>
        )
      }
    >
      <div className="af-form-stack">
        {importResult && (
          <Callout tone={importResult.failed > 0 ? 'warning' : 'success'} compact>
            <strong>Import complete.</strong> Imported {importResult.success} of {importResult.total}{' '}
            targets.
            {importResult.existing > 0 && ` Already added: ${importResult.existing}.`}
            {importResult.errors.length > 0 && (
              <ul className="af-drawer-md-list mt-1 mb-0">
                {importResult.errors.map((e, idx) => (
                  <li key={idx}>{e}</li>
                ))}
              </ul>
            )}
          </Callout>
        )}

        {step === 1 ? (
          <>
            <div className="af-a5-card">
              <strong className="af-a5-card-title">HackerOne API key</strong>
              <div className="af-a5-inline">
                <Form.Control
                  type="password"
                  size="sm"
                  style={{ flex: '1 1 16rem' }}
                  placeholder="username:token"
                  value={apiKey}
                  onChange={(e) => {
                    setApiKey(e.target.value);
                    setIsKeyValid(false);
                    setKeyTestResult(null);
                  }}
                />
                <Button
                  tier={keyTestResult?.success ? 'secondary' : 'primary'}
                  size="sm"
                  busy={isTestingKey}
                  busyLabel="Testing…"
                  disabled={isTestingKey || !apiKey.trim()}
                  onClick={testApiKey}
                >
                  {keyTestResult?.success ? 'Key verified' : 'Test key'}
                </Button>
              </div>
              {keyTestResult && (
                <div className="af-a5-hint">{keyTestResult.message}</div>
              )}
            </div>

            <SegmentedControl
              label="Program selection method"
              value={searchMode}
              onChange={(next) => {
                setSearchMode(next);
                setSearchError('');
              }}
              options={[
                { value: 'name', label: 'Search by name' },
                { value: 'random', label: 'Random program' },
                { value: 'browse', label: 'Browse all' },
              ]}
            />

            {searchMode === 'name' && (
              <div className="af-a5-stack">
                <Form.Label htmlFor="af-h1-handle" className="af-a5-muted mb-0">
                  Program handle
                </Form.Label>
                <div className="af-a5-inline">
                  <Form.Control
                    id="af-h1-handle"
                    size="sm"
                    style={{ flex: '1 1 16rem' }}
                    placeholder="e.g. security, gitlab, shopify"
                    value={programName}
                    onChange={(e) => setProgramName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && isKeyValid && !isSearching) searchByProgramName();
                    }}
                  />
                  <Button
                    tier="primary"
                    size="sm"
                    busy={isSearching}
                    busyLabel="Searching…"
                    disabled={!isKeyValid || isSearching || !programName.trim()}
                    onClick={searchByProgramName}
                  >
                    Search
                  </Button>
                </div>
              </div>
            )}

            {searchMode === 'random' && (
              <div className="af-a5-stack">
                <div className="af-a5-form-grid">
                  <div>
                    <Form.Label htmlFor="af-h1-bounty" className="af-a5-muted mb-1">Offers bounty</Form.Label>
                    <Form.Select
                      id="af-h1-bounty"
                      size="sm"
                      value={randomCriteria.offersBounty}
                      onChange={(e) => setRandomCriteria({ ...randomCriteria, offersBounty: e.target.value })}
                    >
                      <option value="any">Any</option>
                      <option value="yes">Yes</option>
                      <option value="no">No</option>
                    </Form.Select>
                  </div>
                  <div>
                    <Form.Label htmlFor="af-h1-sub" className="af-a5-muted mb-1">Accepts submissions</Form.Label>
                    <Form.Select
                      id="af-h1-sub"
                      size="sm"
                      value={randomCriteria.acceptsSubmissions}
                      onChange={(e) =>
                        setRandomCriteria({ ...randomCriteria, acceptsSubmissions: e.target.value })
                      }
                    >
                      <option value="any">Any</option>
                      <option value="yes">Yes (open)</option>
                      <option value="no">No (closed)</option>
                    </Form.Select>
                  </div>
                </div>
                <div>
                  <Button
                    tier="primary"
                    size="sm"
                    busy={isLoadingRandom}
                    busyLabel="Finding program…"
                    disabled={!isKeyValid || isLoadingRandom}
                    onClick={fetchRandomProgram}
                  >
                    Find random program
                  </Button>
                </div>
              </div>
            )}

            {searchMode === 'browse' && (
              <div className="af-a5-stack">
                {programs.length === 0 ? (
                  <div>
                    <Button
                      tier="primary"
                      size="sm"
                      busy={isLoadingPrograms}
                      busyLabel="Loading programs…"
                      disabled={!isKeyValid || isLoadingPrograms}
                      onClick={() => fetchProgramsPage(1, false)}
                    >
                      Load programs
                    </Button>
                  </div>
                ) : (
                  <DataTable
                    tableId="h1-programs-browser"
                    noun={{ one: 'program', many: 'programs' }}
                    columns={programColumns}
                    rows={filteredPrograms}
                    rowKey={(p) => String(p.id)}
                    filter={{ preset: 'faceted', facets: programFacets }}
                    searchable
                    searchPlaceholder="Filter programs…"
                    hasExternalFilters={Boolean(bountyFilter || submissionsFilter)}
                    onClearExternalFilters={() => {
                      setBountyFilter('');
                      setSubmissionsFilter('');
                    }}
                    selectable
                    selectedKeys={selectedPrograms}
                    onSelectionChange={setSelectedPrograms}
                    pagination={{
                      total: programs.length,
                      shown: filteredPrograms.length,
                      hasMore: hasMorePrograms,
                      loadingMore: isLoadingPrograms,
                      onLoadMore: () => fetchProgramsPage(programsPage + 1, true),
                    }}
                    maxHeight="38vh"
                  />
                )}
              </div>
            )}
          </>
        ) : (
          <PickerTable
            tableId="h1-review-targets"
            noun={{ one: 'target', many: 'targets' }}
            rows={parsedTargets}
            columns={reviewColumns}
            rowKey={(t) => t.id}
            selection={selectedTargets}
            onSelectionChange={setSelectedTargets}
            searchPlaceholder="Filter targets…"
            maxHeight="44vh"
          />
        )}

        {searchError && <Callout tone="danger" compact>{searchError}</Callout>}
      </div>
    </AppModal>
  );
}
