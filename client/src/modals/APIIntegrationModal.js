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
import { importScopeTargets } from '../utils/addChildTarget';
import { countOf, formatCount } from '../utils/formatters';
import { findProgram, hackerOnePage, isLastPage, readProgram, testHackerOneKey } from '../utils/hackerOne';
import { assetsOfProgram, readHackerOneAssets } from '../utils/scopeImport';
import SkippedEntries, { CoveredWarning } from './SkippedEntries';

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
  const [skipped, setSkipped] = useState([]);
  const [selectedTargets, setSelectedTargets] = useState(() => new Set());
  const [isImporting, setIsImporting] = useState(false);
  const [importResult, setImportResult] = useState(null);

  const openReviewStep = (assets, whenEmpty) => {
    const { targets, skipped: leftOut } = readHackerOneAssets(assets);
    if (targets.length === 0 && leftOut.length === 0) {
      setSearchError(whenEmpty);
      return;
    }
    const withIds = targets.map((t, idx) => ({ ...t, id: `target-${idx}` }));
    setSkipped(leftOut);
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
    const result = await testHackerOneKey(apiKey);
    setKeyTestResult(result.success ? { success: true, message: 'API key is valid.' } : result);
    setIsKeyValid(result.success);
    setIsTestingKey(false);
  };

  const searchByProgramName = async () => {
    const name = programName.trim();
    if (!name || !isKeyValid) return;
    setIsSearching(true);
    setSearchError('');
    try {
      const program = await findProgram(name, apiKey);
      if (program) openReviewStep(assetsOfProgram(program), 'This program lists no scope.');
      else setSearchError(`Program "${name}" not found.`);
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
      let eligible = (await hackerOnePage(apiKey, 1)).data;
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
      const assets = assetsOfProgram(await readProgram(randomProgram.attributes?.handle, apiKey));
      if (readHackerOneAssets(assets).targets.length === 0) {
        setSearchError('Selected program has no eligible scope targets. Try again.');
      } else {
        openReviewStep(assets);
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
      const batch = (await hackerOnePage(apiKey, pageNum)).data;
      setPrograms((prev) => (append ? [...prev, ...batch] : batch));
      setProgramsPage(pageNum);
      setHasMorePrograms(!isLastPage(batch));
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
      const assets = [];
      const handles = programs
        .filter((p) => selectedPrograms.has(String(p.id)))
        .map((p) => p.attributes?.handle)
        .filter(Boolean);
      for (const handle of handles) {
        // eslint-disable-next-line no-await-in-loop
        assets.push(...assetsOfProgram(await readProgram(handle, apiKey).catch((err) => {
          throw new Error(`${handle}: ${err.message}`);
        })));
      }
      openReviewStep(assets, 'The selected programs list no scope.');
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
      const result = await importScopeTargets(targetsToImport.map(({ id, ...payload }) => payload));
      setImportResult(result);
      setStep(1);
      setParsedTargets([]);
      setSelectedTargets(new Set());
      onSuccess?.({ imported_targets: result.success, first_target_id: result.firstId });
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
        ? countOf(selectedPrograms.size, 'programs selected')
        : 'HackerOne API';

  return (
    <AppModal
      show={show}
      onHide={handleModalClose}
      size="lg"
      title="Connect HackerOne"
      dirty={!importResult && [apiKey, programName].some((text) => text.trim() !== '')}
      lead="Import eligible Wildcard and URL targets directly from HackerOne programs."
      tools={<Stepper step={step} />}
      footerMeta={footerMeta}
      footerActions={({ requestClose }) => (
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
            <Button tier="link" size="lg" disabled={isImporting} onClick={requestClose}>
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
            <Button tier="link" size="lg" onClick={requestClose}>
              Cancel
            </Button>
          </>
        )
      )}
    >
      <div className="af-form-stack">
        {importResult && (
          <Callout tone={importResult.failed > 0 ? 'warning' : 'success'} compact>
            <strong>Import complete.</strong> Imported {importResult.success} of {importResult.total}{' '}
            targets.
            {importResult.alreadyAdded > 0
              && ` ${formatCount(importResult.alreadyAdded)} ${importResult.alreadyAdded === 1 ? 'was' : 'were'} already in your target list.`}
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
          <>
            <CoveredWarning entries={skipped} />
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
            <SkippedEntries tableId="h1-review-skipped" entries={skipped} />
          </>
        )}

        {searchError && <Callout tone="danger" compact>{searchError}</Callout>}
      </div>
    </AppModal>
  );
}
