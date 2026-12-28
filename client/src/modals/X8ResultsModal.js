import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AppModal,
  Callout,
  DataTable,
  ErrorBanner,
  SecretText,
  StatusPill,
  Tabs,
  standardRowActions,
} from '../components/ui';
import { NotInScopeTag, useNotInScope } from '../components/NotInScope';
import { formatCount, formatDuration, formatTimestamp } from '../utils/formatters';

export const X8ResultsModal = ({ show, handleClose, activeTarget, mostRecentX8Scan }) => {
  const [results, setResults] = useState([]);
  const notInScope = useNotInScope(activeTarget?.id, show);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [detail, setDetail] = useState(null);
  const [activeTab, setActiveTab] = useState('parameters');
  const [footerMeta, setFooterMeta] = useState('');

  const scanId = mostRecentX8Scan?.scan_id;

  const loadResults = useCallback(async () => {
    if (!scanId) return;
    setLoading(true);
    setError(null);
    try {
      const response = await fetch(`/api/x8/results/${scanId}`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      setResults(Array.isArray(data) ? data : []);

      const statusRes = await fetch(`/api/x8/status/${scanId}`);
      if (statusRes.ok) {
        const status = await statusRes.json();
        let groups = [];
        try {
          groups = JSON.parse(status.result || '{}').groups || [];
        } catch {
          groups = [];
        }
        let legacyError = status.error || '';
        if (legacyError.trim().startsWith('{')) {
          try {
            const parsed = JSON.parse(legacyError);
            if (parsed.groups) {
              if (groups.length === 0) groups = parsed.groups;
              legacyError = '';
            }
          } catch {
            // Keep original error text
          }
        }
        setDetail({
          groups: Array.isArray(groups) ? groups : [],
          error: legacyError,
          command: status.command || '',
          stdout: status.stdout || '',
        });
      }
    } catch (err) {
      console.error('Error loading x8 results:', err);
      setError('Failed to load x8 results.');
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  useEffect(() => {
    if (show && scanId) {
      setActiveTab('parameters');
      loadResults();
    }
  }, [show, scanId, loadResults]);

  const rows = useMemo(
    () =>
      results.map((r, idx) => ({
        id: r.id ?? `${r.http_method || 'GET'}-${r.endpoint_url || ''}-${r.parameter_name || ''}-${idx}`,
        endpointGroup: `${r.http_method || 'GET'} ${r.endpoint_url || ''}`.trim(),
        http_method: r.http_method || 'GET',
        endpoint_url: r.endpoint_url || '',
        parameter_name: r.parameter_name || '',
        parameter_type: r.parameter_type || '',
        example_value: r.example_value || 'random',
        detection_reason: r.detection_reason || '',
        confidence: r.confidence || '',
        verb_group: r.verb_group || '',
      })),
    [results]
  );

  const passRows = useMemo(
    () =>
      (detail?.groups || []).map((g, idx) => ({
        id: `${g.label || 'pass'}-${idx}`,
        label: g.label || '',
        endpoints: Number(g.endpoints || 0),
        found: Number(g.found || 0),
        failed: Boolean(g.failed),
        outcome: g.failed ? `Failed: ${g.detail || 'error'}` : g.detail || 'Completed',
      })),
    [detail]
  );

  const hasFailedPass = useMemo(() => passRows.some((p) => p.failed), [passRows]);

  const paramColumns = useMemo(
    () => [
      {
        key: 'parameter_name',
        label: 'Parameter',
        type: 'text',
        mono: true,
        searchValue: (r) => `${r.parameter_name} ${r.http_method} ${r.endpoint_url} ${r.example_value}`,
      },
      { key: 'parameter_type', label: 'Where', type: 'tags', width: '100px' },
      { key: 'example_value', label: 'Value', type: 'text', mono: true },
      { key: 'detection_reason', label: 'Why', type: 'text', wrap: true },
      { key: 'confidence', label: 'Confidence', type: 'tags', width: '105px' },
      { key: 'verb_group', label: 'Found by', type: 'text', defaultHidden: true },
    ],
    []
  );

  const passColumns = useMemo(
    () => [
      { key: 'label', label: 'Pass', type: 'text' },
      { key: 'endpoints', label: 'Endpoints', type: 'count', width: '110px' },
      { key: 'found', label: 'Found', type: 'count', width: '90px' },
      { key: 'outcome', label: 'Outcome', type: 'text', wrap: true },
    ],
    []
  );

  const tabs = useMemo(
    () => [
      { key: 'parameters', label: 'Parameters', count: rows.length },
      { key: 'passes', label: 'Passes', count: passRows.length },
    ],
    [rows.length, passRows.length]
  );

  const leadParts = [];
  if (activeTarget?.scope_target) leadParts.push(activeTarget.scope_target);
  if (mostRecentX8Scan?.created_at) {
    leadParts.push(`completed ${formatTimestamp(mostRecentX8Scan.created_at)}`);
  }

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="x8 results"
      lead={leadParts.join(' \u00b7 ') || null}
      badge={mostRecentX8Scan ? <StatusPill status={mostRecentX8Scan.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
      tabs={
        <Tabs
          tabs={tabs}
          active={activeTab}
          onChange={setActiveTab}
          ariaLabel="x8 result views"
        />
      }
    >
      {mostRecentX8Scan && (
        <div className="af-metric-grid mb-3">
          <div className="af-metric-cell">
            <div className="af-metric-val">
              <StatusPill status={mostRecentX8Scan.status} />
            </div>
            <div className="af-metric-label">Status</div>
          </div>
          <div className="af-metric-cell">
            <div className={`af-metric-val ${rows.length > 0 ? '' : 'is-zero'}`}>
              {formatCount(mostRecentX8Scan.parameters_found ?? rows.length)}
            </div>
            <div className="af-metric-label">Parameters</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">
              {formatDuration(mostRecentX8Scan.execution_time)}
            </div>
            <div className="af-metric-label">Duration</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">
              {formatTimestamp(mostRecentX8Scan.created_at)}
            </div>
            <div className="af-metric-label">Started</div>
          </div>
        </div>
      )}

      {detail?.error && <ErrorBanner error={detail.error} />}

      {hasFailedPass && (
        <Callout tone="warning" compact className="mb-3">
          Some passes failed. Open the Passes tab to inspect each pass and its error output.
        </Callout>
      )}

      {activeTab === 'parameters' ? (
        <DataTable
          tableId="x8-parameters"
          noun={{ one: 'parameter', many: 'parameters' }}
          columns={paramColumns}
          rows={rows}
          rowKey={(r) => r.id}
          status={loading ? 'loading' : error ? 'error' : 'ready'}
          error={error}
          onRetry={loadResults}
          filter={{
            preset: 'simple',
            placeholder: 'Filter endpoints or parameters... (-term to exclude)',
          }}
          groupBy={{
            key: (r) => r.endpointGroup,
            exportColumn: { key: 'endpointGroup', label: 'Endpoint', accessor: (r) => r.endpointGroup },
            label: (groupId, groupRows) => (
              <>
                <span className="af-mono">{groupId}</span>
                {notInScope(groupRows[0]?.endpoint_url) && <NotInScopeTag />}
                {' \u00b7 '}
                <span style={{ color: 'var(--text-tertiary)' }}>
                  {formatCount(groupRows.length)} {groupRows.length === 1 ? 'parameter' : 'parameters'}
                </span>
              </>
            ),
          }}
          rowActions={standardRowActions({
            copy: (r) => r.parameter_name,
            url: (r) => r.endpoint_url,
          })}
          copyAccessor={(r) => `${r.endpointGroup} ${r.parameter_name}`.trim()}
          exportFilename="x8-parameters"
          initialSort={{ key: 'parameter_name', dir: 'asc' }}
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No parameters yet',
            description:
              'No hidden parameters were stored for this run. Check the Passes tab to verify each pass ran.',
          }}
        />
      ) : (
        <div className="d-flex flex-column gap-3">
          <DataTable
            tableId="x8-passes"
            noun={{ one: 'pass', many: 'passes' }}
            columns={passColumns}
            rows={passRows}
            rowKey={(r) => r.id}
            status={loading ? 'loading' : error ? 'error' : 'ready'}
            error={error}
            onRetry={loadResults}
            filter={{ preset: 'simple', placeholder: 'Filter passes... (-term to exclude)' }}
            exportFilename="x8-passes"
            onFooterMetaChange={setFooterMeta}
            empty={{
              title: 'No pass details yet',
              description: 'Run x8 to record per-pass endpoint counts and outcomes.',
            }}
          />
          {detail?.command && (
            <div>
              <div className="af-section-eyebrow mb-1">Command</div>
              <SecretText text={detail.command} variant="well" />
            </div>
          )}
        </div>
      )}
    </AppModal>
  );
};

export default X8ResultsModal;
