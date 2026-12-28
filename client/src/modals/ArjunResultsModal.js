import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { AppModal, DataTable, StatusPill, standardRowActions } from '../components/ui';
import { NotInScopeTag, useNotInScope } from '../components/NotInScope';
import { formatCount, formatDuration, formatTimestamp } from '../utils/formatters';

export const ArjunResultsModal = ({ show, handleClose, activeTarget, mostRecentArjunScan }) => {
  const [results, setResults] = useState([]);
  const notInScope = useNotInScope(activeTarget?.id, show);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [footerMeta, setFooterMeta] = useState('');

  const scanId = mostRecentArjunScan?.scan_id;

  const loadResults = useCallback(async () => {
    if (!scanId) return;
    setLoading(true);
    setError(null);
    try {
      const response = await fetch(`/api/arjun/results/${scanId}`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      setResults(Array.isArray(data) ? data : []);
    } catch (err) {
      console.error('Error loading Arjun results:', err);
      setError('Failed to load Arjun results.');
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  useEffect(() => {
    if (show && scanId) {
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
        confidence: r.confidence || '',
        verb_group: r.verb_group || '',
      })),
    [results]
  );

  const columns = useMemo(
    () => [
      {
        key: 'parameter_name',
        label: 'Parameter',
        type: 'text',
        mono: true,
        searchValue: (r) => `${r.parameter_name} ${r.http_method} ${r.endpoint_url}`,
      },
      { key: 'parameter_type', label: 'Where', type: 'tags', width: '110px' },
      { key: 'confidence', label: 'Confidence', type: 'tags', width: '110px' },
      { key: 'verb_group', label: 'Found by', type: 'text' },
    ],
    []
  );

  const leadParts = [];
  if (activeTarget?.scope_target) leadParts.push(activeTarget.scope_target);
  if (mostRecentArjunScan?.created_at) {
    leadParts.push(`completed ${formatTimestamp(mostRecentArjunScan.created_at)}`);
  }

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="Arjun results"
      lead={leadParts.join(' \u00b7 ') || null}
      badge={mostRecentArjunScan ? <StatusPill status={mostRecentArjunScan.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      {mostRecentArjunScan && (
        <div className="af-metric-grid mb-3">
          <div className="af-metric-cell">
            <div className="af-metric-val">
              <StatusPill status={mostRecentArjunScan.status} />
            </div>
            <div className="af-metric-label">Status</div>
          </div>
          <div className="af-metric-cell">
            <div className={`af-metric-val ${rows.length > 0 ? '' : 'is-zero'}`}>
              {formatCount(mostRecentArjunScan.parameters_found ?? rows.length)}
            </div>
            <div className="af-metric-label">Parameters</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">
              {formatDuration(mostRecentArjunScan.execution_time)}
            </div>
            <div className="af-metric-label">Duration</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">
              {formatTimestamp(mostRecentArjunScan.created_at)}
            </div>
            <div className="af-metric-label">Started</div>
          </div>
        </div>
      )}

      <DataTable
        tableId="arjun-parameters"
        noun={{ one: 'parameter', many: 'parameters' }}
        columns={columns}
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
        exportFilename="arjun-parameters"
        initialSort={{ key: 'parameter_name', dir: 'asc' }}
        onFooterMetaChange={setFooterMeta}
        empty={{
          title: 'No parameters yet',
          description: 'Run Arjun to discover hidden query and body parameters.',
        }}
      />
    </AppModal>
  );
};

export default ArjunResultsModal;
