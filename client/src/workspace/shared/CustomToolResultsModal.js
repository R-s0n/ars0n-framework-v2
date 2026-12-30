import React, { useMemo, useState } from 'react';
import { AppModal, Button, Callout, DataTable, StatusPill } from '../../components/ui';
import { formatTimestamp, formatCount } from '../../utils/formatters';
import { givesLabel, shortDigest } from './customToolHelpers';

function statusToneFor(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'success') return 'success';
  if (s === 'partial') return 'warning';
  if (s === 'error' || s === 'failed') return 'danger';
  if (s === 'running' || s === 'pending') return 'info';
  return 'neutral';
}

/**
 * Results modal for one custom tool run: plain DataTable (search, copy, export)
 * plus a "What it printed" tab showing raw stdout, stderr, command, and digest.
 * Tool results are displayed verbatim with no filtering and no added warnings (BUILD.md section 1).
 */
export function CustomToolResultsModal({ show, onHide, run, loading = false, error = '' }) {
  const [tab, setTab] = useState('results'); // 'results' | 'raw'

  const rows = useMemo(
    () => (Array.isArray(run?.items) ? run.items.map((value, idx) => ({ id: `${idx}`, value })) : []),
    [run]
  );

  const columns = useMemo(
    () => [
      {
        key: 'value',
        label: givesLabel(run?.gives) || 'Result',
        type: 'code',
        accessor: (r) => r.value,
      },
    ],
    [run?.gives]
  );

  const title = run
    ? `${run.tool_name || run.tool_slug} results (v${run.tool_version || 1})`
    : 'Tool results';

  return (
    <AppModal
      show={show}
      onHide={onHide}
      title={title}
      size="lg"
      footer={<Button tier="secondary" size="md" onClick={onHide}>Close</Button>}
    >
      {error && <Callout tone="danger" compact>{error}</Callout>}
      {run && (
        <div className="d-flex flex-column gap-3">
          <div className="d-flex flex-wrap align-items-center justify-content-between gap-2">
            <div className="d-flex flex-wrap align-items-center gap-2">
              <StatusPill status={run.status} tone={statusToneFor(run.status)} />
              <span className="af-ct-muted">
                {`${formatCount(rows.length)} ${rows.length === 1 ? 'result' : 'results'}`}
              </span>
              {run.execution_time && <span className="af-ct-muted">{run.execution_time}</span>}
              {run.created_at && <span className="af-ct-muted">{formatTimestamp(run.created_at)}</span>}
            </div>
            <div className="af-ct-tabs" role="tablist" aria-label="Result view">
              <button
                type="button"
                role="tab"
                aria-selected={tab === 'results'}
                className={`af-ct-tab${tab === 'results' ? ' is-active' : ''}`}
                onClick={() => setTab('results')}
              >
                Results
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === 'raw'}
                className={`af-ct-tab${tab === 'raw' ? ' is-active' : ''}`}
                onClick={() => setTab('raw')}
              >
                What it printed
              </button>
            </div>
          </div>

          {run.error && <Callout tone="danger" compact>{run.error}</Callout>}

          {tab === 'results' ? (
            <DataTable
              tableId={`custom-tool-results-${run.tool_slug || 'run'}`}
              noun={{ one: 'result', many: 'results' }}
              columns={columns}
              rows={rows}
              rowKey={(r) => r.id}
              loading={loading}
              searchable
              searchPlaceholder="Search results..."
              copyable
              copyAccessor={(r) => r.value}
              exportable
              exportFilename={`${run.tool_slug || 'custom-tool'}-results`}
            />
          ) : (
            <div className="d-flex flex-column gap-3">
              <div>
                <span className="af-ct-pre-label">Image and command</span>
                <pre className="af-ct-pre">
                  {`Image: ${run.image || ''}${shortDigest(run.image) ? ` (${shortDigest(run.image)})` : ''}\nCommand: ${Array.isArray(run.command) ? run.command.join(' ') : ''}`}
                </pre>
              </div>
              <div>
                <span className="af-ct-pre-label">Stdout</span>
                <pre className="af-ct-pre" data-testid="ct-run-stdout">
                  {run.stdout || '(nothing printed to stdout)'}
                </pre>
              </div>
              {run.stderr && (
                <div>
                  <span className="af-ct-pre-label">Stderr</span>
                  <pre className="af-ct-pre" data-testid="ct-run-stderr">{run.stderr}</pre>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </AppModal>
  );
}

/**
 * History modal listing past runs of a custom tool on a target step.
 */
export function CustomToolHistoryModal({ show, onHide, toolName, runs = [], onOpenRun }) {
  const columns = useMemo(
    () => [
      {
        key: 'created_at',
        label: 'Started',
        accessor: (r) => formatTimestamp(r.created_at),
      },
      {
        key: 'status',
        label: 'Status',
        render: (r) => <StatusPill status={r.status} tone={statusToneFor(r.status)} />,
      },
      {
        key: 'item_count',
        label: 'Results',
        type: 'number',
        accessor: (r) => r.item_count ?? 0,
      },
      {
        key: 'tool_version',
        label: 'Version',
        accessor: (r) => `v${r.tool_version || 1}`,
      },
      {
        key: 'execution_time',
        label: 'Time',
        accessor: (r) => r.execution_time || '-',
      },
      {
        key: 'actions',
        label: '',
        render: (r) => (
          <Button tier="secondary" size="sm" onClick={() => onOpenRun?.(r.scan_id)}>
            Results
          </Button>
        ),
      },
    ],
    [onOpenRun]
  );

  return (
    <AppModal
      show={show}
      onHide={onHide}
      title={`${toolName || 'Tool'} history`}
      size="lg"
      footer={<Button tier="secondary" size="md" onClick={onHide}>Close</Button>}
    >
      <DataTable
        tableId="custom-tool-history"
        noun={{ one: 'run', many: 'runs' }}
        columns={columns}
        rows={runs}
        rowKey={(r) => r.scan_id}
      />
    </AppModal>
  );
}

export default CustomToolResultsModal;
