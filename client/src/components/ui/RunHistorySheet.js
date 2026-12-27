import React, { useMemo, useState } from 'react';
import AppModal from './AppModal';
import Button from './Button';
import Callout from './Callout';
import DataTable from './DataTable';
import SecretText from './SecretText';
import StatusPill from './StatusPill';
import { unprovenRun } from '../../scan/unprovenRun';
import { maskSecrets } from '../../utils/maskSecrets';
import {
  formatAbsoluteTime,
  formatCount,
  formatDuration,
  normalizeScanStatus,
  parseServerTime,
} from '../../utils/formatters';

const STATUS_CHIP_ORDER = [
  'completed',
  'partial',
  'cancelled',
  'failed',
  'interrupted',
  'running',
  'queued',
  'paused',
  'cancelling',
  'not_run',
];

function unwrapSqlValue(val) {
  if (val && typeof val === 'object') {
    if ('Valid' in val && !val.Valid) return null;
    if ('String' in val) return val.String;
    if ('Time' in val) return val.Time;
  }
  return val;
}

export function getRunId(run, idx = 0) {
  return String(run?.scan_id ?? run?.id ?? run?.run_id ?? run?.session_id ?? idx);
}

export function getRunStartedAt(run) {
  return unwrapSqlValue(run?.created_at ?? run?.started_at ?? run?.start_time ?? null);
}

export function getRunDuration(run) {
  const stored = unwrapSqlValue(run?.execution_time ?? run?.duration ?? null);
  if (stored) return stored;
  // Some runs only store when they started and ended.
  const start = parseServerTime(getRunStartedAt(run));
  const end = parseServerTime(unwrapSqlValue(run?.completed_at ?? run?.finished_at ?? null));
  return start && end && end >= start ? end - start : stored;
}

export function getRunError(run) {
  const err = unwrapSqlValue(run?.error ?? run?.error_message ?? run?.last_error ?? null)
    || unprovenRun(run)?.reason;
  return err ? String(err).trim() : '';
}

export function getRunStderr(run) {
  const stderr = unwrapSqlValue(run?.stderr ?? null);
  return stderr ? String(stderr).trim() : '';
}

/**
 * Reusable run history table + expandable run details panel (BUILD-SPEC 3.11).
 * Used by RunHistorySheet and embedded history tabs (e.g. WAFProbeResultsModal).
 */
export function RunHistoryTable({
  runs = [],
  foundLabel = 'Results',
  foundValue = null,
  targetsValue = null,
  commandValue = null,
  secretValues = [],
  onOpenRun = null,
  expandable = null,
  extraColumns = [],
  tableId = 'run-history',
  status = 'ready',
  error = null,
  onRetry = null,
  emptyTitle = 'No runs yet',
  emptyDescription = 'Start a scan to see past runs here.',
}) {
  const [selectedStatusKeys, setSelectedStatusKeys] = useState(() => new Set());
  const [selectedRunId, setSelectedRunId] = useState(null);

  const normalizedRuns = useMemo(() => {
    const list = Array.isArray(runs) ? runs : [];
    return list.map((run, idx) => {
      const id = getRunId(run, idx);
      const started = getRunStartedAt(run);
      const unproven = unprovenRun(run);
      const shownStatus = unproven?.status || run?.status;
      const norm = normalizeScanStatus(shownStatus);
      const duration = getRunDuration(run);
      const found = typeof foundValue === 'function' ? foundValue(run) : null;
      const targets = typeof targetsValue === 'function' ? targetsValue(run) : null;
      const command = typeof commandValue === 'function' ? commandValue(run) : unwrapSqlValue(run?.command);
      return {
        raw: run,
        id,
        started,
        statusKey: norm.key,
        statusLabel: unproven?.label || norm.label,
        pillLabel: unproven?.label || null,
        statusRaw: shownStatus,
        duration,
        found,
        targets,
        command: command ? String(command) : null,
      };
    });
  }, [runs, foundValue, targetsValue, commandValue]);

  const statusChips = useMemo(() => {
    const counts = new Map();
    for (const r of normalizedRuns) {
      counts.set(r.statusKey, (counts.get(r.statusKey) || 0) + 1);
    }
    return STATUS_CHIP_ORDER.filter((key) => counts.has(key)).map((key) => {
      const norm = normalizeScanStatus(key);
      return {
        key,
        label: norm.label,
        count: counts.get(key),
        pressed: selectedStatusKeys.has(key),
        onToggle: () => {
          setSelectedStatusKeys((prev) => {
            const next = new Set(prev);
            if (next.has(key)) next.delete(key);
            else next.add(key);
            return next;
          });
        },
      };
    });
  }, [normalizedRuns, selectedStatusKeys]);

  const filteredRuns = useMemo(() => {
    if (selectedStatusKeys.size === 0) return normalizedRuns;
    return normalizedRuns.filter((r) => selectedStatusKeys.has(r.statusKey));
  }, [normalizedRuns, selectedStatusKeys]);

  const hasCommands = useMemo(
    () => typeof commandValue === 'function' || normalizedRuns.some((r) => Boolean(r.command)),
    [commandValue, normalizedRuns]
  );

  const columns = useMemo(() => {
    const cols = [
      {
        key: 'started',
        label: 'Started',
        type: 'timestamp',
        accessor: (r) => r.started,
        searchValue: (r) => `${r.id} ${r.statusLabel} ${r.command || ''}`,
      },
      {
        key: 'status',
        label: 'Status',
        type: 'state',
        accessor: (r) => r.statusRaw,
        exportValue: (r) => r.statusLabel,
        render: (r) => <StatusPill status={r.statusRaw} label={r.pillLabel} />,
      },
      {
        key: 'duration',
        label: 'Duration',
        type: 'duration',
        accessor: (r) => r.duration,
      },
    ];

    if (foundValue) {
      cols.push({
        key: 'results',
        label: 'Results',
        headerTitle: `${foundLabel} found`,
        type: 'count',
        accessor: (r) => r.found,
      });
    }

    if (targetsValue) {
      cols.push({
        key: 'targets',
        label: 'Targets',
        type: 'count',
        accessor: (r) => r.targets,
      });
    }

    if (Array.isArray(extraColumns) && extraColumns.length > 0) {
      cols.push(...extraColumns);
    }

    if (hasCommands) {
      cols.push({
        key: 'command',
        label: 'Command',
        type: 'text',
        mono: true,
        wrap: true,
        accessor: (r) => r.command,
        exportValue: (r) => (r.command ? maskSecrets(r.command, { secretValues }).masked : ''),
        render: (r) => {
          if (!r.command) return <span className="af-cell-muted">-</span>;
          if (r.command === 'Built-in step') {
            return <span className="af-cell-muted">Built-in step</span>;
          }
          return (
            <SecretText
              variant="inline"
              text={r.command}
              secretValues={secretValues}
            />
          );
        },
      });
    }

    return cols;
  }, [foundValue, foundLabel, targetsValue, extraColumns, hasCommands, secretValues]);

  const selectedRun = useMemo(() => {
    if (!selectedRunId) return null;
    return normalizedRuns.find((r) => r.id === selectedRunId) || null;
  }, [normalizedRuns, selectedRunId]);

  const rowActions = (row) => {
    const items = [];
    if (onOpenRun) {
      items.push({
        key: 'open-results',
        label: 'Open results',
        icon: 'bi-box-arrow-up-right',
        onSelect: () => onOpenRun(row.raw),
      });
    }
    items.push({
      key: 'copy-id',
      label: 'Copy run ID',
      icon: 'bi-clipboard',
      copyText: row.id,
    });
    if (row.command && row.command !== 'Built-in step') {
      items.push({
        key: 'copy-command',
        label: 'Copy command',
        icon: 'bi-terminal',
        copyText: maskSecrets(row.command, { secretValues }).masked,
      });
    }
    return items;
  };

  const selectedError = selectedRun ? getRunError(selectedRun.raw) : '';
  const selectedStderr = selectedRun ? getRunStderr(selectedRun.raw) : '';
  const selectedIsFailed = selectedRun?.statusKey === 'failed';
  const selectedIsPartial = selectedRun?.statusKey === 'partial';

  return (
    <div className="af-run-history">
      <DataTable
        tableId={tableId}
        noun={{ one: 'run', many: 'runs' }}
        columns={columns}
        rows={filteredRuns}
        rowKey={(r) => r.id}
        columnCap={Infinity}
        status={status}
        error={error}
        onRetry={onRetry}
        filter={{
          preset: 'simple',
          placeholder: 'Filter runs\u2026 (-term to exclude)',
          chips: statusChips,
        }}
        hasExternalFilters={selectedStatusKeys.size > 0}
        onClearExternalFilters={() => setSelectedStatusKeys(new Set())}
        exportable
        exportFilename={tableId}
        initialSort={{ key: 'started', dir: 'desc' }}
        expandable={
          expandable
            ? {
                ...expandable,
                isExpandable: expandable.isExpandable
                  ? (r) => expandable.isExpandable(r.raw)
                  : undefined,
                render: (r) => expandable.render(r.raw),
              }
            : null
        }
        rowActions={rowActions}
        onRowClick={(r) => setSelectedRunId((prev) => (prev === r.id ? null : r.id))}
        empty={{
          title: emptyTitle,
          description: emptyDescription,
        }}
      />

      {selectedRun && (
        <section className="af-run-panel" aria-label="Selected run details">
          <div className="af-run-panel-head">
            <h3 className="af-run-panel-title">
              Run on {formatAbsoluteTime(parseServerTime(selectedRun.started), { empty: 'Unknown time' })}
            </h3>
            <StatusPill status={selectedRun.statusRaw} label={selectedRun.pillLabel} />
            {selectedRun.duration && (
              <span className="af-run-panel-dur af-tabular">
                {formatDuration(selectedRun.duration)}
              </span>
            )}
            <span className="af-run-panel-id af-mono">{selectedRun.id}</span>
          </div>

          {(selectedIsFailed || selectedIsPartial || selectedError || selectedStderr) &&
            (selectedError || selectedStderr) && (
              <Callout tone={selectedIsPartial ? 'warning' : 'danger'} compact>
                {selectedError && <div>{selectedError}</div>}
                {selectedStderr && (
                  <pre className="af-well af-run-panel-stderr">
                    {maskSecrets(selectedStderr, { secretValues }).masked}
                  </pre>
                )}
              </Callout>
            )}

          {selectedRun.command && selectedRun.command !== 'Built-in step' && (
            <div className="af-run-panel-cmd">
              <SecretText
                variant="well"
                text={selectedRun.command}
                secretValues={secretValues}
                revealLabel="Reveal key"
                copyLabel="Copy command"
              />
              <div className="af-run-panel-note">
                Copies the command with the key masked. Reveal it first to copy the key.
              </div>
            </div>
          )}

          <div className="af-run-panel-foot">
            {onOpenRun ? (
              <Button
                tier="secondary"
                size="sm"
                onClick={() => onOpenRun(selectedRun.raw)}
              >
                Open results
              </Button>
            ) : (
              <span className="af-run-panel-note">
                Only the latest run&apos;s results are stored.
              </span>
            )}
          </div>
        </section>
      )}
    </div>
  );
}

/**
 * Standard A3 Run history sheet (BUILD-SPEC 3.11).
 */
export default function RunHistorySheet({
  show = false,
  onHide,
  title = 'Run history',
  lead = null,
  size = 'lg',
  runs = [],
  foundLabel = 'Results',
  foundValue = null,
  targetsValue = null,
  commandValue = null,
  secretValues = [],
  onOpenRun = null,
  expandable = null,
  extraColumns = [],
  tableId = 'run-history',
  status = 'ready',
  error = null,
  onRetry = null,
  emptyTitle = 'No runs yet',
  emptyDescription = 'Start a scan to see past runs here.',
}) {
  const count = Array.isArray(runs) ? runs.length : 0;
  const meta = `${formatCount(count)} ${count === 1 ? 'run' : 'runs'}`;

  return (
    <AppModal
      show={show}
      onHide={onHide}
      size={size}
      title={title}
      lead={lead}
      closeInFooter
      footerMeta={meta}
    >
      <RunHistoryTable
        runs={runs}
        foundLabel={foundLabel}
        foundValue={foundValue}
        targetsValue={targetsValue}
        commandValue={commandValue}
        secretValues={secretValues}
        onOpenRun={onOpenRun}
        expandable={expandable}
        extraColumns={extraColumns}
        tableId={tableId}
        status={status}
        error={error}
        onRetry={onRetry}
        emptyTitle={emptyTitle}
        emptyDescription={emptyDescription}
      />
    </AppModal>
  );
}
