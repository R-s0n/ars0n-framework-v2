import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  PickerTable,
  SegmentedControl,
  showToast,
} from '../components/ui';
import { formatCount, formatDate } from '../utils/formatters';

export default function ExportModal({ show, handleClose, onHide, initialSelectedIds = null }) {
  const closeFn = onHide || handleClose;

  const [format, setFormat] = useState('csv');
  const [curatedOnly, setCuratedOnly] = useState(false);
  const [includeSecrets, setIncludeSecrets] = useState(false);
  const [isExporting, setIsExporting] = useState(false);
  const [error, setError] = useState('');

  const [scopeTargets, setScopeTargets] = useState([]);
  const [selectedIds, setSelectedIds] = useState(() => new Set());
  const [loadingTargets, setLoadingTargets] = useState(false);

  const fetchScopeTargets = useCallback(async () => {
    setLoadingTargets(true);
    setError('');
    try {
      const response = await fetch('/api/api/scope-targets-for-export');
      if (!response.ok) throw new Error(`Could not load scope targets (HTTP ${response.status})`);
      const targets = await response.json();
      const list = Array.isArray(targets) ? targets : [];
      setScopeTargets(list);

      const allIds = new Set(list.map((t) => String(t.id)));
      if (Array.isArray(initialSelectedIds) && initialSelectedIds.length > 0) {
        const filtered = initialSelectedIds.map(String).filter((id) => allIds.has(id));
        setSelectedIds(filtered.length > 0 ? new Set(filtered) : allIds);
      } else {
        setSelectedIds(allIds);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoadingTargets(false);
    }
  }, [initialSelectedIds]);

  useEffect(() => {
    if (show) {
      setIncludeSecrets(false);
      fetchScopeTargets();
    }
  }, [show, fetchScopeTargets]);

  const handleExport = async () => {
    if (selectedIds.size === 0) return;
    setIsExporting(true);
    setError('');
    try {
      const ids = Array.from(selectedIds);
      const endpoint = format === 'csv' ? '/api/api/export-data' : '/api/api/database-export';
      const body =
        format === 'csv'
          ? { scope_target_ids: ids, curated_only: curatedOnly }
          : { scope_target_ids: ids, redact_secrets: !includeSecrets };
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!response.ok) {
        const errorText = await response.text();
        throw new Error(errorText || `Export failed (HTTP ${response.status})`);
      }

      // The server cuts the connection when an export fails halfway, and then reading it fails here.
      const blob = await response.blob().catch(() => {
        throw new Error('the download broke off before the file was complete, so nothing was saved. Try again. The server log has the reason.');
      });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      const stamp = new Date().toISOString().slice(0, 19).replace(/:/g, '-');
      a.href = url;
      a.download =
        format === 'csv' ? `ars0n-csv-export-${stamp}.zip` : `rs0n-export-${stamp}.rs0n`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);

      showToast({
        variant: 'success',
        title: `Exported ${formatCount(ids.length)} ${ids.length === 1 ? 'target' : 'targets'}`,
      });
      closeFn?.();
    } catch (err) {
      setError(`Export failed: ${err.message}`);
    } finally {
      setIsExporting(false);
    }
  };

  const columns = useMemo(
    () => [
      {
        key: 'scope_target',
        label: 'Scope target',
        type: 'text',
        mono: true,
      },
      {
        key: 'type',
        label: 'Type',
        render: (t) => <span className="af-a5-tag">{t.type}</span>,
      },
      {
        key: 'active',
        label: 'Status',
        accessor: (t) => (t.active ? 'Active' : 'Inactive'),
        render: (t) => (
          <span className={`af-a5-tag${t.active ? ' is-success' : ''}`}>
            {t.active ? 'Active' : 'Inactive'}
          </span>
        ),
      },
      {
        key: 'created_at',
        label: 'Created',
        type: 'timestamp',
        render: (t) => (t.created_at ? formatDate(t.created_at) : '-'),
      },
    ],
    []
  );

  const selectedCount = selectedIds.size;
  const targetWord = selectedCount === 1 ? 'target' : 'targets';
  const footerMeta = `${formatCount(selectedCount)} of ${formatCount(scopeTargets.length)} selected`;

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="lg"
      title="Export data"
      lead="Export selected scope targets as a CSV bundle or a portable .rs0n database file."
      footerMeta={footerMeta}
      footerActions={
        <>
          <Button
            tier="primary"
            size="lg"
            busy={isExporting}
            busyLabel="Exporting…"
            disabled={selectedCount === 0 || isExporting || loadingTargets}
            onClick={handleExport}
          >
            Export {formatCount(selectedCount)} {targetWord}
          </Button>
          <Button tier="link" size="lg" disabled={isExporting} onClick={closeFn}>
            Cancel
          </Button>
        </>
      }
    >
      <div className="af-form-stack">
        <div className="af-a5-split-head">
          <SegmentedControl
            label="Export format"
            value={format}
            onChange={setFormat}
            options={[
              { value: 'csv', label: 'CSV' },
              { value: 'database', label: 'Database (.rs0n)' },
            ]}
          />

          {format === 'csv' && (
            <Form.Check
              type="switch"
              id="csv-curated-only"
              className="af-a5-muted"
              checked={curatedOnly}
              onChange={(e) => setCuratedOnly(e.target.checked)}
              label="Curated only (skip long recon tables)"
            />
          )}
          {format === 'database' && (
            <Form.Check
              type="switch"
              id="database-include-secrets"
              className="af-a5-muted"
              checked={includeSecrets}
              onChange={(e) => setIncludeSecrets(e.target.checked)}
              label="Include saved tokens and passwords"
            />
          )}
        </div>

        <div className="af-a5-muted">
          {format === 'csv'
            ? 'Downloads a ZIP of CSVs for the selected targets: one file per database table grouped by workflow, with a manifest.'
            : 'Downloads a compressed .rs0n file with everything recorded for these targets, ready to import into another install.'}
          {(format === 'csv' || !includeSecrets)
            && ' Tokens, cookies and passwords are replaced with a mark, also inside recorded requests and responses. Other private data in responses, such as names and e-mail addresses, stays. Look through the file before you share it.'}
        </div>

        {format === 'database' && includeSecrets && (
          <Callout tone="warning" compact>
            Anyone who gets this file can read your saved tokens and cookies. A saved login password only works on
            this install, so type it again on another one.
          </Callout>
        )}

        <PickerTable
          tableId="export-targets-picker"
          noun={{ one: 'target', many: 'targets' }}
          rows={scopeTargets}
          columns={columns}
          rowKey={(t) => String(t.id)}
          selection={selectedIds}
          onSelectionChange={setSelectedIds}
          searchPlaceholder="Filter targets…"
          status={loadingTargets ? 'loading' : error && scopeTargets.length === 0 ? 'error' : 'ready'}
          error={error}
          onRetry={fetchScopeTargets}
          maxHeight="44vh"
          empty={{
            title: 'No scope targets to export',
            description: 'Add a scope target before exporting data.',
          }}
        />

        {error && <Callout tone="danger" compact>{error}</Callout>}
      </div>
    </AppModal>
  );
}
