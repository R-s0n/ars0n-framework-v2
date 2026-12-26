import React, { useMemo, useState } from 'react';
import {
  AppModal,
  Button,
  DataTable,
  HttpStatusCode,
  MetricGrid,
  RunHistorySheet,
  SeverityBadge,
  StatusPill,
  showToast,
  standardRowActions,
} from '../components/ui';
import {
  formatCount,
  formatTimestamp,
  formatRelativeTime,
} from '../utils/formatters';

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

function normalizeSeverity(raw) {
  const s = String(raw || 'info').trim().toLowerCase();
  if (s === 'unknown' || s === 'informational') return 'info';
  if (SEVERITY_ORDER.includes(s)) return s;
  return 'info';
}

function extractResponseStatus(finding) {
  if (finding?.status_code || finding?.status) {
    const num = Number(finding.status_code || finding.status);
    if (Number.isFinite(num) && num > 0) return num;
  }
  const resp = typeof finding?.response === 'string' ? finding.response : '';
  const match = resp.match(/^HTTP\/[0-9.]+\s+(\d{3})/i);
  return match ? Number(match[1]) : null;
}

function extractHost(finding) {
  if (finding?.host) {
    try {
      const parsed = new URL(finding.host.includes('://') ? finding.host : `https://${finding.host}`);
      return parsed.hostname;
    } catch {
      return String(finding.host);
    }
  }
  const matched = finding?.['matched-at'] || finding?.matched || '';
  if (matched) {
    try {
      return new URL(matched).hostname;
    } catch {
      return matched;
    }
  }
  return '';
}

function parseFindingsFromScan(scan) {
  if (!scan?.result) return [];
  try {
    const parsed = typeof scan.result === 'string' ? JSON.parse(scan.result) : scan.result;
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function firstLines(text, maxLines = 40) {
  if (!text) return '';
  const lines = String(text).split(/\r?\n/);
  if (lines.length <= maxLines) return String(text);
  return `${lines.slice(0, maxLines).join('\n')}\n... (${formatCount(lines.length - maxLines)} more lines)`;
}

function normalizeFindingRow(finding, idx) {
  const severity = normalizeSeverity(finding?.info?.severity || finding?.severity);
  const name = finding?.info?.name || finding?.['template-id'] || finding?.template_id || 'Finding';
  const templateId = finding?.['template-id'] || finding?.template_id || '';
  const host = extractHost(finding);
  const matchedAt = finding?.['matched-at'] || finding?.matched || finding?.url || finding?.host || '';
  const target = finding?.host || finding?.target || host || matchedAt;
  const statusCode = extractResponseStatus(finding);
  const tags = Array.isArray(finding?.info?.tags)
    ? finding.info.tags
    : (typeof finding?.info?.tags === 'string'
        ? finding.info.tags.split(',').map((t) => t.trim()).filter(Boolean)
        : []);
  const timestamp = finding?.timestamp || finding?.created_at || '';

  return {
    ...finding,
    __key: `${finding?.id || ''}|${templateId}|${matchedAt}|${finding?.['matcher-name'] || ''}|${idx}`,
    __severity: severity,
    __name: name,
    __templateId: templateId,
    __host: host,
    __target: target,
    __matchedAt: matchedAt,
    __statusCode: statusCode,
    __tags: tags,
    __timestamp: timestamp,
    __tool: finding?.tool || finding?.source_tool || 'Nuclei',
    __scopeTarget: finding?.scope_target || finding?.scopeTarget || '',
  };
}

/**
 * Shared Nuclei findings triage table (BUILD-SPEC 3.15.1 row 98 & row 63 GlobalScansPage).
 * Supports single-target results and cross-target Global scans view.
 */
export function NucleiFindingsTable({
  findings = [],
  tableId = 'nuclei-findings',
  showToolColumn = false,
  showScopeTargetColumn = false,
  status = 'ready',
  error = null,
  onRetry = null,
  onFooterMetaChange = null,
  empty = null,
  extraActions = null,
}) {
  const [selectedSeverities, setSelectedSeverities] = useState(() => new Set());
  const [hostFilter, setHostFilter] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');
  const [templateFilter, setTemplateFilter] = useState('');
  const [toolFilter, setToolFilter] = useState('');
  const [scopeTargetFilter, setScopeTargetFilter] = useState('');

  const rows = useMemo(
    () => (Array.isArray(findings) ? findings : []).map(normalizeFindingRow),
    [findings]
  );

  const severityCounts = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const r of rows) {
      counts[r.__severity] = (counts[r.__severity] || 0) + 1;
    }
    return counts;
  }, [rows]);

  const hostOptions = useMemo(() => {
    const counts = new Map();
    for (const r of rows) {
      if (r.__host) counts.set(r.__host, (counts.get(r.__host) || 0) + 1);
    }
    return [
      { value: '', label: `All hosts (${formatCount(counts.size)})` },
      ...[...counts.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([h, c]) => ({ value: h, label: h, count: c })),
    ];
  }, [rows]);

  const categoryOptions = useMemo(() => {
    const counts = new Map();
    for (const r of rows) {
      for (const tag of r.__tags) {
        counts.set(tag, (counts.get(tag) || 0) + 1);
      }
    }
    return [
      { value: '', label: 'All categories' },
      ...[...counts.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([t, c]) => ({ value: t, label: t, count: c })),
    ];
  }, [rows]);

  const templateOptions = useMemo(() => {
    const counts = new Map();
    for (const r of rows) {
      const label = r.__templateId || r.__name;
      if (label) counts.set(label, (counts.get(label) || 0) + 1);
    }
    return [
      { value: '', label: 'All templates' },
      ...[...counts.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([t, c]) => ({ value: t, label: t, count: c })),
    ];
  }, [rows]);

  const toolOptions = useMemo(() => {
    if (!showToolColumn) return [];
    const counts = new Map();
    for (const r of rows) {
      counts.set(r.__tool, (counts.get(r.__tool) || 0) + 1);
    }
    return [
      { value: '', label: 'All tools' },
      ...[...counts.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([t, c]) => ({ value: t, label: t, count: c })),
    ];
  }, [rows, showToolColumn]);

  const scopeTargetOptions = useMemo(() => {
    if (!showScopeTargetColumn) return [];
    const counts = new Map();
    for (const r of rows) {
      if (r.__scopeTarget) {
        counts.set(r.__scopeTarget, (counts.get(r.__scopeTarget) || 0) + 1);
      }
    }
    return [
      { value: '', label: 'All scope targets' },
      ...[...counts.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([t, c]) => ({ value: t, label: t, count: c })),
    ];
  }, [rows, showScopeTargetColumn]);

  const filteredRows = useMemo(() => {
    return rows.filter((r) => {
      if (selectedSeverities.size > 0 && !selectedSeverities.has(r.__severity)) return false;
      if (hostFilter && r.__host !== hostFilter) return false;
      if (categoryFilter && !r.__tags.includes(categoryFilter)) return false;
      if (templateFilter && (r.__templateId || r.__name) !== templateFilter) return false;
      if (showToolColumn && toolFilter && r.__tool !== toolFilter) return false;
      if (showScopeTargetColumn && scopeTargetFilter && r.__scopeTarget !== scopeTargetFilter) {
        return false;
      }
      return true;
    });
  }, [
    rows,
    selectedSeverities,
    hostFilter,
    categoryFilter,
    templateFilter,
    showToolColumn,
    toolFilter,
    showScopeTargetColumn,
    scopeTargetFilter,
  ]);

  const toggleSeverity = (level) => {
    setSelectedSeverities((prev) => {
      const next = new Set(prev);
      if (next.has(level)) next.delete(level);
      else next.add(level);
      return next;
    });
  };

  const hasCustomFilters =
    selectedSeverities.size > 0 ||
    Boolean(hostFilter) ||
    Boolean(categoryFilter) ||
    Boolean(templateFilter) ||
    Boolean(toolFilter) ||
    Boolean(scopeTargetFilter);

  const handleClearFilters = () => {
    setSelectedSeverities(new Set());
    setHostFilter('');
    setCategoryFilter('');
    setTemplateFilter('');
    setToolFilter('');
    setScopeTargetFilter('');
  };

  const facets = useMemo(() => {
    if (showToolColumn) {
      const list = [
        {
          key: 'tool',
          label: 'Tool',
          kind: 'select',
          value: toolFilter,
          onChange: setToolFilter,
          options: toolOptions,
        },
        {
          key: 'host',
          label: 'Host',
          kind: 'select',
          value: hostFilter,
          onChange: setHostFilter,
          options: hostOptions,
        },
      ];
      if (showScopeTargetColumn) {
        list.push({
          key: 'scope_target',
          label: 'Scope target',
          kind: 'select',
          value: scopeTargetFilter,
          onChange: setScopeTargetFilter,
          options: scopeTargetOptions,
        });
      }
      list.push(
        {
          key: 'category',
          label: 'Category',
          kind: 'select',
          value: categoryFilter,
          onChange: setCategoryFilter,
          options: categoryOptions,
        },
        {
          key: 'template',
          label: 'Template',
          kind: 'select',
          value: templateFilter,
          onChange: setTemplateFilter,
          options: templateOptions,
        }
      );
      return list;
    }

    return [
      {
        key: 'host',
        label: 'Host',
        kind: 'select',
        value: hostFilter,
        onChange: setHostFilter,
        options: hostOptions,
      },
      {
        key: 'category',
        label: 'Category',
        kind: 'select',
        value: categoryFilter,
        onChange: setCategoryFilter,
        options: categoryOptions,
      },
      {
        key: 'template',
        label: 'Template',
        kind: 'select',
        value: templateFilter,
        onChange: setTemplateFilter,
        options: templateOptions,
      },
    ];
  }, [
    showToolColumn,
    showScopeTargetColumn,
    toolFilter,
    toolOptions,
    hostFilter,
    hostOptions,
    scopeTargetFilter,
    scopeTargetOptions,
    categoryFilter,
    categoryOptions,
    templateFilter,
    templateOptions,
  ]);

  const columns = useMemo(() => {
    const base = [
      {
        key: 'severity',
        label: 'Severity',
        type: 'severity',
        accessor: (r) => r.__severity,
      },
      {
        key: 'finding',
        label: 'Finding',
        type: 'text',
        accessor: (r) => r.__name,
        searchValue: (r) => `${r.__name} ${r.__templateId} ${r.__tags.join(' ')} ${r.info?.description || ''}`,
        render: (r) => (
          <div>
            <div>{r.__name}</div>
            {r.__templateId && r.__templateId !== r.__name && (
              <div className="af-mono af-cell-muted" style={{ fontSize: 'var(--font-size-12)' }}>
                {r.__templateId}
              </div>
            )}
          </div>
        ),
      },
    ];

    if (showScopeTargetColumn) {
      base.push({
        key: 'scope_target',
        label: 'Scope target',
        type: 'host',
        accessor: (r) => r.__scopeTarget,
      });
    }

    base.push({
      key: 'target',
      label: showToolColumn ? 'Host' : 'Target',
      type: 'host',
      accessor: (r) => (showToolColumn ? r.__host : r.__target),
    });

    if (showToolColumn) {
      base.push({
        key: 'tool',
        label: 'Tool',
        type: 'text',
        accessor: (r) => r.__tool,
      });
    } else {
      base.push(
        {
          key: 'matched_at',
          label: 'Matched at',
          type: 'url',
          accessor: (r) => r.__matchedAt,
        },
        {
          key: 'status',
          label: 'Status',
          type: 'status-code',
          accessor: (r) => r.__statusCode,
        }
      );
    }

    base.push(
      {
        key: 'found',
        label: 'Found',
        type: 'timestamp',
        accessor: (r) => r.__timestamp,
      },
      {
        key: 'template_id',
        label: 'Template ID',
        type: 'text',
        mono: true,
        defaultHidden: true,
        accessor: (r) => r.__templateId,
      },
      {
        key: 'ip',
        label: 'IP address',
        type: 'ip',
        defaultHidden: true,
        accessor: (r) => r.ip || '',
      },
      {
        key: 'matcher',
        label: 'Matcher',
        type: 'text',
        mono: true,
        defaultHidden: true,
        accessor: (r) => r['matcher-name'] || '',
      },
      {
        key: 'tags',
        label: 'Tags',
        type: 'tags',
        defaultHidden: true,
        accessor: (r) => r.__tags,
      }
    );

    return base;
  }, [showToolColumn, showScopeTargetColumn]);

  const rowActions = useMemo(
    () =>
      standardRowActions({
        copy: (r) => r.__matchedAt || r.__target || r.__name,
        url: (r) => (r.__matchedAt && /^https?:\/\//i.test(r.__matchedAt) ? r.__matchedAt : null),
        extra: (r) => {
          const items = [];
          if (r['curl-command']) {
            items.push({
              key: 'copy-curl',
              label: 'Copy curl',
              icon: 'bi-terminal',
              copyText: String(r['curl-command']),
            });
          }
          return items;
        },
      }),
    []
  );

  const detailConfig = useMemo(
    () => ({
      ariaLabel: 'Nuclei finding details',
      render: (finding) => {
        const rawSev = finding?.info?.severity || finding?.severity || 'info';
        const facts = [
          { label: 'Template', value: finding.__templateId || finding.__name, mono: true },
          { label: 'Tool severity', value: `${String(rawSev).toLowerCase()} (Nuclei's own rating)` },
          { label: 'Host', value: finding.__host || finding.__target || '-', mono: true },
          { label: 'IP address', value: finding.ip || '-', mono: true },
          { label: 'Matcher', value: finding['matcher-name'] || finding.extractor_name || '-', mono: true },
          {
            label: 'Found',
            value: finding.__timestamp ? formatTimestamp(finding.__timestamp) : '-',
          },
        ];

        const sections = [];
        if (finding.info?.description) {
          sections.push({
            key: 'description',
            type: 'markdown',
            title: 'Description',
            content: finding.info.description,
          });
        }
        if (finding.request) {
          sections.push({
            key: 'request',
            type: 'http-request',
            title: 'Request',
            content: String(finding.request),
            curl: finding['curl-command'] || undefined,
          });
        } else if (finding['curl-command']) {
          sections.push({
            key: 'curl',
            type: 'code',
            title: 'Curl command',
            content: String(finding['curl-command']),
          });
        }
        if (finding.response) {
          sections.push({
            key: 'response',
            type: 'http-response',
            title: 'Response, first lines',
            content: firstLines(finding.response, 40),
          });
        }
        if (Array.isArray(finding['extracted-results']) && finding['extracted-results'].length > 0) {
          sections.push({
            key: 'extracted',
            type: 'code',
            title: 'Extracted results',
            content: finding['extracted-results'].join('\n'),
          });
        }
        if (Array.isArray(finding.info?.reference) && finding.info.reference.length > 0) {
          sections.push({
            key: 'references',
            type: 'url-list',
            title: 'References',
            content: finding.info.reference,
          });
        }

        const allFields = [];
        const addField = (label, value) => {
          if (value !== undefined && value !== null && value !== '') {
            allFields.push({ label, value });
          }
        };
        addField('Matched at', finding.__matchedAt);
        addField('Target', finding.__target);
        addField('HTTP status', finding.__statusCode);
        addField('Type', finding.type);
        addField('Port', finding.port);
        addField('Scheme', finding.scheme);
        addField('Author', Array.isArray(finding.info?.author) ? finding.info.author.join(', ') : finding.info?.author);
        addField('Tags', finding.__tags.join(', '));
        addField('Template path', finding['template-path']);
        addField('Matcher status', finding['matcher-status']);
        addField('CVE', finding.info?.classification?.['cve-id']?.join?.(', '));
        addField('CWE', finding.info?.classification?.['cwe-id']?.join?.(', '));
        addField('CVSS score', finding.info?.classification?.['cvss-score']);
        addField('Remediation', finding.info?.remediation);

        const openHref = finding.__matchedAt && /^https?:\/\//i.test(finding.__matchedAt)
          ? finding.__matchedAt
          : null;

        return {
          title: finding.__name,
          tone: <SeverityBadge severity={finding.__severity} />,
          facts,
          sections,
          allFields,
          footer: (
            <>
              {finding['curl-command'] && (
                <Button
                  tier="secondary"
                  size="sm"
                  icon="bi-terminal"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(String(finding['curl-command']));
                      showToast('Copied curl command', 'success');
                    } catch {
                      showToast('Could not copy curl command', 'warning');
                    }
                  }}
                >
                  Copy curl
                </Button>
              )}
              {openHref && (
                <a
                  href={openHref}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="af-ui-btn af-ui-btn--secondary af-ui-btn--sm"
                >
                  <i className="bi bi-box-arrow-up-right" aria-hidden="true" />
                  <span>Open target</span>
                </a>
              )}
            </>
          ),
        };
      },
    }),
    []
  );

  return (
    <DataTable
      tableId={tableId}
      noun={{ one: 'finding', many: 'findings' }}
      rows={filteredRows}
      columns={columns}
      columnCap={6}
      density="user"
      status={status}
      error={error}
      onRetry={onRetry}
      rowKey={(r) => r.__key}
      initialSort={[{ key: 'severity', dir: 'asc' }]}
      filter={{
        preset: 'triage',
        placeholder: 'Filter findings, templates, hosts or tags\u2026 (-term to exclude)',
        severity: {
          counts: severityCounts,
          selected: selectedSeverities,
          onToggle: toggleSeverity,
        },
        facets,
        hasActiveFilters: hasCustomFilters,
      }}
      hasExternalFilters={hasCustomFilters}
      onClearExternalFilters={handleClearFilters}
      rowActions={rowActions}
      detail={detailConfig}
      copyAccessor={(r) => `[${r.__severity.toUpperCase()}] ${r.__name} - ${r.__matchedAt || r.__target}`}
      exportFilename="nuclei-findings"
      extraActions={extraActions}
      onFooterMetaChange={onFooterMetaChange}
      empty={
        empty || {
          title: 'No Nuclei findings yet',
          description: 'Run a Nuclei scan to check targets against vulnerability templates.',
        }
      }
    />
  );
}

export const NucleiResultsModal = ({
  show,
  handleClose,
  scan,
  scans = [],
  activeNucleiScan,
  setActiveNucleiScan,
  setShowToast,
}) => {
  const [footerMeta, setFooterMeta] = useState('');
  const currentScan = activeNucleiScan || scan || null;
  const findings = useMemo(() => parseFindingsFromScan(currentScan), [currentScan]);

  const currentScanId = currentScan?.scan_id || currentScan?.id || '';
  const targetsCount = Array.isArray(currentScan?.targets) ? currentScan.targets.length : 0;
  const templatesCount = Array.isArray(currentScan?.templates) ? currentScan.templates.length : 0;

  const leadParts = [];
  if (currentScan?.created_at) {
    leadParts.push(`ran ${formatRelativeTime(currentScan.created_at)}`);
  }
  if (targetsCount > 0) leadParts.push(`${formatCount(targetsCount)} targets`);
  if (templatesCount > 0) leadParts.push(`${formatCount(templatesCount)} templates`);

  const tools = (
    <>
      {Array.isArray(scans) && scans.length > 1 && setActiveNucleiScan && (
        <div className="af-a2-run-bar">
          <label htmlFor="nuclei-run-select" className="af-a2-strip-label">
            Scan run
          </label>
          <select
            id="nuclei-run-select"
            className="af-filter-select af-a2-run-select"
            value={currentScanId}
            onChange={(e) => {
              const chosen = scans.find((s) => String(s.scan_id || s.id) === e.target.value);
              if (chosen) setActiveNucleiScan(chosen);
            }}
          >
            {scans.map((s) => {
              const id = String(s.scan_id || s.id || '');
              const count = parseFindingsFromScan(s).length;
              const ts = s.created_at ? formatTimestamp(s.created_at) : id.slice(0, 8);
              return (
                <option key={id} value={id}>
                  {`${ts} (${formatCount(count)} findings, ${s.status || 'unknown'})`}
                </option>
              );
            })}
          </select>
          {currentScan?.status && <StatusPill status={currentScan.status} />}
        </div>
      )}
      <MetricGrid
        metrics={[
          { label: 'Findings', value: formatCount(findings.length) },
          { label: 'Targets', value: formatCount(targetsCount) },
          { label: 'Templates', value: formatCount(templatesCount) },
          { label: 'Started', value: currentScan?.created_at ? formatRelativeTime(currentScan.created_at) : '-' },
        ]}
      />
    </>
  );

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      size="xl"
      title="Nuclei results"
      lead={leadParts.join(' \u00b7 ') || 'Nuclei vulnerability findings'}
      status={currentScan?.status ? <StatusPill status={currentScan.status} /> : null}
      tools={tools}
      closeInFooter
      footerMeta={footerMeta || `${formatCount(findings.length)} findings`}
    >
      <NucleiFindingsTable
        findings={findings}
        tableId="nuclei-results"
        onFooterMetaChange={setFooterMeta}
        extraActions={
          setShowToast && findings.length > 0 ? (
            <Button
              tier="secondary"
              size="sm"
              icon="bi-clipboard"
              onClick={async () => {
                try {
                  const text = findings
                    .map(
                      (f) =>
                        `[${String(f.info?.severity || 'info').toUpperCase()}] ${f.info?.name || f['template-id'] || 'Finding'} - ${f['matched-at'] || f.host || ''}`
                    )
                    .join('\n');
                  await navigator.clipboard.writeText(text);
                  setShowToast(true);
                  setTimeout(() => setShowToast(false), 3000);
                } catch {
                  showToast('Could not copy findings', 'warning');
                }
              }}
            >
              Copy summary
            </Button>
          ) : null
        }
      />
    </AppModal>
  );
};

export const NucleiHistoryModal = ({
  show,
  handleClose,
  scans = [],
  scopeTarget = '',
  onOpenRun = null,
}) => {
  const getFindingsCount = (scan) => parseFindingsFromScan(scan).length;
  const targetPrefix = scopeTarget ? `${scopeTarget} \u00b7 ` : '';
  const leadAction = onOpenRun ? 'select a run to open its results' : 'select a run to see it';

  return (
    <RunHistorySheet
      show={show}
      onHide={handleClose}
      title="Nuclei history"
      lead={`${targetPrefix}Nuclei scanning \u00b7 ${leadAction}`}
      runs={scans}
      foundLabel="Findings"
      foundValue={getFindingsCount}
      targetsValue={(scan) => (Array.isArray(scan?.targets) ? scan.targets.length : 0)}
      onOpenRun={onOpenRun}
      tableId="nuclei-history"
      emptyTitle="No Nuclei runs yet"
      emptyDescription="Run a Nuclei scan to see run history here."
    />
  );
};

export default NucleiResultsModal;
