import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AppModal,
  Button,
  DataTable,
  InlineConfirm,
  SegmentedControl,
  standardRowActions,
} from '../components/ui';
import OwnerName from '../components/OwnerName';
import { showToast } from '../components/ui/ToastProvider';
import { TOOL_NAMES } from '../data/toolNames';
import { formatCount } from '../utils/formatters';
import { isAnnouncedRange } from '../utils/rangeSource';

const RANGE_SOURCES = [
  {
    key: 'amass_intel',
    label: TOOL_NAMES.amass_intel?.name || 'Amass Intel',
    scansPath: (id) => `/api/scopetarget/${id}/scans/amass-intel`,
    networksPath: (scanId) => `/api/amass-intel/${scanId}/networks`,
    deleteOnePath: (rangeId) => `/api/amass-intel/network-range/${rangeId}`,
    deleteAllPath: (scanId) => `/api/amass-intel/scan/${scanId}/network-ranges`,
  },
  {
    key: 'metabigor_company',
    label: TOOL_NAMES.metabigor_company?.name || 'Metabigor',
    scansPath: (id) => `/api/scopetarget/${id}/scans/metabigor-company`,
    networksPath: (scanId) => `/api/metabigor-company/${scanId}/networks`,
    deleteOnePath: (rangeId) => `/api/metabigor/network-range/${rangeId}`,
    deleteAllPath: (scanId) => `/api/metabigor/scan/${scanId}/network-ranges`,
  },
];

const DOMAIN_SOURCES = [
  { key: 'google_dorking', label: TOOL_NAMES.google_dorking?.name || 'Google dorking' },
  { key: 'ctl_company', label: TOOL_NAMES.ctl_company?.name || 'CTL' },
  { key: 'reverse_whois', label: TOOL_NAMES.reverse_whois?.name || 'Reverse whois' },
  { key: 'securitytrails_company', label: TOOL_NAMES.securitytrails_company?.name || 'SecurityTrails' },
  { key: 'github_recon', label: TOOL_NAMES.github_recon?.name || 'GitHub Recon Tools' },
  { key: 'shodan_company', label: TOOL_NAMES.shodan_company?.name || 'Shodan CLI / API' },
  { key: 'censys_company', label: TOOL_NAMES.censys_company?.name || 'Censys' },
  { key: 'live_web_servers', label: TOOL_NAMES.live_web_servers?.name || 'Live web servers (ASN)' },
];

// The consolidation reads every successful scan, so the window has to list them all. A range that
// several scans found is one row: deleting it removes every copy. RIPEstat is only named when the tool
// never found the range itself.
function mergeRanges(lists) {
  const seen = new Map();
  lists.flat().forEach((item) => {
    const key = `${item.cidr_block}|${item.asn || ''}`;
    if (!seen.has(key) || isAnnouncedRange(seen.get(key))) seen.set(key, item);
  });
  return Array.from(seen.values());
}

/**
 * TrimRecordsModal (BUILD-SPEC 3.13.2).
 * Unified A5 sheet for trimming network ranges and root domains before downstream steps run.
 */
export default function TrimRecordsModal({
  show,
  onHide,
  handleClose,
  activeTarget,
  initialKind = 'network_ranges',
  onRecordsDeleted,
  onDomainsDeleted,
}) {
  const closeFn = onHide || handleClose;
  const deletedCallback = onRecordsDeleted || onDomainsDeleted;

  const [kind, setKind] = useState(initialKind === 'root_domains' ? 'root_domains' : 'network_ranges');
  const [rangeSource, setRangeSource] = useState('amass_intel');
  const [domainSource, setDomainSource] = useState('google_dorking');

  const [rangeData, setRangeData] = useState({});
  const [rangeScanIds, setRangeScanIds] = useState({});
  const [domainData, setDomainData] = useState({});

  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState(null);
  const [selectedKeys, setSelectedKeys] = useState(() => new Set());
  const [searchQuery, setSearchQuery] = useState('');

  const [confirmState, setConfirmState] = useState(null);
  const [deletingProgress, setDeletingProgress] = useState(null);
  const [deleteError, setDeleteError] = useState(null);

  useEffect(() => {
    if (show) {
      setKind(initialKind === 'root_domains' ? 'root_domains' : 'network_ranges');
      setSelectedKeys(new Set());
      setConfirmState(null);
      setDeleteError(null);
    }
  }, [show, initialKind]);

  const fetchAllRanges = useCallback(async () => {
    if (!activeTarget?.id) return;
    const nextRanges = {};
    const nextScanIds = {};
    await Promise.all(
      RANGE_SOURCES.map(async (src) => {
        nextRanges[src.key] = [];
        nextScanIds[src.key] = [];
        try {
          const scansRes = await fetch(src.scansPath(activeTarget.id));
          if (!scansRes.ok) return;
          const scans = await scansRes.json();
          if (!Array.isArray(scans)) return;
          // Match networkRangeConsolidation.go: read only the newest finished scan per tool so
          // the Trim window always mirrors what will be consolidated and scanned.
          const finishedScans = scans
            .filter((scan) => scan?.status === 'success' || scan?.status === 'completed')
            .sort((a, b) => new Date(b?.created_at || 0).getTime() - new Date(a?.created_at || 0).getTime());
          const newestScanId = finishedScans[0]?.scan_id || finishedScans[0]?.id || null;
          const scanIds = newestScanId ? [newestScanId] : [];
          const lists = await Promise.all(scanIds.map(async (scanId) => {
            const netRes = await fetch(src.networksPath(scanId));
            if (!netRes.ok) return [];
            const payload = await netRes.json();
            return Array.isArray(payload)
              ? payload
              : (payload?.network_ranges || payload?.ranges || []);
          }));
          nextScanIds[src.key] = scanIds.filter((_, i) => lists[i].length > 0);
          nextRanges[src.key] = mergeRanges(lists).map((item) => ({
            ...item,
            _source: src.key,
            _sourceLabel: src.label,
          }));
        } catch {
          // Leave empty for this source
        }
      })
    );
    setRangeData(nextRanges);
    setRangeScanIds(nextScanIds);
  }, [activeTarget?.id]);

  const fetchAllDomains = useCallback(async () => {
    if (!activeTarget?.id) return;
    const nextDomains = {};
    await Promise.all(
      DOMAIN_SOURCES.map(async (src) => {
        nextDomains[src.key] = [];
        try {
          const res = await fetch(`/api/api/company-domains/${activeTarget.id}/${src.key}`);
          if (!res.ok) return;
          const payload = await res.json();
          const raw = Array.isArray(payload) ? payload : (payload?.domains || []);
          nextDomains[src.key] = raw.map((d) => {
            const domainStr = typeof d === 'string' ? d : (d?.domain || '');
            return {
              domain: domainStr,
              _source: src.key,
              _sourceLabel: src.label,
            };
          }).filter((row) => row.domain);
        } catch {
          // Leave empty for this source
        }
      })
    );
    setDomainData(nextDomains);
  }, [activeTarget?.id]);

  const loadAll = useCallback(async () => {
    if (!activeTarget?.id) return;
    setLoading(true);
    setLoadError(null);
    try {
      await Promise.all([fetchAllRanges(), fetchAllDomains()]);
    } catch (err) {
      setLoadError(err?.message || 'Could not load records.');
    } finally {
      setLoading(false);
    }
  }, [activeTarget?.id, fetchAllRanges, fetchAllDomains]);

  useEffect(() => {
    if (show && activeTarget?.id) {
      loadAll();
    }
  }, [show, activeTarget?.id, loadAll]);

  const totalRangeCount = useMemo(
    () => RANGE_SOURCES.reduce((acc, s) => acc + (rangeData[s.key]?.length || 0), 0),
    [rangeData]
  );

  const totalDomainCount = useMemo(
    () => DOMAIN_SOURCES.reduce((acc, s) => acc + (domainData[s.key]?.length || 0), 0),
    [domainData]
  );

  const currentRangeSrcObj = useMemo(
    () => RANGE_SOURCES.find((s) => s.key === rangeSource) || RANGE_SOURCES[0],
    [rangeSource]
  );

  const currentDomainSrcObj = useMemo(
    () => DOMAIN_SOURCES.find((s) => s.key === domainSource) || DOMAIN_SOURCES[0],
    [domainSource]
  );

  const currentRows = useMemo(() => {
    if (kind === 'network_ranges') {
      return rangeData[rangeSource] || [];
    }
    return domainData[domainSource] || [];
  }, [kind, rangeData, rangeSource, domainData, domainSource]);

  const activeSourceLabel =
    kind === 'network_ranges' ? currentRangeSrcObj.label : currentDomainSrcObj.label;

  const selectedCount = selectedKeys.size;

  const isAllOfSourceSelectedWithNoFilter = useMemo(() => {
    if (searchQuery.trim() !== '') return false;
    if (currentRows.length === 0) return false;
    return selectedCount === currentRows.length;
  }, [searchQuery, currentRows.length, selectedCount]);

  const handleKindChange = (nextKind) => {
    setKind(nextKind);
    setSelectedKeys(new Set());
    setConfirmState(null);
    setDeleteError(null);
  };

  const handleSourceChange = (nextSrc) => {
    if (kind === 'network_ranges') setRangeSource(nextSrc);
    else setDomainSource(nextSrc);
    setSelectedKeys(new Set());
    setConfirmState(null);
    setDeleteError(null);
  };

  const deleteSingleRecord = useCallback(
    async (row) => {
      if (!activeTarget?.id) return;
      if (kind === 'network_ranges') {
        const src = RANGE_SOURCES.find((s) => s.key === row._source) || currentRangeSrcObj;
        const res = await fetch(src.deleteOnePath(row.id), { method: 'DELETE' });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        setRangeData((prev) => ({
          ...prev,
          [src.key]: (prev[src.key] || []).filter((item) => item.id !== row.id),
        }));
      } else {
        const srcKey = row._source || domainSource;
        const res = await fetch(
          `/api/api/company-domains/${activeTarget.id}/${srcKey}/${encodeURIComponent(row.domain)}`,
          { method: 'DELETE' }
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        setDomainData((prev) => ({
          ...prev,
          [srcKey]: (prev[srcKey] || []).filter((item) => item.domain !== row.domain),
        }));
      }
      setSelectedKeys((prev) => {
        const next = new Set(prev);
        next.delete(String(kind === 'network_ranges' ? row.id : row.domain));
        return next;
      });
      deletedCallback?.();
      showToast({
        variant: 'success',
        title: kind === 'network_ranges' ? 'Deleted 1 network range' : 'Deleted 1 root domain',
      });
    },
    [activeTarget?.id, kind, currentRangeSrcObj, domainSource, deletedCallback]
  );

  const openBulkConfirm = () => {
    if (selectedKeys.size === 0) return;
    const rowsToDelete = currentRows.filter((r) =>
      selectedKeys.has(String(kind === 'network_ranges' ? r.id : r.domain))
    );
    if (rowsToDelete.length === 0) return;
    setDeleteError(null);
    setConfirmState({
      rows: rowsToDelete,
      useDeleteAll: isAllOfSourceSelectedWithNoFilter,
    });
  };

  const handleConfirmBulkDelete = async () => {
    if (!confirmState || !activeTarget?.id) return;
    const { rows: rowsToDelete, useDeleteAll } = confirmState;
    const total = rowsToDelete.length;
    setDeleteError(null);

    try {
      if (useDeleteAll) {
        setDeletingProgress({ done: 1, total });
        if (kind === 'network_ranges') {
          const scanIds = rangeScanIds[rangeSource] || [];
          if (scanIds.length === 0) throw new Error('No finished scan found for this source.');
          for (const scanId of scanIds) {
            const res = await fetch(currentRangeSrcObj.deleteAllPath(scanId), { method: 'DELETE' });
            if (!res.ok) throw new Error(`Failed to delete ranges (HTTP ${res.status})`);
          }
          setRangeData((prev) => ({ ...prev, [rangeSource]: [] }));
        } else {
          const res = await fetch(
            `/api/api/company-domains/${activeTarget.id}/${domainSource}/all`,
            { method: 'DELETE' }
          );
          if (!res.ok) throw new Error(`Failed to delete domains (HTTP ${res.status})`);
          setDomainData((prev) => ({ ...prev, [domainSource]: [] }));
        }
      } else {
        const failed = [];
        for (let i = 0; i < total; i += 1) {
          const row = rowsToDelete[i];
          setDeletingProgress({ done: i + 1, total });
          try {
            if (kind === 'network_ranges') {
              const res = await fetch(currentRangeSrcObj.deleteOnePath(row.id), { method: 'DELETE' });
              if (!res.ok) failed.push(row.cidr_block || row.id);
            } else {
              const res = await fetch(
                `/api/api/company-domains/${activeTarget.id}/${domainSource}/${encodeURIComponent(row.domain)}`,
                { method: 'DELETE' }
              );
              if (!res.ok) failed.push(row.domain);
            }
          } catch {
            failed.push(kind === 'network_ranges' ? (row.cidr_block || row.id) : row.domain);
          }
        }
        const failedSet = new Set(failed.map(String));
        if (kind === 'network_ranges') {
          const deletedSet = new Set(
            rowsToDelete
              .filter((r) => !failedSet.has(String(r.cidr_block || r.id)))
              .map((r) => r.id)
          );
          setRangeData((prev) => ({
            ...prev,
            [rangeSource]: (prev[rangeSource] || []).filter((item) => !deletedSet.has(item.id)),
          }));
        } else {
          const deletedSet = new Set(
            rowsToDelete.filter((r) => !failedSet.has(String(r.domain))).map((r) => r.domain)
          );
          setDomainData((prev) => ({
            ...prev,
            [domainSource]: (prev[domainSource] || []).filter((item) => !deletedSet.has(item.domain)),
          }));
        }
        if (failed.length > 0) {
          setDeletingProgress(null);
          setDeleteError(`Could not delete ${failed.length} of ${total} items.`);
          deletedCallback?.();
          return;
        }
      }

      setDeletingProgress(null);
      setConfirmState(null);
      setSelectedKeys(new Set());
      deletedCallback?.();
      const nounWord =
        kind === 'network_ranges'
          ? (total === 1 ? 'network range' : 'network ranges')
          : (total === 1 ? 'root domain' : 'root domains');
      showToast({
        variant: 'success',
        title: `Deleted ${formatCount(total)} ${nounWord}`,
      });
    } catch (err) {
      setDeletingProgress(null);
      setDeleteError(err?.message || 'Could not delete selected records.');
    }
  };

  const rangeColumns = useMemo(
    () => [
      { key: 'cidr_block', label: 'CIDR block', type: 'cidr' },
      { key: 'asn', label: 'ASN', type: 'text', mono: true },
      {
        key: 'found_by',
        label: 'Found by',
        type: 'text',
        accessor: (r) => (isAnnouncedRange(r) ? 'RIPEstat' : r._sourceLabel),
      },
      {
        key: 'organization',
        label: 'Organization',
        type: 'text',
        render: (r) => <OwnerName owner={r.organization} company={activeTarget?.scope_target} />,
      },
      { key: 'description', label: 'Description', type: 'text' },
      { key: 'country', label: 'Country', type: 'text' },
    ],
    [activeTarget?.scope_target]
  );

  const domainColumns = useMemo(
    () => [
      { key: 'domain', label: 'Domain', type: 'host' },
    ],
    []
  );

  const sourceFacet = useMemo(() => {
    const list = kind === 'network_ranges' ? RANGE_SOURCES : DOMAIN_SOURCES;
    const dataMap = kind === 'network_ranges' ? rangeData : domainData;
    return {
      key: 'source',
      label: 'Source',
      value: kind === 'network_ranges' ? rangeSource : domainSource,
      onChange: handleSourceChange,
      options: list.map((s) => ({
        value: s.key,
        label: s.label,
        count: dataMap[s.key]?.length || 0,
      })),
    };
  }, [kind, rangeData, domainData, rangeSource, domainSource]);

  const rowActions = useMemo(
    () =>
      standardRowActions({
        copy: (row) => (kind === 'network_ranges' ? row.cidr_block : row.domain),
        onDelete: (row) => deleteSingleRecord(row),
        deleteLabel: 'Delete',
        deleteConfirm: (row) => {
          const val = kind === 'network_ranges' ? row.cidr_block : row.domain;
          return {
            title: `Delete ${val}?`,
            body: `This can't be undone. It is removed from ${activeSourceLabel} results.`,
            confirmLabel: kind === 'network_ranges' ? 'Delete range' : 'Delete domain',
          };
        },
      }),
    [kind, deleteSingleRecord, activeSourceLabel]
  );

  const nounSingular = kind === 'network_ranges' ? 'range' : 'domain';
  const nounPlural = kind === 'network_ranges' ? 'ranges' : 'domains';
  const title = kind === 'network_ranges' ? 'Trim network ranges' : 'Trim root domains';
  const lead = activeTarget?.scope_target
    ? `${activeTarget.scope_target} \u00b7 remove records before the next step uses them`
    : 'Remove records before the next step uses them';

  const footerMeta = `${formatCount(currentRows.length)} ${currentRows.length === 1 ? nounSingular : nounPlural} in ${activeSourceLabel}`;

  const confirmCount = confirmState?.rows?.length || 0;
  const confirmNoun =
    kind === 'network_ranges'
      ? (confirmCount === 1 ? 'network range' : 'network ranges')
      : (confirmCount === 1 ? 'root domain' : 'root domains');
  const confirmBtnNoun =
    kind === 'network_ranges'
      ? (confirmCount === 1 ? 'range' : 'ranges')
      : (confirmCount === 1 ? 'domain' : 'domains');

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="xl"
      title={title}
      lead={lead}
      closeInFooter
      footerMeta={footerMeta}
      tools={
        <SegmentedControl
          label="Record type"
          value={kind}
          onChange={handleKindChange}
          options={[
            { value: 'network_ranges', label: `Network ranges ${formatCount(totalRangeCount)}` },
            { value: 'root_domains', label: `Root domains ${formatCount(totalDomainCount)}` },
          ]}
        />
      }
    >
      <div className="af-a5-stack">
        <InlineConfirm
          open={Boolean(confirmState)}
          tone="danger"
          title={`Delete ${formatCount(confirmCount)} ${confirmNoun}?`}
          body={`This can't be undone. They are removed from ${activeSourceLabel} results.`}
          confirmLabel={`Delete ${formatCount(confirmCount)} ${confirmBtnNoun}`}
          pending={Boolean(deletingProgress)}
          pendingLabel={
            deletingProgress
              ? `Deleting ${deletingProgress.done} of ${deletingProgress.total}\u2026`
              : null
          }
          error={deleteError}
          onCancel={() => {
            if (deletingProgress) return;
            setConfirmState(null);
            setDeleteError(null);
          }}
          onConfirm={handleConfirmBulkDelete}
        />

        <DataTable
          tableId={`trim-${kind}-${kind === 'network_ranges' ? rangeSource : domainSource}`}
          noun={{ one: nounSingular, many: nounPlural }}
          columns={kind === 'network_ranges' ? rangeColumns : domainColumns}
          rows={currentRows}
          rowKey={(r) => String(kind === 'network_ranges' ? r.id : r.domain)}
          filter="faceted"
          facets={[sourceFacet]}
          searchable
          searchPlaceholder={
            kind === 'network_ranges'
              ? 'Filter ranges\u2026 (-term to exclude)'
              : 'Filter domains\u2026 (-term to exclude)'
          }
          onQueryChange={setSearchQuery}
          copyable
          copyAccessor={(r) => (kind === 'network_ranges' ? r.cidr_block : r.domain)}
          exportable
          exportFilename={`trim-${kind}-${kind === 'network_ranges' ? rangeSource : domainSource}`}
          selectable
          selectedKeys={selectedKeys}
          onSelectionChange={setSelectedKeys}
          rowActions={rowActions}
          bulkActions={
            selectedCount > 0 ? (
              <Button tier="secondary" size="sm" onClick={openBulkConfirm}>
                Delete {formatCount(selectedCount)} {selectedCount === 1 ? nounSingular : nounPlural}
              </Button>
            ) : null
          }
          status={loading ? 'loading' : loadError ? 'error' : 'ready'}
          error={loadError}
          onRetry={loadAll}
          emptyTitle={`No ${nounPlural} in ${activeSourceLabel}`}
          emptyDescription="Run this tool first or pick another source."
        />
      </div>
    </AppModal>
  );
}
