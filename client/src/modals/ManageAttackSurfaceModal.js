import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  HttpStatusCode,
  InlineConfirm,
  Tabs,
  standardRowActions,
} from '../components/ui';
import { showToast } from '../components/ui/ToastProvider';
import fetchAttackSurfaceAssets from '../utils/fetchAttackSurfaceAssets';
import { formatCount, formatTimestamp } from '../utils/formatters';

const ASSET_TYPES = [
  { key: 'asn', label: 'ASNs', placeholder: 'AS15169' },
  { key: 'network_range', label: 'Network ranges', placeholder: '192.168.1.0/24' },
  { key: 'ip_address', label: 'IP addresses', placeholder: '192.168.1.1' },
  { key: 'fqdn', label: 'Domain names', placeholder: 'example.com' },
  { key: 'cloud_asset', label: 'Cloud assets', placeholder: 's3.amazonaws.com/bucket-name' },
  { key: 'live_web_server', label: 'Live web servers', placeholder: 'https://example.com' },
];

function assetDisplayText(asset) {
  switch (asset.asset_type) {
    case 'asn':
      return `AS${asset.asn_number || ''}`;
    case 'network_range':
      return asset.cidr_block || asset.asset_identifier || '';
    case 'ip_address':
      return asset.ip_address || asset.asset_identifier || '';
    case 'fqdn':
      return asset.fqdn || asset.asset_identifier || '';
    case 'live_web_server':
      return asset.url || asset.asset_identifier || '';
    default:
      return asset.asset_identifier || '';
  }
}

export default function ManageAttackSurfaceModal({
  show,
  handleClose,
  onHide,
  activeTarget,
  onAssetChange,
}) {
  const closeFn = onHide || handleClose;

  const [assets, setAssets] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [activeTab, setActiveTab] = useState('asn');
  const [addOpen, setAddOpen] = useState(false);
  const [newAssetInput, setNewAssetInput] = useState('');
  const [isAdding, setIsAdding] = useState(false);
  const [selectedKeys, setSelectedKeys] = useState(() => new Set());
  const [bulkConfirmOpen, setBulkConfirmOpen] = useState(false);
  const [isDeleting, setIsDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState(null);

  const loadAssets = useCallback(async () => {
    if (!activeTarget) return;
    setLoading(true);
    setError(null);
    try {
      const data = await fetchAttackSurfaceAssets(activeTarget);
      setAssets(data.assets || []);
      setSelectedKeys(new Set());
    } catch (err) {
      setError(err?.message || 'Could not load attack surface assets.');
    } finally {
      setLoading(false);
    }
  }, [activeTarget]);

  useEffect(() => {
    if (show && activeTarget) {
      loadAssets();
    }
  }, [show, activeTarget, loadAssets]);

  useEffect(() => {
    setSelectedKeys(new Set());
    setBulkConfirmOpen(false);
    setDeleteError(null);
  }, [activeTab]);

  const counts = useMemo(() => {
    const map = {};
    for (const type of ASSET_TYPES) map[type.key] = 0;
    for (const a of assets) {
      map[a.asset_type] = (map[a.asset_type] || 0) + 1;
    }
    return map;
  }, [assets]);

  const rowsForTab = useMemo(
    () => assets.filter((a) => a.asset_type === activeTab),
    [assets, activeTab]
  );

  const currentType = useMemo(
    () => ASSET_TYPES.find((t) => t.key === activeTab) || ASSET_TYPES[0],
    [activeTab]
  );

  const handleAddAsset = async (e) => {
    if (e) e.preventDefault();
    const identifier = newAssetInput.trim();
    if (!identifier || !activeTarget) return;

    setIsAdding(true);
    setError(null);

    const tempId = `temp-${Date.now()}`;
    const optimisticAsset = {
      id: tempId,
      scope_target_id: activeTarget.id,
      asset_type: activeTab,
      asset_identifier: identifier,
      last_updated: new Date().toISOString(),
      ...(activeTab === 'asn' && { asn_number: identifier.replace(/^AS/i, '') }),
      ...(activeTab === 'network_range' && { cidr_block: identifier }),
      ...(activeTab === 'ip_address' && { ip_address: identifier }),
      ...(activeTab === 'fqdn' && { fqdn: identifier.toLowerCase() }),
      ...(activeTab === 'cloud_asset' && { domain: identifier.toLowerCase() }),
      ...(activeTab === 'live_web_server' && {
        url: identifier.startsWith('http') ? identifier : `https://${identifier}`,
      }),
    };

    setAssets((prev) => [...prev, optimisticAsset]);
    setNewAssetInput('');

    try {
      const response = await fetch('/api/attack-surface-assets/add', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scope_target_id: activeTarget.id,
          asset_type: activeTab,
          asset_identifier: identifier,
        }),
      });
      if (!response.ok) {
        throw new Error((await response.text()) || 'Failed to add asset');
      }
      const result = await response.json();
      setAssets((prev) =>
        prev.map((a) => (a.id === tempId ? { ...a, id: result.id } : a))
      );
      showToast({ variant: 'success', title: 'Added 1 asset' });
      onAssetChange?.();
    } catch (err) {
      setAssets((prev) => prev.filter((a) => a.id !== tempId));
      setError(`Could not add asset: ${err.message}`);
    } finally {
      setIsAdding(false);
    }
  };

  const handleDeleteOne = useCallback(
    async (asset) => {
      setError(null);
      setAssets((prev) => prev.filter((a) => a.id !== asset.id));
      setSelectedKeys((prev) => {
        const next = new Set(prev);
        next.delete(String(asset.id));
        return next;
      });
      try {
        const res = await fetch(`/api/attack-surface-assets/${asset.id}`, { method: 'DELETE' });
        if (!res.ok) throw new Error((await res.text()) || 'Failed to delete asset');
        showToast({ variant: 'success', title: 'Deleted 1 asset' });
        onAssetChange?.();
      } catch (err) {
        setAssets((prev) => [...prev, asset]);
        setError(`Could not delete asset: ${err.message}`);
      }
    },
    [onAssetChange]
  );

  const handleConfirmBulkDelete = async () => {
    if (selectedKeys.size === 0) return;
    setIsDeleting(true);
    setDeleteError(null);
    const keySet = new Set(selectedKeys);
    const toDelete = assets.filter((a) => keySet.has(String(a.id)));
    const ids = toDelete.map((a) => a.id);

    setAssets((prev) => prev.filter((a) => !keySet.has(String(a.id))));
    setSelectedKeys(new Set());

    try {
      const results = await Promise.all(
        ids.map((id) => fetch(`/api/attack-surface-assets/${id}`, { method: 'DELETE' }))
      );
      const failedCount = results.filter((r) => !r.ok).length;
      if (failedCount > 0) {
        throw new Error(`Could not delete ${failedCount} of ${ids.length} assets.`);
      }
      setBulkConfirmOpen(false);
      showToast({
        variant: 'success',
        title: `Deleted ${formatCount(ids.length)} ${ids.length === 1 ? 'asset' : 'assets'}`,
      });
      onAssetChange?.();
    } catch (err) {
      setAssets((prev) => [...prev, ...toDelete]);
      setDeleteError(err.message);
    } finally {
      setIsDeleting(false);
    }
  };

  const tabItems = useMemo(
    () =>
      ASSET_TYPES.map((t) => ({
        id: t.key,
        label: t.label,
        count: counts[t.key] || 0,
      })),
    [counts]
  );

  const columns = useMemo(
    () => [
      {
        key: 'asset_identifier',
        label: 'Asset identifier',
        accessor: (a) => assetDisplayText(a),
        searchValue: (a) =>
          [
            a.asset_identifier,
            a.asn_number,
            a.asn_organization,
            a.cidr_block,
            a.ip_address,
            a.fqdn,
            a.url,
            a.domain,
            a.cloud_provider,
          ]
            .filter(Boolean)
            .join(' '),
        wrap: true,
        render: (asset) => {
          if (asset.asset_type === 'asn') {
            return (
              <div>
                <code className="af-mono">AS{asset.asn_number}</code>
                {asset.asn_organization && (
                  <div className="af-a5-hint">{asset.asn_organization}</div>
                )}
              </div>
            );
          }
          if (asset.asset_type === 'live_web_server') {
            return (
              <div className="af-a5-inline">
                <a href={asset.url} target="_blank" rel="noopener noreferrer" className="af-mono">
                  {asset.url}
                </a>
                {asset.status_code && <HttpStatusCode code={asset.status_code} />}
              </div>
            );
          }
          return <code className="af-mono">{assetDisplayText(asset)}</code>;
        },
      },
      {
        key: 'last_updated',
        label: 'Last updated',
        type: 'timestamp',
        accessor: (a) => a.last_updated,
        render: (a) => (a.last_updated ? formatTimestamp(a.last_updated) : '-'),
      },
    ],
    []
  );

  const rowActions = useMemo(
    () =>
      standardRowActions({
        copy: (a) => assetDisplayText(a),
        url: (a) => (a.asset_type === 'live_web_server' ? a.url : null),
        onDelete: (a) => handleDeleteOne(a),
        deleteLabel: 'Delete',
        deleteConfirm: (a) => ({
          title: `Delete ${assetDisplayText(a)}?`,
          body: "This can't be undone. The asset is removed from this target's attack surface.",
          confirmLabel: 'Delete asset',
        }),
      }),
    [handleDeleteOne]
  );

  const selectedCount = selectedKeys.size;
  const footerMeta = `${formatCount(assets.length)} ${assets.length === 1 ? 'asset' : 'assets'} total \u00b7 ${formatCount(rowsForTab.length)} ${currentType.label.toLowerCase()}`;

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="xl"
      title="Manage attack surface"
      dirty={newAssetInput.trim() !== ''}
      lead={activeTarget?.scope_target || 'Add or remove consolidated attack surface assets'}
      headerActions={
        <Button
          tier="icon"
          size="sm"
          icon="bi-arrow-clockwise"
          aria-label="Refresh attack surface assets"
          disabled={loading}
          onClick={loadAssets}
        />
      }
      tabs={
        <Tabs
          tabs={tabItems}
          active={activeTab}
          onChange={setActiveTab}
          overflowAfter={6}
          ariaLabel="Asset types"
        />
      }
      closeInFooter
      footerMeta={footerMeta}
    >
      <div className="af-a5-stack">
        {error && <Callout tone="danger" compact>{error}</Callout>}

        {addOpen && (
          <Form className="af-a5-add-bar" onSubmit={handleAddAsset}>
            <div style={{ flex: '1 1 18rem' }}>
              <Form.Label htmlFor="af-add-surface-asset" className="af-a5-muted mb-1">
                New {currentType.label.toLowerCase()} identifier
              </Form.Label>
              <Form.Control
                id="af-add-surface-asset"
                type="text"
                placeholder={currentType.placeholder}
                value={newAssetInput}
                onChange={(e) => setNewAssetInput(e.target.value)}
                disabled={isAdding}
              />
            </div>
            <Button
              type="submit"
              tier="primary"
              size="md"
              busy={isAdding}
              busyLabel="Adding…"
              disabled={!newAssetInput.trim() || isAdding}
            >
              Add asset
            </Button>
            <Button
              tier="link"
              size="md"
              onClick={() => {
                setAddOpen(false);
                setNewAssetInput('');
              }}
            >
              Cancel
            </Button>
          </Form>
        )}

        <InlineConfirm
          open={bulkConfirmOpen}
          tone="danger"
          title={`Delete ${formatCount(selectedCount)} ${selectedCount === 1 ? 'asset' : 'assets'}?`}
          body="This can't be undone. The selected assets are removed from this target's attack surface."
          confirmLabel={`Delete ${formatCount(selectedCount)} ${selectedCount === 1 ? 'asset' : 'assets'}`}
          pending={isDeleting}
          pendingLabel="Deleting…"
          error={deleteError}
          onCancel={() => {
            if (isDeleting) return;
            setBulkConfirmOpen(false);
            setDeleteError(null);
          }}
          onConfirm={handleConfirmBulkDelete}
        />

        <DataTable
          tableId={`attack-surface-${activeTab}`}
          noun={{ one: 'asset', many: 'assets' }}
          columns={columns}
          rows={rowsForTab}
          rowKey={(a) => String(a.id)}
          filter={{
            preset: 'faceted',
            createAction: (
              <Button
                tier="primary"
                size="sm"
                icon="bi-plus-lg"
                onClick={() => setAddOpen((prev) => !prev)}
              >
                Add asset
              </Button>
            ),
          }}
          searchable
          searchPlaceholder={`Filter ${currentType.label.toLowerCase()}\u2026 (-term to exclude)`}
          copyable
          copyAccessor={(a) => assetDisplayText(a)}
          exportable
          exportFilename={`attack-surface-${activeTab}`}
          selectable
          selectedKeys={selectedKeys}
          onSelectionChange={setSelectedKeys}
          isRowSelectable={(a) => !String(a.id || '').startsWith('temp-')}
          bulkActions={
            selectedCount > 0 ? (
              <Button
                tier="secondary"
                size="sm"
                disabled={isDeleting}
                onClick={() => setBulkConfirmOpen(true)}
              >
                Delete {formatCount(selectedCount)} {selectedCount === 1 ? 'asset' : 'assets'}
              </Button>
            ) : null
          }
          rowActions={rowActions}
          status={loading ? 'loading' : error && assets.length === 0 ? 'error' : 'ready'}
          error={error}
          onRetry={loadAssets}
          emptyTitle={`No ${currentType.label.toLowerCase()} yet`}
          emptyDescription="Add an asset above or run consolidation to populate this view."
        />
      </div>
    </AppModal>
  );
}
