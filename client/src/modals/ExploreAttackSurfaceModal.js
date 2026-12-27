import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AppModal,
  Button,
  DataTable,
  Tabs,
  showToast,
  standardRowActions,
} from '../components/ui';
import fetchAttackSurfaceAssets from '../utils/fetchAttackSurfaceAssets';
import { countOf, formatCount, formatDate } from '../utils/formatters';

const ASSET_TYPES = [
  { key: 'asn', label: 'ASNs' },
  { key: 'network_range', label: 'Network ranges' },
  { key: 'ip_address', label: 'IP addresses' },
  { key: 'fqdn', label: 'Domain names' },
  { key: 'cloud_asset', label: 'Cloud assets' },
  { key: 'live_web_server', label: 'Live web servers' },
];

function summarizeDns(asset) {
  const parts = [];
  if (Array.isArray(asset.a_records) && asset.a_records.length) parts.push(`A: ${asset.a_records.join(', ')}`);
  if (Array.isArray(asset.aaaa_records) && asset.aaaa_records.length) parts.push(`AAAA: ${asset.aaaa_records.join(', ')}`);
  if (Array.isArray(asset.cname_records) && asset.cname_records.length) parts.push(`CNAME: ${asset.cname_records.join(', ')}`);
  if (Array.isArray(asset.mx_records) && asset.mx_records.length) parts.push(`MX: ${asset.mx_records.join(', ')}`);
  if (Array.isArray(asset.ns_records) && asset.ns_records.length) parts.push(`NS: ${asset.ns_records.join(', ')}`);
  if (Array.isArray(asset.txt_records) && asset.txt_records.length) parts.push(`TXT: ${asset.txt_records.join(', ')}`);
  if (Array.isArray(asset.ptr_records) && asset.ptr_records.length) parts.push(`PTR: ${asset.ptr_records.join(', ')}`);
  if (Array.isArray(asset.srv_records) && asset.srv_records.length) parts.push(`SRV: ${asset.srv_records.join(', ')}`);
  if (asset.spf_record) parts.push(`SPF: ${asset.spf_record}`);
  if (asset.dmarc_record) parts.push(`DMARC: ${asset.dmarc_record}`);
  if (asset.dkim_record) parts.push(`DKIM: ${asset.dkim_record}`);
  if (Array.isArray(asset.resolved_ips) && asset.resolved_ips.length) parts.push(`Resolved: ${asset.resolved_ips.join(', ')}`);
  return parts.join('; ');
}

function summarizeSsl(asset) {
  if (!asset.ssl_expiry_date) return '';
  const daysLeft = (new Date(asset.ssl_expiry_date) - Date.now()) / 86400000;
  const state = daysLeft < 0 ? 'Expired' : daysLeft < 30 ? 'Expires soon' : 'Valid';
  // The server sends a calendar day as midnight UTC. Local noon keeps the day the same everywhere.
  const day = new Date(`${String(asset.ssl_expiry_date).slice(0, 10)}T12:00:00`);
  return [state, formatDate(day), asset.ssl_issuer].filter(Boolean).join(', ');
}

// What the filter box also searches although no column shows it.
function hiddenSearchText(asset) {
  return [
    asset.asset_identifier,
    asset.domain,
    asset.root_domain,
    asset.ip_address,
    asset.registrar,
    asset.ssl_issuer,
    asset.ssl_subject,
    asset.name_servers,
    asset.mail_servers,
    asset.technologies,
  ].flat().filter(Boolean).join(' ');
}

const ExploreAttackSurfaceModal = ({ show, handleClose, activeTarget }) => {
  const [assets, setAssets] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [activeTab, setActiveTab] = useState('asn');
  const [populating, setPopulating] = useState(false);
  const [footerMeta, setFooterMeta] = useState('');

  const loadAssets = useCallback(async () => {
    if (!activeTarget) return;
    setLoading(true);
    setError('');
    try {
      const data = await fetchAttackSurfaceAssets(activeTarget);
      setAssets(Array.isArray(data?.assets) ? data.assets : []);
    } catch (err) {
      setError(err.message || 'Failed to load attack surface assets');
    } finally {
      setLoading(false);
    }
  }, [activeTarget]);

  useEffect(() => {
    if (show && activeTarget) {
      loadAssets();
    }
  }, [show, activeTarget, loadAssets]);

  const counts = useMemo(() => {
    const acc = {};
    for (const t of ASSET_TYPES) acc[t.key] = 0;
    for (const a of assets) {
      if (acc[a.asset_type] !== undefined) acc[a.asset_type] += 1;
    }
    return acc;
  }, [assets]);

  const tabRows = useMemo(
    () => assets.filter((a) => a.asset_type === activeTab),
    [assets, activeTab]
  );

  const sendUrlsToBurp = async (rowsToSend) => {
    const urls = (rowsToSend || [])
      .filter((a) => a.asset_type === 'live_web_server' && a.url)
      .map((a) => a.url);
    if (urls.length === 0) {
      showToast('No live web server URLs selected', 'warning');
      return;
    }
    setPopulating(true);
    try {
      const response = await fetch('/api/burpsuite/populate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ urls, scope_target_id: activeTarget?.id }),
      });
      if (!response.ok) {
        const msg = await response.text();
        throw new Error(msg || 'Failed to populate Burp Suite');
      }
      const { out_of_scope: leftOut = 0 } = (await response.json().catch(() => null)) || {};
      showToast(`Sent ${formatCount(urls.length - leftOut)} URLs to Burp${
        leftOut ? `. ${formatCount(leftOut)} out of scope were left out.` : ''}`, 'success');
    } catch (err) {
      showToast(`Failed to send URLs to Burp: ${err.message}`, 'danger');
    } finally {
      setPopulating(false);
    }
  };

  const columns = useMemo(() => {
    switch (activeTab) {
      case 'asn':
        return [
          { key: 'asn_number', label: 'ASN', type: 'text', mono: true, accessor: (a) => (a.asn_number ? `AS${a.asn_number}` : '') },
          { key: 'asn_organization', label: 'Organization', type: 'text', accessor: (a) => a.asn_organization || '' },
          { key: 'asn_country', label: 'Country', type: 'text', accessor: (a) => a.asn_country || '' },
          { key: 'asn_description', label: 'Description', type: 'text', accessor: (a) => a.asn_description || '' },
          { key: 'last_updated', label: 'Last updated', type: 'timestamp', accessor: (a) => a.last_updated || '' },
        ];
      case 'network_range':
        return [
          { key: 'cidr_block', label: 'CIDR block', type: 'cidr', accessor: (a) => a.cidr_block || a.asset_identifier || '' },
          { key: 'subnet_size', label: 'Hosts', type: 'count', accessor: (a) => a.subnet_size ?? null },
          { key: 'asn_number', label: 'ASN', type: 'text', mono: true, accessor: (a) => (a.asn_number ? `AS${a.asn_number}` : '') },
          { key: 'asn_organization', label: 'Organization', type: 'text', accessor: (a) => a.asn_organization || '' },
          { key: 'asn_country', label: 'Country', type: 'text', accessor: (a) => a.asn_country || '' },
          { key: 'asn_description', label: 'Description', type: 'text', defaultHidden: true, accessor: (a) => a.asn_description || '' },
          { key: 'last_updated', label: 'Last updated', type: 'timestamp', accessor: (a) => a.last_updated || '' },
        ];
      case 'ip_address':
        return [
          { key: 'ip_address', label: 'IP address', type: 'ip', accessor: (a) => a.ip_address || a.asset_identifier || '' },
          { key: 'resolved_ips', label: 'DNS / Hostnames', type: 'text', accessor: (a) => summarizeDns(a) },
          { key: 'asn_number', label: 'ASN', type: 'text', mono: true, accessor: (a) => (a.asn_number ? `AS${a.asn_number}` : '') },
          { key: 'asn_organization', label: 'Organization', type: 'text', accessor: (a) => a.asn_organization || '' },
          { key: 'asn_country', label: 'Country', type: 'text', accessor: (a) => a.asn_country || '' },
          { key: 'last_updated', label: 'Last updated', type: 'timestamp', accessor: (a) => a.last_updated || '' },
        ];
      case 'live_web_server':
        return [
          {
            key: 'url',
            label: 'URL',
            type: 'url',
            accessor: (a) => a.url || a.asset_identifier || '',
            searchValue: (a) => `${a.url || ''} ${hiddenSearchText(a)}`,
          },
          { key: 'status_code', label: 'Status', type: 'status-code', accessor: (a) => (a.status_code ? Number(a.status_code) : null) },
          { key: 'title', label: 'Title', type: 'text', accessor: (a) => a.title || '' },
          { key: 'port', label: 'Port', type: 'count', accessor: (a) => (a.port ? Number(a.port) : null) },
          { key: 'web_server', label: 'Server', type: 'text', accessor: (a) => a.web_server || '' },
          { key: 'last_updated', label: 'Last updated', type: 'timestamp', accessor: (a) => a.last_updated || '' },
        ];
      case 'cloud_asset':
        return [
          { key: 'asset_identifier', label: 'Cloud domain', type: 'host', accessor: (a) => a.asset_identifier || '' },
          { key: 'cloud_provider', label: 'Provider', type: 'tags', accessor: (a) => (a.cloud_provider ? [a.cloud_provider] : []) },
          { key: 'cloud_service_type', label: 'Service', type: 'text', accessor: (a) => a.cloud_service_type || '' },
          { key: 'cloud_region', label: 'Region', type: 'text', accessor: (a) => a.cloud_region || '' },
          { key: 'last_updated', label: 'Last updated', type: 'timestamp', accessor: (a) => a.last_updated || '' },
        ];
      case 'fqdn':
      default:
        return [
          {
            key: 'fqdn',
            label: 'FQDN',
            type: 'host',
            accessor: (a) => a.fqdn || a.asset_identifier || '',
            searchValue: (a) => `${a.fqdn || ''} ${hiddenSearchText(a)}`,
          },
          { key: 'ip_address', label: 'IP address', type: 'ip', accessor: (a) => a.ip_address || '' },
          { key: 'asn_organization', label: 'Organization', type: 'text', accessor: (a) => a.asn_organization || '' },
          { key: 'http_status', label: 'Status', type: 'status-code', accessor: (a) => (a.http_status || a.status_code ? Number(a.http_status || a.status_code) : null) },
          { key: 'ssl_status', label: 'SSL', type: 'text', accessor: (a) => summarizeSsl(a) },
          { key: 'last_updated', label: 'Last updated', type: 'timestamp', accessor: (a) => a.last_updated || '' },
          { key: 'dns_records', label: 'DNS records', type: 'text', defaultHidden: true, accessor: (a) => summarizeDns(a) },
        ];
    }
  }, [activeTab]);

  const tabs = ASSET_TYPES.map((t) => ({
    key: t.key,
    label: t.label,
    count: counts[t.key] || 0,
  }));

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      size="xl"
      title="Explore attack surface"
      lead={activeTarget?.scope_target ? `${activeTarget.scope_target} \u00b7 consolidated company attack surface` : 'Consolidated attack surface'}
      tabs={<Tabs tabs={tabs} active={activeTab} onChange={setActiveTab} />}
      closeInFooter
      footerMeta={footerMeta || countOf(assets.length, 'total assets')}
    >
      <DataTable
        tableId={`explore-attack-surface-${activeTab}`}
        noun={{ one: 'asset', many: 'assets' }}
        rows={tabRows}
        columns={columns}
        columnCap={6}
        density="user"
        filter={{ preset: 'simple', placeholder: 'Filter assets\u2026 (-term to exclude)' }}
        selectable={activeTab === 'live_web_server'}
        status={loading ? 'loading' : (error ? 'error' : 'ready')}
        error={error}
        onRetry={loadAssets}
        rowKey={(a, i) => a.id || `${a.asset_identifier}-${i}`}
        bulkActions={
          activeTab === 'live_web_server'
            ? (selectedRows) => (
                <>
                  <Button
                    tier="secondary"
                    size="sm"
                    icon="bi-clipboard"
                    onClick={async () => {
                      const urls = selectedRows.map((r) => r.url).filter(Boolean).join('\n');
                      try {
                        await navigator.clipboard?.writeText(urls);
                        showToast(`Copied ${formatCount(selectedRows.length)} URLs`, 'success');
                      } catch {
                        showToast('Could not copy URLs', 'warning');
                      }
                    }}
                  >
                    Copy URLs
                  </Button>
                  <Button
                    tier="secondary"
                    size="sm"
                    icon="bi-send"
                    disabled={populating}
                    onClick={() => sendUrlsToBurp(selectedRows)}
                  >
                    {populating ? 'Sending\u2026' : 'Send to Burp'}
                  </Button>
                </>
              )
            : null
        }
        extraActions={
          activeTab === 'live_web_server'
            ? (shownRows) => shownRows.length > 0 && (
                <Button
                  tier="secondary"
                  size="sm"
                  icon="bi-send"
                  disabled={populating}
                  onClick={() => sendUrlsToBurp(shownRows)}
                >
                  {populating ? 'Sending\u2026' : 'Send to Burp'}
                </Button>
              )
            : null
        }
        rowActions={standardRowActions({
          copy: (a) => a.url || a.fqdn || a.cidr_block || a.ip_address || a.asset_identifier,
          url: (a) => (a.url && /^https?:\/\//i.test(a.url) ? a.url : null),
        })}
        copyAccessor={(a) => a.url || a.fqdn || a.cidr_block || a.ip_address || a.asset_identifier}
        exportFilename={`attack-surface-${activeTab}`}
        onFooterMetaChange={setFooterMeta}
        empty={{
          title: 'No assets in this category yet',
          description: 'Run discovery and consolidation steps to populate this asset category.',
        }}
      />
    </AppModal>
  );
};

export default ExploreAttackSurfaceModal;
