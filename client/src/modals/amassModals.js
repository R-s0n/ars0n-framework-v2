import { useState, useEffect, useMemo } from 'react';
import { Form, InputGroup } from 'react-bootstrap';
import { AppModal, DataTable, EmptyState } from '../components/ui';
import { formatCount, matchesQuery } from '../utils/formatters';

const DNSRecordsModal = ({ showDNSRecordsModal, handleCloseDNSRecordsModal, dnsRecords = [] }) => {
  const safeRecords = useMemo(() => (Array.isArray(dnsRecords) ? dnsRecords : []), [dnsRecords]);
  const [selectedTypes, setSelectedTypes] = useState(new Set());

  const recordTypes = useMemo(
    () => Array.from(new Set(safeRecords.map((r) => r?.type).filter(Boolean))).sort(),
    [safeRecords]
  );

  useEffect(() => {
    setSelectedTypes(new Set());
  }, [dnsRecords]);

  const toggleType = (type) => {
    setSelectedTypes((prev) => {
      const next = new Set(prev);
      if (next.has(type)) next.delete(type);
      else next.add(type);
      return next;
    });
  };

  const filteredRecords = useMemo(() => {
    if (selectedTypes.size === 0) return safeRecords;
    return safeRecords.filter((r) => r && selectedTypes.has(r.type));
  }, [safeRecords, selectedTypes]);

  const chips = useMemo(
    () => recordTypes.map((type) => ({
      key: type,
      label: type,
      count: safeRecords.filter((r) => r?.type === type).length,
      active: selectedTypes.has(type),
      onClick: () => toggleType(type),
    })),
    [recordTypes, safeRecords, selectedTypes]
  );

  const columns = useMemo(() => [
    {
      key: 'type',
      label: 'Type',
      sortable: true,
      width: '100px',
      render: (r) => <span className="af-tag af-mono">{r.type || '-'}</span>,
    },
    { key: 'record', label: 'Record', sortable: true, cellClassName: 'af-mono text-break' },
  ], []);

  return (
    <AppModal
      show={showDNSRecordsModal}
      onHide={handleCloseDNSRecordsModal}
      title="DNS Records"
      badge={<span className="af-tag af-num">{formatCount(safeRecords.length)}</span>}
      size="xl"
      showDefaultClose
    >
      <DataTable
        columns={columns}
        rows={filteredRecords}
        rowKey={(r, i) => r.id ?? i}
        searchable
        searchPlaceholder="Filter DNS records... (use -term to exclude)"
        chips={chips}
        hasExternalFilters={selectedTypes.size > 0}
        onClearExternalFilters={() => setSelectedTypes(new Set())}
        copyable
        copyAccessor={(r) => r.record}
        exportable
        exportFilename="amass-dns-records.csv"
        initialSort={{ key: 'type', dir: 'asc' }}
        emptyTitle="No DNS records available"
        emptyDescription="Run an Amass Enum scan to collect DNS records for this target."
      />
    </AppModal>
  );
};

const SubdomainsModal = ({ showSubdomainsModal, handleCloseSubdomainsModal, subdomains = [] }) => {
  const rows = useMemo(() => {
    const subs = Array.isArray(subdomains) ? subdomains : [];
    return subs.map((subdomain, idx) => ({ id: idx + 1, subdomain }));
  }, [subdomains]);

  const columns = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '68px', cellClassName: 'af-mono text-secondary' },
    { key: 'subdomain', label: 'Subdomain', sortable: true, cellClassName: 'af-mono' },
  ], []);

  return (
    <AppModal
      show={showSubdomainsModal}
      onHide={handleCloseSubdomainsModal}
      title="Amass Subdomains"
      badge={<span className="af-tag af-num">{formatCount(rows.length)}</span>}
      size="xl"
      showDefaultClose
    >
      <DataTable
        columns={columns}
        rows={rows}
        searchable
        searchPlaceholder="Filter subdomains... (use -term to exclude)"
        copyable
        copyAccessor={(r) => r.subdomain}
        exportable
        exportFilename="amass-subdomains.csv"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        emptyTitle="No subdomains discovered"
        emptyDescription="Run an Amass Enum scan to populate discovered subdomains."
      />
    </AppModal>
  );
};

const CloudDomainsModal = ({ showCloudDomainsModal, handleCloseCloudDomainsModal, cloudDomains = [] }) => {
  const safeDomains = useMemo(
    () => (Array.isArray(cloudDomains) ? cloudDomains.filter(Boolean) : []),
    [cloudDomains]
  );
  const [selectedTypes, setSelectedTypes] = useState(new Set());

  const cloudTypes = useMemo(
    () => Array.from(new Set(safeDomains.map((d) => d.type).filter(Boolean))).sort(),
    [safeDomains]
  );

  useEffect(() => {
    setSelectedTypes(new Set());
  }, [cloudDomains]);

  const toggleType = (type) => {
    setSelectedTypes((prev) => {
      const next = new Set(prev);
      if (next.has(type)) next.delete(type);
      else next.add(type);
      return next;
    });
  };

  const filteredDomains = useMemo(() => {
    if (selectedTypes.size === 0) return safeDomains;
    return safeDomains.filter((d) => selectedTypes.has(d.type));
  }, [safeDomains, selectedTypes]);

  const chips = useMemo(
    () => cloudTypes.map((type) => ({
      key: type,
      label: type,
      count: safeDomains.filter((d) => d.type === type).length,
      active: selectedTypes.has(type),
      onClick: () => toggleType(type),
    })),
    [cloudTypes, safeDomains, selectedTypes]
  );

  const columns = useMemo(() => [
    {
      key: 'type',
      label: 'Provider',
      sortable: true,
      width: '140px',
      render: (r) => <span className="af-tag">{r.type || '-'}</span>,
    },
    { key: 'name', label: 'Cloud Domain', sortable: true, cellClassName: 'af-mono text-break' },
  ], []);

  return (
    <AppModal
      show={showCloudDomainsModal}
      onHide={handleCloseCloudDomainsModal}
      title="Cloud Domains"
      badge={<span className="af-tag af-num">{formatCount(safeDomains.length)}</span>}
      size="xl"
      showDefaultClose
    >
      <DataTable
        columns={columns}
        rows={filteredDomains}
        rowKey={(r, i) => r.id ?? `${r.type}-${r.name}-${i}`}
        searchable
        searchPlaceholder="Filter cloud domains... (use -term to exclude)"
        chips={chips}
        hasExternalFilters={selectedTypes.size > 0}
        onClearExternalFilters={() => setSelectedTypes(new Set())}
        copyable
        copyAccessor={(r) => r.name}
        exportable
        exportFilename="amass-cloud-domains.csv"
        initialSort={{ key: 'name', dir: 'asc' }}
        emptyTitle="No cloud domains discovered"
        emptyDescription="Run an Amass Enum scan to identify cloud-hosted subdomains."
      />
    </AppModal>
  );
};

const InfrastructureMapModal = ({ showInfraModal, handleCloseInfraModal, scanId }) => {
  const [infraData, setInfraData] = useState({
    asns: [],
    serviceProviders: [],
    subnets: [],
    dnsRecords: [],
  });
  const [filterQuery, setFilterQuery] = useState('');

  useEffect(() => {
    if (scanId && scanId !== 'No scans available') {
      Promise.all([
        fetch(`/api/amass/${scanId}/asn`),
        fetch(`/api/amass/${scanId}/sp`),
        fetch(`/api/amass/${scanId}/subnet`),
        fetch(`/api/amass/${scanId}/dns`),
      ])
        .then(async ([asnRes, spRes, subnetRes, dnsRes]) => {
          try {
            const [asns, serviceProviders, subnets, dnsRecords] = await Promise.all([
              asnRes.json(),
              spRes.json(),
              subnetRes.json(),
              dnsRes.json(),
            ]);

            const safeAsns = Array.isArray(asns) ? asns : [];
            const safeServiceProviders = Array.isArray(serviceProviders) ? serviceProviders : [];
            const safeSubnets = Array.isArray(subnets) ? subnets : [];
            const safeDnsRecords = Array.isArray(dnsRecords) ? dnsRecords : [];

            const uniqueAsns = [...new Map(safeAsns
              .filter((item) => item && item.raw_data)
              .map((item) => {
                const match = item.raw_data.match(/^\d+/);
                const asnNumber = match ? match[0] : null;
                return asnNumber ? [asnNumber, item] : null;
              })
              .filter(Boolean))
              .values()];

            setInfraData({
              asns: uniqueAsns,
              serviceProviders: safeServiceProviders,
              subnets: safeSubnets,
              dnsRecords: safeDnsRecords,
            });
          } catch (error) {
            console.error('Error processing infrastructure data:', error);
            setInfraData({ asns: [], serviceProviders: [], subnets: [], dnsRecords: [] });
          }
        })
        .catch((error) => {
          console.error('Error fetching infrastructure data:', error);
          setInfraData({ asns: [], serviceProviders: [], subnets: [], dnsRecords: [] });
        });
    }
  }, [scanId]);

  const getSubnetsForAsn = (asn) => {
    try {
      if (!asn || !asn.raw_data) return [];
      const match = asn.raw_data.match(/^\d+/);
      if (!match) return [];
      const asnNumber = match[0];
      return (Array.isArray(infraData.subnets) ? infraData.subnets : [])
        .filter((subnet) => subnet && subnet.raw_data &&
          subnet.raw_data.includes(`${asnNumber} (ASN) --> announces`));
    } catch {
      return [];
    }
  };

  const getDnsRecordsForSubnet = (subnet) => {
    try {
      if (!subnet || !subnet.raw_data) return [];
      const match = subnet.raw_data.match(/([0-9a-f:./]+)\s+\(Netblock\)/i);
      if (!match) return [];
      const subnetCidr = match[1];
      return (Array.isArray(infraData.dnsRecords) ? infraData.dnsRecords : [])
        .filter((record) => {
          if (!record || !record.record) return false;
          const ipMatch = record.record.match(/\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/);
          if (!ipMatch) return false;
          const ip = ipMatch[0];
          const [subnetBase, mask] = subnetCidr.split('/');
          if (!subnetBase || !mask) return false;
          return ip.startsWith(subnetBase.split('.').slice(0, mask >= 24 ? 3 : 2).join('.'));
        });
    } catch {
      return [];
    }
  };

  const getUnassociatedDnsRecords = () => {
    try {
      const allSubnets = (Array.isArray(infraData.subnets) ? infraData.subnets : [])
        .map((subnet) => {
          if (!subnet || !subnet.raw_data) return null;
          const match = subnet.raw_data.match(/([0-9a-f:./]+)\s+\(Netblock\)/i);
          return match ? match[1] : null;
        })
        .filter(Boolean);

      return (Array.isArray(infraData.dnsRecords) ? infraData.dnsRecords : [])
        .filter((record) => {
          if (!record || !record.record) return true;
          const ipMatch = record.record.match(/\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/);
          if (!ipMatch) return true;
          const ip = ipMatch[0];
          return !allSubnets.some((subnetCidr) => {
            if (!subnetCidr) return false;
            const [subnetBase, mask] = subnetCidr.split('/');
            if (!subnetBase || !mask) return false;
            return ip.startsWith(subnetBase.split('.').slice(0, mask >= 24 ? 3 : 2).join('.'));
          });
        });
    } catch {
      return [];
    }
  };

  const filteredAsns = useMemo(() => {
    const q = filterQuery.trim();
    if (!q) return infraData.asns;
    return infraData.asns.filter((asn) => {
      if (matchesQuery(asn?.raw_data || '', q)) return true;
      return getSubnetsForAsn(asn).some((subnet) => (
        matchesQuery(subnet?.raw_data || '', q) ||
        getDnsRecordsForSubnet(subnet).some((r) => matchesQuery(r?.record || '', q))
      ));
    });
  }, [infraData, filterQuery]);

  const unassociated = useMemo(() => {
    const list = getUnassociatedDnsRecords();
    if (!filterQuery.trim()) return list;
    return list.filter((r) => matchesQuery(r?.record || '', filterQuery));
  }, [infraData, filterQuery]);

  const renderRecordItem = (record, key) => {
    const host = record?.record ? record.record.split(' ')[0] : '';
    return (
      <li key={key} className="py-1" style={{ paddingLeft: '36px', color: 'var(--af-text-secondary)' }}>
        <span>{record.record}</span>
        {host && (
          <span className="ms-2">
            <a
              href={`https://${host}`}
              target="_blank"
              rel="noopener noreferrer"
              style={{ color: 'var(--af-info-icon)', textDecoration: 'none' }}
            >
              https://{host}
            </a>
          </span>
        )}
      </li>
    );
  };

  return (
    <AppModal
      show={showInfraModal}
      onHide={handleCloseInfraModal}
      title="Infrastructure Map"
      subtitle="ASN -> Netblock -> DNS Record hierarchy"
      badge={<span className="af-tag af-num">{formatCount(infraData.asns.length)} ASNs</span>}
      fullscreen
      showDefaultClose
    >
      <div className="af-filter-bar mb-3">
        <InputGroup size="sm" className="af-filter-search">
          <InputGroup.Text>
            <i className="bi bi-search" aria-hidden="true" />
          </InputGroup.Text>
          <Form.Control
            type="search"
            placeholder="Filter ASNs, netblocks, or DNS records... (use -term to exclude)"
            aria-label="Filter infrastructure map"
            value={filterQuery}
            onChange={(e) => setFilterQuery(e.target.value)}
          />
        </InputGroup>
        <span className="af-filter-count ms-auto">
          {formatCount(filteredAsns.length)} ASNs | {formatCount(infraData.subnets.length)} Subnets | {formatCount(infraData.dnsRecords.length)} DNS Records
        </span>
      </div>

      {filteredAsns.length === 0 && unassociated.length === 0 ? (
        <EmptyState
          title="No infrastructure data available"
          description="Run an Amass Enum scan to map ASNs, subnets, and associated DNS records."
        />
      ) : (
        <div
          className="af-mono p-3"
          style={{
            backgroundColor: 'var(--af-surface-canvas)',
            border: '1px solid var(--af-border-hairline)',
            borderRadius: 'var(--af-radius-md)',
            fontSize: '0.84rem',
            lineHeight: 1.6,
          }}
        >
          {filteredAsns.map((asn, i) => (
            <div key={i} className="mb-3 pb-3" style={{ borderBottom: '1px solid var(--af-border-hairline)' }}>
              <div className="fw-semibold" style={{ color: 'var(--af-red-tint)' }}>
                <i className="bi bi-diagram-3 me-2" aria-hidden="true" />
                {asn && asn.raw_data}
              </div>
              <ul style={{ listStyleType: 'none', padding: 0, margin: '4px 0 0 0' }}>
                {getSubnetsForAsn(asn).map((subnet, j) => (
                  <li key={j} style={{ paddingLeft: '28px', marginTop: '6px' }}>
                    <div style={{ color: 'var(--af-warning-text)' }}>{subnet.raw_data}</div>
                    <ul style={{ listStyleType: 'none', padding: 0, margin: '2px 0 0 0' }}>
                      {getDnsRecordsForSubnet(subnet).map((record, k) => renderRecordItem(record, k))}
                    </ul>
                  </li>
                ))}
              </ul>
            </div>
          ))}
          {unassociated.length > 0 && (
            <div className="mb-2">
              <div className="fw-semibold" style={{ color: 'var(--af-text)' }}>
                <i className="bi bi-question-circle me-2" aria-hidden="true" />
                Unassociated DNS Records ({formatCount(unassociated.length)})
              </div>
              <ul style={{ listStyleType: 'none', padding: 0, margin: '4px 0 0 0' }}>
                {unassociated.map((record, k) => renderRecordItem(record, k))}
              </ul>
            </div>
          )}
        </div>
      )}
    </AppModal>
  );
};

export { DNSRecordsModal, SubdomainsModal, CloudDomainsModal, InfrastructureMapModal };
