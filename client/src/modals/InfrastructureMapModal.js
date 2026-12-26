import React, { useEffect, useMemo, useState } from 'react';
import { AppModal, EmptyState, FilterBar } from '../components/ui';
import { formatCount, matchesQuery } from '../utils/formatters';

export const InfrastructureMapModal = ({
  showInfraModal,
  handleCloseInfraModal,
  scanId,
  scopeTarget = '',
}) => {
  const [infraData, setInfraData] = useState({
    asns: [],
    serviceProviders: [],
    subnets: [],
    dnsRecords: [],
  });
  const [filterQuery, setFilterQuery] = useState('');

  useEffect(() => {
    if (!showInfraModal || !scanId || scanId === 'No scans available') return;
    let cancelled = false;
    Promise.all([
      fetch(`/api/amass/${scanId}/asn`),
      fetch(`/api/amass/${scanId}/sp`),
      fetch(`/api/amass/${scanId}/subnet`),
      fetch(`/api/amass/${scanId}/dns`),
    ])
      .then(async ([asnRes, spRes, subnetRes, dnsRes]) => {
        if (cancelled) return;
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

          const uniqueAsns = [
            ...new Map(
              safeAsns
                .filter((item) => item && item.raw_data)
                .map((item) => {
                  const match = item.raw_data.match(/^\d+/);
                  const asnNumber = match ? match[0] : null;
                  return asnNumber ? [asnNumber, item] : null;
                })
                .filter(Boolean)
            ).values(),
          ];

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
        if (cancelled) return;
        console.error('Error fetching infrastructure data:', error);
        setInfraData({ asns: [], serviceProviders: [], subnets: [], dnsRecords: [] });
      });
    return () => {
      cancelled = true;
    };
  }, [showInfraModal, scanId]);

  const getSubnetsForAsn = (asn) => {
    try {
      if (!asn || !asn.raw_data) return [];
      const match = asn.raw_data.match(/^\d+/);
      if (!match) return [];
      const asnNumber = match[0];
      return (Array.isArray(infraData.subnets) ? infraData.subnets : []).filter(
        (subnet) =>
          subnet &&
          subnet.raw_data &&
          subnet.raw_data.includes(`${asnNumber} (ASN) --> announces`)
      );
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
      return (Array.isArray(infraData.dnsRecords) ? infraData.dnsRecords : []).filter((record) => {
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

      return (Array.isArray(infraData.dnsRecords) ? infraData.dnsRecords : []).filter((record) => {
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
      return getSubnetsForAsn(asn).some(
        (subnet) =>
          matchesQuery(subnet?.raw_data || '', q) ||
          getDnsRecordsForSubnet(subnet).some((r) => matchesQuery(r?.record || '', q))
      );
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
      <li
        key={key}
        className="py-1"
        style={{ paddingLeft: '36px', color: 'var(--text-secondary)' }}
      >
        <span>{record.record}</span>
        {host && (
          <span className="ms-2">
            <a
              href={`https://${host}`}
              target="_blank"
              rel="noopener noreferrer"
              className="af-link"
            >
              https://{host}
            </a>
          </span>
        )}
      </li>
    );
  };

  const lead = [
    scopeTarget || null,
    'ASN, netblock, and DNS record hierarchy',
  ]
    .filter(Boolean)
    .join(' \u00b7 ');

  return (
    <AppModal
      show={showInfraModal}
      onHide={handleCloseInfraModal}
      title="Infrastructure map"
      lead={lead}
      badge={<span className="af-tag af-num">{formatCount(infraData.asns.length)} ASNs</span>}
      size="full"
      surface="workspace"
      bodyFlush
      tools={
        <div className="px-4 pt-3">
          <FilterBar
            preset="simple"
            searchValue={filterQuery}
            onSearchChange={setFilterQuery}
            searchPlaceholder="Filter ASNs, netblocks, or DNS records... (-term to exclude)"
            totalCount={infraData.asns.length}
            filteredCount={filteredAsns.length}
            noun={{ one: 'ASN', many: 'ASNs' }}
            hasActiveFilters={Boolean(filterQuery.trim())}
            onClearFilters={() => setFilterQuery('')}
            extraActions={
              <span className="af-filter-count">
                {formatCount(infraData.subnets.length)} subnets \u00b7 {formatCount(infraData.dnsRecords.length)} DNS records
              </span>
            }
          />
        </div>
      }
    >
      <div className="p-4">
        {filteredAsns.length === 0 && unassociated.length === 0 ? (
          <EmptyState
            title="No infrastructure data yet"
            description="Run an Amass Enum scan to map ASNs, subnets, and associated DNS records."
          />
        ) : (
          <div className="af-well af-mono" style={{ fontSize: 'var(--font-size-13)', lineHeight: 1.6 }}>
            {filteredAsns.map((asn, i) => (
              <div
                key={i}
                className="mb-3 pb-3"
                style={{ borderBottom: '1px solid var(--border-hairline)' }}
              >
                <div className="fw-semibold" style={{ color: 'var(--text)' }}>
                  <i className="bi bi-diagram-3 me-2" aria-hidden="true" />
                  {asn && asn.raw_data}
                </div>
                <ul style={{ listStyleType: 'none', padding: 0, margin: '4px 0 0 0' }}>
                  {getSubnetsForAsn(asn).map((subnet, j) => (
                    <li key={j} style={{ paddingLeft: '28px', marginTop: '6px' }}>
                      <div style={{ color: 'var(--text-secondary)' }}>{subnet.raw_data}</div>
                      <ul style={{ listStyleType: 'none', padding: 0, margin: '2px 0 0 0' }}>
                        {getDnsRecordsForSubnet(subnet).map((record, k) =>
                          renderRecordItem(record, k)
                        )}
                      </ul>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
            {unassociated.length > 0 && (
              <div className="mb-2">
                <div className="fw-semibold" style={{ color: 'var(--text)' }}>
                  <i className="bi bi-question-circle me-2" aria-hidden="true" />
                  Unassociated DNS records ({formatCount(unassociated.length)})
                </div>
                <ul style={{ listStyleType: 'none', padding: 0, margin: '4px 0 0 0' }}>
                  {unassociated.map((record, k) => renderRecordItem(record, k))}
                </ul>
              </div>
            )}
          </div>
        )}
      </div>
    </AppModal>
  );
};

export default InfrastructureMapModal;
