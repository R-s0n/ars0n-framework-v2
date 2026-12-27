import React, { useMemo, useState } from 'react';
import { AppModal, Callout, DataTable } from '../components/ui';

function getHostLabel(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return '';
  }
}

export const ReconResultsModal = ({
  showReconResultsModal,
  handleCloseReconResultsModal,
  amassResults,
  sublist3rResults,
  assetfinderResults,
  gauResults,
  ctlResults,
  subfinderResults,
  shuffleDNSResults,
  gospiderResults,
  subdomainizerResults,
  cewlResults,
}) => {
  const [footerMeta, setFooterMeta] = useState('');

  const getSubdomainCount = (results, tool) => {
    if (!results) return 0;

    if (tool === 'amass') {
      return Array.isArray(results.result) ? results.result.length : 0;
    }

    if (!results.result) return 0;

    if (tool === 'gau') {
      try {
        const lines = results.result.split('\n').filter((line) => line.trim());
        const uniqueSubdomains = new Set();
        lines.forEach((line) => {
          try {
            const data = JSON.parse(line);
            if (data.url) {
              const url = new URL(data.url);
              uniqueSubdomains.add(url.hostname);
            }
          } catch {
            // Ignore malformed JSON lines
          }
        });
        return uniqueSubdomains.size;
      } catch {
        return 0;
      }
    }

    if (tool === 'gospider') {
      try {
        const lines = results.result.split('\n').filter((line) => line.trim());
        const uniqueSubdomains = new Set();
        lines.forEach((line) => {
          const urls = line.match(/https?:\/\/[^\s<>"']+/g);
          if (urls) {
            urls.forEach((url) => {
              try {
                uniqueSubdomains.add(new URL(url).hostname);
              } catch {
                // Ignore invalid URL
              }
            });
          }
          const domains = line.match(
            /[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}/g
          );
          if (domains) {
            domains.forEach((domain) => uniqueSubdomains.add(domain));
          }
        });
        return uniqueSubdomains.size;
      } catch {
        return 0;
      }
    }

    if (tool === 'subdomainizer') {
      try {
        const lines = results.result.split('\n').filter((line) => line.trim());
        const uniqueSubdomains = new Set();
        lines.forEach((line) => {
          const urlMatch = line.match(
            /(?:https?:\/\/)?([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,})/
          );
          if (urlMatch && urlMatch[1]) {
            uniqueSubdomains.add(urlMatch[1]);
          }
        });
        return uniqueSubdomains.size;
      } catch {
        return 0;
      }
    }

    return results.result.split('\n').filter((line) => line.trim()).length;
  };

  const rows = useMemo(() => {
    const tools = [
      { name: 'Amass Enum', results: amassResults, link: 'https://github.com/owasp-amass/amass', tool: 'amass' },
      { name: 'Passive OSINT', results: sublist3rResults, link: 'https://sidxparab.gitbook.io/subdomain-enumeration-guide/passive-enumeration/passive-sources' },
      { name: 'Assetfinder', results: assetfinderResults, link: 'https://github.com/tomnomnom/assetfinder' },
      { name: 'GAU', results: gauResults, link: 'https://github.com/lc/gau', tool: 'gau' },
      { name: 'CTL', results: ctlResults, link: 'https://github.com/pdiscoveryio/ctl' },
      { name: 'Subfinder', results: subfinderResults, link: 'https://github.com/projectdiscovery/subfinder' },
      { name: 'ShuffleDNS', results: shuffleDNSResults, link: 'https://github.com/projectdiscovery/shuffledns' },
      { name: 'CeWL', results: cewlResults, link: 'https://github.com/digininja/CeWL', tool: 'cewl' },
      { name: 'GoSpider', results: gospiderResults, link: 'https://github.com/jaeles-project/gospider', tool: 'gospider' },
      { name: 'Subdomainizer', results: subdomainizerResults, link: 'https://github.com/nsonaniya2010/SubDomainizer', tool: 'subdomainizer' },
    ];
    return tools.map((t) => ({
      id: t.name,
      name: t.name,
      link: t.link,
      host: getHostLabel(t.link),
      status: t.results?.status || 'idle',
      older: Boolean(t.results?.newerRun),
      count: getSubdomainCount(t.results, t.tool),
      executionTime: t.results?.execution_time || null,
    }));
  }, [
    amassResults,
    sublist3rResults,
    assetfinderResults,
    gauResults,
    ctlResults,
    subfinderResults,
    shuffleDNSResults,
    gospiderResults,
    subdomainizerResults,
    cewlResults,
  ]);

  const columns = useMemo(
    () => [
      {
        key: 'name',
        label: 'Tool',
        type: 'text',
        render: (r) => (
          <a
            href={r.link}
            target="_blank"
            rel="noopener noreferrer"
            className="af-link"
          >
            {r.name} {r.host ? `(${r.host})` : ''}
          </a>
        ),
      },
      { key: 'status', label: 'Status', type: 'state', width: '150px' },
      { key: 'count', label: 'Subdomains', type: 'count', width: '140px' },
      { key: 'executionTime', label: 'Duration', type: 'duration', width: '150px' },
    ],
    []
  );

  const olderTools = rows.filter((r) => r.older).map((r) => r.name);

  return (
    <AppModal
      show={showReconResultsModal}
      onHide={handleCloseReconResultsModal}
      title="Reconnaissance summary"
      lead="Per-tool results across wildcard enumeration steps"
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      {olderTools.length > 0 && (
        <Callout tone="info" compact className="mb-3">
          {`The newest run has no results yet for ${olderTools.join(', ')}. The last finished run is shown.`}
        </Callout>
      )}
      <DataTable
        tableId="recon-results-summary"
        noun={{ one: 'tool', many: 'tools' }}
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
        filter={{ preset: 'simple', placeholder: 'Filter tools or statuses... (-term to exclude)' }}
        exportFilename="recon-results-summary"
        initialSort={{ key: 'count', dir: 'desc' }}
        onFooterMetaChange={setFooterMeta}
      />
    </AppModal>
  );
};
