import { useMemo } from 'react';
import { AppModal, DataTable, StatusPill } from '../components/ui';
import { formatCount, formatDuration } from '../utils/formatters';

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
          const domains = line.match(/[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}/g);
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
          const urlMatch = line.match(/(?:https?:\/\/)?([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,})/);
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
      { name: 'Amass', results: amassResults, link: 'https://github.com/owasp-amass/amass', tool: 'amass' },
      { name: 'Passive OSINT', results: sublist3rResults, link: 'https://sidxparab.gitbook.io/subdomain-enumeration-guide/passive-enumeration/passive-sources' },
      { name: 'Assetfinder', results: assetfinderResults, link: 'https://github.com/tomnomnom/assetfinder' },
      { name: 'GAU', results: gauResults, link: 'https://github.com/lc/gau', tool: 'gau' },
      { name: 'CTL', results: ctlResults, link: 'https://github.com/pdiscoveryio/ctl' },
      { name: 'Subfinder', results: subfinderResults, link: 'https://github.com/projectdiscovery/subfinder' },
      { name: 'ShuffleDNS', results: shuffleDNSResults, link: 'https://github.com/projectdiscovery/shuffledns' },
      { name: 'CeWL + ShuffleDNS', results: cewlResults, link: 'https://github.com/digininja/CeWL', tool: 'cewl' },
      { name: 'GoSpider', results: gospiderResults, link: 'https://github.com/jaeles-project/gospider', tool: 'gospider' },
      { name: 'Subdomainizer', results: subdomainizerResults, link: 'https://github.com/nsonaniya2010/SubDomainizer', tool: 'subdomainizer' },
    ];
    return tools.map((t, idx) => ({
      id: idx + 1,
      name: t.name,
      link: t.link,
      status: t.results?.status || 'idle',
      count: getSubdomainCount(t.results, t.tool),
      executionTime: formatDuration(t.results?.execution_time),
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

  const columns = useMemo(() => [
    {
      key: 'name',
      label: 'Tool',
      sortable: true,
      render: (r) => (
        <a
          href={r.link}
          target="_blank"
          rel="noopener noreferrer"
          className="text-decoration-none fw-medium"
          style={{ color: 'var(--af-text)' }}
        >
          {r.name}
        </a>
      ),
    },
    {
      key: 'status',
      label: 'Status',
      sortable: true,
      width: '150px',
      render: (r) => <StatusPill status={r.status} />,
    },
    {
      key: 'count',
      label: 'Subdomains',
      sortable: true,
      width: '140px',
      cellClassName: 'af-mono',
      render: (r) => formatCount(r.count),
    },
    {
      key: 'executionTime',
      label: 'Execution Time',
      sortable: true,
      width: '160px',
      cellClassName: 'af-mono text-secondary',
    },
  ], []);

  return (
    <AppModal
      show={showReconResultsModal}
      onHide={handleCloseReconResultsModal}
      title="Reconnaissance Results"
      subtitle="Per-tool summary across wildcard enumeration steps"
      size="lg"
      showDefaultClose
    >
      <DataTable
        columns={columns}
        rows={rows}
        searchable
        searchPlaceholder="Filter tools or statuses..."
        exportable
        exportFilename="recon-results-summary.csv"
        initialSort={{ key: 'count', dir: 'desc' }}
      />
    </AppModal>
  );
};
