import React from 'react';
import { ToolCard } from '../../components/ui';
import { useScanActions, useScanState } from '../../scan/useScanState';
import { countOf, formatCount } from '../../utils/formatters';
import { getHttpxResultsCount } from '../../utils/scanMetrics';
import { resultRun } from '../../scan/resultRun';
import { SectionRegistryCardGrid } from '../sections/cardRegistry';

export function WildcardActiveEnumerationBody({ ws }) {
  return (
    <SectionRegistryCardGrid
      sectionKey="wildcard/active-enumeration"
      ws={ws}
      cards={['wildcard/active-enumeration/amass']}
    />
  );
}

export function WildcardSubdomainScrapingBody({ ws }) {
  return (
    <SectionRegistryCardGrid
      sectionKey="wildcard/subdomain-scraping"
      ws={ws}
      cards={[
        'wildcard/subdomain-scraping/sublist3r',
        'wildcard/subdomain-scraping/assetfinder',
        'wildcard/subdomain-scraping/gau',
        'wildcard/subdomain-scraping/ctl',
        'wildcard/subdomain-scraping/subfinder',
      ]}
    />
  );
}

function WildcardConsolidateRoundCard({ round, ws }) {
  const sectionKey = `wildcard/consolidate-round-${round}`;
  const cardKey = `${sectionKey}/pipeline`;
  const httpxScan = useScanState('httpx');
  const httpxActions = useScanActions('httpx', { sectionKey });

  const consolidatedCount = ws.consolidatedCount || 0;
  const hasSubdomains = (ws.consolidatedSubdomains?.length || 0) > 0;
  const liveCount = getHttpxResultsCount(resultRun(ws.mostRecentHttpxScan, ws.httpxScans));

  const steps = [
    {
      key: 'consolidate',
      name: 'Consolidate',
      state: ws.isConsolidating ? 'current' : consolidatedCount > 0 ? 'done' : 'idle',
      meta: countOf(consolidatedCount, 'unique subdomains'),
      action: {
        label: 'Consolidate',
        busy: Boolean(ws.isConsolidating),
        onClick: ws.handleConsolidate,
      },
      view: {
        label: 'Unique subdomains',
        onClick: ws.handleOpenUniqueSubdomainsModal,
        disabled: !hasSubdomains,
      },
    },
    {
      key: 'httpx',
      name: 'Probe live web servers',
      toolKey: 'httpx',
      scan: httpxScan,
      meta:
        round === 1 && !hasSubdomains
          ? 'Probes the base domain even with 0 subdomains.'
          : `${formatCount(liveCount)} live`,
      disabledReason:
        round !== 1 && !hasSubdomains
          ? { text: 'Run Consolidate first: there are no subdomains to probe yet.' }
          : undefined,
      action: {
        label: 'Probe',
        tier: 'primary',
        disabled: round !== 1 && !hasSubdomains,
        onClick: () => httpxActions.start(ws.startHttpxScan),
      },
      cancelActions: httpxActions,
      view: {
        label: 'Live web servers',
        onClick: ws.handleOpenHttpxResultsModal,
        disabled: !httpxScan.hasEverRun && liveCount === 0,
      },
    },
  ];

  return (
    <SectionRegistryCardGrid
      sectionKey={sectionKey}
      ws={ws}
      cards={[
        {
          cardKey,
          element: (
            <ToolCard
              cardKey={cardKey}
              kind="pipeline"
              title="Consolidate and probe"
              description="Merge every subdomain found so far, then find which ones serve the web."
              metrics={[
                { label: 'Unique subdomains', value: consolidatedCount },
                { label: 'Live web servers', value: liveCount },
              ]}
              steps={steps}
              actions={{
                configure: { onClick: ws.handleOpenConfigureHttpxModal },
              }}
            />
          ),
        },
      ]}
    />
  );
}

export function WildcardConsolidateRound1Body({ ws }) {
  return <WildcardConsolidateRoundCard round={1} ws={ws} />;
}

export function WildcardConsolidateRound2Body({ ws }) {
  return <WildcardConsolidateRoundCard round={2} ws={ws} />;
}

export function WildcardConsolidateRound3Body({ ws }) {
  return <WildcardConsolidateRoundCard round={3} ws={ws} />;
}

export function WildcardBruteForceBody({ ws }) {
  return (
    <SectionRegistryCardGrid
      sectionKey="wildcard/brute-force"
      ws={ws}
      cards={[
        'wildcard/brute-force/shuffledns',
        'wildcard/brute-force/cewl',
      ]}
    />
  );
}

export function WildcardJavascriptDiscoveryBody({ ws }) {
  return (
    <SectionRegistryCardGrid
      sectionKey="wildcard/javascript-discovery"
      ws={ws}
      cards={[
        'wildcard/javascript-discovery/gospider',
        'wildcard/javascript-discovery/subdomainizer',
      ]}
    />
  );
}

export function WildcardDecisionPointBody({ ws }) {
  return (
    <SectionRegistryCardGrid
      sectionKey="wildcard/decision-point"
      ws={ws}
      cards={['wildcard/decision-point/metadata']}
    />
  );
}

export function WildcardNucleiBody({ ws }) {
  return (
    <SectionRegistryCardGrid
      sectionKey="wildcard/nuclei"
      ws={ws}
      cards={['wildcard/nuclei/nuclei']}
    />
  );
}
