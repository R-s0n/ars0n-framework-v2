import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ConfigureToolSheet,
  PickerTable,
  draftFromToolSettings,
} from '../components/ui';
import { formatCount } from '../utils/formatters';
import {
  useCompanyToolSettings,
  CompanyToolSettingsPane,
  CompanyToolReferencePane,
} from './CompanyToolSettings';

function setsEqual(a, b) {
  if (a.size !== b.size) return false;
  for (const x of a) if (!b.has(x)) return false;
  return true;
}

const AmassEnumConfigModal = ({
  show,
  handleClose,
  consolidatedCompanyDomains = [],
  activeTarget,
  onSaveConfig,
}) => {
  const toolSettings = useCompanyToolSettings({ activeTarget, toolKey: 'amass_enum_company', show });
  const [selectedDomains, setSelectedDomains] = useState(() => new Set());
  const [baselineDomains, setBaselineDomains] = useState(() => new Set());
  const [savingSelection, setSavingSelection] = useState(false);
  const [selectionError, setSelectionError] = useState('');
  const [savedLoadFailed, setSavedLoadFailed] = useState(false);
  const [localDomains, setLocalDomains] = useState([]);
  const [loadingDomains, setLoadingDomains] = useState(false);
  const [wildcardDomains, setWildcardDomains] = useState([]);
  const [scannedDomains, setScannedDomains] = useState(() => new Set());

  const baseDomains = consolidatedCompanyDomains.length > 0 ? consolidatedCompanyDomains : localDomains;

  const domainsToUse = useMemo(() => {
    const combined = baseDomains.map((domain) => ({
      domain,
      type: 'root',
      source: 'Company domains',
      isWildcardTarget: wildcardDomains.some((wd) => wd.rootDomain === domain),
    }));

    wildcardDomains.forEach((wd) => {
      wd.discoveredDomains.forEach((discoveredDomain) => {
        if (!combined.some((item) => item.domain === discoveredDomain)) {
          combined.push({
            domain: discoveredDomain,
            type: 'wildcard',
            source: wd.wildcardTarget || wd.rootDomain || 'Wildcard results',
            rootDomain: wd.wildcardTarget || wd.rootDomain,
          });
        }
      });
    });

    return combined.sort((a, b) => a.domain.localeCompare(b.domain));
  }, [baseDomains, wildcardDomains]);

  const fetchConsolidatedDomains = useCallback(async () => {
    if (!activeTarget?.id) return;
    setLoadingDomains(true);
    try {
      const response = await fetch(`/api/consolidated-company-domains/${activeTarget.id}`);
      if (response.ok) {
        const data = await response.json();
        if (Array.isArray(data.domains)) setLocalDomains(data.domains);
      }
    } catch {
      setSelectionError('Failed to load domains. Please try again.');
    } finally {
      setLoadingDomains(false);
    }
  }, [activeTarget?.id]);

  const loadSavedConfig = useCallback(async () => {
    if (!activeTarget?.id) return;
    try {
      const response = await fetch(`/api/amass-enum-config/${activeTarget.id}`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const config = await response.json();
      const saved = new Set(Array.isArray(config.domains) ? config.domains : []);
      setSelectedDomains(saved);
      setBaselineDomains(new Set(saved));
      setSavedLoadFailed(false);
    } catch {
      setSavedLoadFailed(true);
    }
  }, [activeTarget?.id]);

  const fetchWildcardDomains = useCallback(async () => {
    if (!activeTarget?.id || baseDomains.length === 0) return;
    try {
      const scopeTargetsResponse = await fetch('/api/scopetarget/read');
      if (!scopeTargetsResponse.ok) return;
      const scopeTargetsData = await scopeTargetsResponse.json();
      const targets = Array.isArray(scopeTargetsData) ? scopeTargetsData : scopeTargetsData?.targets;
      if (!Array.isArray(targets)) {
        setWildcardDomains([]);
        return;
      }

      const wildcardTargets = targets.filter((target) => {
        if (!target || target.type !== 'Wildcard') return false;
        const root = target.scope_target.startsWith('*.')
          ? target.scope_target.substring(2)
          : target.scope_target;
        return baseDomains.includes(root);
      });

      const wildcardDomainsData = [];
      for (const wt of wildcardTargets) {
        try {
          const res = await fetch(`/api/api/scope-targets/${wt.id}/target-urls?lean=true`);
          if (!res.ok) continue;
          const body = await res.json();
          const urls = Array.isArray(body) ? body : (body?.target_urls || []);
          if (!Array.isArray(urls)) continue;
          const discovered = Array.from(
            new Set(
              urls
                .map((u) => {
                  try {
                    return u?.url ? new URL(u.url).hostname : null;
                  } catch {
                    return null;
                  }
                })
                .filter((d) => d && d !== wt.scope_target)
            )
          );
          if (discovered.length > 0) {
            const root = wt.scope_target.startsWith('*.') ? wt.scope_target.substring(2) : wt.scope_target;
            wildcardDomainsData.push({ rootDomain: root, wildcardTarget: wt.scope_target, discoveredDomains: discovered });
          }
        } catch {
          // Skip failing wildcard target
        }
      }
      setWildcardDomains(wildcardDomainsData);
    } catch {
      // Ignore wildcard enrichment errors
    }
  }, [activeTarget?.id, baseDomains]);

  const fetchScanStatus = useCallback(async () => {
    if (!activeTarget?.id) return;
    try {
      const response = await fetch(`/api/scopetarget/${activeTarget.id}/scans/amass-enum-company`);
      if (response.ok) {
        const scans = await response.json();
        const scannedSet = new Set();
        if (Array.isArray(scans)) {
          scans.forEach((scan) => {
            if (scan.status === 'success' && Array.isArray(scan.domains)) {
              scan.domains.forEach((d) => scannedSet.add(d));
            }
          });
        }
        setScannedDomains(scannedSet);
      }
    } catch {
      // Ignore scan history failures
    }
  }, [activeTarget?.id]);

  useEffect(() => {
    if (show) {
      setSelectionError('');
      loadSavedConfig();
      if (consolidatedCompanyDomains.length === 0) fetchConsolidatedDomains();
    }
  }, [show, activeTarget, consolidatedCompanyDomains.length, loadSavedConfig, fetchConsolidatedDomains]);

  useEffect(() => {
    if (show && baseDomains.length > 0) {
      fetchWildcardDomains();
      fetchScanStatus();
    }
  }, [show, baseDomains, fetchWildcardDomains, fetchScanStatus]);

  const saveSelection = useCallback(async () => {
    if (!activeTarget?.id) {
      setSelectionError('No active target selected.');
      return false;
    }
    setSavingSelection(true);
    setSelectionError('');
    try {
      const config = {
        domains: Array.from(selectedDomains),
        include_wildcard_results: true,
        wildcard_domains: wildcardDomains.map((wd) => wd.rootDomain).filter(Boolean),
        created_at: new Date().toISOString(),
      };
      const response = await fetch(`/api/amass-enum-config/${activeTarget.id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(config),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      setBaselineDomains(new Set(selectedDomains));
      onSaveConfig?.(config);
      return true;
    } catch {
      setSelectionError('Failed to save domain selection. Please try again.');
      return false;
    } finally {
      setSavingSelection(false);
    }
  }, [activeTarget?.id, selectedDomains, wildcardDomains, onSaveConfig]);

  const selectionDirty = useMemo(
    () => !setsEqual(selectedDomains, baselineDomains),
    [selectedDomains, baselineDomains]
  );

  const draft = useMemo(
    () =>
      draftFromToolSettings(toolSettings, {
        selectionDirty,
        selectionBlockedReason: savedLoadFailed
          ? 'Could not load the saved domains. Close this dialog and open it again.'
          : null,
        savingSelection,
        selectionError,
        saveSelection,
        discardSelection: () => setSelectedDomains(new Set(baselineDomains)),
        resetSelection: () => setSelectedDomains(new Set()),
      }),
    [toolSettings, selectionDirty, savedLoadFailed, savingSelection, selectionError, saveSelection, baselineDomains]
  );

  const columns = useMemo(
    () => [
      { key: 'domain', label: 'Domain', type: 'host', accessor: (r) => r.domain },
      { key: 'source', label: 'Source', type: 'text', accessor: (r) => r.source },
    ],
    []
  );

  const tabs = useMemo(() => {
    const list = [
      {
        key: 'targets',
        kind: 'targets',
        label: 'Targets',
        count: selectedDomains.size,
        render: () => (
          <PickerTable
            tableId="amass-enum-config-domains"
            noun={{ one: 'domain', many: 'domains' }}
            rows={domainsToUse}
            columns={columns}
            rowKey={(r) => r.domain}
            selection={selectedDomains}
            onSelectionChange={setSelectedDomains}
            scannedKey={(r) => scannedDomains.has(r.domain)}
            status={loadingDomains ? 'loading' : 'ready'}
            empty={{
              title: 'No consolidated domains yet',
              description: 'Run domain consolidation first to populate available domains for Amass Enum scanning.',
            }}
          />
        ),
      },
    ];

    if (toolSettings.hasVocabulary) {
      list.push({
        key: 'options',
        kind: 'options',
        label: 'Options',
        count: toolSettings.configuredCount > 0 ? `${toolSettings.configuredCount} set` : undefined,
        render: () => <CompanyToolSettingsPane ctl={toolSettings} />,
      });
    }

    if (toolSettings.data) {
      list.push({
        key: 'what-runs',
        kind: 'what-runs',
        label: 'What runs',
        render: () => <CompanyToolReferencePane ctl={toolSettings} />,
      });
    }

    return list;
  }, [selectedDomains, domainsToUse, columns, scannedDomains, loadingDomains, toolSettings]);

  const estMinutes = selectedDomains.size;
  const strip = (
    <div className="af-config-strip">
      <span>
        <strong>{formatCount(selectedDomains.size)}</strong>{' '}
        {selectedDomains.size === 1 ? 'domain' : 'domains'} selected
      </span>
      <span>{'\u00b7'}</span>
      <span>
        Estimated time <strong>{estMinutes === 1 ? '~1 minute' : `~${formatCount(estMinutes)} minutes`}</strong>
      </span>
    </div>
  );

  const leadParts = [activeTarget?.scope_target, 'Cloud asset enumeration'].filter(Boolean);

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="xl"
      title="Configure Amass Enum"
      lead={leadParts.join(' \u00b7 ')}
      tabs={tabs}
      strip={strip}
      draft={draft}
      saveLabel={`Save (${formatCount(selectedDomains.size)} ${selectedDomains.size === 1 ? 'domain' : 'domains'})`}
      metaText={
        toolSettings.hasVocabulary
          ? `${toolSettings.configuredCount} of ${toolSettings.optionCount} options set`
          : `${formatCount(selectedDomains.size)} selected`
      }
    />
  );
};

export default AmassEnumConfigModal;
