import React, { useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  ConfigureToolSheet,
  FormField,
  SettingsPane,
  useConfigDraft,
} from '../components/ui';
import { formatCount } from '../utils/formatters';

const DEFAULT_CONFIG = {
  amass: true,
  sublist3r: true,
  assetfinder: true,
  gau: true,
  ctl: true,
  subfinder: true,
  consolidate_httpx_round1: true,
  shuffledns: true,
  cewl: true,
  consolidate_httpx_round2: true,
  gospider: true,
  subdomainizer: true,
  consolidate_httpx_round3: true,
  metadata: true,
  nuclei: true,
  maxConsolidatedSubdomains: 2500,
  maxLiveWebServers: 500,
};

const WILDCARD_STEP_SECTIONS = [
  {
    key: 'active-enumeration',
    title: 'Active enumeration',
    steps: [{ id: 'amass', name: 'Amass Enum' }],
  },
  {
    key: 'subdomain-scraping',
    title: 'Subdomain scraping',
    steps: [
      { id: 'sublist3r', name: 'Passive OSINT' },
      { id: 'assetfinder', name: 'Assetfinder' },
      { id: 'gau', name: 'GAU' },
      { id: 'ctl', name: 'CTL' },
      { id: 'subfinder', name: 'Subfinder' },
    ],
  },
  {
    key: 'consolidate-round-1',
    title: 'Consolidate and probe, round 1',
    steps: [{ id: 'consolidate_httpx_round1', name: 'Consolidate and httpx' }],
  },
  {
    key: 'wordlist-brute',
    title: 'Wordlist and DNS brute-force',
    steps: [
      { id: 'shuffledns', name: 'ShuffleDNS' },
      { id: 'cewl', name: 'CeWL' },
    ],
  },
  {
    key: 'consolidate-round-2',
    title: 'Consolidate and probe, round 2',
    steps: [{ id: 'consolidate_httpx_round2', name: 'Consolidate and httpx' }],
  },
  {
    key: 'crawling-js',
    title: 'Crawling and JavaScript',
    steps: [
      { id: 'gospider', name: 'GoSpider' },
      { id: 'subdomainizer', name: 'Subdomainizer' },
    ],
  },
  {
    key: 'consolidate-round-3',
    title: 'Consolidate and probe, round 3',
    steps: [{ id: 'consolidate_httpx_round3', name: 'Consolidate and httpx' }],
  },
  {
    key: 'metadata',
    title: 'Metadata',
    steps: [{ id: 'metadata', name: 'Metadata' }],
  },
  {
    key: 'nuclei',
    title: 'Nuclei scanning',
    steps: [{ id: 'nuclei', name: 'Nuclei' }],
  },
];

const SCAN_PROFILES = {
  custom: { name: 'Custom scan', config: { ...DEFAULT_CONFIG } },
  quick: {
    name: 'Quick scan',
    config: {
      amass: false, sublist3r: true, assetfinder: true, gau: true, ctl: true, subfinder: true,
      consolidate_httpx_round1: true, shuffledns: false, cewl: false, consolidate_httpx_round2: false,
      gospider: false, subdomainizer: false, consolidate_httpx_round3: false, metadata: true, nuclei: false,
    },
  },
  quickNoReport: {
    name: 'Quick scan without metadata',
    config: {
      amass: false, sublist3r: true, assetfinder: true, gau: true, ctl: true, subfinder: true,
      consolidate_httpx_round1: true, shuffledns: false, cewl: false, consolidate_httpx_round2: false,
      gospider: false, subdomainizer: false, consolidate_httpx_round3: false, metadata: false, nuclei: false,
    },
  },
  balanced: {
    name: 'Balanced scan',
    config: {
      amass: true, sublist3r: true, assetfinder: true, gau: true, ctl: true, subfinder: true,
      consolidate_httpx_round1: true, shuffledns: true, cewl: false, consolidate_httpx_round2: true,
      gospider: true, subdomainizer: false, consolidate_httpx_round3: true, metadata: true, nuclei: true,
    },
  },
  noAmass: {
    name: 'Skip Amass',
    config: {
      amass: false, sublist3r: true, assetfinder: true, gau: true, ctl: true, subfinder: true,
      consolidate_httpx_round1: true, shuffledns: true, cewl: true, consolidate_httpx_round2: true,
      gospider: true, subdomainizer: true, consolidate_httpx_round3: true, metadata: true, nuclei: true,
    },
  },
  noReport: {
    name: 'Skip metadata',
    config: {
      amass: true, sublist3r: true, assetfinder: true, gau: true, ctl: true, subfinder: true,
      consolidate_httpx_round1: true, shuffledns: true, cewl: true, consolidate_httpx_round2: true,
      gospider: true, subdomainizer: true, consolidate_httpx_round3: true, metadata: false, nuclei: true,
    },
  },
};

const ALL_STEP_IDS = WILDCARD_STEP_SECTIONS.flatMap((s) => s.steps.map((st) => st.id));

function AutoScanConfigModal({ show, handleClose, config, onSave, loading: externalLoading }) {
  const [selectedProfile, setSelectedProfile] = useState('custom');

  const draft = useConfigDraft({
    show,
    fieldTab: {
      maxConsolidatedSubdomains: 'limits',
      maxLiveWebServers: 'limits',
    },
    load: async () => {
      setSelectedProfile('custom');
      return {
        values: { ...DEFAULT_CONFIG, ...(config || {}) },
        defaults: { ...DEFAULT_CONFIG },
      };
    },
    save: async ({ values }) => {
      const payload = {
        ...values,
        nuclei_screenshot: Boolean(values.metadata),
        nuclei: values.nuclei !== undefined ? Boolean(values.nuclei) : true,
      };
      const res = await fetch('/api/api/auto-scan-config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        return { ok: false, error: 'Failed to save Auto scan configuration.' };
      }
      const savedConfig = await res.json();
      onSave?.(savedConfig);
      return { ok: true };
    },
  });

  const localConfig = draft.values?.maxConsolidatedSubdomains !== undefined ? draft.values : DEFAULT_CONFIG;

  const includedCount = useMemo(
    () => ALL_STEP_IDS.filter((id) => Boolean(localConfig[id])).length,
    [localConfig]
  );

  const handleProfileChange = (profileKey) => {
    setSelectedProfile(profileKey);
    if (profileKey === 'custom' || !SCAN_PROFILES[profileKey]) return;
    const preset = SCAN_PROFILES[profileKey].config;
    draft.setValues((prev) => ({ ...prev, ...preset }));
  };

  const tabs = [
    {
      key: 'steps',
      kind: 'steps',
      label: 'Steps',
      count: `${includedCount}/${ALL_STEP_IDS.length}`,
      render: () => (
        <div className="d-flex flex-column gap-4">
          <FormField label="Scan profile" htmlFor="autoscan-profile" hint="Pick a preset or toggle individual steps below.">
            <Form.Select
              id="autoscan-profile"
              style={{ maxWidth: '22rem' }}
              value={selectedProfile}
              onChange={(e) => handleProfileChange(e.target.value)}
            >
              {Object.entries(SCAN_PROFILES).map(([key, p]) => (
                <option key={key} value={key}>{p.name}</option>
              ))}
            </Form.Select>
          </FormField>

          <SettingsPane
            groups={WILDCARD_STEP_SECTIONS.map((sec) => {
              const inc = sec.steps.filter((st) => Boolean(localConfig[st.id])).length;
              const skip = sec.steps.length - inc;
              const meta = skip > 0 ? `${inc} included, ${skip} skipped` : `${inc} included`;
              return {
                key: sec.key,
                title: sec.title,
                meta,
                content: (
                  <>
                    {sec.steps.map((st) => (
                      <Form.Check
                        key={st.id}
                        type="switch"
                        id={`autoscan-step-${st.id}`}
                        label={st.name}
                        checked={Boolean(localConfig[st.id])}
                        onChange={() => {
                          setSelectedProfile('custom');
                          draft.setValue(st.id, !localConfig[st.id]);
                        }}
                      />
                    ))}
                  </>
                ),
              };
            })}
          />
        </div>
      ),
    },
    {
      key: 'limits',
      kind: 'limits',
      label: 'Limits',
      render: () => (
        <SettingsPane
          groups={[
            {
              key: 'caps',
              title: 'Run caps',
              fullWidth: true,
              content: (
                <div className="d-flex flex-column gap-4">
                  <FormField
                    label={`Max consolidated subdomains (${formatCount(localConfig.maxConsolidatedSubdomains)})`}
                    htmlFor="autoscan-max-subs"
                    hint="Default 2,500. Auto scan stops adding subdomains past this cap."
                  >
                    <Form.Range
                      id="autoscan-max-subs"
                      min={10}
                      max={10000}
                      step={100}
                      value={localConfig.maxConsolidatedSubdomains}
                      onChange={(e) => draft.setValue('maxConsolidatedSubdomains', Number(e.target.value))}
                    />
                  </FormField>

                  <FormField
                    label={`Max live web servers (${formatCount(localConfig.maxLiveWebServers)})`}
                    htmlFor="autoscan-max-live"
                    hint="Default 500. Caps how many live web servers pass into metadata and Nuclei."
                  >
                    <Form.Range
                      id="autoscan-max-live"
                      min={5}
                      max={2500}
                      step={50}
                      value={localConfig.maxLiveWebServers}
                      onChange={(e) => draft.setValue('maxLiveWebServers', Number(e.target.value))}
                    />
                  </FormField>
                </div>
              ),
            },
          ]}
        />
      ),
    },
  ];

  const effectiveDraft = useMemo(
    () => ({
      ...draft,
      status: externalLoading ? 'loading' : draft.status,
    }),
    [draft, externalLoading]
  );

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="lg"
      title="Configure Auto scan"
      lead="Wildcard workflow pipeline steps and limits"
      tabs={tabs}
      draft={effectiveDraft}
      metaText={`${includedCount} of ${ALL_STEP_IDS.length} steps included`}
    />
  );
}

export default AutoScanConfigModal;
