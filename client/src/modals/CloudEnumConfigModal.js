import React, { useMemo, useRef, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  Button,
  ConfigureToolSheet,
  FormField,
  SegmentedControl,
  SettingsPane,
  useConfigDraft,
} from '../components/ui';

const AVAILABLE_SERVICES = {
  aws: [
    's3', 'aws-apps', 'rds', 'dynamodb', 'cloudwatch', 'lambda', 'sqs', 'sns', 'iam',
    'secrets-manager', 'cloudformation', 'appsync', 'eks', 'efs', 'workspaces',
    'elastic-transcoder', 'workdocs', 'emr', 'elastic-beanstalk', 'cognito', 'cloud9',
    'lightsail', 'workmail', 'redshift', 'cloudtrail', 'data-pipeline', 'kms', 'iot-core',
    'systems-manager', 'xray', 'batch', 'snowball', 'inspector', 'kinesis', 'step-functions',
    'sagemaker', 'redshift-spectrum', 'quicksight', 'cloudfront',
  ],
  azure: [
    'storage-accounts', 'blob-storage', 'key-vault', 'app-management', 'databases',
    'virtual-machines', 'web-apps', 'cognitive-services', 'active-directory', 'service-bus',
    'api-management', 'aks', 'monitor', 'logic-apps', 'redis-cache', 'container-registry',
    'virtual-networks', 'cdn', 'event-grid', 'data-lake-storage', 'cognitive-search',
    'iot-hub', 'cosmos-db', 'sql-database',
  ],
  gcp: [
    'gcp-buckets', 'firebase', 'app-engine', 'cloud-functions', 'pub-sub', 'bigquery',
    'spanner', 'cloud-sql', 'vision-api', 'identity-platform', 'firestore', 'datastore',
    'text-to-speech', 'ai-platform', 'compute-engine',
  ],
};

const AVAILABLE_REGIONS = {
  aws: [
    'us-east-1', 'us-east-2', 'us-west-1', 'us-west-2', 'ca-central-1', 'eu-west-1',
    'eu-west-2', 'eu-west-3', 'eu-central-1', 'eu-north-1', 'eu-south-1', 'ap-south-1',
    'ap-southeast-1', 'ap-southeast-2', 'ap-northeast-1', 'ap-northeast-2', 'ap-northeast-3',
    'sa-east-1', 'af-south-1', 'me-south-1', 'ap-east-1',
  ],
  azure: [
    'eastus', 'eastus2', 'westus', 'westus2', 'centralus', 'northcentralus', 'southcentralus',
    'westcentralus', 'canadacentral', 'canadaeast', 'northeurope', 'westeurope', 'uksouth',
    'ukwest', 'francecentral', 'germanywestcentral', 'norwayeast', 'switzerlandnorth',
    'southeastasia', 'eastasia', 'australiaeast', 'australiasoutheast', 'japaneast',
    'japanwest', 'koreacentral', 'southafricanorth', 'uaenorth', 'brazilsouth', 'southindia',
    'centralindia', 'westindia',
  ],
  gcp: [
    'us-central1', 'us-east1', 'us-east4', 'us-west1', 'us-west2', 'us-west3', 'us-west4',
    'northamerica-northeast1', 'southamerica-east1', 'europe-north1', 'europe-west1',
    'europe-west2', 'europe-west3', 'europe-west4', 'europe-west6', 'asia-east1',
    'asia-east2', 'asia-northeast1', 'asia-northeast2', 'asia-northeast3', 'asia-south1',
    'asia-southeast1', 'asia-southeast2', 'australia-southeast1',
  ],
};

const PRESET_DNS = [
  { label: 'Default', value: '' },
  { label: 'Google DNS', value: '8.8.8.8' },
  { label: 'Cloudflare', value: '1.1.1.1' },
  { label: 'Quad9', value: '9.9.9.9' },
  { label: 'OpenDNS', value: '208.67.222.222' },
];

const formatServiceName = (s) => s.split('-').map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(' ');

const CloudEnumConfigModal = ({ show, handleClose, activeTarget, onSaveConfig }) => {
  const [newKeyword, setNewKeyword] = useState('');
  const [customMutationsFile, setCustomMutationsFile] = useState(null);
  const [customBruteFile, setCustomBruteFile] = useState(null);
  const [customResolverFile, setCustomResolverFile] = useState(null);
  const [buildingMutations, setBuildingMutations] = useState(false);
  const [buildingBrute, setBuildingBrute] = useState(false);
  const [activePlatform, setActivePlatform] = useState('aws');

  const mutationsFileRef = useRef(null);
  const bruteFileRef = useRef(null);
  const resolverFileRef = useRef(null);

  const defaultValues = useMemo(
    () => ({
      keywords: [activeTarget?.scope_target || ''],
      threads: 5,
      enabled_platforms: { aws: true, azure: true, gcp: true },
      custom_dns_server: '',
      dns_resolver_mode: 'multiple',
      resolver_config: 'default',
      additional_resolvers: '',
      selected_services: { aws: ['s3'], azure: ['storage-accounts'], gcp: ['gcp-buckets'] },
      selected_regions: { aws: ['us-east-1'], azure: ['eastus'], gcp: ['us-central1'] },
    }),
    [activeTarget?.scope_target]
  );

  const draft = useConfigDraft({
    show,
    fieldTab: { keywords: 'keywords' },
    load: async () => {
      if (!activeTarget?.id) return { values: defaultValues, defaults: defaultValues };
      try {
        const res = await fetch(`/api/cloud-enum-config/${activeTarget.id}`);
        if (res.ok) {
          const cfg = await res.json();
          return {
            defaults: defaultValues,
            values: {
              keywords: Array.isArray(cfg.keywords) && cfg.keywords.length > 0
                ? cfg.keywords
                : [activeTarget.scope_target || ''],
              threads: cfg.threads || 5,
              enabled_platforms: cfg.enabled_platforms || defaultValues.enabled_platforms,
              custom_dns_server: cfg.custom_dns_server || '',
              dns_resolver_mode: cfg.dns_resolver_mode || 'single',
              resolver_config: cfg.resolver_config || 'default',
              additional_resolvers: cfg.additional_resolvers || '',
              selected_services: cfg.selected_services || defaultValues.selected_services,
              selected_regions: cfg.selected_regions || defaultValues.selected_regions,
            },
          };
        }
      } catch {
        // Fall through to defaults
      }
      return { values: defaultValues, defaults: defaultValues };
    },
    validate: ({ values }) => {
      const validKeywords = (values.keywords || []).filter((k) => String(k || '').trim().length > 0);
      if (validKeywords.length === 0) {
        return { blockedReason: 'Add at least one keyword to save.' };
      }
      return { blockedReason: null };
    },
    save: async ({ values }) => {
      if (!activeTarget?.id) return { ok: false, error: 'No active target selected.' };
      const validKeywords = (values.keywords || []).map((k) => String(k || '').trim()).filter(Boolean);
      const config = {
        keywords: validKeywords,
        threads: Number(values.threads) || 5,
        enabled_platforms: values.enabled_platforms,
        custom_dns_server: values.custom_dns_server,
        dns_resolver_mode: values.dns_resolver_mode,
        resolver_config: values.resolver_config,
        additional_resolvers: values.additional_resolvers,
        selected_services: values.selected_services,
        selected_regions: values.selected_regions,
        created_at: new Date().toISOString(),
      };
      const formData = new FormData();
      formData.append('config', JSON.stringify(config));
      if (customMutationsFile) formData.append('mutations_file', customMutationsFile);
      if (customBruteFile) formData.append('brute_file', customBruteFile);
      if (customResolverFile) formData.append('resolver_file', customResolverFile);

      const res = await fetch(`/api/cloud-enum-config/${activeTarget.id}`, {
        method: 'POST',
        body: formData,
      });
      if (!res.ok) return { ok: false, error: 'Failed to save Cloud Enum configuration.' };
      onSaveConfig?.(config);
      return { ok: true };
    },
  });

  const v = draft.values || defaultValues;
  const keywords = Array.isArray(v.keywords) ? v.keywords : [''];
  const validKeywordCount = keywords.filter((k) => String(k || '').trim().length > 0).length;
  const enabledPlatforms = v.enabled_platforms || defaultValues.enabled_platforms;
  const selectedServices = v.selected_services || defaultValues.selected_services;
  const selectedRegions = v.selected_regions || defaultValues.selected_regions;

  const handleBuildWordlist = async (type) => {
    if (!activeTarget?.id) return;
    if (type === 'mutations') setBuildingMutations(true);
    else setBuildingBrute(true);
    try {
      const res = await fetch(`/api/api/build-wordlist/${activeTarget.id}/${type}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      });
      if (!res.ok) throw new Error('Failed to build wordlist');
      const blob = await res.blob();
      const file = new File([blob], `${type}_${activeTarget.scope_target || 'wordlist'}.txt`, { type: 'text/plain' });
      if (type === 'mutations') setCustomMutationsFile(file);
      else setCustomBruteFile(file);
    } catch {
      draft.setSaveError(`Failed to build ${type} wordlist.`);
    } finally {
      if (type === 'mutations') setBuildingMutations(false);
      else setBuildingBrute(false);
    }
  };

  const addKeyword = () => {
    const trimmed = newKeyword.trim();
    if (!trimmed) return;
    const cleaned = keywords.filter((k) => k.trim().length > 0);
    if (!cleaned.includes(trimmed)) {
      draft.setValue('keywords', [...cleaned, trimmed]);
    }
    setNewKeyword('');
  };

  const toggleItem = (field, platform, item) => {
    const map = v[field] || {};
    const cur = map[platform] || [];
    const next = cur.includes(item) ? cur.filter((x) => x !== item) : [...cur, item];
    draft.setValue(field, { ...map, [platform]: next });
  };

  const setPlatformItems = (field, platform, list) => {
    const map = v[field] || {};
    draft.setValue(field, { ...map, [platform]: list });
  };

  const tabs = [
    {
      key: 'keywords',
      kind: 'list',
      label: 'Keywords',
      count: validKeywordCount,
      render: () => (
        <div className="d-flex flex-column gap-4">
          <div className="d-flex flex-column gap-2">
            <FormField label="Target keywords" htmlFor="cloud-enum-new-kw" hint="Brand names, product names, and short tokens to permute across cloud storage and service endpoints.">
              <div className="d-flex flex-column gap-2">
                {keywords.map((kw, idx) => (
                  <div key={idx} className="d-flex gap-2">
                    <Form.Control
                      type="text"
                      value={kw}
                      placeholder="Enter keyword (e.g., company name)"
                      onChange={(e) => {
                        const next = [...keywords];
                        next[idx] = e.target.value;
                        draft.setValue('keywords', next);
                      }}
                    />
                    {keywords.length > 1 && (
                      <Button
                        tier="ghost"
                        size="sm"
                        icon="bi-x-lg"
                        aria-label={`Remove keyword ${kw || idx + 1}`}
                        onClick={() => {
                          const next = keywords.filter((_, i) => i !== idx);
                          draft.setValue('keywords', next.length > 0 ? next : ['']);
                        }}
                      />
                    )}
                  </div>
                ))}
                <div className="d-flex gap-2">
                  <Form.Control
                    id="cloud-enum-new-kw"
                    type="text"
                    placeholder="Add another keyword..."
                    value={newKeyword}
                    onChange={(e) => setNewKeyword(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        addKeyword();
                      }
                    }}
                  />
                  <Button tier="secondary" size="sm" disabled={!newKeyword.trim()} onClick={addKeyword}>
                    Add keyword
                  </Button>
                </div>
              </div>
            </FormField>
          </div>

          <div className="af-settings-grid">
            <FormField label="Mutations wordlist" hint="Optional custom wordlist for keyword permutations.">
              <div className="d-flex flex-wrap align-items-center gap-2">
                <input
                  ref={mutationsFileRef}
                  type="file"
                  accept=".txt"
                  className="d-none"
                  onChange={(e) => setCustomMutationsFile(e.target.files?.[0] || null)}
                />
                <Button tier="secondary" size="sm" icon="bi-upload" onClick={() => mutationsFileRef.current?.click()}>
                  Upload file
                </Button>
                <Button
                  tier="secondary"
                  size="sm"
                  busy={buildingMutations}
                  onClick={() => handleBuildWordlist('mutations')}
                >
                  Build from target
                </Button>
                {customMutationsFile && (
                  <span className="af-option-note">
                    {customMutationsFile.name}{' '}
                    <Button tier="link" size="sm" onClick={() => setCustomMutationsFile(null)}>Clear</Button>
                  </span>
                )}
              </div>
            </FormField>

            <FormField label="Brute-force wordlist" hint="Optional secondary wordlist for nested service enumeration.">
              <div className="d-flex flex-wrap align-items-center gap-2">
                <input
                  ref={bruteFileRef}
                  type="file"
                  accept=".txt"
                  className="d-none"
                  onChange={(e) => setCustomBruteFile(e.target.files?.[0] || null)}
                />
                <Button tier="secondary" size="sm" icon="bi-upload" onClick={() => bruteFileRef.current?.click()}>
                  Upload file
                </Button>
                <Button
                  tier="secondary"
                  size="sm"
                  busy={buildingBrute}
                  onClick={() => handleBuildWordlist('brute')}
                >
                  Build from target
                </Button>
                {customBruteFile && (
                  <span className="af-option-note">
                    {customBruteFile.name}{' '}
                    <Button tier="link" size="sm" onClick={() => setCustomBruteFile(null)}>Clear</Button>
                  </span>
                )}
              </div>
            </FormField>
          </div>
        </div>
      ),
    },
    {
      key: 'options',
      kind: 'options',
      label: 'Options',
      render: () => (
        <SettingsPane
          groups={[
            {
              key: 'platforms',
              title: 'Cloud platforms',
              fullWidth: true,
              content: (
                <div className="d-flex flex-column gap-3">
                  <div className="d-flex flex-wrap gap-4">
                    {['aws', 'azure', 'gcp'].map((plat) => (
                      <Form.Check
                        key={plat}
                        type="switch"
                        id={`cloud-plat-${plat}`}
                        label={plat.toUpperCase()}
                        checked={Boolean(enabledPlatforms[plat])}
                        onChange={(e) =>
                          draft.setValue('enabled_platforms', { ...enabledPlatforms, [plat]: e.target.checked })
                        }
                      />
                    ))}
                  </div>

                  <SegmentedControl
                    ariaLabel="Platform services and regions"
                    value={activePlatform}
                    onChange={setActivePlatform}
                    options={[
                      { value: 'aws', label: `AWS (${(selectedServices.aws || []).length})` },
                      { value: 'azure', label: `Azure (${(selectedServices.azure || []).length})` },
                      { value: 'gcp', label: `GCP (${(selectedServices.gcp || []).length})` },
                    ]}
                  />

                  <div className="af-settings-grid">
                    <div className="d-flex flex-column gap-2">
                      <div className="d-flex align-items-center justify-content-between">
                        <strong style={{ fontSize: 'var(--font-size-13)' }}>
                          {activePlatform.toUpperCase()} services
                        </strong>
                        <div className="d-flex gap-2">
                          <Button
                            tier="link"
                            size="sm"
                            onClick={() => setPlatformItems('selected_services', activePlatform, AVAILABLE_SERVICES[activePlatform])}
                          >
                            Select all
                          </Button>
                          <Button
                            tier="link"
                            size="sm"
                            onClick={() => setPlatformItems('selected_services', activePlatform, [])}
                          >
                            Clear
                          </Button>
                        </div>
                      </div>
                      <div className="af-option-choicelist">
                        <div className="d-flex flex-wrap">
                          {AVAILABLE_SERVICES[activePlatform].map((svc) => (
                            <div key={svc} style={{ width: '50%', minWidth: '140px' }}>
                              <Form.Check
                                type="checkbox"
                                id={`svc-${activePlatform}-${svc}`}
                                label={formatServiceName(svc)}
                                checked={(selectedServices[activePlatform] || []).includes(svc)}
                                onChange={() => toggleItem('selected_services', activePlatform, svc)}
                              />
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>

                    <div className="d-flex flex-column gap-2">
                      <div className="d-flex align-items-center justify-content-between">
                        <strong style={{ fontSize: 'var(--font-size-13)' }}>
                          {activePlatform.toUpperCase()} regions
                        </strong>
                        <div className="d-flex gap-2">
                          <Button
                            tier="link"
                            size="sm"
                            onClick={() => setPlatformItems('selected_regions', activePlatform, AVAILABLE_REGIONS[activePlatform])}
                          >
                            Select all
                          </Button>
                          <Button
                            tier="link"
                            size="sm"
                            onClick={() => setPlatformItems('selected_regions', activePlatform, [])}
                          >
                            Clear
                          </Button>
                        </div>
                      </div>
                      <div className="af-option-choicelist">
                        <div className="d-flex flex-wrap">
                          {AVAILABLE_REGIONS[activePlatform].map((reg) => (
                            <div key={reg} style={{ width: '50%', minWidth: '140px' }}>
                              <Form.Check
                                type="checkbox"
                                id={`reg-${activePlatform}-${reg}`}
                                label={reg}
                                checked={(selectedRegions[activePlatform] || []).includes(reg)}
                                onChange={() => toggleItem('selected_regions', activePlatform, reg)}
                              />
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              ),
            },
            {
              key: 'dns',
              title: 'DNS and concurrency',
              content: (
                <>
                  <FormField label="Concurrent threads" htmlFor="cloud-enum-threads" hint="1 to 50 concurrent workers.">
                    <Form.Control
                      id="cloud-enum-threads"
                      type="number"
                      min={1}
                      max={50}
                      className="af-tabular"
                      style={{ maxWidth: '8rem' }}
                      value={v.threads ?? 5}
                      onChange={(e) => draft.setValue('threads', Math.max(1, Math.min(50, Number(e.target.value) || 5)))}
                    />
                  </FormField>

                  <FormField label="DNS resolver mode">
                    <SegmentedControl
                      ariaLabel="DNS resolver mode"
                      value={v.dns_resolver_mode || 'multiple'}
                      onChange={(val) => draft.setValue('dns_resolver_mode', val)}
                      options={[
                        { value: 'multiple', label: 'Multiple resolvers' },
                        { value: 'single', label: 'Single server' },
                      ]}
                    />
                  </FormField>

                  {v.dns_resolver_mode === 'single' ? (
                    <FormField label="Custom DNS server" htmlFor="cloud-enum-dns">
                      <div className="d-flex flex-column gap-2">
                        <Form.Control
                          id="cloud-enum-dns"
                          type="text"
                          placeholder="Leave blank for system default"
                          value={v.custom_dns_server || ''}
                          onChange={(e) => draft.setValue('custom_dns_server', e.target.value)}
                        />
                        <div className="d-flex flex-wrap gap-1">
                          {PRESET_DNS.map((p) => (
                            <Button
                              key={p.label}
                              tier="secondary"
                              size="sm"
                              onClick={() => draft.setValue('custom_dns_server', p.value)}
                            >
                              {p.label}
                            </Button>
                          ))}
                        </div>
                      </div>
                    </FormField>
                  ) : (
                    <>
                      <FormField label="Resolver pool">
                        <SegmentedControl
                          ariaLabel="Resolver pool"
                          value={v.resolver_config || 'default'}
                          onChange={(val) => draft.setValue('resolver_config', val)}
                          options={[
                            { value: 'default', label: 'Built-in (118)' },
                            { value: 'hybrid', label: 'Built-in + custom' },
                            { value: 'custom', label: 'Custom file' },
                          ]}
                        />
                      </FormField>

                      {v.resolver_config === 'hybrid' && (
                        <FormField label="Additional resolvers" htmlFor="cloud-enum-extra-dns" hint="One IP address per line.">
                          <Form.Control
                            id="cloud-enum-extra-dns"
                            as="textarea"
                            rows={3}
                            className="af-mono"
                            value={v.additional_resolvers || ''}
                            onChange={(e) => draft.setValue('additional_resolvers', e.target.value)}
                          />
                        </FormField>
                      )}

                      {v.resolver_config === 'custom' && (
                        <FormField label="Resolver file">
                          <div className="d-flex align-items-center gap-2">
                            <input
                              ref={resolverFileRef}
                              type="file"
                              accept=".txt"
                              className="d-none"
                              onChange={(e) => setCustomResolverFile(e.target.files?.[0] || null)}
                            />
                            <Button tier="secondary" size="sm" icon="bi-upload" onClick={() => resolverFileRef.current?.click()}>
                              Upload resolvers
                            </Button>
                            {customResolverFile && <span className="af-option-note">{customResolverFile.name}</span>}
                          </div>
                        </FormField>
                      )}
                    </>
                  )}
                </>
              ),
            },
          ]}
        />
      ),
    },
  ];

  const leadParts = [activeTarget?.scope_target, 'Cloud asset discovery'].filter(Boolean);

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="lg"
      title="Configure Cloud Enum"
      lead={leadParts.join(' \u00b7 ')}
      tabs={tabs}
      draft={draft}
      metaText={`${validKeywordCount} ${validKeywordCount === 1 ? 'keyword' : 'keywords'}`}
    />
  );
};

export default CloudEnumConfigModal;
