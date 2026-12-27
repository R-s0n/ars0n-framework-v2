import React, { useState, useRef, useEffect, useCallback, useMemo } from 'react';
import { Form, InputGroup } from 'react-bootstrap';
import {
  Button,
  Callout,
  ConfigureToolSheet,
  DataTable,
  LoadingState,
  PickerTable,
  SegmentedControl,
  SettingsPane,
  useConfigDraft,
} from '../components/ui';
import { useToolSettings } from '../components/useToolSettings';
import { CompanyToolReferencePane } from './CompanyToolSettings';
import { DEFAULT_NUCLEI_TEMPLATES, DEFAULT_NUCLEI_SEVERITIES } from '../utils/nucleiDefaults';
import { formatCount, formatEstimate } from '../utils/formatters';
import { nucleiChoices, nucleiEstimateSeconds, nucleiPlanText, useNucleiPlan } from '../hooks/useNucleiPlan';

const DEFAULT_ADVANCED = {
  rate_limit: null,
  bulk_size: 25,
  concurrency: 25,
  timeout: 10,
  retries: 1,
  max_host_error: 30,
  follow_redirects: false,
  follow_host_redirects: false,
  max_redirects: 10,
  custom_headers: [],
  proxy: '',
  no_interactsh: false,
  interactsh_server: '',
  interactsh_token: '',
  headless: false,
  headless_bulk_size: 10,
  headless_concurrency: 10,
  scan_strategy: 'auto',
  stop_at_first_match: false,
  protocol_types: [],
  template_condition: '',
  author_filter: [],
  leave_default_ports: false,
};

const TEMPLATE_CATEGORIES = [
  { key: 'cves', name: 'CVEs', description: 'Common Vulnerabilities and Exposures' },
  { key: 'vulnerabilities', name: 'Vulnerabilities', description: 'General vulnerability templates' },
  { key: 'exposures', name: 'Exposures', description: 'Information disclosure templates' },
  { key: 'technologies', name: 'Technologies', description: 'Technology detection templates' },
  { key: 'misconfiguration', name: 'Misconfigurations', description: 'Common misconfigurations' },
  { key: 'takeovers', name: 'Takeovers', description: 'Subdomain takeover templates' },
  { key: 'network', name: 'Network', description: 'Network-based templates' },
  { key: 'dns', name: 'DNS', description: 'DNS-related templates' },
  { key: 'headless', name: 'Headless', description: 'Templates that need a browser. Ticking this turns the browser on.' },
  { key: 'custom', name: 'Custom templates', description: 'Upload your own YAML templates' },
];

const SEVERITY_OPTIONS = [
  { key: 'critical', label: 'Critical' },
  { key: 'high', label: 'High' },
  { key: 'medium', label: 'Medium' },
  { key: 'low', label: 'Low' },
  { key: 'info', label: 'Info' },
];

const PROTOCOL_OPTIONS = [
  'dns', 'file', 'http', 'headless', 'tcp', 'workflow', 'ssl', 'websocket', 'whois', 'code', 'javascript',
];

const STRATEGY_OPTIONS = [
  { value: 'auto', label: 'Auto' },
  { value: 'host-spray', label: 'Host spray' },
  { value: 'template-spray', label: 'Template spray' },
];

const ASSET_CATEGORIES = [
  { key: 'live_web_servers', name: 'Live web servers', assetType: 'live_web_server' },
  { key: 'asns', name: 'ASNs', assetType: 'asn' },
  { key: 'network_ranges', name: 'Network ranges', assetType: 'network_range' },
  { key: 'ip_addresses', name: 'IP addresses', assetType: 'ip_address' },
  { key: 'cloud_assets', name: 'Cloud assets', assetType: 'cloud_asset' },
  { key: 'fqdns', name: 'Domains', assetType: 'fqdn' },
];

const FIELD_TAB = {
  templates: 'templates',
  severities: 'templates',
  uploaded_templates: 'templates',
  template_ids: 'templates',
  exclude_ids: 'exclusions',
  exclude_tags: 'exclusions',
  advanced_config: 'options',
};

function getAssetDisplayText(asset, isWildcard) {
  if (isWildcard) return asset.url || asset.asset_identifier || '';
  switch (asset.asset_type) {
    case 'asn':
      return `AS${asset.asn_number} - ${asset.asn_organization || 'Unknown'}`;
    case 'network_range':
      return `${asset.cidr_block} (${asset.subnet_size || 0} IPs)`;
    case 'ip_address':
      return `${asset.ip_address}${asset.ip_type ? ` (${asset.ip_type})` : ''}`;
    case 'live_web_server':
      return `${asset.url || asset.domain || asset.ip_address}${asset.port ? `:${asset.port}` : ''}`;
    case 'cloud_asset':
      return `${asset.asset_identifier} (${asset.cloud_provider || 'Unknown'})`;
    case 'fqdn':
      return asset.fqdn || asset.domain || asset.asset_identifier || '';
    default:
      return asset.asset_identifier || '';
  }
}

const NucleiConfigModal = ({
  show,
  handleClose,
  activeTarget,
  onSaveConfig,
  mode,
  autoTargets = [],
}) => {
  const isWildcard = mode === 'wildcard';
  const targetId = activeTarget?.id;

  const [selectedCategory, setSelectedCategory] = useState('live_web_servers');
  const [templateSubView, setTemplateSubView] = useState('categories');
  const [attackSurfaceAssets, setAttackSurfaceAssets] = useState([]);
  const [loadingAssets, setLoadingAssets] = useState(false);
  const [assetsError, setAssetsError] = useState('');
  const [scannedTargets, setScannedTargets] = useState(() => new Set());

  const [allTemplates, setAllTemplates] = useState([]);
  const [loadingTemplates, setLoadingTemplates] = useState(false);
  const [selectedBrowserDir, setSelectedBrowserDir] = useState('');
  const [uploadingTemplates, setUploadingTemplates] = useState(false);
  const fileInputRef = useRef(null);

  const [excludeIdInput, setExcludeIdInput] = useState('');
  const [excludeTagInput, setExcludeTagInput] = useState('');
  const [headerInput, setHeaderInput] = useState('');
  const [authorInput, setAuthorInput] = useState('');

  // Read-only registry reference for the What runs tab
  const refCtl = useToolSettings({
    base: isWildcard ? 'wildcard-tools' : 'company-tools',
    idPrefix: 'nuclei-ref',
    activeTarget,
    toolKey: 'nuclei',
    show,
  });

  const loadAssetsAndScanned = useCallback(async () => {
    if (!targetId) return;
    setLoadingAssets(true);
    setAssetsError('');
    try {
      const url = isWildcard
        ? `/api/scopetarget/${targetId}/wildcard-nuclei-targets`
        : `/api/attack-surface-assets/${targetId}`;
      const [assetsRes, scansRes] = await Promise.all([
        fetch(url),
        fetch(`/api/scopetarget/${targetId}/scans/nuclei`).catch(() => null),
      ]);

      if (assetsRes.ok) {
        const data = await assetsRes.json();
        if (isWildcard) {
          const targets = (data.targets || []).map((t) => ({
            ...(typeof t === 'string' ? { url: t } : t),
            asset_type: 'live_web_server',
          }));
          setAttackSurfaceAssets(targets);
        } else {
          setAttackSurfaceAssets(data.assets || []);
        }
      } else {
        setAssetsError(
          isWildcard
            ? 'Failed to load live web servers. Run an httpx scan first.'
            : 'Failed to load attack surface assets. Consolidate the attack surface first.'
        );
      }

      if (scansRes && scansRes.ok) {
        const scans = await scansRes.json();
        const scanned = new Set();
        (Array.isArray(scans) ? scans : []).forEach((scan) => {
          if (scan.status === 'success' && Array.isArray(scan.targets)) {
            scan.targets.forEach((t) => scanned.add(String(t)));
          }
        });
        setScannedTargets(scanned);
      }
    } catch {
      setAssetsError('Failed to load targets. Try again.');
    } finally {
      setLoadingAssets(false);
    }
  }, [targetId, isWildcard]);

  useEffect(() => {
    if (show) {
      setSelectedCategory('live_web_servers');
      setTemplateSubView('categories');
      setExcludeIdInput('');
      setExcludeTagInput('');
      setHeaderInput('');
      setAuthorInput('');
      loadAssetsAndScanned();
    }
  }, [show, loadAssetsAndScanned]);

  const fetchNucleiTemplateList = useCallback(async () => {
    if (allTemplates.length > 0 || loadingTemplates) return;
    setLoadingTemplates(true);
    try {
      const response = await fetch('/api/nuclei-templates');
      if (response.ok) {
        const data = await response.json();
        setAllTemplates(data.templates || []);
      }
    } catch {
      // keep empty list
    } finally {
      setLoadingTemplates(false);
    }
  }, [allTemplates.length, loadingTemplates]);

  useEffect(() => {
    if (show && templateSubView === 'browser') {
      fetchNucleiTemplateList();
    }
  }, [show, templateSubView, fetchNucleiTemplateList]);

  const defaultValues = useMemo(
    () => ({
      templates: [...DEFAULT_NUCLEI_TEMPLATES],
      severities: [...DEFAULT_NUCLEI_SEVERITIES],
      uploaded_templates: [],
      template_ids: [],
      exclude_ids: [],
      exclude_tags: [],
      advanced_config: { ...DEFAULT_ADVANCED },
    }),
    []
  );

  const draft = useConfigDraft({
    show,
    fieldTab: FIELD_TAB,
    selectionTab: 'targets',
    load: async () => {
      if (!targetId) {
        return { values: defaultValues, defaults: defaultValues, selection: new Set() };
      }
      const response = await fetch(`/api/nuclei-config/${targetId}`);
      if (!response.ok) throw new Error('Could not load the Nuclei settings for this target.');
      const config = await response.json();
      const chosen = [config.templates, config.template_ids, config.uploaded_templates]
        .some((list) => Array.isArray(list) && list.length > 0);
      const values = {
        templates: chosen ? config.templates || [] : [...DEFAULT_NUCLEI_TEMPLATES],
        severities: Array.isArray(config.severities) && config.severities.length > 0
          ? config.severities
          : [...DEFAULT_NUCLEI_SEVERITIES],
        uploaded_templates: Array.isArray(config.uploaded_templates) ? config.uploaded_templates : [],
        template_ids: Array.isArray(config.template_ids) ? config.template_ids : [],
        exclude_ids: Array.isArray(config.exclude_ids) ? config.exclude_ids : [],
        exclude_tags: Array.isArray(config.exclude_tags) ? config.exclude_tags : [],
        advanced_config: {
          ...DEFAULT_ADVANCED,
          ...(config.advanced_config && typeof config.advanced_config === 'object'
            ? config.advanced_config
            : {}),
        },
      };
      const stored = Array.isArray(config.targets) ? config.targets : [];
      const sel = new Set((stored.length > 0 ? stored : autoTargets).map(String));
      return { values, defaults: defaultValues, selection: sel };
    },
    validate: ({ values }) => {
      const { categories, own, picked } = nucleiChoices(values);
      if (categories.length === 0 && own === 0 && picked === 0) {
        return { blockedReason: 'Tick a template category, or pick or upload a template.' };
      }
      if (categories.length > 0 && !(values.severities || []).length) {
        return { blockedReason: 'Choose at least one severity for the categories.' };
      }
      return { blockedReason: null, fieldErrors: {} };
    },
    countOptions: ({ values }) => {
      const adv = values.advanced_config || DEFAULT_ADVANCED;
      const keys = Object.keys(DEFAULT_ADVANCED);
      let set = 0;
      for (const k of keys) {
        if (JSON.stringify(adv[k]) !== JSON.stringify(DEFAULT_ADVANCED[k])) set += 1;
      }
      return { setCount: set, optionCount: keys.length };
    },
    save: async ({ values, selection }) => {
      if (!targetId) return { ok: false, error: 'No active target selected.' };
      const config = {
        targets: [...selection],
        templates: values.templates || [],
        severities: values.severities || [],
        uploaded_templates: values.uploaded_templates || [],
        target_mode: isWildcard ? 'httpx' : 'attack_surface',
        template_ids: values.template_ids || [],
        exclude_ids: values.exclude_ids || [],
        exclude_tags: values.exclude_tags || [],
        advanced_config: values.advanced_config || DEFAULT_ADVANCED,
        created_at: new Date().toISOString(),
      };
      const response = await fetch(`/api/nuclei-config/${targetId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(config),
      });
      if (!response.ok) {
        return { ok: false, error: 'Failed to save configuration. Try again.' };
      }
      if (onSaveConfig) onSaveConfig(config);
      return { ok: true };
    },
  });

  const vals = draft.values || defaultValues;
  const selectedTemplates = useMemo(() => new Set(vals.templates || []), [vals.templates]);
  const selectedSeverities = useMemo(() => new Set(vals.severities || []), [vals.severities]);
  const selectedTemplateIDs = useMemo(() => new Set(vals.template_ids || []), [vals.template_ids]);
  const uploadedTemplates = useMemo(() => vals.uploaded_templates || [], [vals.uploaded_templates]);
  const excludeIDs = useMemo(() => vals.exclude_ids || [], [vals.exclude_ids]);
  const excludeTags = useMemo(() => vals.exclude_tags || [], [vals.exclude_tags]);
  const adv = useMemo(() => ({ ...DEFAULT_ADVANCED, ...(vals.advanced_config || {}) }), [vals.advanced_config]);

  const updateAdv = (key, value) => {
    draft.setValue('advanced_config', { ...adv, [key]: value });
  };

  const toggleInArray = (field, item) => {
    const cur = Array.isArray(vals[field]) ? vals[field] : [];
    const next = cur.includes(item) ? cur.filter((x) => x !== item) : [...cur, item];
    draft.setValue(field, next);
  };

  const handleFileUpload = async (event) => {
    const files = Array.from(event.target.files || []);
    if (files.length === 0) return;
    setUploadingTemplates(true);
    const added = [];
    for (const file of files) {
      if (file.name.endsWith('.yaml') || file.name.endsWith('.yml')) {
        try {
          const content = await file.text();
          added.push({
            id: `${Date.now()}-${Math.random()}`,
            name: file.name,
            size: file.size,
            content,
            uploaded_at: new Date().toISOString(),
          });
        } catch {
          // skip unreadable file
        }
      }
    }
    if (added.length > 0) {
      draft.setValue('uploaded_templates', [...uploadedTemplates, ...added]);
      if (!selectedTemplates.has('custom')) {
        draft.setValue('templates', [...(vals.templates || []), 'custom']);
      }
    }
    setUploadingTemplates(false);
    event.target.value = '';
  };

  const categoryAssets = useMemo(() => {
    if (isWildcard) return attackSurfaceAssets;
    const cat = ASSET_CATEGORIES.find((c) => c.key === selectedCategory);
    if (!cat) return attackSurfaceAssets;
    return attackSurfaceAssets.filter((a) => a.asset_type === cat.assetType);
  }, [attackSurfaceAssets, isWildcard, selectedCategory]);

  const assetCountsByCat = useMemo(() => {
    const counts = {};
    ASSET_CATEGORIES.forEach((c) => {
      counts[c.key] = attackSurfaceAssets.filter((a) => a.asset_type === c.assetType).length;
    });
    return counts;
  }, [attackSurfaceAssets]);

  const topDirs = useMemo(() => {
    const dirs = new Map();
    allTemplates.forEach((t) => {
      if (t.directory) {
        const top = t.directory.split('/')[0];
        dirs.set(top, (dirs.get(top) || 0) + 1);
      }
    });
    return [...dirs.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  }, [allTemplates]);

  const browserTemplates = useMemo(() => {
    let list = allTemplates;
    if (selectedBrowserDir) {
      list = list.filter(
        (t) => t.directory === selectedBrowserDir || t.directory?.startsWith(`${selectedBrowserDir}/`)
      );
    }
    return list;
  }, [allTemplates, selectedBrowserDir]);

  const targetCount = draft.selection.size;
  const plan = useNucleiPlan(draft.values, show);
  const templateCount = plan.total === null ? (plan.failed ? 'Uncounted' : 'Counting') : formatCount(plan.total);
  const browserOn = Boolean(adv.headless) || plan.browserByChoice;
  const severityCount = selectedSeverities.size;
  const exclusionCount = excludeIDs.length + excludeTags.length;

  const summaryStrip = (
    <div
      className="d-flex align-items-center gap-3 flex-wrap"
      style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}
    >
      <span className="af-tabular">
        <strong style={{ color: 'var(--text)' }}>{formatCount(targetCount)}</strong>{' '}
        {targetCount === 1 ? 'target' : 'targets'}
      </span>
      <span aria-hidden="true">{'\u00b7'}</span>
      <span className="af-tabular">
        <strong style={{ color: 'var(--text)' }}>{templateCount}</strong>{' '}
        {plan.total === 1 ? 'template' : 'templates'}
      </span>
      <span aria-hidden="true">{'\u00b7'}</span>
      <span className="af-tabular">
        <strong style={{ color: 'var(--text)' }}>{formatCount(severityCount)}</strong>{' '}
        {severityCount === 1 ? 'severity' : 'severities'}
      </span>
      <span aria-hidden="true">{'\u00b7'}</span>
      <span className="af-tabular">
        <strong style={{ color: 'var(--text)' }}>{formatCount(exclusionCount)}</strong>{' '}
        {exclusionCount === 1 ? 'exclusion' : 'exclusions'}
      </span>
      <span aria-hidden="true">{'\u00b7'}</span>
      <span className="af-tabular">
        Est. scan time{' '}
        <strong style={{ color: 'var(--text)' }}>
          {formatEstimate(nucleiEstimateSeconds(targetCount, plan.total, adv.rate_limit), { empty: 'Not estimated' })}
        </strong>
      </span>
    </div>
  );

  const renderTargetsTab = () => (
    <div className="d-flex flex-column gap-3">
      {!isWildcard && (
        <div className="d-flex align-items-center gap-2 flex-wrap" role="group" aria-label="Asset categories">
          {ASSET_CATEGORIES.map((cat) => (
            <button
              key={cat.key}
              type="button"
              className="af-chip"
              aria-pressed={selectedCategory === cat.key}
              onClick={() => setSelectedCategory(cat.key)}
            >
              <span>{cat.name}</span>
              <span className="af-chip-n">{formatCount(assetCountsByCat[cat.key] || 0)}</span>
            </button>
          ))}
        </div>
      )}

      {assetsError && <Callout tone="warning" compact>{assetsError}</Callout>}

      <PickerTable
        tableId={isWildcard ? 'nuclei-wildcard-targets' : `nuclei-company-${selectedCategory}`}
        noun={isWildcard ? { one: 'live web server', many: 'live web servers' } : { one: 'asset', many: 'assets' }}
        rows={categoryAssets}
        rowKey={(asset) => String(isWildcard ? asset.url : asset.id)}
        selection={draft.selection}
        onSelectionChange={draft.setSelection}
        scannedKey={(asset) => scannedTargets.has(String(isWildcard ? asset.url : asset.id))}
        status={loadingAssets ? 'loading' : 'ready'}
        empty={{
          title: isWildcard ? 'No live web servers yet' : 'No assets in this category',
          description: isWildcard
            ? 'Run an httpx scan first so live web servers appear here.'
            : 'Consolidate the attack surface or choose another asset category.',
        }}
        columns={[
          {
            key: 'asset',
            label: isWildcard ? 'URL' : 'Asset',
            type: 'mono',
            accessor: (a) => getAssetDisplayText(a, isWildcard),
          },
          ...(!isWildcard
            ? [
                {
                  key: 'type',
                  label: 'Type',
                  type: 'text',
                  accessor: (a) => String(a.asset_type || '').replace(/_/g, ' '),
                },
              ]
            : []),
        ]}
      />
    </div>
  );

  const renderTemplatesTab = () => (
    <div className="d-flex flex-column gap-4">
      <div className="d-flex align-items-center justify-content-between gap-2 flex-wrap">
        <SegmentedControl
          ariaLabel="Template selection mode"
          value={templateSubView}
          onChange={setTemplateSubView}
          options={[
            { value: 'categories', label: `Categories (${selectedTemplates.size})` },
            { value: 'browser', label: `Individual templates (${selectedTemplateIDs.size})` },
          ]}
        />
        {templateSubView === 'categories' && (
          <div className="d-flex align-items-center gap-2">
            <Button
              tier="secondary"
              size="sm"
              onClick={() => draft.setValue('templates', TEMPLATE_CATEGORIES.map((c) => c.key))}
            >
              Select all
            </Button>
            <Button tier="link" size="sm" onClick={() => draft.setValue('templates', [])}>
              Select none
            </Button>
          </div>
        )}
      </div>

      <Callout tone={plan.failed || plan.idleUploads > 0 ? 'warning' : 'info'} compact>
        {nucleiPlanText(plan)}
        {plan.failed && ' They could not be counted. Check that the Nuclei container runs.'}
        {plan.idleUploads > 0 && ' Your uploaded templates do not run, because Custom templates is not ticked.'}
        {selectedTemplates.has('custom') && uploadedTemplates.length === 0 && ' Custom templates is ticked, but nothing is uploaded.'}
      </Callout>

      {templateSubView === 'categories' ? (
        <>
          <div>
            <h3 style={{ fontSize: 'var(--font-size-16)', fontWeight: 600, marginBottom: 'var(--space-2)' }}>
              Template categories
            </h3>
            <div className="af-settings-grid">
              {TEMPLATE_CATEGORIES.map((cat) => {
                const checked = selectedTemplates.has(cat.key);
                const desc = cat.key === 'custom'
                  ? `${cat.description} (${uploadedTemplates.length} uploaded)`
                  : cat.description;
                return (
                  <div
                    key={cat.key}
                    className="d-flex align-items-start justify-content-between gap-3 p-3"
                    style={{
                      background: checked ? 'var(--surface-raised)' : 'var(--surface-panel)',
                      border: `1px solid ${checked ? 'var(--border-control)' : 'var(--border-hairline)'}`,
                      borderRadius: 'var(--radius-md)',
                    }}
                  >
                    <Form.Check
                      type="checkbox"
                      id={`nuclei-cat-${cat.key}`}
                      checked={checked}
                      onChange={() => toggleInArray('templates', cat.key)}
                      label={
                        <div>
                          <div style={{ fontSize: 'var(--font-size-14)', fontWeight: 600, color: 'var(--text)' }}>
                            {cat.name}
                          </div>
                          <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                            {desc}
                          </div>
                        </div>
                      }
                    />
                    {cat.key === 'custom' && (
                      <div>
                        <Button
                          tier="secondary"
                          size="sm"
                          icon="bi-upload"
                          busy={uploadingTemplates}
                          onClick={() => fileInputRef.current?.click()}
                        >
                          Upload
                        </Button>
                        <input
                          ref={fileInputRef}
                          type="file"
                          multiple
                          accept=".yaml,.yml"
                          onChange={handleFileUpload}
                          style={{ display: 'none' }}
                        />
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          <div>
            <div className="d-flex align-items-center justify-content-between gap-2 mb-2">
              <h3 style={{ fontSize: 'var(--font-size-16)', fontWeight: 600, margin: 0 }}>
                Severities
              </h3>
              <div className="d-flex align-items-center gap-2">
                <Button
                  tier="secondary"
                  size="sm"
                  onClick={() => draft.setValue('severities', SEVERITY_OPTIONS.map((s) => s.key))}
                >
                  Select all
                </Button>
                <Button tier="link" size="sm" onClick={() => draft.setValue('severities', [])}>
                  Select none
                </Button>
              </div>
            </div>
            <div className="af-option-note mb-2">
              Severities and the other filters choose within the categories. Uploaded and picked templates always run.
            </div>
            <div className="d-flex align-items-center gap-2 flex-wrap" role="group" aria-label="Template severities">
              {SEVERITY_OPTIONS.map((sev) => (
                <button
                  key={sev.key}
                  type="button"
                  className="af-chip"
                  aria-pressed={selectedSeverities.has(sev.key)}
                  onClick={() => toggleInArray('severities', sev.key)}
                >
                  <span>{sev.label}</span>
                </button>
              ))}
            </div>
          </div>

          {uploadedTemplates.length > 0 && (
            <div>
              <h3 style={{ fontSize: 'var(--font-size-16)', fontWeight: 600, marginBottom: 'var(--space-2)' }}>
                Uploaded custom templates
              </h3>
              <DataTable
                tableId="nuclei-uploaded-templates"
                noun={{ one: 'template', many: 'templates' }}
                rows={uploadedTemplates}
                rowKey={(t) => String(t.id)}
                filter={false}
                columnsMenu={false}
                columnCap={Infinity}
                columns={[
                  { key: 'name', label: 'File', type: 'mono', accessor: (t) => t.name },
                  {
                    key: 'size',
                    label: 'Size',
                    type: 'number',
                    accessor: (t) => t.size,
                    render: (t) => `${(Number(t.size || 0) / 1024).toFixed(1)} KB`,
                  },
                  { key: 'uploaded_at', label: 'Uploaded', type: 'timestamp', accessor: (t) => t.uploaded_at },
                  {
                    key: 'remove',
                    label: 'Actions',
                    type: 'text',
                    sortable: false,
                    render: (t) => (
                      <Button
                        tier="link"
                        size="sm"
                        onClick={() =>
                          draft.setValue(
                            'uploaded_templates',
                            uploadedTemplates.filter((item) => item.id !== t.id)
                          )
                        }
                      >
                        Remove
                      </Button>
                    ),
                  },
                ]}
              />
            </div>
          )}
        </>
      ) : (
        <div className="d-flex flex-column gap-3">
          {loadingTemplates ? (
            <LoadingState label="Loading templates from Nuclei container..." />
          ) : (
            <>
              <div className="d-flex align-items-center gap-2 flex-wrap">
                <Form.Select
                  size="sm"
                  value={selectedBrowserDir}
                  onChange={(e) => setSelectedBrowserDir(e.target.value)}
                  aria-label="Filter by template directory"
                  style={{ maxWidth: '18rem' }}
                >
                  <option value="">All directories ({formatCount(allTemplates.length)})</option>
                  {topDirs.map(([dir, count]) => (
                    <option key={dir} value={dir}>
                      {dir} ({formatCount(count)})
                    </option>
                  ))}
                </Form.Select>
                {allTemplates.length === 0 && (
                  <Button tier="secondary" size="sm" onClick={fetchNucleiTemplateList}>
                    Load templates
                  </Button>
                )}
              </div>

              <PickerTable
                tableId="nuclei-individual-templates"
                noun={{ one: 'template', many: 'templates' }}
                rows={browserTemplates}
                rowKey={(t) => String(t.id)}
                selection={selectedTemplateIDs}
                onSelectionChange={(next) => draft.setValue('template_ids', [...next])}
                searchPlaceholder="Filter templates by ID or path... (-term to exclude)"
                empty={{
                  title: 'No templates loaded',
                  description: 'Load templates from the Nuclei container to pick individual IDs.',
                }}
                columns={[
                  { key: 'id', label: 'Template ID', type: 'mono', accessor: (t) => t.id },
                  { key: 'path', label: 'Path', type: 'mono', accessor: (t) => t.path },
                ]}
              />
            </>
          )}
        </div>
      )}
    </div>
  );

  const addExcludeId = () => {
    const v = excludeIdInput.trim();
    if (!v || excludeIDs.includes(v)) return;
    draft.setValue('exclude_ids', [...excludeIDs, v]);
    setExcludeIdInput('');
  };

  const addExcludeTag = () => {
    const v = excludeTagInput.trim();
    if (!v || excludeTags.includes(v)) return;
    draft.setValue('exclude_tags', [...excludeTags, v]);
    setExcludeTagInput('');
  };

  const addCustomHeader = () => {
    const v = headerInput.trim();
    if (!v || !v.includes(':')) return;
    updateAdv('custom_headers', [...(adv.custom_headers || []), v]);
    setHeaderInput('');
  };

  const addAuthorFilter = () => {
    const v = authorInput.trim();
    if (!v) return;
    updateAdv('author_filter', [...(adv.author_filter || []), v]);
    setAuthorInput('');
  };

  const renderExclusionsTab = () => (
    <SettingsPane
      groups={[
        {
          key: 'exclude-ids',
          title: 'Exclude templates by ID',
          setCount: excludeIDs.length,
          fullWidth: true,
          content: (
            <div className="d-flex flex-column gap-2">
              <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                Left out of the categories. Templates you picked or uploaded still run.
              </div>
              <InputGroup size="sm" style={{ maxWidth: '32rem' }}>
                <Form.Control
                  type="text"
                  placeholder="Template ID (e.g. CVE-2021-1234)"
                  value={excludeIdInput}
                  onChange={(e) => setExcludeIdInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      addExcludeId();
                    }
                  }}
                />
                <Button tier="secondary" size="sm" disabled={!excludeIdInput.trim()} onClick={addExcludeId}>
                  Add
                </Button>
              </InputGroup>
              <div className="d-flex flex-wrap gap-2">
                {excludeIDs.length === 0 ? (
                  <span style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-tertiary)' }}>
                    No template IDs excluded.
                  </span>
                ) : (
                  excludeIDs.map((id) => (
                    <span key={id} className="af-chip">
                      <code className="af-mono">{id}</code>
                      <button
                        type="button"
                        className="af-ui-btn af-ui-btn--ghost af-ui-btn--sm"
                        style={{ padding: '0 2px', minHeight: 'auto' }}
                        aria-label={`Remove ${id}`}
                        onClick={() => draft.setValue('exclude_ids', excludeIDs.filter((x) => x !== id))}
                      >
                        <i className="bi bi-x" aria-hidden="true" />
                      </button>
                    </span>
                  ))
                )}
              </div>
            </div>
          ),
        },
        {
          key: 'exclude-tags',
          title: 'Exclude templates by tag',
          setCount: excludeTags.length,
          fullWidth: true,
          content: (
            <div className="d-flex flex-column gap-2">
              <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                Every template with one of these tags is left out of the categories.
              </div>
              <InputGroup size="sm" style={{ maxWidth: '32rem' }}>
                <Form.Control
                  type="text"
                  placeholder="Tag (e.g. dos, fuzz, intrusive)"
                  value={excludeTagInput}
                  onChange={(e) => setExcludeTagInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      addExcludeTag();
                    }
                  }}
                />
                <Button tier="secondary" size="sm" disabled={!excludeTagInput.trim()} onClick={addExcludeTag}>
                  Add
                </Button>
              </InputGroup>
              <div className="d-flex flex-wrap gap-2">
                {excludeTags.length === 0 ? (
                  <span style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-tertiary)' }}>
                    No tags excluded.
                  </span>
                ) : (
                  excludeTags.map((tag) => (
                    <span key={tag} className="af-chip">
                      <code className="af-mono">{tag}</code>
                      <button
                        type="button"
                        className="af-ui-btn af-ui-btn--ghost af-ui-btn--sm"
                        style={{ padding: '0 2px', minHeight: 'auto' }}
                        aria-label={`Remove ${tag}`}
                        onClick={() => draft.setValue('exclude_tags', excludeTags.filter((x) => x !== tag))}
                      >
                        <i className="bi bi-x" aria-hidden="true" />
                      </button>
                    </span>
                  ))
                )}
              </div>
            </div>
          ),
        },
      ]}
    />
  );

  const countGroupChanges = (keys) =>
    keys.filter((k) => JSON.stringify(adv[k]) !== JSON.stringify(DEFAULT_ADVANCED[k])).length;

  const renderOptionsTab = () => (
    <SettingsPane
      groups={[
        {
          key: 'rate',
          title: 'Rate limiting and concurrency',
          setCount: countGroupChanges(['rate_limit', 'bulk_size', 'concurrency']),
          content: (
            <>
              <div className="af-option-field">
                <div className="af-option-label-row">
                  <label htmlFor="nuclei-rate-limit" className="af-option-label">Rate limit</label>
                  <code className="af-option-flag">-rl</code>
                </div>
                <div className="af-option-num-row">
                  <Form.Control
                    id="nuclei-rate-limit"
                    type="number"
                    size="sm"
                    className="af-option-num-input"
                    value={adv.rate_limit || ''}
                    placeholder="From Settings"
                    onChange={(e) => updateAdv('rate_limit', parseInt(e.target.value, 10) || null)}
                  />
                  <span className="af-option-unit">requests a second</span>
                </div>
              </div>
              <div className="af-option-field">
                <div className="af-option-label-row">
                  <label htmlFor="nuclei-bulk-size" className="af-option-label">Bulk size</label>
                  <code className="af-option-flag">-bs</code>
                </div>
                <div className="af-option-num-row">
                  <Form.Control
                    id="nuclei-bulk-size"
                    type="number"
                    size="sm"
                    className="af-option-num-input"
                    value={adv.bulk_size}
                    onChange={(e) => updateAdv('bulk_size', parseInt(e.target.value, 10) || 25)}
                  />
                  <span className="af-option-unit">hosts per template</span>
                </div>
              </div>
              <div className="af-option-field">
                <div className="af-option-label-row">
                  <label htmlFor="nuclei-concurrency" className="af-option-label">Concurrency</label>
                  <code className="af-option-flag">-c</code>
                </div>
                <div className="af-option-num-row">
                  <Form.Control
                    id="nuclei-concurrency"
                    type="number"
                    size="sm"
                    className="af-option-num-input"
                    value={adv.concurrency}
                    onChange={(e) => updateAdv('concurrency', parseInt(e.target.value, 10) || 25)}
                  />
                  <span className="af-option-unit">templates in parallel</span>
                </div>
              </div>
            </>
          ),
        },
        {
          key: 'timeouts',
          title: 'Timeouts and retries',
          setCount: countGroupChanges(['timeout', 'retries', 'max_host_error']),
          content: (
            <>
              <div className="af-option-field">
                <div className="af-option-label-row">
                  <label htmlFor="nuclei-timeout" className="af-option-label">Timeout</label>
                  <code className="af-option-flag">-timeout</code>
                </div>
                <div className="af-option-num-row">
                  <Form.Control
                    id="nuclei-timeout"
                    type="number"
                    size="sm"
                    className="af-option-num-input"
                    value={adv.timeout}
                    onChange={(e) => updateAdv('timeout', parseInt(e.target.value, 10) || 10)}
                  />
                  <span className="af-option-unit">seconds</span>
                </div>
              </div>
              <div className="af-option-field">
                <div className="af-option-label-row">
                  <label htmlFor="nuclei-retries" className="af-option-label">Retries</label>
                  <code className="af-option-flag">-retries</code>
                </div>
                <div className="af-option-num-row">
                  <Form.Control
                    id="nuclei-retries"
                    type="number"
                    size="sm"
                    className="af-option-num-input"
                    value={adv.retries}
                    onChange={(e) => updateAdv('retries', parseInt(e.target.value, 10) || 0)}
                  />
                  <span className="af-option-unit">attempts</span>
                </div>
              </div>
              <div className="af-option-field">
                <div className="af-option-label-row">
                  <label htmlFor="nuclei-mhe" className="af-option-label">Max host errors</label>
                  <code className="af-option-flag">-mhe</code>
                </div>
                <div className="af-option-num-row">
                  <Form.Control
                    id="nuclei-mhe"
                    type="number"
                    size="sm"
                    className="af-option-num-input"
                    value={adv.max_host_error}
                    onChange={(e) => updateAdv('max_host_error', parseInt(e.target.value, 10) || 30)}
                  />
                  <span className="af-option-unit">errors before skipping host</span>
                </div>
              </div>
            </>
          ),
        },
        {
          key: 'http',
          title: 'HTTP configuration',
          setCount: countGroupChanges([
            'follow_redirects', 'follow_host_redirects', 'max_redirects',
            'leave_default_ports', 'stop_at_first_match', 'custom_headers',
          ]),
          content: (
            <>
              <Form.Check
                type="switch"
                id="nuclei-fr"
                label="Follow redirects (-fr)"
                checked={Boolean(adv.follow_redirects)}
                onChange={(e) => updateAdv('follow_redirects', e.target.checked)}
              />
              <Form.Check
                type="switch"
                id="nuclei-fhr"
                label="Follow host redirects (-fhr)"
                checked={Boolean(adv.follow_host_redirects)}
                onChange={(e) => updateAdv('follow_host_redirects', e.target.checked)}
              />
              <div className="af-option-field">
                <div className="af-option-label-row">
                  <label htmlFor="nuclei-max-redirects" className="af-option-label">Max redirects</label>
                  <code className="af-option-flag">-mr</code>
                </div>
                <Form.Control
                  id="nuclei-max-redirects"
                  type="number"
                  size="sm"
                  className="af-option-num-input"
                  value={adv.max_redirects}
                  onChange={(e) => updateAdv('max_redirects', parseInt(e.target.value, 10) || 10)}
                />
              </div>
              <Form.Check
                type="switch"
                id="nuclei-ldp"
                label="Leave default ports (-ldp)"
                checked={Boolean(adv.leave_default_ports)}
                onChange={(e) => updateAdv('leave_default_ports', e.target.checked)}
              />
              <Form.Check
                type="switch"
                id="nuclei-spm"
                label="Stop at first match (-spm)"
                checked={Boolean(adv.stop_at_first_match)}
                onChange={(e) => updateAdv('stop_at_first_match', e.target.checked)}
              />
              <div className="af-option-field" style={{ gridColumn: '1 / -1' }}>
                <div className="af-option-label-row">
                  <span className="af-option-label">Custom headers</span>
                  <code className="af-option-flag">-H</code>
                </div>
                <InputGroup size="sm" style={{ maxWidth: '32rem' }}>
                  <Form.Control
                    type="text"
                    placeholder="Header: Value (e.g. Authorization: Bearer token)"
                    value={headerInput}
                    onChange={(e) => setHeaderInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        addCustomHeader();
                      }
                    }}
                  />
                  <Button
                    tier="secondary"
                    size="sm"
                    disabled={!headerInput.trim() || !headerInput.includes(':')}
                    onClick={addCustomHeader}
                  >
                    Add
                  </Button>
                </InputGroup>
                {(adv.custom_headers || []).length > 0 && (
                  <div className="d-flex flex-wrap gap-2 mt-2">
                    {(adv.custom_headers || []).map((header, idx) => (
                      <span key={`${header}-${idx}`} className="af-chip">
                        <code className="af-mono">{header}</code>
                        <button
                          type="button"
                          className="af-ui-btn af-ui-btn--ghost af-ui-btn--sm"
                          style={{ padding: '0 2px', minHeight: 'auto' }}
                          aria-label={`Remove header ${header}`}
                          onClick={() =>
                            updateAdv(
                              'custom_headers',
                              (adv.custom_headers || []).filter((_, i) => i !== idx)
                            )
                          }
                        >
                          <i className="bi bi-x" aria-hidden="true" />
                        </button>
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </>
          ),
        },
        {
          key: 'network',
          title: 'Proxy and network',
          setCount: countGroupChanges(['proxy', 'scan_strategy']),
          content: (
            <>
              <div className="af-option-field">
                <div className="af-option-label-row">
                  <label htmlFor="nuclei-proxy" className="af-option-label">HTTP proxy</label>
                  <code className="af-option-flag">-proxy</code>
                </div>
                <Form.Control
                  id="nuclei-proxy"
                  type="text"
                  size="sm"
                  placeholder="http://127.0.0.1:8080"
                  value={adv.proxy || ''}
                  onChange={(e) => updateAdv('proxy', e.target.value)}
                />
              </div>
              <div className="af-option-field">
                <div className="af-option-label-row">
                  <span className="af-option-label">Scan strategy</span>
                  <code className="af-option-flag">-ss</code>
                </div>
                <SegmentedControl
                  ariaLabel="Scan strategy"
                  value={adv.scan_strategy || 'auto'}
                  onChange={(val) => updateAdv('scan_strategy', val)}
                  options={STRATEGY_OPTIONS}
                />
              </div>
            </>
          ),
        },
        {
          key: 'interactsh',
          title: 'Interactsh (OAST)',
          setCount: countGroupChanges(['no_interactsh', 'interactsh_server', 'interactsh_token']),
          content: (
            <>
              <div style={{ gridColumn: '1 / -1' }}>
                <Form.Check
                  type="switch"
                  id="nuclei-ni"
                  label="Disable Interactsh (-ni)"
                  checked={Boolean(adv.no_interactsh)}
                  onChange={(e) => updateAdv('no_interactsh', e.target.checked)}
                />
              </div>
              <div className="af-option-field">
                <div className="af-option-label-row">
                  <label htmlFor="nuclei-iserver" className="af-option-label">Custom server</label>
                  <code className="af-option-flag">-iserver</code>
                </div>
                <Form.Control
                  id="nuclei-iserver"
                  type="text"
                  size="sm"
                  placeholder="https://your-interactsh-server.com"
                  disabled={Boolean(adv.no_interactsh)}
                  value={adv.interactsh_server || ''}
                  onChange={(e) => updateAdv('interactsh_server', e.target.value)}
                />
              </div>
              <div className="af-option-field">
                <div className="af-option-label-row">
                  <label htmlFor="nuclei-itoken" className="af-option-label">Auth token</label>
                  <code className="af-option-flag">-itoken</code>
                </div>
                <Form.Control
                  id="nuclei-itoken"
                  type="password"
                  size="sm"
                  placeholder="Interactsh auth token"
                  disabled={Boolean(adv.no_interactsh)}
                  value={adv.interactsh_token || ''}
                  onChange={(e) => updateAdv('interactsh_token', e.target.value)}
                />
              </div>
            </>
          ),
        },
        {
          key: 'headless',
          title: 'Headless browser',
          setCount: countGroupChanges(['headless', 'headless_bulk_size', 'headless_concurrency']),
          content: (
            <>
              <div style={{ gridColumn: '1 / -1' }}>
                <Form.Check
                  type="switch"
                  id="nuclei-headless"
                  label="Enable headless mode (-headless)"
                  checked={browserOn}
                  disabled={plan.browserByChoice}
                  onChange={(e) => updateAdv('headless', e.target.checked)}
                />
                <div className="af-option-note">
                  {plan.browserByChoice
                    ? 'On, because you chose headless templates.'
                    : 'Also runs the browser templates of the ticked categories. The category Headless, and templates you pick or upload, turn it on by themselves.'}
                </div>
              </div>
              <div className="af-option-field">
                <div className="af-option-label-row">
                  <label htmlFor="nuclei-hbs" className="af-option-label">Headless bulk size</label>
                  <code className="af-option-flag">-hbs</code>
                </div>
                <Form.Control
                  id="nuclei-hbs"
                  type="number"
                  size="sm"
                  className="af-option-num-input"
                  disabled={!browserOn}
                  value={adv.headless_bulk_size}
                  onChange={(e) => updateAdv('headless_bulk_size', parseInt(e.target.value, 10) || 10)}
                />
              </div>
              <div className="af-option-field">
                <div className="af-option-label-row">
                  <label htmlFor="nuclei-headc" className="af-option-label">Headless concurrency</label>
                  <code className="af-option-flag">-headc</code>
                </div>
                <Form.Control
                  id="nuclei-headc"
                  type="number"
                  size="sm"
                  className="af-option-num-input"
                  disabled={!browserOn}
                  value={adv.headless_concurrency}
                  onChange={(e) => updateAdv('headless_concurrency', parseInt(e.target.value, 10) || 10)}
                />
              </div>
            </>
          ),
        },
        {
          key: 'advanced',
          title: 'Advanced',
          advanced: true,
          setCount: countGroupChanges(['protocol_types', 'template_condition', 'author_filter']),
          content: (
            <>
              <div className="af-option-field" style={{ gridColumn: '1 / -1' }}>
                <div className="af-option-label-row">
                  <span className="af-option-label">Protocol types</span>
                  <code className="af-option-flag">-pt</code>
                </div>
                <div className="d-flex flex-wrap gap-3">
                  {PROTOCOL_OPTIONS.map((pt) => (
                    <Form.Check
                      key={pt}
                      type="checkbox"
                      id={`nuclei-pt-${pt}`}
                      label={pt}
                      checked={(adv.protocol_types || []).includes(pt)}
                      onChange={(e) => {
                        const cur = adv.protocol_types || [];
                        updateAdv(
                          'protocol_types',
                          e.target.checked ? [...cur, pt] : cur.filter((p) => p !== pt)
                        );
                      }}
                    />
                  ))}
                </div>
              </div>
              <div className="af-option-field" style={{ gridColumn: '1 / -1' }}>
                <div className="af-option-label-row">
                  <label htmlFor="nuclei-tc" className="af-option-label">Template condition</label>
                  <code className="af-option-flag">-tc</code>
                </div>
                <Form.Control
                  id="nuclei-tc"
                  type="text"
                  size="sm"
                  placeholder="e.g. contains(tags,'cve') && contains(tags,'ssrf')"
                  value={adv.template_condition || ''}
                  onChange={(e) => updateAdv('template_condition', e.target.value)}
                />
                <div className="af-option-hint">DSL expression to filter templates.</div>
              </div>
              <div className="af-option-field" style={{ gridColumn: '1 / -1' }}>
                <div className="af-option-label-row">
                  <span className="af-option-label">Author filter</span>
                  <code className="af-option-flag">-a</code>
                </div>
                <InputGroup size="sm" style={{ maxWidth: '28rem' }}>
                  <Form.Control
                    type="text"
                    placeholder="Filter by author name"
                    value={authorInput}
                    onChange={(e) => setAuthorInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        addAuthorFilter();
                      }
                    }}
                  />
                  <Button tier="secondary" size="sm" disabled={!authorInput.trim()} onClick={addAuthorFilter}>
                    Add
                  </Button>
                </InputGroup>
                {(adv.author_filter || []).length > 0 && (
                  <div className="d-flex flex-wrap gap-2 mt-2">
                    {(adv.author_filter || []).map((author, idx) => (
                      <span key={`${author}-${idx}`} className="af-chip">
                        <span>{author}</span>
                        <button
                          type="button"
                          className="af-ui-btn af-ui-btn--ghost af-ui-btn--sm"
                          style={{ padding: '0 2px', minHeight: 'auto' }}
                          aria-label={`Remove author ${author}`}
                          onClick={() =>
                            updateAdv(
                              'author_filter',
                              (adv.author_filter || []).filter((_, i) => i !== idx)
                            )
                          }
                        >
                          <i className="bi bi-x" aria-hidden="true" />
                        </button>
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </>
          ),
        },
      ]}
    />
  );

  const renderWhatRunsTab = () => {
    if (refCtl.data) {
      return <CompanyToolReferencePane ctl={refCtl} />;
    }
    return (
      <div className="d-flex flex-column gap-3" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
        <p className="mb-0">
          Nuclei runs against the selected targets using the chosen template categories, individual template IDs, severities, and scan options saved here.
        </p>
        <div>
          Targets: <strong style={{ color: 'var(--text)' }}>{formatCount(targetCount)}</strong>
          {' \u00b7 '}
          Templates: <strong style={{ color: 'var(--text)' }}>{templateCount}</strong>
          {' \u00b7 '}
          Severities: <strong style={{ color: 'var(--text)' }}>{[...selectedSeverities].join(', ') || 'none'}</strong>
        </div>
      </div>
    );
  };

  const tabs = [
    {
      key: 'targets',
      kind: 'targets',
      label: 'Targets',
      count: targetCount,
      render: renderTargetsTab,
    },
    {
      key: 'templates',
      kind: 'list',
      label: 'Templates',
      count: templateCount,
      render: renderTemplatesTab,
    },
    {
      key: 'exclusions',
      kind: 'exclusions',
      label: 'Exclusions',
      count: exclusionCount > 0 ? exclusionCount : undefined,
      render: renderExclusionsTab,
    },
    {
      key: 'options',
      kind: 'options',
      label: 'Options',
      count: draft.setCount > 0 ? `${draft.setCount} set` : undefined,
      render: renderOptionsTab,
    },
    {
      key: 'what-runs',
      kind: 'what-runs',
      label: 'What runs',
      render: renderWhatRunsTab,
    },
  ];

  const lead = activeTarget?.scope_target
    ? `${activeTarget.scope_target} \u00b7 Nuclei scanning`
    : 'Nuclei scanning';

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="xl"
      title="Configure Nuclei"
      lead={lead}
      strip={summaryStrip}
      tabs={tabs}
      draft={draft}
      saveLabel={targetCount > 0 ? `Save (${formatCount(targetCount)} ${targetCount === 1 ? 'target' : 'targets'})` : 'Save'}
    />
  );
};

export default NucleiConfigModal;
