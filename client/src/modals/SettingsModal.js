import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  ErrorBanner,
  InlineConfirm,
  LoadingState,
  PanelHead,
  SegmentedControl,
  standardRowActions,
  useTypedForm,
} from '../components/ui';
import { askBeforeLeaving } from '../components/ui/useUnsavedGuard';
import { useAuth } from '../contexts/AuthContext';
import AddApiKeyModal from './AddApiKeyModal';
import {
  KEY_PROVIDERS,
  KEY_PROVIDER_CATEGORIES,
  formatUsedBySummary,
  keyProviderById,
  keyProviderByToolName,
  toolsUsingProvider,
} from '../data/keyProviders';
import { isRetiredCensysKey, isUsableKey, keyInUse, selectApiKey, takeOverBrowserChoice } from '../utils/apiKeyChoice';
import { formatCount, formatDate } from '../utils/formatters';
import { DEFAULT_SETTINGS, RATE_LIMIT_SLIDERS } from '../data/rateLimits';
import { SETTINGS_TAB_DOC_PATHS } from '../workspace/docs/docsClient';

// Which request fills each tab. A tab whose request failed shows defaults, so it must not be saved.
const TAB_SOURCE = {
  'rate-limits': 'settings',
  'custom-http': 'settings',
  integrations: 'settings',
  'oob-webhook': 'oob',
  'mcp-server': 'mcp',
};

const RECON_PROVIDERS = KEY_PROVIDERS.filter((p) => p.store === 'api-keys');

function normalizeInitialTab(tab) {
  if (tab === 'ai-api-keys') return 'api-keys';
  if (tab === 'burp-suite') return 'integrations';
  return tab || 'rate-limits';
}

// On your own computer the MCP server has its own port. On a server it answers on the app's address.
function mcpAddress() {
  const { hostname, origin } = window.location;
  return ['localhost', '127.0.0.1', '[::1]'].includes(hostname)
    ? 'http://127.0.0.1:3001/mcp'
    : `${origin}/mcp`;
}

function mcpStatusText({ online, enabled, tools }) {
  if (!online) return 'Not reachable. Check that the mcp-server container is running.';
  if (!enabled) return 'Turned off. Assistants are refused until you turn it on and save.';
  return `Online (${tools} tools available)`;
}

export default function SettingsModal({
  show,
  handleClose,
  onHide,
  initialTab = 'rate-limits',
  onApiKeyDeleted,
  onApiKeySelected,
  onOpenImport,
  onOpenExport,
  onOpenTools,
}) {
  const closeFn = onHide || handleClose;
  const { isAdmin } = useAuth();

  const [activeTab, setActiveTab] = useState(() => normalizeInitialTab(initialTab));
  const [loading, setLoading] = useState(true);
  const [settings, setSettings, { dirty: settingsDirty, load: loadSettings }] = useTypedForm(DEFAULT_SETTINGS);
  const [loadErrors, setLoadErrors] = useState({});
  const [panelFeedback, setPanelFeedback] = useState({});
  const [savingPanel, setSavingPanel] = useState('');

  // API keys (both recon + AI stores unified)
  const [apiKeys, setApiKeys] = useState([]);
  const [aiApiKeys, setAiApiKeys] = useState([]);
  const [keysLoading, setKeysLoading] = useState(false);
  const [categoryFilter, setCategoryFilter] = useState('All');
  const [addKeyModalState, setAddKeyModalState] = useState({ open: false, provider: null, replaceKey: null });
  const [pendingDeleteKey, setPendingDeleteKey] = useState(null);
  const [deletingKey, setDeletingKey] = useState(false);

  // "Which key each tool uses" draft & saved state
  const [savedKeyChoices, setSavedKeyChoices] = useState({});
  const [draftKeyChoices, setDraftKeyChoices] = useState({});

  // Integrations (Burp Suite)
  const [burpExpanded, setBurpExpanded] = useState(false);

  // OOB & Webhooks
  const [oobConfig, setOobConfig, { dirty: oobConfigDirty, load: loadOobConfig }] = useTypedForm({
    provider: '',
    listening_url: '',
    results_url: '',
    collector_label: '',
    collector_host: '',
    encryption_mode: 'server',
    wildcard_dns: false,
    poll_after_param: '',
    has_api_key: false,
    api_key_preview: '',
    has_auth_header: false,
    auth_header_preview: '',
    configured: false,
    verified_at: '',
  });
  const [oobApiKeyInput, setOobApiKeyInput] = useState('');
  const [oobAuthHeaderInput, setOobAuthHeaderInput] = useState('');
  const [oobWebhookSiteId, setOobWebhookSiteId] = useState('');
  const [oobRs0nLabels, setOobRs0nLabels] = useState([]);
  const [oobNewLabel, setOobNewLabel] = useState('');
  const [oobNeedsCreate, setOobNeedsCreate] = useState(false);
  const [oobBusy, setOobBusy] = useState(false);
  const [oobFeedback, setOobFeedback] = useState(null);

  // MCP server
  const [mcpConfig, setMcpConfig, { dirty: mcpDirty, load: loadMcpConfig }] = useTypedForm({
    enabled: true,
    max_results: 50,
    result_truncation_length: 3000,
  });
  const [mcpStatus, setMcpStatus] = useState(null);
  const [mcpStatusLoading, setMcpStatusLoading] = useState(false);

  const setFeedbackFor = useCallback((panel, tone, text) => {
    setPanelFeedback((prev) => ({ ...prev, [panel]: text ? { tone, text } : null }));
  }, []);

  const setLoadErrorFor = useCallback((source, text) => {
    setLoadErrors((prev) => ({ ...prev, [source]: text }));
  }, []);

  const syncKeyChoicesFromList = useCallback(
    (reconKeys) => {
      const next = {};
      for (const provider of RECON_PROVIDERS) {
        const inUse = keyInUse(reconKeys, provider.toolName);
        next[provider.toolName] = inUse?.api_key_name || '';
        onApiKeySelected?.(isUsableKey(inUse), provider.id);
      }
      setSavedKeyChoices(next);
      setDraftKeyChoices(next);
    },
    [onApiKeySelected]
  );

  const fetchSettings = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/user/settings');
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      loadSettings(data && Object.keys(data).length > 0 ? { ...DEFAULT_SETTINGS, ...data } : DEFAULT_SETTINGS);
      setLoadErrorFor('settings', '');
    } catch (err) {
      loadSettings(DEFAULT_SETTINGS);
      setLoadErrorFor('settings', `Could not load your settings: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [setLoadErrorFor, loadSettings]);

  const fetchAllKeys = useCallback(async () => {
    setKeysLoading(true);
    try {
      const [reconRes, aiRes] = await Promise.all([
        fetch('/api/api/api-keys'),
        fetch('/api/api/ai-api-keys'),
      ]);
      if (reconRes.ok) {
        const reconList = await reconRes.json();
        let safeRecon = Array.isArray(reconList) ? reconList : [];
        for (const provider of RECON_PROVIDERS) {
          // eslint-disable-next-line no-await-in-loop
          safeRecon = await takeOverBrowserChoice(safeRecon, provider.toolName);
        }
        setApiKeys(safeRecon);
        syncKeyChoicesFromList(safeRecon);
      }
      if (aiRes.ok) {
        const aiList = await aiRes.json();
        setAiApiKeys(Array.isArray(aiList) ? aiList : []);
      }
      const failed = [reconRes, aiRes].find((r) => !r.ok);
      if (failed) {
        throw new Error(failed.status === 403 ? 'only an admin can see them.' : `HTTP ${failed.status}`);
      }
    } catch (err) {
      setFeedbackFor('api-keys', 'danger', `Could not load API keys: ${err.message}`);
    } finally {
      setKeysLoading(false);
    }
  }, [syncKeyChoicesFromList, setFeedbackFor]);

  const fetchOobWebhook = useCallback(async () => {
    try {
      const res = await fetch('/api/oob-webhook');
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (data?.settings) {
        loadOobConfig({ ...data.settings, saved_provider: data.settings.provider });
        setOobApiKeyInput('');
        setOobAuthHeaderInput('');
        setOobFeedback(null);
        setOobNeedsCreate(false);
      }
      setLoadErrorFor('oob', '');
    } catch (err) {
      setLoadErrorFor('oob', `Could not load the OOB settings: ${err.message}`);
    }
  }, [setLoadErrorFor, loadOobConfig]);

  const fetchMcpConfig = useCallback(async () => {
    try {
      const res = await fetch('/api/mcp-config');
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      loadMcpConfig(await res.json());
      setLoadErrorFor('mcp', '');
    } catch (err) {
      setLoadErrorFor('mcp', `Could not load the MCP settings: ${err.message}`);
    }
  }, [setLoadErrorFor, loadMcpConfig]);

  useEffect(() => {
    if (show) {
      setPanelFeedback({});
      setPendingDeleteKey(null);
      fetchSettings();
      fetchAllKeys();
      fetchOobWebhook();
      fetchMcpConfig();
    }
  }, [show, fetchSettings, fetchAllKeys, fetchOobWebhook, fetchMcpConfig]);

  useEffect(() => {
    setActiveTab(normalizeInitialTab(initialTab));
  }, [initialTab]);

  const saveUserSettingsPanel = async (panelId, successText) => {
    setSavingPanel(panelId);
    setFeedbackFor(panelId, null, '');
    try {
      const res = await fetch('/api/user/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(settings),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.message || `HTTP ${res.status}`);
      }
      loadSettings((prev) => prev);
      setFeedbackFor(panelId, 'success', successText);
      return true;
    } catch (err) {
      setFeedbackFor(panelId, 'danger', `Could not save settings: ${err.message}`);
      return false;
    } finally {
      setSavingPanel('');
    }
  };

  // Unified API keys rows across recon + AI stores
  const unifiedKeys = useMemo(() => {
    const reconRows = apiKeys.map((k) => {
      const provider = keyProviderByToolName(k.tool_name);
      return {
        id: `recon-${k.id}`,
        rawId: k.id,
        store: 'api-keys',
        providerId: provider?.id || String(k.tool_name || '').toLowerCase(),
        providerName: provider?.name || k.tool_name,
        toolName: k.tool_name,
        category: provider?.category || 'Recon data',
        name: k.api_key_name,
        unreadable: Boolean(k.unreadable),
        created_at: k.created_at,
      };
    });
    const aiRows = aiApiKeys.map((k) => {
      const provider = keyProviderByToolName(k.provider);
      return {
        id: `ai-${k.id}`,
        rawId: k.id,
        store: 'ai-api-keys',
        providerId: provider?.id || String(k.provider || '').toLowerCase(),
        providerName: provider?.name || k.provider,
        toolName: k.provider,
        category: provider?.category || 'AI',
        name: k.api_key_name,
        unreadable: Boolean(k.unreadable),
        created_at: k.created_at,
      };
    });
    return [...reconRows, ...aiRows];
  }, [apiKeys, aiApiKeys]);

  const categoryCounts = useMemo(() => {
    const counts = new Map();
    for (const row of unifiedKeys) {
      counts.set(row.category, (counts.get(row.category) || 0) + 1);
    }
    return counts;
  }, [unifiedKeys]);

  const visibleKeyRows = useMemo(() => {
    if (categoryFilter === 'All') return unifiedKeys;
    return unifiedKeys.filter((r) => r.category === categoryFilter);
  }, [unifiedKeys, categoryFilter]);

  const distinctProvidersCount = useMemo(
    () => new Set(unifiedKeys.map((r) => r.providerName)).size,
    [unifiedKeys]
  );

  const handleConfirmDeleteKey = async () => {
    if (!pendingDeleteKey) return;
    setDeletingKey(true);
    setFeedbackFor('api-keys', null, '');
    try {
      const endpoint =
        pendingDeleteKey.store === 'api-keys'
          ? `/api/api/api-keys/${pendingDeleteKey.rawId}`
          : `/api/api/ai-api-keys/${pendingDeleteKey.rawId}`;
      const res = await fetch(endpoint, { method: 'DELETE' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);

      if (pendingDeleteKey.store === 'api-keys') onApiKeyDeleted?.();
      setPendingDeleteKey(null);
      await fetchAllKeys();
      setFeedbackFor('api-keys', 'success', `Deleted key "${pendingDeleteKey.name}".`);
    } catch (err) {
      setFeedbackFor('api-keys', 'danger', `Could not delete key: ${err.message}`);
    } finally {
      setDeletingKey(false);
    }
  };

  // Providers needing an explicit choice: 0 keys OR 2+ keys (BUILD-SPEC 3.15.1 row 16)
  const providersNeedingChoice = useMemo(() => {
    return RECON_PROVIDERS.map((provider) => {
      const keys = apiKeys.filter((k) => k.tool_name === provider.toolName);
      return { provider, keys };
    }).filter((entry) => entry.keys.length === 0 || entry.keys.length >= 2);
  }, [apiKeys]);

  const unsavedKeyChoiceCount = useMemo(() => {
    let diff = 0;
    for (const { provider } of providersNeedingChoice) {
      if ((draftKeyChoices[provider.toolName] || '') !== (savedKeyChoices[provider.toolName] || '')) {
        diff += 1;
      }
    }
    return diff;
  }, [providersNeedingChoice, draftKeyChoices, savedKeyChoices]);

  const handleSaveKeyChoices = async () => {
    setSavingPanel('key-choices');
    setFeedbackFor('key-choices', null, '');
    let keys = apiKeys;
    try {
      for (const { provider } of providersNeedingChoice) {
        const name = draftKeyChoices[provider.toolName] || '';
        const chosen = keys.find((k) => k.tool_name === provider.toolName && k.api_key_name === name);
        if (!chosen || name === savedKeyChoices[provider.toolName]) continue;
        // eslint-disable-next-line no-await-in-loop
        keys = await selectApiKey(keys, chosen);
        setSavedKeyChoices((prev) => ({ ...prev, [provider.toolName]: name }));
        onApiKeySelected?.(isUsableKey(chosen), provider.id);
      }
      setFeedbackFor('key-choices', 'success', 'Saved key choices.');
      return true;
    } catch (err) {
      setFeedbackFor('key-choices', 'danger', `Could not save key choices: ${err.message}`);
      return false;
    } finally {
      setApiKeys(keys);
      setSavingPanel('');
    }
  };

  // OOB handlers
  // A saved key only counts for the provider it was saved for.
  const oobKeySaved = oobConfig.provider === oobConfig.saved_provider;
  const selectOobProvider = (providerId) => {
    setOobFeedback(null);
    setOobNeedsCreate(false);
    setOobConfig((prev) => {
      const next = { ...prev, provider: providerId };
      if (providerId === 'rs0n_io') {
        next.results_url = 'https://api.rs0n.io/v1/webhook/captures';
        next.wildcard_dns = true;
        next.poll_after_param = 'after';
      } else if (providerId === 'interactsh') {
        next.wildcard_dns = true;
      } else if (providerId === 'webhook_site') {
        next.wildcard_dns = false;
        next.poll_after_param = '';
      }
      return next;
    });
  };

  const applyWebhookSiteToken = (tokenId) => {
    setOobWebhookSiteId(tokenId);
    const clean = tokenId.trim().replace(/^https?:\/\/webhook\.site\//i, '').replace(/\/.*$/, '');
    if (!clean) return;
    setOobConfig((prev) => ({
      ...prev,
      provider: 'webhook_site',
      listening_url: `https://webhook.site/${clean}`,
      results_url: `https://webhook.site/token/${clean}/requests`,
      wildcard_dns: false,
      poll_after_param: '',
    }));
  };

  const syncRs0nCollector = async () => {
    setOobBusy(true);
    setOobFeedback(null);
    setOobNeedsCreate(false);
    try {
      const res = await fetch('/api/oob-webhook/rs0n/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key: oobApiKeyInput.trim() }),
      });
      const data = await res.json();
      if (!res.ok) {
        setOobFeedback({ tone: 'danger', text: data.message || 'Could not reach api.rs0n.io.' });
        return;
      }
      if (!data.has_collector) {
        setOobRs0nLabels([]);
        setOobNeedsCreate(true);
        setOobFeedback({ tone: 'info', text: data.message || 'API key verified. Create a collector subdomain below.' });
        return;
      }
      const labels = Array.isArray(data.labels) ? data.labels : [];
      setOobRs0nLabels(labels);
      const first = labels[0];
      if (first) {
        setOobConfig((prev) => ({
          ...prev,
          provider: 'rs0n_io',
          collector_label: first.label,
          collector_host: first.host,
          listening_url: `https://${first.host}`,
          results_url: data.results_url || 'https://api.rs0n.io/v1/webhook/captures',
          encryption_mode: data.encryption_mode || 'server',
          wildcard_dns: true,
          poll_after_param: 'after',
        }));
      }
      setOobFeedback({
        tone: data.warning ? 'warning' : 'success',
        text: data.warning || `Synced ${labels.length} collector ${labels.length === 1 ? 'subdomain' : 'subdomains'} from rs0n.io. Save OOB settings to apply.`,
      });
    } catch (err) {
      setOobFeedback({ tone: 'danger', text: `Sync failed: ${err.message}` });
    } finally {
      setOobBusy(false);
    }
  };

  const createRs0nCollector = async () => {
    const label = oobNewLabel.trim().toLowerCase();
    if (!label) {
      setOobFeedback({ tone: 'warning', text: 'Enter a subdomain label (3-32 lowercase letters, numbers, or hyphens).' });
      return;
    }
    setOobBusy(true);
    setOobFeedback(null);
    try {
      const res = await fetch('/api/oob-webhook/rs0n/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key: oobApiKeyInput.trim(), label }),
      });
      const data = await res.json();
      if (!res.ok) {
        setOobFeedback({ tone: 'danger', text: data.message || 'Could not provision collector subdomain.' });
        return;
      }
      const labels = Array.isArray(data.labels) ? data.labels : [];
      setOobRs0nLabels(labels);
      setOobNeedsCreate(false);
      setOobNewLabel('');
      const created = labels.find((l) => l.label === label) || labels[0];
      if (created) {
        setOobConfig((prev) => ({
          ...prev,
          provider: 'rs0n_io',
          collector_label: created.label,
          collector_host: created.host,
          listening_url: `https://${created.host}`,
          results_url: data.results_url || 'https://api.rs0n.io/v1/webhook/captures',
          encryption_mode: data.encryption_mode || 'server',
          wildcard_dns: true,
          poll_after_param: 'after',
        }));
      }
      setOobFeedback({ tone: 'success', text: `Created https://${created ? created.host : label}. Save OOB settings to store it.` });
    } catch (err) {
      setOobFeedback({ tone: 'danger', text: `Create failed: ${err.message}` });
    } finally {
      setOobBusy(false);
    }
  };

  const saveOobWebhook = async ({ clearSecret = false } = {}) => {
    setOobBusy(true);
    setOobFeedback(null);
    try {
      const res = await fetch('/api/oob-webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: oobConfig.provider,
          listening_url: oobConfig.listening_url,
          results_url: oobConfig.results_url,
          auth_header: oobAuthHeaderInput.trim(),
          api_key: oobApiKeyInput.trim(),
          collector_label: oobConfig.collector_label,
          collector_host: oobConfig.collector_host,
          encryption_mode: oobConfig.encryption_mode,
          wildcard_dns: Boolean(oobConfig.wildcard_dns),
          poll_after_param: oobConfig.poll_after_param,
          clear_api_key: clearSecret && oobConfig.provider === 'rs0n_io',
          clear_auth_header: clearSecret && oobConfig.provider !== 'rs0n_io',
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setOobFeedback({ tone: 'danger', text: data.message || 'Could not save the webhook settings.' });
        return false;
      }
      if (data.settings) loadOobConfig({ ...data.settings, saved_provider: data.settings.provider });
      setOobApiKeyInput('');
      setOobAuthHeaderInput('');
      setOobFeedback({ tone: 'success', text: data.message || 'Webhook settings saved.' });
      return true;
    } catch (err) {
      setOobFeedback({ tone: 'danger', text: `Save failed: ${err.message}` });
      return false;
    } finally {
      setOobBusy(false);
    }
  };

  const testOobWebhook = async () => {
    setOobBusy(true);
    setOobFeedback(null);
    try {
      const res = await fetch('/api/oob-webhook/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: oobConfig.provider,
          listening_url: oobConfig.listening_url,
          results_url: oobConfig.results_url,
          auth_header: oobAuthHeaderInput.trim(),
          api_key: oobApiKeyInput.trim(),
          poll_after_param: oobConfig.poll_after_param,
          send_canary: true,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        setOobFeedback({ tone: 'danger', text: data.error || data.message || 'Webhook test failed.' });
        return;
      }
      if (data.round_trip_ok) {
        setOobFeedback({ tone: 'success', text: data.message || 'The webhook works.' });
        fetchOobWebhook();
      } else {
        setOobFeedback({ tone: 'warning', text: data.message || 'The webhook can be reached, but the test request did not show up.' });
      }
    } catch (err) {
      setOobFeedback({ tone: 'danger', text: `Test failed: ${err.message}` });
    } finally {
      setOobBusy(false);
    }
  };

  const checkMcpStatus = async () => {
    setMcpStatusLoading(true);
    try {
      const res = await fetch('/api/mcp-config/health', { signal: AbortSignal.timeout(4000) });
      if (res.ok) {
        const data = await res.json();
        setMcpStatus({
          online: Boolean(data.online),
          enabled: data.enabled !== false,
          tools: data.tools,
          version: data.version,
        });
      } else {
        setMcpStatus({ online: false });
      }
    } catch {
      setMcpStatus({ online: false });
    } finally {
      setMcpStatusLoading(false);
    }
  };

  const saveMcpConfig = async () => {
    setSavingPanel('mcp-server');
    setFeedbackFor('mcp-server', null, '');
    // The port is set where the containers are set up, not here.
    const config = { ...mcpConfig };
    delete config.port;
    try {
      const res = await fetch('/api/mcp-config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(config),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      loadMcpConfig(data);
      setFeedbackFor('mcp-server', 'success', 'MCP server settings saved.');
      return true;
    } catch (err) {
      setFeedbackFor('mcp-server', 'danger', `Could not save MCP settings: ${err.message}`);
      return false;
    } finally {
      setSavingPanel('');
    }
  };

  const keyColumns = useMemo(
    () => [
      { key: 'providerName', label: 'Provider', sortable: true },
      { key: 'category', label: 'Category', sortable: true },
      {
        key: 'name',
        label: 'Name',
        sortable: true,
        render: (row) =>
          row.unreadable ? (
            <span className="af-a5-inline">
              {row.name}
              <span className="af-a5-tag is-warning" title="It was saved with another encryption key.">
                Cannot be read
              </span>
            </span>
          ) : (
            row.name
          ),
      },
      {
        key: 'usedBy',
        label: 'Used by',
        sortable: false,
        render: (row) => {
          const used = formatUsedBySummary(row.providerId);
          if (used.empty) {
            return (
              <span className="af-cell-muted" title="No tool uses it yet">
                -
              </span>
            );
          }
          return <span title={used.all.join(', ')}>{used.text}</span>;
        },
      },
      {
        key: 'created_at',
        label: 'Added',
        type: 'timestamp',
        render: (row) => (row.created_at ? formatDate(row.created_at) : '-'),
      },
    ],
    []
  );

  const keyRowActions = useMemo(
    () =>
      standardRowActions({
        extra: (row) => [
          row.unreadable && keyProviderById(row.providerId) && {
            key: 'replace',
            label: 'Replace key',
            icon: 'bi-key',
            onSelect: () => setAddKeyModalState({ open: true, provider: row.providerId, replaceKey: row }),
          },
        ],
        onDelete: (row) => setPendingDeleteKey(row),
        deleteLabel: 'Delete key',
      }),
    []
  );

  const burpIsSet = Boolean(
    String(settings.burp_proxy_ip || '').trim() && Number(settings.burp_proxy_port) > 0
  );

  const integrationRows = useMemo(
    () => [
      {
        id: 'burp-suite',
        name: 'Burp Suite',
        statusText: burpIsSet ? 'Set' : 'Not set',
        isSet: burpIsSet,
      },
    ],
    [burpIsSet]
  );

  const integrationColumns = useMemo(
    () => [
      { key: 'name', label: 'Integration', sortable: false },
      {
        key: 'statusText',
        label: 'Status',
        sortable: false,
        render: (row) => (
          <span className={row.isSet ? 'af-a5-muted' : 'af-a5-hint'}>{row.statusText}</span>
        ),
      },
      {
        key: 'configure',
        label: '',
        sortable: false,
        align: 'right',
        render: () => (
          <Button
            tier="secondary"
            size="sm"
            onClick={(e) => {
              e.stopPropagation();
              setBurpExpanded((v) => !v);
            }}
          >
            {burpExpanded ? 'Hide' : 'Configure'}
          </Button>
        ),
      },
    ],
    [burpExpanded]
  );

  const pendingDeleteTools = useMemo(() => {
    if (!pendingDeleteKey) return [];
    const { required, optional } = toolsUsingProvider(pendingDeleteKey.providerId);
    return [...required, ...optional];
  }, [pendingDeleteKey]);

  const railItems = useMemo(() => {
    const items = [
      { id: 'rate-limits', label: 'Rate limits' },
      { id: 'custom-http', label: 'Custom HTTP' },
      { id: 'api-keys', label: 'API keys', count: unifiedKeys.length },
      { id: 'integrations', label: 'Integrations' },
      { id: 'oob-webhook', label: 'OOB and webhooks' },
      { id: 'mcp-server', label: 'MCP server' },
    ];
    if (isAdmin) {
      items.push({ id: 'data', label: 'Data', badge: 'Admin' });
    }
    return items;
  }, [unifiedKeys.length, isAdmin]);

  const tabSource = TAB_SOURCE[activeTab];
  const tabLoadError = loadErrors[tabSource] || '';
  const retryTabLoad = { settings: fetchSettings, oob: fetchOobWebhook, mcp: fetchMcpConfig }[tabSource];

  const oobDirty = oobConfigDirty
    || [oobApiKeyInput, oobAuthHeaderInput, oobNewLabel].some((text) => text.trim() !== '');
  const dirty = settingsDirty || oobDirty || mcpDirty || unsavedKeyChoiceCount > 0;
  // Each panel saves on its own. When one cannot be saved, its tab is shown, because the reason is there.
  const saveTyped = async () => {
    const settingsTab = TAB_SOURCE[activeTab] === 'settings' ? activeTab : 'rate-limits';
    const panels = [
      [settingsDirty, settingsTab, () => saveUserSettingsPanel(settingsTab, 'Settings saved.')],
      [unsavedKeyChoiceCount > 0, 'api-keys', handleSaveKeyChoices],
      [oobDirty, 'oob-webhook', saveOobWebhook],
      [mcpDirty, 'mcp-server', saveMcpConfig],
    ];
    for (const [changed, tab, savePanel] of panels) {
      // eslint-disable-next-line no-await-in-loop
      if (changed && !await savePanel()) {
        setActiveTab(tab);
        return false;
      }
    }
    return true;
  };

  const handleOpenToolsDestination = () => askBeforeLeaving(() => {
    closeFn?.();
    if (typeof onOpenTools === 'function') {
      onOpenTools();
    } else {
      window.location.hash = '#/tools';
    }
  });

  return (
    <>
      <AppModal
        show={show}
        onHide={closeFn}
        size="xl"
        bodyFlush
        title="Settings"
        lead="Applies to every scope target."
        closeInFooter
        footerMeta="Each panel saves on its own"
        dirty={dirty}
        onSaveFromGuard={saveTyped}
      >
        {loading ? (
          <div className="af-md-empty-wrap">
            <LoadingState label="Loading settings…" />
          </div>
        ) : (
          <div className="af-a9-layout">
            <nav className="af-a9-rail" aria-label="Settings sections">
              {railItems.map((item) => {
                const selected = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`af-a9-rail-item${selected ? ' is-selected' : ''}`}
                    aria-current={selected ? 'page' : undefined}
                    onClick={() => setActiveTab(item.id)}
                  >
                    <span>{item.label}</span>
                    {item.count !== undefined && (
                      <span className="af-config-rail-count af-tabular">
                        {formatCount(item.count)}
                      </span>
                    )}
                    {item.badge && <span className="af-a5-tag">{item.badge}</span>}
                  </button>
                );
              })}

              <div className="af-a9-rail-sep" role="separator" />

              <button
                type="button"
                className="af-a9-rail-item"
                onClick={handleOpenToolsDestination}
              >
                <span>
                  Tools
                  <span className="visually-hidden">, opens Tools and utilities</span>
                </span>
                <i className="bi bi-arrow-up-right" aria-hidden="true" />
              </button>
            </nav>

            <section className="af-a9-panel">
              {SETTINGS_TAB_DOC_PATHS[activeTab] && (
                <div className="d-flex justify-content-end mb-2">
                  <a
                    className="af-inline-link"
                    href={`#/docs/${SETTINGS_TAB_DOC_PATHS[activeTab]}`}
                    onClick={() => !dirty && closeFn?.()}
                  >
                    Read reference docs
                  </a>
                </div>
              )}
              {tabLoadError && (
                <ErrorBanner error={tabLoadError} onRetry={retryTabLoad} compact className="mb-0" />
              )}
              {activeTab === 'rate-limits' && (
                <>
                  <PanelHead
                    title="Rate limits"
                    lead="Lower a value when a target blocks you. A rate set in the tool itself wins over these, and so does the rate of a target."
                  />
                  {panelFeedback['rate-limits'] && (
                    <Callout tone={panelFeedback['rate-limits'].tone} compact>
                      {panelFeedback['rate-limits'].text}
                    </Callout>
                  )}
                  <div>
                    {RATE_LIMIT_SLIDERS.map((s) => {
                      const val = settings[`${s.key}_rate_limit`] ?? s.min;
                      return (
                        <div key={s.key} className="af-a9-rate-row">
                          <div>
                            <strong>{s.label}</strong>
                            <div className="af-a5-hint">{s.desc}</div>
                          </div>
                          <Form.Range
                            aria-label={`${s.label} rate limit`}
                            min={s.min}
                            max={s.max}
                            step={s.step}
                            value={val}
                            onChange={(e) =>
                              setSettings((prev) => ({
                                ...prev,
                                [`${s.key}_rate_limit`]: Number(e.target.value),
                              }))
                            }
                          />
                          <span className="af-tabular" style={{ textAlign: 'right' }}>
                            {Number(val) === 0 ? 'No limit' : formatCount(Number(val))}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                  <div className="af-a9-savebar">
                    <Button
                      tier="primary"
                      size="md"
                      busy={savingPanel === 'rate-limits'}
                      busyLabel="Saving…"
                      disabled={Boolean(tabLoadError)}
                      onClick={() => saveUserSettingsPanel('rate-limits', 'Rate limits saved.')}
                    >
                      Save rate limits
                    </Button>
                  </div>
                </>
              )}

              {activeTab === 'custom-http' && (
                <>
                  <PanelHead
                    title="Custom HTTP"
                    lead="The User-Agent and header sent with every request to your targets. The help page lists the few tools that cannot send them."
                  />
                  {panelFeedback['custom-http'] && (
                    <Callout tone={panelFeedback['custom-http'].tone} compact>
                      {panelFeedback['custom-http'].text}
                    </Callout>
                  )}
                  <div className="af-form-stack">
                    <Form.Group controlId="af-settings-ua">
                      <Form.Label className="af-a5-muted mb-1">Custom user agent</Form.Label>
                      <Form.Control
                        type="text"
                        placeholder="Mozilla/5.0 ..."
                        value={settings.custom_user_agent || ''}
                        onChange={(e) =>
                          setSettings((prev) => ({ ...prev, custom_user_agent: e.target.value }))
                        }
                      />
                    </Form.Group>
                    <Form.Group controlId="af-settings-hdr">
                      <Form.Label className="af-a5-muted mb-1">Custom header</Form.Label>
                      <Form.Control
                        type="text"
                        placeholder="X-Bug-Bounty: researcher"
                        value={settings.custom_header || ''}
                        onChange={(e) =>
                          setSettings((prev) => ({ ...prev, custom_header: e.target.value }))
                        }
                      />
                    </Form.Group>
                  </div>
                  <div className="af-a9-savebar">
                    <Button
                      tier="primary"
                      size="md"
                      busy={savingPanel === 'custom-http'}
                      busyLabel="Saving…"
                      disabled={Boolean(tabLoadError)}
                      onClick={() => saveUserSettingsPanel('custom-http', 'Custom HTTP settings saved.')}
                    >
                      Save custom HTTP
                    </Button>
                  </div>
                </>
              )}

              {activeTab === 'api-keys' && (
                <>
                  <PanelHead
                    title="API keys"
                    lead="Stored encrypted. A key shows only its name after you save it."
                    actions={
                      <Button
                        tier="primary"
                        size="sm"
                        icon="bi-plus-lg"
                        onClick={() => setAddKeyModalState({ open: true, provider: null })}
                      >
                        Add API key
                      </Button>
                    }
                  />

                  {panelFeedback['api-keys'] && (
                    <Callout tone={panelFeedback['api-keys'].tone} compact>
                      {panelFeedback['api-keys'].text}
                    </Callout>
                  )}

                  {apiKeys.some(isRetiredCensysKey) && (
                    <Callout
                      tone="warning"
                      compact
                      action={
                        <Button tier="link" size="sm" onClick={() => setAddKeyModalState({ open: true, provider: 'censys' })}>
                          Add Censys key
                        </Button>
                      }
                    >
                      Censys no longer accepts an App ID and secret. Add a personal access token with your organization ID,
                      then delete {apiKeys.filter(isRetiredCensysKey).map((k) => k.api_key_name).join(', ')}.
                    </Callout>
                  )}

                  <InlineConfirm
                    open={Boolean(pendingDeleteKey)}
                    tone="danger"
                    title={pendingDeleteKey ? `Delete "${pendingDeleteKey.name}"?` : ''}
                    body={
                      pendingDeleteTools.length > 0
                        ? `This can't be undone. Tools that lose this key: ${pendingDeleteTools.join(', ')}.`
                        : "This can't be undone."
                    }
                    confirmLabel="Delete key"
                    pending={deletingKey}
                    pendingLabel="Deleting…"
                    onCancel={() => {
                      if (deletingKey) return;
                      setPendingDeleteKey(null);
                    }}
                    onConfirm={handleConfirmDeleteKey}
                  />

                  <div className="af-a5-split-head">
                    <div className="af-a5-inline" role="group" aria-label="Key category">
                      <button
                        type="button"
                        className={`af-chip${categoryFilter === 'All' ? ' is-active' : ''}`}
                        aria-pressed={categoryFilter === 'All'}
                        onClick={() => setCategoryFilter('All')}
                      >
                        <span>All</span>
                        <span className="af-chip-n">{formatCount(unifiedKeys.length)}</span>
                      </button>
                      {KEY_PROVIDER_CATEGORIES.filter((cat) => (categoryCounts.get(cat) || 0) > 0).map((cat) => (
                        <button
                          key={cat}
                          type="button"
                          className={`af-chip${categoryFilter === cat ? ' is-active' : ''}`}
                          aria-pressed={categoryFilter === cat}
                          onClick={() => setCategoryFilter(cat)}
                        >
                          <span>{cat}</span>
                          <span className="af-chip-n">{formatCount(categoryCounts.get(cat) || 0)}</span>
                        </button>
                      ))}
                    </div>
                    <span className="af-a5-hint af-tabular">
                      {formatCount(unifiedKeys.length)} {unifiedKeys.length === 1 ? 'key' : 'keys'} from{' '}
                      {formatCount(distinctProvidersCount)} {distinctProvidersCount === 1 ? 'provider' : 'providers'}
                    </span>
                  </div>

                  <DataTable
                    columns={keyColumns}
                    rows={visibleKeyRows}
                    rowKey={(r) => r.id}
                    filter={false}
                    rowActions={keyRowActions}
                    status={keysLoading ? 'loading' : 'ready'}
                    maxHeight="20rem"
                    persist={false}
                    emptyTitle="No API keys saved yet"
                    emptyDescription="Add a key for recon data or AI providers."
                  />

                  <div className="af-a5-stack">
                    <PanelHead
                      title="Which key each tool uses"
                      lead="Providers with a single key are selected automatically. Only providers with no key or multiple keys need a choice."
                    />
                    {panelFeedback['key-choices'] && (
                      <Callout tone={panelFeedback['key-choices'].tone} compact>
                        {panelFeedback['key-choices'].text}
                      </Callout>
                    )}

                    {providersNeedingChoice.length === 0 ? (
                      <div className="af-a5-muted">
                        Every recon provider has a single saved key and is selected automatically.
                      </div>
                    ) : (
                      <div className="af-a5-stack">
                        {providersNeedingChoice.map(({ provider, keys }) => {
                          const used = formatUsedBySummary(provider.id);
                          const currentVal = draftKeyChoices[provider.toolName] || '';
                          return (
                            <div key={provider.id} className="af-a9-key-choice-row">
                              <div>
                                <strong>{provider.name}</strong>
                                <div className="af-a5-hint">
                                  {used.empty ? 'No tool uses it yet' : `Used by ${used.text}`}
                                </div>
                              </div>
                              {keys.length === 0 ? (
                                <div className="af-a5-inline">
                                  <span className="af-a5-hint">No {provider.name} key yet</span>
                                  <Button
                                    tier="link"
                                    size="sm"
                                    onClick={() =>
                                      setAddKeyModalState({ open: true, provider: provider.id })
                                    }
                                  >
                                    Add {provider.name} key
                                  </Button>
                                </div>
                              ) : keys.length <= 4 ? (
                                <SegmentedControl
                                  label={`Key for ${provider.name}`}
                                  size="sm"
                                  value={currentVal}
                                  onChange={(val) =>
                                    setDraftKeyChoices((prev) => ({
                                      ...prev,
                                      [provider.toolName]: val,
                                    }))
                                  }
                                  options={keys.map((k) => ({
                                    value: k.api_key_name,
                                    label: k.api_key_name,
                                  }))}
                                />
                              ) : (
                                <Form.Select
                                  size="sm"
                                  style={{ maxWidth: '16rem' }}
                                  aria-label={`Key for ${provider.name}`}
                                  value={currentVal}
                                  onChange={(e) =>
                                    setDraftKeyChoices((prev) => ({
                                      ...prev,
                                      [provider.toolName]: e.target.value,
                                    }))
                                  }
                                >
                                  {keys.map((k) => (
                                    <option key={k.id} value={k.api_key_name}>
                                      {k.api_key_name}
                                    </option>
                                  ))}
                                </Form.Select>
                              )}
                            </div>
                          );
                        })}

                        {providersNeedingChoice.some((e) => e.keys.length >= 2) && (
                          <div className="af-a9-savebar">
                            <Button
                              tier="primary"
                              size="md"
                              disabled={unsavedKeyChoiceCount === 0}
                              busy={savingPanel === 'key-choices'}
                              busyLabel="Saving…"
                              onClick={handleSaveKeyChoices}
                            >
                              Save key choices
                            </Button>
                            {unsavedKeyChoiceCount > 0 && (
                              <span className="af-a5-hint">
                                {formatCount(unsavedKeyChoiceCount)} unsaved{' '}
                                {unsavedKeyChoiceCount === 1 ? 'change' : 'changes'}
                              </span>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                </>
              )}

              {activeTab === 'integrations' && (
                <>
                  <PanelHead
                    title="Integrations"
                    lead="External proxies and tools connected to the framework."
                  />
                  {panelFeedback.integrations && (
                    <Callout tone={panelFeedback.integrations.tone} compact>
                      {panelFeedback.integrations.text}
                    </Callout>
                  )}

                  <DataTable
                    columns={integrationColumns}
                    rows={integrationRows}
                    rowKey={(r) => r.id}
                    filter={false}
                    onRowClick={() => setBurpExpanded((v) => !v)}
                    persist={false}
                  />

                  {burpExpanded && (
                    <div className="af-a5-card">
                      <strong className="af-a5-card-title">Burp Suite configuration</strong>
                      <div className="af-a5-form-grid">
                        <div>
                          <Form.Label htmlFor="af-burp-pip" className="af-a5-muted mb-1">
                            Proxy IP address
                          </Form.Label>
                          <Form.Control
                            id="af-burp-pip"
                            size="sm"
                            placeholder="127.0.0.1"
                            value={settings.burp_proxy_ip || ''}
                            onChange={(e) =>
                              setSettings((prev) => ({ ...prev, burp_proxy_ip: e.target.value }))
                            }
                          />
                        </div>
                        <div>
                          <Form.Label htmlFor="af-burp-pport" className="af-a5-muted mb-1">
                            Proxy port
                          </Form.Label>
                          <Form.Control
                            id="af-burp-pport"
                            size="sm"
                            type="number"
                            min={1}
                            max={65535}
                            value={settings.burp_proxy_port || ''}
                            onChange={(e) =>
                              setSettings((prev) => ({
                                ...prev,
                                burp_proxy_port: parseInt(e.target.value, 10) || '',
                              }))
                            }
                          />
                        </div>
                        <div>
                          <Form.Label htmlFor="af-burp-aip" className="af-a5-muted mb-1">
                            API IP address
                          </Form.Label>
                          <Form.Control
                            id="af-burp-aip"
                            size="sm"
                            placeholder="127.0.0.1"
                            value={settings.burp_api_ip || ''}
                            onChange={(e) =>
                              setSettings((prev) => ({ ...prev, burp_api_ip: e.target.value }))
                            }
                          />
                        </div>
                        <div>
                          <Form.Label htmlFor="af-burp-aport" className="af-a5-muted mb-1">
                            API port
                          </Form.Label>
                          <Form.Control
                            id="af-burp-aport"
                            size="sm"
                            type="number"
                            min={1}
                            max={65535}
                            value={settings.burp_api_port || ''}
                            onChange={(e) =>
                              setSettings((prev) => ({
                                ...prev,
                                burp_api_port: parseInt(e.target.value, 10) || '',
                              }))
                            }
                          />
                        </div>
                      </div>
                      <div>
                        <Form.Label htmlFor="af-burp-key" className="af-a5-muted mb-1">
                          API key (optional)
                        </Form.Label>
                        <Form.Control
                          id="af-burp-key"
                          size="sm"
                          type="password"
                          autoComplete="off"
                          placeholder="Leave as ******** to keep the saved key"
                          value={settings.burp_api_key || ''}
                          onChange={(e) =>
                            setSettings((prev) => ({ ...prev, burp_api_key: e.target.value }))
                          }
                        />
                      </div>
                      <div className="af-a9-savebar">
                        <Button
                          tier="primary"
                          size="md"
                          busy={savingPanel === 'integrations'}
                          busyLabel="Saving…"
                          disabled={Boolean(tabLoadError)}
                          onClick={() =>
                            saveUserSettingsPanel('integrations', 'Burp Suite settings saved.')
                          }
                        >
                          Save Burp Suite settings
                        </Button>
                      </div>
                    </div>
                  )}
                </>
              )}

              {activeTab === 'oob-webhook' && (
                <>
                  <PanelHead
                    title="OOB and webhooks"
                    lead="Global callback receiver inherited by blind SSRF and out-of-band scans across all targets."
                    meta={
                      oobConfig.configured
                        ? oobConfig.verified_at
                          ? 'Configured and verified'
                          : 'Configured'
                        : 'Not configured'
                    }
                  />

                  <SegmentedControl
                    label="Callback provider"
                    value={oobConfig.provider || ''}
                    onChange={selectOobProvider}
                    options={[
                      { value: 'rs0n_io', label: 'rs0n.io OAST' },
                      { value: 'webhook_site', label: 'Webhook.site' },
                      { value: 'interactsh', label: 'Interactsh' },
                      { value: 'burp_collaborator', label: 'Burp Collaborator' },
                      { value: 'custom', label: 'Custom' },
                    ]}
                  />

                  {oobFeedback && (
                    <Callout tone={oobFeedback.tone} compact>
                      {oobFeedback.text}
                    </Callout>
                  )}

                  {oobConfig.provider === 'rs0n_io' && (
                    <div className="af-a5-card">
                      <div className="af-a5-muted">
                        Paste an rs0n.io API key with the scopes <code>webhook:collector.get</code> and{' '}
                        <code>webhook:captures.poll</code>, then choose your collector.
                      </div>
                      <div>
                        <Form.Label className="af-a5-muted mb-1">
                          rs0n.io API key{' '}
                          {oobKeySaved && oobConfig.has_api_key && (
                            <span className="af-a5-tag is-success">
                              Saved: {oobConfig.api_key_preview}
                            </span>
                          )}
                        </Form.Label>
                        <div className="af-a5-inline">
                          <Form.Control
                            size="sm"
                            type="password"
                            autoComplete="off"
                            style={{ flex: '1 1 16rem' }}
                            value={oobApiKeyInput}
                            onChange={(e) => setOobApiKeyInput(e.target.value)}
                            placeholder={
                              oobKeySaved && oobConfig.has_api_key
                                ? 'Leave blank to keep saved key, or paste a new key'
                                : 'rsk_live_...'
                            }
                          />
                          <Button
                            tier="secondary"
                            size="sm"
                            busy={oobBusy}
                            disabled={oobBusy}
                            onClick={syncRs0nCollector}
                          >
                            Sync collector
                          </Button>
                        </div>
                      </div>

                      {oobRs0nLabels.length > 0 && (
                        <div>
                          <Form.Label className="af-a5-muted mb-1">Collector to use</Form.Label>
                          <Form.Select
                            size="sm"
                            value={oobConfig.collector_host || ''}
                            onChange={(e) => {
                              const picked = oobRs0nLabels.find((l) => l.host === e.target.value);
                              if (picked) {
                                setOobConfig((prev) => ({
                                  ...prev,
                                  collector_label: picked.label,
                                  collector_host: picked.host,
                                  listening_url: `https://${picked.host}`,
                                }));
                              }
                            }}
                          >
                            {oobRs0nLabels.map((l) => (
                              <option key={l.id || l.host} value={l.host}>
                                https://{l.host}
                              </option>
                            ))}
                          </Form.Select>
                        </div>
                      )}

                      {oobNeedsCreate && (
                        <div>
                          <Form.Label className="af-a5-muted mb-1">Create a new collector</Form.Label>
                          <div className="af-a5-inline">
                            <Form.Control
                              size="sm"
                              style={{ flex: '1 1 14rem' }}
                              value={oobNewLabel}
                              onChange={(e) => setOobNewLabel(e.target.value)}
                              placeholder="my-hunter-box"
                            />
                            <Button tier="primary" size="sm" disabled={oobBusy} onClick={createRs0nCollector}>
                              Create collector
                            </Button>
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  {oobConfig.provider === 'webhook_site' && (
                    <div>
                      <Form.Label className="af-a5-muted mb-1">Webhook.site token ID</Form.Label>
                      <Form.Control
                        size="sm"
                        value={oobWebhookSiteId}
                        onChange={(e) => applyWebhookSiteToken(e.target.value)}
                        placeholder="Paste the token or the webhook.site address"
                      />
                    </div>
                  )}

                  {oobConfig.provider === 'burp_collaborator' && (
                    <Callout tone="info" compact>
                      Enter your Collaborator URL below. The received requests appear in Burp, not here, unless you also give a URL that returns them.
                    </Callout>
                  )}

                  <div className="af-a5-form-grid">
                    <div>
                      <Form.Label className="af-a5-muted mb-1">Webhook URL</Form.Label>
                      <Form.Control
                        size="sm"
                        value={oobConfig.listening_url || ''}
                        onChange={(e) =>
                          setOobConfig((prev) => ({ ...prev, listening_url: e.target.value }))
                        }
                        placeholder="https://your-oob-receiver.example/hook"
                      />
                    </div>
                    <div>
                      <Form.Label className="af-a5-muted mb-1">URL with the received requests</Form.Label>
                      <Form.Control
                        size="sm"
                        value={oobConfig.results_url || ''}
                        onChange={(e) =>
                          setOobConfig((prev) => ({ ...prev, results_url: e.target.value }))
                        }
                        placeholder="https://your-oob-receiver.example/requests"
                      />
                    </div>
                  </div>

                  {oobConfig.provider !== 'rs0n_io' && (
                    <div className="af-a5-form-grid">
                      <div>
                        <Form.Label className="af-a5-muted mb-1">
                          Header for reading the results (optional){' '}
                          {oobKeySaved && oobConfig.has_auth_header && (
                            <span className="af-a5-tag is-success">
                              Saved: {oobConfig.auth_header_preview}
                            </span>
                          )}
                        </Form.Label>
                        <Form.Control
                          size="sm"
                          type="password"
                          autoComplete="off"
                          value={oobAuthHeaderInput}
                          onChange={(e) => setOobAuthHeaderInput(e.target.value)}
                          placeholder="Authorization: Bearer ..."
                        />
                      </div>
                      <div>
                        <Form.Label className="af-a5-muted mb-1">Parameter for newer results only (optional)</Form.Label>
                        <Form.Control
                          size="sm"
                          value={oobConfig.poll_after_param || ''}
                          onChange={(e) =>
                            setOobConfig((prev) => ({ ...prev, poll_after_param: e.target.value }))
                          }
                          placeholder="after"
                        />
                      </div>
                    </div>
                  )}

                  <Form.Check
                    type="switch"
                    id="oob-wildcard-dns-switch"
                    className="af-a5-muted"
                    label="Also test with DNS lookups (needs a wildcard DNS name)"
                    checked={Boolean(oobConfig.wildcard_dns)}
                    onChange={(e) =>
                      setOobConfig((prev) => ({ ...prev, wildcard_dns: e.target.checked }))
                    }
                  />

                  <div className="af-a9-savebar">
                    <Button
                      tier="primary"
                      size="md"
                      busy={oobBusy}
                      busyLabel="Saving…"
                      disabled={Boolean(tabLoadError)}
                      onClick={() => saveOobWebhook()}
                    >
                      Save OOB settings
                    </Button>
                    <Button
                      tier="secondary"
                      size="md"
                      disabled={oobBusy || (!oobConfig.results_url && oobConfig.provider !== 'rs0n_io')}
                      onClick={testOobWebhook}
                    >
                      Test webhook
                    </Button>
                    {oobKeySaved && (oobConfig.has_api_key || oobConfig.has_auth_header) && (
                      <Button
                        tier="secondary"
                        size="md"
                        disabled={oobBusy || Boolean(tabLoadError)}
                        onClick={() => saveOobWebhook({ clearSecret: true })}
                      >
                        Clear saved secret
                      </Button>
                    )}
                  </div>
                </>
              )}

              {activeTab === 'mcp-server' && (
                <>
                  <PanelHead
                    title="MCP server"
                    lead="Expose framework scan data and tools to MCP clients."
                    actions={
                      <Button
                        tier="secondary"
                        size="sm"
                        busy={mcpStatusLoading}
                        onClick={checkMcpStatus}
                      >
                        Check status
                      </Button>
                    }
                  />

                  {panelFeedback['mcp-server'] && (
                    <Callout tone={panelFeedback['mcp-server'].tone} compact>
                      {panelFeedback['mcp-server'].text}
                    </Callout>
                  )}

                  {mcpStatus && (
                    <Callout tone={mcpStatus.online && mcpStatus.enabled ? 'success' : 'warning'} compact>
                      {mcpStatusText(mcpStatus)}
                    </Callout>
                  )}

                  <pre className="af-a5-well">
                    {`claude mcp add --transport http ars0n ${mcpAddress()} --header "Authorization: Bearer <your_ars0n_mcp_token>"`}
                  </pre>

                  <Form.Check
                    type="switch"
                    id="af-mcp-enabled"
                    className="af-a5-muted"
                    label={mcpConfig.enabled ? 'MCP server enabled' : 'MCP server disabled'}
                    checked={Boolean(mcpConfig.enabled)}
                    onChange={(e) => setMcpConfig((prev) => ({ ...prev, enabled: e.target.checked }))}
                  />

                  <div className="af-a5-muted">
                    These limits apply when the assistant does not ask for its own. A change takes a few
                    seconds to take effect.
                  </div>
                  <div className="af-a5-form-grid">
                    <div>
                      <Form.Label htmlFor="af-mcp-max" className="af-a5-muted mb-1">
                        Results per query
                      </Form.Label>
                      <Form.Control
                        id="af-mcp-max"
                        size="sm"
                        type="number"
                        min={10}
                        max={500}
                        value={mcpConfig.max_results || 50}
                        onChange={(e) =>
                          setMcpConfig((prev) => ({
                            ...prev,
                            max_results: parseInt(e.target.value, 10) || 50,
                          }))
                        }
                      />
                    </div>
                    <div>
                      <Form.Label htmlFor="af-mcp-trunc" className="af-a5-muted mb-1">
                        Length of scan output, in characters
                      </Form.Label>
                      <Form.Control
                        id="af-mcp-trunc"
                        size="sm"
                        type="number"
                        min={500}
                        max={10000}
                        step={500}
                        value={mcpConfig.result_truncation_length || 3000}
                        onChange={(e) =>
                          setMcpConfig((prev) => ({
                            ...prev,
                            result_truncation_length: parseInt(e.target.value, 10) || 3000,
                          }))
                        }
                      />
                    </div>
                  </div>

                  <div className="af-a9-savebar">
                    <Button
                      tier="primary"
                      size="md"
                      busy={savingPanel === 'mcp-server'}
                      busyLabel="Saving…"
                      disabled={Boolean(tabLoadError)}
                      onClick={saveMcpConfig}
                    >
                      Save MCP settings
                    </Button>
                  </div>
                </>
              )}

              {activeTab === 'data' && isAdmin && (
                <>
                  <PanelHead
                    title="Data"
                    lead="Move this install's data in and out. Admins only."
                  />

                  <div className="af-a9-data-row">
                    <div>
                      <strong>Import database</strong>
                      <div className="af-a5-hint">
                        Restore scope targets and scan records from an exported .rs0n archive.
                      </div>
                    </div>
                    <Button tier="secondary" size="md" onClick={() => askBeforeLeaving(onOpenImport)}>
                      Import database
                    </Button>
                  </div>

                  <div className="af-a9-data-row">
                    <div>
                      <strong>Export data</strong>
                      <div className="af-a5-hint">
                        Download selected targets as a CSV bundle or a portable .rs0n archive.
                      </div>
                    </div>
                    <Button tier="secondary" size="md" onClick={() => askBeforeLeaving(onOpenExport)}>
                      Export data
                    </Button>
                  </div>
                </>
              )}
            </section>
          </div>
        )}
      </AppModal>

      <AddApiKeyModal
        show={addKeyModalState.open}
        onHide={() => setAddKeyModalState((state) => ({ ...state, open: false }))}
        initialProvider={addKeyModalState.provider}
        replaceKey={addKeyModalState.replaceKey}
        onSaved={async (provider, name) => {
          await fetchAllKeys();
          onApiKeyDeleted?.();
          const done = addKeyModalState.replaceKey ? 'Replaced' : 'Added';
          setFeedbackFor('api-keys', 'success', `${done} ${provider.name} key "${name}".`);
        }}
      />
    </>
  );
}
