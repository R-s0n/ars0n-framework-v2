import { TOOLS } from './toolNames';

/**
 * Key providers registry (BUILD-SPEC 3.20.3, EP-08).
 * Read by SettingsModal (API keys + "Which key each tool uses") and AddApiKeyModal.
 */
export const KEY_PROVIDERS = Object.freeze([
  {
    id: 'securitytrails',
    name: 'SecurityTrails',
    category: 'Recon data',
    store: 'api-keys',
    toolName: 'SecurityTrails',
    fields: [{ name: 'api_key', label: 'API key', secret: true, required: true }],
    docsUrl: 'https://securitytrails.com/app/account/credentials',
    paid: false,
  },
  {
    id: 'censys',
    name: 'Censys',
    category: 'Recon data',
    store: 'api-keys',
    toolName: 'Censys',
    fields: [
      { name: 'api_key', label: 'Personal access token', secret: true, required: true },
      { name: 'organization_id', label: 'Organization ID', secret: false, required: true },
    ],
    note: 'Censys only lets paid plans search, from Starter up. A free account has no organization ID, so its token does not work here.',
    docsUrl: 'https://accounts.censys.io/settings/personal-access-tokens',
    paid: true,
  },
  {
    id: 'shodan',
    name: 'Shodan',
    category: 'Recon data',
    store: 'api-keys',
    toolName: 'Shodan',
    fields: [{ name: 'api_key', label: 'API key', secret: true, required: true }],
    note: 'Shodan only lets a membership or a paid plan search by organization. The key of a free account is refused.',
    docsUrl: 'https://account.shodan.io/',
    paid: true,
  },
  {
    id: 'github',
    name: 'GitHub',
    category: 'Recon data',
    store: 'api-keys',
    toolName: 'GitHub',
    fields: [{ name: 'api_key', label: 'Personal access token', secret: true, required: true }],
    docsUrl: 'https://github.com/settings/tokens',
    paid: false,
  },
  {
    id: 'openai',
    name: 'OpenAI',
    category: 'AI',
    store: 'ai-api-keys',
    toolName: 'OpenAI',
    fields: [
      { name: 'api_key', label: 'API key', secret: true, required: true },
      { name: 'organization_id', label: 'Organization ID', secret: false, required: false },
    ],
    docsUrl: 'https://platform.openai.com/api-keys',
    paid: true,
  },
  {
    id: 'anthropic',
    name: 'Anthropic',
    category: 'AI',
    store: 'ai-api-keys',
    toolName: 'Anthropic',
    fields: [{ name: 'api_key', label: 'API key', secret: true, required: true }],
    docsUrl: 'https://console.anthropic.com/settings/keys',
    paid: true,
  },
  {
    id: 'google',
    name: 'Google',
    category: 'AI',
    store: 'ai-api-keys',
    toolName: 'Google',
    fields: [
      { name: 'api_key', label: 'API key', secret: true, required: true },
      { name: 'project_id', label: 'Project ID', secret: false, required: false },
    ],
    docsUrl: 'https://aistudio.google.com/apikey',
    paid: false,
  },
  {
    id: 'azure-openai',
    name: 'Azure OpenAI',
    category: 'AI',
    store: 'ai-api-keys',
    toolName: 'Azure OpenAI',
    fields: [
      { name: 'api_key', label: 'API key', secret: true, required: true },
      { name: 'endpoint', label: 'Endpoint URL', secret: false, required: true },
    ],
    docsUrl: 'https://portal.azure.com/',
    paid: true,
  },
  {
    id: 'cohere',
    name: 'Cohere',
    category: 'AI',
    store: 'ai-api-keys',
    toolName: 'Cohere',
    fields: [{ name: 'api_key', label: 'API key', secret: true, required: true }],
    docsUrl: 'https://dashboard.cohere.com/api-keys',
    paid: false,
  },
  {
    id: 'huggingface',
    name: 'Hugging Face',
    category: 'AI',
    store: 'ai-api-keys',
    toolName: 'Hugging Face',
    fields: [{ name: 'api_key', label: 'Access token', secret: true, required: true }],
    docsUrl: 'https://huggingface.co/settings/tokens',
    paid: false,
  },
  {
    id: 'replicate',
    name: 'Replicate',
    category: 'AI',
    store: 'ai-api-keys',
    toolName: 'Replicate',
    fields: [{ name: 'api_key', label: 'API token', secret: true, required: true }],
    docsUrl: 'https://replicate.com/account/api-tokens',
    paid: true,
  },
  {
    id: 'together',
    name: 'Together AI',
    category: 'AI',
    store: 'ai-api-keys',
    toolName: 'Together AI',
    fields: [{ name: 'api_key', label: 'API key', secret: true, required: true }],
    docsUrl: 'https://api.together.xyz/settings/api-keys',
    paid: true,
  },
  {
    id: 'perplexity',
    name: 'Perplexity',
    category: 'AI',
    store: 'ai-api-keys',
    toolName: 'Perplexity',
    fields: [{ name: 'api_key', label: 'API key', secret: true, required: true }],
    docsUrl: 'https://www.perplexity.ai/settings/api',
    paid: true,
  },
  {
    id: 'mistral',
    name: 'Mistral AI',
    category: 'AI',
    store: 'ai-api-keys',
    toolName: 'Mistral AI',
    fields: [{ name: 'api_key', label: 'API key', secret: true, required: true }],
    docsUrl: 'https://console.mistral.ai/api-keys/',
    paid: true,
  },
]);

export const KEY_PROVIDER_CATEGORIES = Object.freeze(['Recon data', 'AI', 'Platforms']);

export const KEY_PROVIDERS_BY_ID = Object.freeze(
  Object.fromEntries(KEY_PROVIDERS.map((p) => [p.id, p]))
);

export function keyProviderById(id) {
  return KEY_PROVIDERS_BY_ID[id] || null;
}

export function keyProviderByToolName(toolName) {
  if (!toolName) return null;
  const lower = String(toolName).toLowerCase();
  return (
    KEY_PROVIDERS.find(
      (p) => p.toolName.toLowerCase() === lower || p.id.toLowerCase() === lower || p.name.toLowerCase() === lower
    ) || null
  );
}

/**
 * Derives tools that require or are enhanced by a provider (BUILD-SPEC 3.20.3).
 */
export function toolsUsingProvider(providerId) {
  const required = [];
  const optional = [];
  for (const tool of Object.values(TOOLS)) {
    const reqs = Array.isArray(tool.requires) ? tool.requires : [];
    const enhs = Array.isArray(tool.enhancedBy) ? tool.enhancedBy : [];
    if (reqs.some((r) => r && (r.apiKey === providerId || r.paidPlan === providerId || r.aiKey === providerId))) {
      required.push(tool.name);
    } else if (enhs.some((r) => r && (r.apiKey === providerId || r.paidPlan === providerId || r.aiKey === providerId))) {
      optional.push(tool.name);
    }
  }
  return { required, optional };
}

export function formatUsedBySummary(providerId) {
  const { required, optional } = toolsUsingProvider(providerId);
  const items = [
    ...required,
    ...optional.map((name) => `${name} (optional)`),
  ];
  if (items.length === 0) {
    return { text: '-', all: [], empty: true };
  }
  if (items.length <= 2) {
    return { text: items.join(', '), all: items, empty: false };
  }
  return {
    text: `${items.slice(0, 2).join(', ')}, +${items.length - 2} more`,
    all: items,
    empty: false,
  };
}

export function docsHost(url) {
  if (!url) return '';
  try {
    return new URL(url).hostname.replace(/^www\./, '');
  } catch {
    return '';
  }
}

export default KEY_PROVIDERS;
