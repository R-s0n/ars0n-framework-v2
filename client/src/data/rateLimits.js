/**
 * Single source of truth for global settings defaults and rate limit slider bounds.
 * Shared by SettingsModal and the documentation generator.
 */

export const DEFAULT_SETTINGS = Object.freeze({
  amass_rate_limit: 10,
  httpx_rate_limit: 150,
  subfinder_rate_limit: 20,
  gau_rate_limit: 10,
  sublist3r_rate_limit: 10,
  ctl_rate_limit: 10,
  shuffledns_rate_limit: 10000,
  cewl_rate_limit: 10,
  gospider_rate_limit: 5,
  subdomainizer_rate_limit: 5,
  nuclei_screenshot_rate_limit: 20,
  custom_user_agent: '',
  custom_header: '',
  burp_proxy_ip: '127.0.0.1',
  burp_proxy_port: 8080,
  burp_api_ip: '127.0.0.1',
  burp_api_port: 1337,
  burp_api_key: '',
});

export const RATE_LIMIT_SLIDERS = Object.freeze([
  { key: 'amass', label: 'Amass', defaultValue: 10, min: 1, max: 50, step: 1, desc: 'Requests per second for DNS queries.' },
  { key: 'httpx', label: 'httpx', defaultValue: 150, min: 50, max: 500, step: 10, desc: 'Concurrent HTTP probing requests.' },
  { key: 'subfinder', label: 'Subfinder', defaultValue: 20, min: 1, max: 100, step: 1, desc: 'API request rate for passive sources.' },
  { key: 'gau', label: 'GAU', defaultValue: 10, min: 1, max: 50, step: 1, desc: 'Requests to web archive sources.' },
  { key: 'sublist3r', label: 'Passive OSINT', defaultValue: 10, min: 1, max: 50, step: 1, desc: 'Request rate for public passive sources.' },
  { key: 'ctl', label: 'CTL', defaultValue: 10, min: 1, max: 50, step: 1, desc: 'CT log queries (above 10 may trigger temporary IP blocks).' },
  { key: 'shuffledns', label: 'ShuffleDNS', defaultValue: 10000, min: 1000, max: 20000, step: 1000, desc: 'Concurrent massdns resolves.' },
  { key: 'cewl', label: 'CeWL', defaultValue: 10, min: 1, max: 50, step: 1, desc: 'Requests when crawling pages for wordlists.' },
  { key: 'gospider', label: 'GoSpider', defaultValue: 5, min: 1, max: 20, step: 1, desc: 'Concurrent crawling threads.' },
  { key: 'subdomainizer', label: 'Subdomainizer', defaultValue: 5, min: 1, max: 20, step: 1, desc: 'JavaScript analysis request rate.' },
  { key: 'nuclei_screenshot', label: 'Nuclei screenshot', defaultValue: 20, min: 1, max: 100, step: 1, desc: 'Concurrent screenshot captures.' },
]);
