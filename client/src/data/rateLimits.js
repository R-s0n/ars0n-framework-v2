/**
 * Single source of truth for global settings defaults and rate limit slider bounds.
 * Shared by SettingsModal and the documentation generator.
 */

export const DEFAULT_SETTINGS = Object.freeze({
  amass_rate_limit: 10,
  subfinder_rate_limit: 0,
  shuffledns_rate_limit: 10000,
  httpx_rate_limit: 150,
  katana_rate_limit: 150,
  nuclei_rate_limit: 150,
  nuclei_screenshot_rate_limit: 5,
  ffuf_rate_limit: 0,
  custom_user_agent: '',
  custom_header: '',
  burp_proxy_ip: '127.0.0.1',
  burp_proxy_port: 8080,
  burp_api_ip: '127.0.0.1',
  burp_api_port: 1337,
  burp_api_key: '',
});

// Only tools with an option for it. The server reads the same list from rateSliderDefaults in settings.go, and
// TestEverySliderReachesTheCommandOfItsTool compares both with the commands.
export const RATE_LIMIT_SLIDERS = Object.freeze([
  { key: 'amass', label: 'Amass', defaultValue: 10, min: 1, max: 50, step: 1, desc: 'DNS queries per second to each resolver.' },
  { key: 'subfinder', label: 'Subfinder', defaultValue: 0, min: 0, max: 100, step: 1, desc: 'Requests per second to each source. 0 leaves this to Subfinder.' },
  { key: 'shuffledns', label: 'ShuffleDNS', defaultValue: 10000, min: 1000, max: 20000, step: 1000, desc: 'DNS names looked up at the same time.' },
  { key: 'httpx', label: 'httpx', defaultValue: 150, min: 1, max: 500, step: 1, desc: 'Requests per second.' },
  { key: 'katana', label: 'Katana', defaultValue: 150, min: 1, max: 500, step: 1, desc: 'Requests per second. On a company target it is 10 until you move this slider.' },
  { key: 'nuclei', label: 'Nuclei', defaultValue: 150, min: 1, max: 500, step: 1, desc: 'Requests per second.' },
  { key: 'nuclei_screenshot', label: 'Nuclei screenshot', defaultValue: 5, min: 1, max: 20, step: 1, desc: 'Pages open at the same time.' },
  { key: 'ffuf', label: 'FFUF', defaultValue: 0, min: 0, max: 500, step: 1, desc: 'Requests per second. 0 means no limit.' },
]);
