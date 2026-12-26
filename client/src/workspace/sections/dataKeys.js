// Known step dependency keys shared by section definitions, schema validation,
// the server's GET /scopetarget/{id}/data endpoint, locked step pages, and the
// custom workflow editor.

export const DATA_KEYS = Object.freeze({
  network_ranges: Object.freeze({
    key: 'network_ranges',
    label: 'network ranges',
    railHint: 'Needs network ranges',
    givesLabel: 'Network ranges',
    lockHeading: 'Locked until there are network ranges',
  }),
  onprem_live_web_servers: Object.freeze({
    key: 'onprem_live_web_servers',
    label: 'live web servers',
    railHint: 'Needs live web servers',
    givesLabel: 'Live web servers (on-prem)',
    lockHeading: 'Locked until there are live web servers',
  }),
  root_domains: Object.freeze({
    key: 'root_domains',
    label: 'root domains',
    railHint: 'Needs domains from step 2 or 3',
    givesLabel: 'Root domains',
    lockHeading: 'Locked until there are root domains',
  }),
  consolidated_root_domains: Object.freeze({
    key: 'consolidated_root_domains',
    label: 'consolidated root domains',
    railHint: 'Needs consolidated root domains',
    givesLabel: 'Consolidated root domains',
    lockHeading: 'Locked until root domains are consolidated',
  }),
  attack_surface_assets: Object.freeze({
    key: 'attack_surface_assets',
    label: 'assets',
    railHint: 'Needs assets',
    givesLabel: 'Attack surface assets',
    lockHeading: 'Locked until there are attack surface assets',
  }),
  brute_force_results: Object.freeze({
    key: 'brute_force_results',
    label: 'brute force results',
    railHint: 'Needs brute force results',
    givesLabel: 'Brute force results',
    lockHeading: 'Locked until brute force finds subdomains',
  }),
  crawl_results: Object.freeze({
    key: 'crawl_results',
    label: 'crawl results',
    railHint: 'Needs crawl results',
    givesLabel: 'Crawl results',
    lockHeading: 'Locked until JavaScript discovery finds subdomains',
  }),
  live_web_servers: Object.freeze({
    key: 'live_web_servers',
    label: 'live web servers',
    railHint: 'Needs live web servers',
    givesLabel: 'Live web servers',
    lockHeading: 'Locked until there are live web servers',
  }),
  valid_endpoints: Object.freeze({
    key: 'valid_endpoints',
    label: 'valid endpoints',
    railHint: 'Needs valid endpoints',
    givesLabel: 'Valid endpoints',
    lockHeading: 'Locked until there are valid endpoints',
  }),
  attack_vectors: Object.freeze({
    key: 'attack_vectors',
    label: 'attack vectors',
    railHint: 'Needs attack vectors',
    givesLabel: 'Attack vectors',
    lockHeading: 'Locked until there are attack vectors',
  }),
});

export const KNOWN_DATA_KEYS = new Set(Object.keys(DATA_KEYS));

export function dataKeyMeta(key) {
  return key && Object.prototype.hasOwnProperty.call(DATA_KEYS, key) ? DATA_KEYS[key] : null;
}

export function sectionGivesKeys(section) {
  if (!section || !section.gives) return [];
  return Array.isArray(section.gives) ? section.gives.filter(Boolean) : [section.gives];
}

export default DATA_KEYS;
