import { WILDCARD_SECTIONS } from '../workspace/sections/wildcardSections';
import { computeDisplayIndexMap } from '../workspace/sections/derive';

// The auto-scan step vocabulary, shared by the UI and written into auto_scan_state by the Go
// orchestrator (server/utils/autoScanOrchestrator.go). These strings ARE the wire format: the
// server writes current_step using exactly these values, so changing one here without changing the
// sequencer there makes a running scan render as an unknown step.
//
// Lifted out of wildcardAutoScan.js when the browser-side scan loop was deleted. That loop was why
// a refresh stopped a scan; the sequence now runs server-side and the browser only watches.
export const AUTO_SCAN_STEPS = {
  IDLE: 'idle',
  AMASS: 'amass',
  SUBLIST3R: 'sublist3r',
  ASSETFINDER: 'assetfinder',
  GAU: 'gau',
  CTL: 'ctl',
  SUBFINDER: 'subfinder',
  CONSOLIDATE: 'consolidate',
  HTTPX: 'httpx',
  SHUFFLEDNS: 'shuffledns',
  SHUFFLEDNS_CEWL: 'shuffledns_cewl',
  CONSOLIDATE_ROUND2: 'consolidate_round2',
  HTTPX_ROUND2: 'httpx_round2',
  GOSPIDER: 'gospider',
  SUBDOMAINIZER: 'subdomainizer',
  CONSOLIDATE_ROUND3: 'consolidate_round3',
  HTTPX_ROUND3: 'httpx_round3',
  NUCLEI_SCREENSHOT: 'nuclei-screenshot',
  METADATA: 'metadata',
  NUCLEI: 'nuclei',
  COMPLETED: 'completed',
};

export const AUTO_SCAN_STEP_ORDER = [
  'amass',
  'sublist3r',
  'assetfinder',
  'gau',
  'ctl',
  'subfinder',
  'consolidate',
  'httpx',
  'shuffledns',
  'shuffledns_cewl',
  'consolidate_round2',
  'httpx_round2',
  'gospider',
  'subdomainizer',
  'consolidate_round3',
  'httpx_round3',
  'nuclei-screenshot',
  'metadata',
  'nuclei',
];

export const AUTO_SCAN_STEP_LABELS = {
  amass: 'Amass Enum',
  sublist3r: 'Passive OSINT',
  assetfinder: 'Assetfinder',
  gau: 'GAU',
  ctl: 'CTL',
  subfinder: 'Subfinder',
  consolidate: 'Consolidate, round 1',
  httpx: 'httpx, round 1',
  shuffledns: 'ShuffleDNS',
  shuffledns_cewl: 'CeWL and ShuffleDNS',
  consolidate_round2: 'Consolidate, round 2',
  httpx_round2: 'httpx, round 2',
  gospider: 'GoSpider',
  subdomainizer: 'Subdomainizer',
  consolidate_round3: 'Consolidate, round 3',
  httpx_round3: 'httpx, round 3',
  'nuclei-screenshot': 'Screenshots',
  metadata: 'Metadata',
  nuclei: 'Nuclei',
};

export const AUTO_SCAN_STEP_TOOL = {
  amass: 'Amass Enum',
  sublist3r: 'Passive OSINT',
  assetfinder: 'Assetfinder',
  gau: 'GAU',
  ctl: 'CTL',
  subfinder: 'Subfinder',
  consolidate: 'Consolidate',
  httpx: 'httpx',
  shuffledns: 'ShuffleDNS',
  shuffledns_cewl: 'CeWL',
  consolidate_round2: 'Consolidate',
  httpx_round2: 'httpx',
  gospider: 'GoSpider',
  subdomainizer: 'Subdomainizer',
  consolidate_round3: 'Consolidate',
  httpx_round3: 'httpx',
  'nuclei-screenshot': 'Screenshots',
  metadata: 'Metadata',
  nuclei: 'Nuclei',
};

export const AUTO_SCAN_STEP_CONFIG_KEY = {
  amass: 'amass',
  sublist3r: 'sublist3r',
  assetfinder: 'assetfinder',
  gau: 'gau',
  ctl: 'ctl',
  subfinder: 'subfinder',
  consolidate: 'consolidate_httpx_round1',
  httpx: 'consolidate_httpx_round1',
  shuffledns: 'shuffledns',
  shuffledns_cewl: 'cewl',
  consolidate_round2: 'consolidate_httpx_round2',
  httpx_round2: 'consolidate_httpx_round2',
  gospider: 'gospider',
  subdomainizer: 'subdomainizer',
  consolidate_round3: 'consolidate_httpx_round3',
  httpx_round3: 'consolidate_httpx_round3',
  'nuclei-screenshot': 'nuclei_screenshot',
  metadata: 'metadata',
  nuclei: 'nuclei',
};

export const AUTO_SCAN_STEP_SECTION = {
  amass: 'active-enumeration',
  sublist3r: 'subdomain-scraping',
  assetfinder: 'subdomain-scraping',
  gau: 'subdomain-scraping',
  ctl: 'subdomain-scraping',
  subfinder: 'subdomain-scraping',
  consolidate: 'consolidate-round-1',
  httpx: 'consolidate-round-1',
  shuffledns: 'brute-force',
  shuffledns_cewl: 'brute-force',
  consolidate_round2: 'consolidate-round-2',
  httpx_round2: 'consolidate-round-2',
  gospider: 'javascript-discovery',
  subdomainizer: 'javascript-discovery',
  consolidate_round3: 'consolidate-round-3',
  httpx_round3: 'consolidate-round-3',
  'nuclei-screenshot': 'decision-point',
  metadata: 'decision-point',
  nuclei: 'nuclei',
};

// Matches the 12 Auto scan steps that can be turned off on the server (2.11.12, 2.12).
export const AUTO_SCAN_TOOLKEY_BY_STEP = {
  amass: 'amass',
  sublist3r: 'sublist3r',
  assetfinder: 'assetfinder',
  gau: 'gau',
  ctl: 'ctl',
  subfinder: 'subfinder',
  shuffledns: 'shuffledns',
  shuffledns_cewl: 'cewl',
  gospider: 'gospider',
  subdomainizer: 'subdomainizer',
  metadata: 'metadata',
  nuclei: 'nuclei',
};

const AUTO_SCAN_SECTION_ID_SET = new Set(Object.values(AUTO_SCAN_STEP_SECTION));
const WILDCARD_INDEX_MAP = computeDisplayIndexMap(WILDCARD_SECTIONS);

export const AUTO_SCAN_SECTIONS = WILDCARD_SECTIONS
  .filter((sec) => AUTO_SCAN_SECTION_ID_SET.has(sec.id))
  .map((sec) => ({
    id: sec.id,
    index: WILDCARD_INDEX_MAP.get(sec.id) || '',
    title: sec.title,
  }));

export default AUTO_SCAN_STEPS;
