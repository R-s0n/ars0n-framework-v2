import { ATTACK_TOOL_SECTIONS } from '../../data/attackTools';

export const THREAT_TEST_STATUS = {
  untested: { key: 'untested', tone: 'off', label: 'Untested', itemClass: '' },
  validated: { key: 'validated', tone: 'success', label: 'Validated', itemClass: 'is-validated threat-validated' },
  rejected: { key: 'rejected', tone: 'off', label: 'Rejected', itemClass: 'is-rejected' },
  not_enough_info: { key: 'not_enough_info', tone: 'warning', label: 'Not enough info', itemClass: 'is-not-enough-info' },
};

export const threatTestStatus = (status) => THREAT_TEST_STATUS[status] || THREAT_TEST_STATUS.untested;

export const THREAT_SEVERITY = {
  critical: { key: 'critical', label: 'Critical' },
  high: { key: 'high', label: 'High' },
  moderate: { key: 'medium', label: 'Medium' },
  medium: { key: 'medium', label: 'Medium' },
  low: { key: 'low', label: 'Low' },
  informational: { key: 'info', label: 'Info' },
  info: { key: 'info', label: 'Info' },
};

export const threatSeverity = (v) => THREAT_SEVERITY[String(v || '').toLowerCase()] || null;

export const THREAT_SEVERITY_FILTERS = [
  { key: 'critical', label: 'Critical' },
  { key: 'high', label: 'High' },
  { key: 'moderate', label: 'Medium' },
  { key: 'low', label: 'Low' },
  { key: 'informational', label: 'Info' },
  { key: 'unset', label: 'No severity set' },
];

export const THREAT_AUTH_FILTERS = [
  { key: 'yes', label: 'Authenticated' },
  { key: 'no', label: 'Unauthenticated' },
  { key: 'unset', label: 'Not specified' },
];

export const THREAT_STATUS_FILTERS = ['validated', 'not_enough_info', 'untested', 'rejected']
  .map((key) => ({ key, label: THREAT_TEST_STATUS[key].label }));

export const threatSeverityKey = (t) => {
  const raw = String(t?.severity || '').toLowerCase();
  if (raw === 'medium') return 'moderate';
  if (raw === 'info') return 'informational';
  return threatSeverity(raw) ? raw : 'unset';
};

export const threatAuthKey = (t) =>
  (typeof t.authenticated === 'boolean' ? (t.authenticated ? 'yes' : 'no') : 'unset');

export const threatStatusKey = (t) => (THREAT_TEST_STATUS[t.test_status] ? t.test_status : 'untested');

export const allChecked = (options) => options.reduce((acc, o) => { acc[o.key] = true; return acc; }, {});

export const THREAT_FILTER_STORAGE_KEY = 'threatModelFilters';

export const readStoredThreatFilters = () => {
  try {
    const raw = localStorage.getItem(THREAT_FILTER_STORAGE_KEY);
    const parsed = raw ? JSON.parse(raw) : null;
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
};

export const storedChecks = (options, stored) => {
  const base = allChecked(options);
  if (!stored || typeof stored !== 'object') return base;
  options.forEach((o) => { if (typeof stored[o.key] === 'boolean') base[o.key] = stored[o.key]; });
  return base;
};

export const visibleThreats = (list, statusOn, severityOn, authOn) =>
  (list || []).filter((t) => {
    if (statusOn && statusOn[threatStatusKey(t)] === false) return false;
    if (severityOn && severityOn[threatSeverityKey(t)] === false) return false;
    if (authOn && authOn[threatAuthKey(t)] === false) return false;
    return true;
  });

let ATTACK_NAME_BY_ID = {};
let attackCatalogLoadPromise = null;

export const loadAttackNameCatalog = () => {
  if (!attackCatalogLoadPromise) {
    attackCatalogLoadPromise = import('../../data/attacks')
      .then((mod) => {
        const list = mod.attacks || [];
        ATTACK_NAME_BY_ID = list.reduce((acc, a) => { acc[a.id] = a.name; return acc; }, {});
        return ATTACK_NAME_BY_ID;
      })
      .catch(() => ATTACK_NAME_BY_ID);
  }
  return attackCatalogLoadPromise;
};

export const threatTitle = (threat) => {
  const specific = `${threat.mechanism || 'Unnamed mechanism'}${threat.target_object ? ` on ${threat.target_object}` : ''}`;
  if (threat.attack_id && !ATTACK_NAME_BY_ID[threat.attack_id]) {
    loadAttackNameCatalog();
  }
  const attackName = ATTACK_NAME_BY_ID[threat.attack_id] || threat.attack_custom_name || threat.attack_name || '';
  return attackName ? `${attackName} - ${specific}` : specific;
};

export const THREAT_FLOW_LIMIT = 200;

export const VECTOR_INSERTION_POINTS = ['query', 'body', 'header', 'cookie', 'path', 'fragment'];

const VECTOR_INSERTION_POINT_LABELS = { fragment: 'Hash' };

export const insertionPointLabel = (point) => {
  const raw = String(point || '').trim();
  if (!raw) return '';
  if (VECTOR_INSERTION_POINT_LABELS[raw]) return VECTOR_INSERTION_POINT_LABELS[raw];
  return raw
    .split(/[\s_-]+/)
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ');
};

export const WIRED_CATEGORIES = ATTACK_TOOL_SECTIONS.map((s) => s.key);
