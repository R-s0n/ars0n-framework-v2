/** @typedef {Object} TargetTypeRecord
 * @property {'Company'|'Wildcard'|'URL'} id
 * @property {string} label
 * @property {string} labelInSentence
 * @property {string} tag
 * @property {string} phrase
 * @property {string} oneLine
 * @property {'company'|'wildcard'|'url'} workflow
 * @property {{ key: string, noun: string, nounOne: string }} headlineMetric
 * @property {boolean} hasAutoScan
 * @property {Array<{ id: string, label: string, run: (target: any) => void }>} rowActions
 * @property {'available'|'coming-soon'} status
 */

/** @type {TargetTypeRecord[]} */
export const TARGET_TYPES = [
  {
    id: 'Company',
    label: 'Company',
    labelInSentence: 'company',
    tag: 'Company',
    phrase: 'a company',
    oneLine: "Map an organization's root domains, IP ranges, and cloud assets.",
    workflow: 'company',
    headlineMetric: { key: 'root_domains', noun: 'root domains', nounOne: 'root domain' },
    hasAutoScan: false,
    rowActions: [],
    status: 'available',
  },
  {
    id: 'Wildcard',
    label: 'Wildcard',
    labelInSentence: 'wildcard',
    tag: 'Wildcard',
    phrase: 'a wildcard domain',
    oneLine: 'Discover subdomains, probe live servers, and scan a wildcard domain.',
    workflow: 'wildcard',
    headlineMetric: { key: 'subdomains', noun: 'subdomains', nounOne: 'subdomain' },
    hasAutoScan: true,
    rowActions: [],
    status: 'available',
  },
  {
    id: 'URL',
    label: 'URL',
    labelInSentence: 'URL',
    tag: 'URL',
    phrase: 'a single URL',
    oneLine: 'Crawl, map, and test a single web application origin in depth.',
    workflow: 'url',
    headlineMetric: { key: 'attack_vectors', noun: 'attack vectors', nounOne: 'attack vector' },
    hasAutoScan: false,
    rowActions: [
      {
        id: 'open-target-url',
        label: 'Open target URL',
        run: (target) => {
          if (target?.scope_target) {
            window.open(target.scope_target, '_blank', 'noopener,noreferrer');
          }
        },
      },
    ],
    status: 'available',
  },
];

/** @type {Record<string, TargetTypeRecord>} */
export const TARGET_TYPES_BY_ID = Object.fromEntries(
  TARGET_TYPES.map((record) => [record.id, record])
);

export function targetTypeById(typeId) {
  return TARGET_TYPES_BY_ID[typeId] || null;
}

export function workflowForTargetType(typeId) {
  return TARGET_TYPES_BY_ID[typeId]?.workflow || 'wildcard';
}

export default TARGET_TYPES;
