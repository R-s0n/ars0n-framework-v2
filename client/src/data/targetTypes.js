/** @typedef {Object} TargetTypeRecord
 * @property {'Company'|'Wildcard'|'URL'} id
 * @property {string} label
 * @property {string} labelInSentence
 * @property {string} tag
 * @property {string} phrase
 * @property {string} oneLine
 * @property {string} unlocks
 * @property {string} inputHint
 * @property {string} placeholder
 * @property {(value: string) => { valid: boolean, message: string }} validate
 * @property {(value: string) => string} identityKey
 * @property {'company'|'wildcard'|'url'} workflow
 * @property {{ key: string, noun: string, nounOne: string }} headlineMetric
 * @property {boolean} hasAutoScan
 * @property {Array<{ id: string, label: string, run: (target: any) => void }>} rowActions
 * @property {'available'|'coming-soon'} status
 */

const DOMAIN_REGEX = /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
const URL_REGEX = /^(https?:\/\/)?([a-zA-Z0-9._-]+\.[a-zA-Z][a-zA-Z0-9-]*|(\d{1,3}\.){3}\d{1,3})(:\d{1,5})?(\/[^\s"'`<>\\]*)?$/;
// The same rule as normalizeCompanyTarget on the server.
const COMPANY_REGEX = /^[\p{L}\p{N}][^\p{Cc}`$;|<>"\\{}]*$/u;

/** @type {TargetTypeRecord[]} */
export const TARGET_TYPES = [
  {
    id: 'Company',
    label: 'Company',
    labelInSentence: 'company',
    tag: 'Company',
    phrase: 'a company',
    oneLine: 'An organization and everything it owns.',
    unlocks: 'Unlocks network ranges, root domains and cloud assets.',
    inputHint: 'The name of the organization, as it writes it itself.',
    placeholder: 'Northwind Group',
    validate: (raw) => {
      const val = String(raw || '').trim();
      if (!val || val.length > 200 || !COMPANY_REGEX.test(val)) {
        return {
          valid: false,
          message:
            'Start with a letter or a number, and use at most 200 characters. These are not allowed: ` $ ; | < > " \\ { }',
        };
      }
      return { valid: true, message: '' };
    },
    identityKey: (raw) => `Company:${String(raw || '').trim().toLowerCase()}`,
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
    oneLine: 'A domain and everything under it.',
    unlocks: 'Unlocks subdomain discovery and Auto scan.',
    inputHint: "As written in the program's scope, with *. in front.",
    placeholder: '*.northwind.example',
    validate: (raw) => {
      let val = String(raw || '').trim();
      if (!val) {
        return { valid: false, message: 'This is not a valid wildcard. Example: *.example.com' };
      }
      if (!val.startsWith('*.')) {
        val = `*.${val}`;
      }
      if (!DOMAIN_REGEX.test(val.slice(2))) {
        return { valid: false, message: 'This is not a valid wildcard. Example: *.example.com' };
      }
      return { valid: true, message: '' };
    },
    identityKey: (raw) => {
      const trimmed = String(raw || '').trim().toLowerCase();
      const normalized = trimmed.startsWith('*.') ? trimmed : `*.${trimmed}`;
      return `Wildcard:${normalized}`;
    },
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
    oneLine: 'One web application at a single address.',
    unlocks: 'Unlocks crawling, attack vectors and the attack tools.',
    inputHint: 'Full address with https:// or http://, and the port if it has one. Tools may also send requests to other hosts of the same domain. To keep to this host, add it under Scope rules with = in front.',
    placeholder: 'https://app.northwind.example',
    validate: (raw) => {
      const val = String(raw || '').trim();
      if (!val || !URL_REGEX.test(val)) {
        return {
          valid: false,
          message: 'This is not a valid URL. Example: https://app.example.com/path',
        };
      }
      return { valid: true, message: '' };
    },
    identityKey: (raw) => {
      const trimmed = String(raw || '').trim();
      const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
      let address = withScheme;
      try {
        // Like the server: a default port is left out, and a path keeps its case.
        address = new URL(withScheme).href;
      } catch {
        // Not an address yet. It is compared as typed.
      }
      return `URL:${address.replace(/\/+$/, '')}`;
    },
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

/**
 * Planned target types shown as "Under construction" in the Add scope target dialog
 * and on the Workflows page (Boards 7, 10, 11). Kept separate from TARGET_TYPES so
 * existing filters, counts, and validation remain scoped to active target types.
 */
export const PLANNED_TARGET_TYPES = [
  {
    id: 'API',
    label: 'API',
    oneLine: 'A REST, GraphQL or gRPC API, tested endpoint by endpoint.',
    status: 'under-construction',
  },
  {
    id: 'Mobile',
    label: 'Mobile',
    oneLine: 'An Android or iOS app, from its package to its backend.',
    status: 'under-construction',
  },
  {
    id: 'SourceCode',
    label: 'Source code',
    oneLine: 'A repository or package, read for entry points, sinks and secrets.',
    status: 'under-construction',
  },
  {
    id: 'NetworkRange',
    label: 'Network range',
    oneLine: 'An IP range or ASN: live hosts, open ports and what answers.',
    status: 'under-construction',
  },
  {
    id: 'DesktopApp',
    label: 'Desktop app',
    oneLine: 'A Windows, macOS or Linux app, its installer and its updates.',
    status: 'under-construction',
  },
  {
    id: 'AIApp',
    label: 'AI app',
    oneLine: 'A chatbot, agent, MCP server or model and what it can reach.',
    status: 'under-construction',
  },
  {
    id: 'SmartContract',
    label: 'Smart contract',
    oneLine: 'On-chain contracts, from verified source to a forked proof.',
    status: 'under-construction',
  },
  {
    id: 'HardwareIoT',
    label: 'Hardware and IoT',
    oneLine: 'A physical device, its firmware, radios and cloud services.',
    status: 'under-construction',
  },
];

/** @type {Record<string, TargetTypeRecord>} */
export const TARGET_TYPES_BY_ID = Object.fromEntries(
  TARGET_TYPES.map((record) => [record.id, record])
);

export function targetTypeById(typeId) {
  return TARGET_TYPES_BY_ID[typeId] || null;
}

/** The form two addresses share when they are the same URL target. */
export const urlTargetKey = (address) => targetTypeById('URL').identityKey(address);

export function workflowForTargetType(typeId) {
  return TARGET_TYPES_BY_ID[typeId]?.workflow || 'wildcard';
}

export default TARGET_TYPES;
