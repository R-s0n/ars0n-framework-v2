/** @typedef {Object} AddTargetMethodRecord
 * @property {string} id
 * @property {string} name
 * @property {string} oneLine
 * @property {'file'|'platform'} intent
 * @property {string[]} [formats]
 * @property {'available'|'coming-soon'} status
 * @property {boolean} [adminOnly]
 * @property {string} actionLabel
 * @property {(ws: any) => void} open
 */

/** @type {AddTargetMethodRecord[]} */
export const ADD_TARGET_METHODS = [
  {
    id: 'rs0n-database',
    name: '.rs0n database',
    oneLine: 'Restore targets and results exported from another install.',
    intent: 'file',
    formats: ['.rs0n'],
    status: 'available',
    adminOnly: true,
    actionLabel: 'Import database',
    open: (ws) => ws?.handleOpenImportModal?.(),
  },
  {
    id: 'burp-json',
    name: 'Burp JSON',
    oneLine: "Create targets from a program's Burp Suite scope file.",
    intent: 'file',
    formats: ['.json'],
    status: 'available',
    adminOnly: false,
    actionLabel: 'Upload Burp JSON',
    open: (ws) => ws?.openConfigUpload?.('burp'),
  },
  {
    id: 'csv',
    name: 'CSV',
    oneLine: "Create targets from a program's scope exported as CSV.",
    intent: 'file',
    formats: ['.csv'],
    status: 'available',
    adminOnly: false,
    actionLabel: 'Upload CSV',
    open: (ws) => ws?.openConfigUpload?.('csv'),
  },
  {
    id: 'hackerone',
    name: 'HackerOne',
    oneLine: 'Pull in-scope assets straight from your HackerOne programs.',
    intent: 'platform',
    formats: [],
    status: 'available',
    adminOnly: false,
    actionLabel: 'Connect HackerOne',
    open: (ws) => ws?.setShowAPIIntegrationModal?.(true),
  },
];

export default ADD_TARGET_METHODS;
