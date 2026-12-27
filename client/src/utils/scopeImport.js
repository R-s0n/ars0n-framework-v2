// Reads scope files of bug bounty platforms into scope targets. Every reader returns
// { targets, skipped: [{ name, reason }], notes: [text] }, so the review can show what was left out. A
// skipped entry that the program puts out of scope has it as `outOfScope`: its host, URL or pattern.

export const COMMON_TLDS = ['com', 'net', 'org', 'io', 'app'];

const newTarget = (type, scopeTarget) => ({ type, scope_target: scopeTarget, mode: 'Passive', active: false });

// The same rule as IsValidHostname on the server.
const LABEL = /^(?!-)[a-z0-9_-]{1,63}(?<!-)$/;
const isLabels = (name) => name.split('.').every((label) => LABEL.test(label));
const isIPv4 = (name) => /^\d{1,3}(\.\d{1,3}){3}$/.test(name);
const isHostname = (name) => name.includes('.') && name.length <= 253 && isLabels(name) && !/^[\d.]+$/.test(name);

const NOT_A_NAME = 'This is not a domain or a web address.';
const STAR_INSIDE = 'A star can only stand in front of a domain, as in *.example.com. Add the hosts you want one by one.';

/** Splits a pasted text into names. A comma inside the path of one address stays where it is. */
export function splitNames(text) {
  return String(text || '')
    .split(/[\s;]+/)
    .flatMap((piece) => piece.split(/[^/:]\//.test(piece) ? /,(?=\*\.|https?:\/\/|$)/i : /,/))
    .filter(Boolean);
}

/** The wildcard target for a host pattern, or the reason why there is none. */
function wildcardFromHost(host) {
  const domain = host.replace(/^\*\./, '');
  const isAnyTld = domain.endsWith('.*');
  const fixed = isAnyTld ? domain.slice(0, -2) : domain;
  if (fixed.includes('*')) return { reason: STAR_INSIDE };
  if (!(isAnyTld ? isLabels(fixed) : isHostname(fixed))) return { reason: NOT_A_NAME };
  return { target: newTarget('Wildcard', `*.${domain}`) };
}

function targetFromName(assetType, name) {
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(name)?.[1].toLowerCase();
  if (scheme && scheme !== 'http' && scheme !== 'https') {
    return { reason: 'Only http and https addresses can be scanned here.' };
  }
  const host = hostOf(name);
  if (assetType === 'WILDCARD' || host.includes('*')) return wildcardFromHost(host);
  if (!isHostname(host) && !isIPv4(host)) return { reason: NOT_A_NAME };
  // A star in the path means everything below it, so the target is the part in front of it.
  return { target: newTarget('URL', (scheme ? name : `https://${name}`).replace(/[^/]*\*.*$/, '')) };
}

// An app or a repository is no address that a scan could reach.
const ADDRESS_TYPES = ['URL', 'WILDCARD', 'CIDR', 'IP_ADDRESS', 'DOMAIN', 'API', 'OTHER', ''];

/**
 * The targets among the assets of a HackerOne program, each { type, name, eligible }. One name can hold
 * a list.
 */
export function readHackerOneAssets(assets) {
  const targets = [];
  const skipped = [];
  const seen = new Set();
  assets.forEach(({ type, name: text, eligible }) => {
    const assetType = String(type || '').trim().toUpperCase();
    if (!eligible) {
      // A sentence stays whole, so that a person can read what no rule can hold.
      const parts = splitNames(text);
      const names = parts.every((name) => /[.:*]/.test(name)) ? parts : [String(text).trim()];
      names.forEach((name) => skipped.push({
        name, reason: 'Not eligible for submission.', outOfScope: ADDRESS_TYPES.includes(assetType) ? name : undefined,
      }));
      return;
    }
    splitNames(text).forEach((name) => {
      if (!['URL', 'WILDCARD', 'DOMAIN'].includes(assetType)) {
        skipped.push({ name, reason: `Asset type ${assetType || 'unknown'} cannot be scanned here.` });
        return;
      }
      const { target, reason } = targetFromName(assetType, name);
      if (!target) {
        skipped.push({ name, reason });
        return;
      }
      if (seen.has(target.scope_target)) return;
      seen.add(target.scope_target);
      targets.push(...expandTLDWildcard(target));
    });
  });
  return { targets, skipped: describeSkipped(skipped, targets) };
}

/** The assets of a program as the HackerOne API sends it, for readHackerOneAssets. */
export function assetsOfProgram(answer) {
  const included = (answer?.included || []).filter((item) => item.type === 'structured-scope');
  const own = (answer?.data || answer)?.relationships?.structured_scopes?.data || [];
  return (included.length > 0 ? included : own)
    .map((item) => item.attributes || {})
    .map((attrs) => ({ type: attrs.asset_type, name: attrs.asset_identifier, eligible: attrs.eligible_for_submission === true }));
}

function expandTLDWildcard(target) {
  if (target.type === 'Wildcard' && target.scope_target.endsWith('.*')) {
    const basePattern = target.scope_target.slice(0, -2);
    return COMMON_TLDS.map((tld) => ({
      ...target,
      scope_target: `${basePattern}.${tld}`,
      original: target.scope_target,
    }));
  }
  return [target];
}

function hostOf(name) {
  return name.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0].replace(/:\d+$/, '').toLowerCase();
}

function patternMatches(pattern, host) {
  if (pattern === host) return true;
  if (!pattern.includes('*')) return false;
  const source = pattern.split('*').map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.*');
  return new RegExp(`^${source}$`).test(host);
}

// A scan of *.example.com also visits example.com.
function wildcardCovering(targets, host) {
  return targets.find(({ type, scope_target: name }) => type === 'Wildcard'
    && (patternMatches(name.toLowerCase(), host) || name.toLowerCase() === `*.${host}`));
}

function describeSkipped(entries, targets) {
  const once = new Map(entries.map((entry) => [`${entry.name} ${entry.reason}`, entry]));
  return [...once.values()].map(({ name, reason, host, outOfScope }) => {
    if (outOfScope) return { name, reason, outOfScope };
    const wildcard = host && wildcardCovering(targets, host);
    return wildcard
      ? { name, reason: `${reason} ${wildcard.scope_target} still covers it, so scans can reach it.`, covered: true }
      : { name, reason };
  });
}

export function parseCsvRows(text) {
  const src = String(text).replace(/^\uFEFF/, '');
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  const endCell = () => {
    row.push(cell);
    cell = '';
  };
  const endRow = () => {
    endCell();
    rows.push(row);
    row = [];
  };
  for (let i = 0; i < src.length; i += 1) {
    const c = src[i];
    if (quoted) {
      if (c !== '"') cell += c;
      else if (src[i + 1] === '"') {
        cell += '"';
        i += 1;
      } else quoted = false;
    } else if (c === '"' && cell === '') quoted = true;
    else if (c === ',') endCell();
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && src[i + 1] === '\n') i += 1;
      endRow();
    } else cell += c;
  }
  if (quoted) throw new Error(`the quoted text in row ${rows.length + 1} never ends.`);
  if (cell || row.length > 0) endRow();
  return rows.filter((cells) => cells.some((value) => value.trim()));
}

export function parseHackerOneCsv(text) {
  const [header, ...rows] = parseCsvRows(text);
  if (!header || rows.length === 0) throw new Error('the CSV file is empty.');
  const names = header.map((name) => name.trim().toLowerCase());
  const column = (name) => names.indexOf(name);
  const [identifierIndex, assetTypeIndex, eligibleIndex] = [
    column('identifier'), column('asset_type'), column('eligible_for_submission'),
  ];
  if (identifierIndex === -1 || assetTypeIndex === -1) {
    throw new Error('the CSV file needs the columns "identifier" and "asset_type".');
  }

  return {
    ...readHackerOneAssets(rows.map((cells) => ({
      type: cells[assetTypeIndex],
      name: cells[identifierIndex],
      eligible: eligibleIndex === -1 || String(cells[eligibleIndex] || '').trim().toLowerCase() === 'true',
    }))),
    notes: eligibleIndex === -1
      ? ['This file has no eligible_for_submission column. Check in the program which of these targets are in scope.']
      : [],
  };
}

// Burp writes hosts and ports as patterns, such as ^.*\\.example\\.com$ and ^443$.
const withoutAnchors = (pattern) => String(pattern || '').replace(/^\^/, '').replace(/\$$/, '');
const burpHost = (pattern) => withoutAnchors(pattern).replace(/\\\./g, '.').replace(/\.\*/g, '*').toLowerCase();
// HackerOne writes one entry for port 80 and one for 443. Left out together, they mean the whole host.
const ownPort = (port) => (['80', '443'].includes(port) ? '' : port);

function readBurpExclusion(item) {
  // ^/admin.*$ is everything below /admin.
  const file = withoutAnchors(item.file).replace(/\.\*$/, '').replace(/\\([./-])/g, '$1');
  return {
    name: item.host ? '' : item.prefix || 'Unnamed entry',
    host: item.host ? burpHost(item.host) : '',
    port: withoutAnchors(item.port),
    path: file === '/' ? '' : file,
  };
}

function isExcluded(exclusion, host, port) {
  return Boolean(exclusion.host) && !exclusion.path
    && (!exclusion.port || exclusion.port === port)
    && patternMatches(exclusion.host, host);
}

export function parseBurpScope(json) {
  const scope = json?.target?.scope || {};
  const targets = [];
  const leftOut = [];
  const seen = new Set();
  const urlHosts = new Set();
  const exclusions = (scope.exclude || []).filter((item) => item?.enabled).map(readBurpExclusion);

  (scope.include || []).forEach((item) => {
    if (!item) return;
    const host = item.host ? burpHost(item.host) : '';
    if (!host) {
      leftOut.push({ name: item.prefix || 'Unnamed entry', reason: 'This entry has no host pattern.' });
      return;
    }
    const port = withoutAnchors(item.port);
    if (!item.enabled) {
      leftOut.push({ host, port, reason: 'Switched off in Burp.' });
      return;
    }
    // Burp also writes "any" here.
    const protocol = item.protocol === 'http' || (item.protocol !== 'https' && port === '80') ? 'http' : 'https';
    const defaultPort = protocol === 'http' ? '80' : '443';
    if (exclusions.some((exclusion) => isExcluded(exclusion, host, port || defaultPort))) {
      leftOut.push({ host, port, reason: 'Excluded in Burp.' });
      return;
    }
    const isWildcard = host.includes('*');
    const suffix = /^\d+$/.test(port) && port !== defaultPort ? `:${port}` : '';
    // Each port of a host is a target of its own. A wildcard has no port, so it is one target.
    const { target, reason } = targetFromName(isWildcard ? 'WILDCARD' : 'URL', isWildcard ? host : `${protocol}://${host}${suffix}`);
    if (!target) {
      leftOut.push({ host, reason });
      return;
    }
    if (!isWildcard) urlHosts.add(host);
    if (seen.has(target.scope_target)) return;
    seen.add(target.scope_target);
    targets.push(...expandTLDWildcard(target));
  });

  const skipped = new Map();
  [...leftOut, ...exclusions].forEach(({ name, host, port, path = '', reason }) => {
    // Port 80 or 443 is named only when another port of the host is still imported.
    const onePort = port && (ownPort(port) || (!path && urlHosts.has(host)));
    const label = name || `${host}${onePort ? `:${port}` : ''}${path}`;
    if (skipped.has(label)) return;
    skipped.set(label, {
      name: label,
      host,
      reason: reason || (onePort || path ? 'Excluded in Burp for this port or path only.' : 'Excluded in Burp.'),
      outOfScope: host && reason !== 'Switched off in Burp.' ? label : undefined,
    });
  });

  return { targets, skipped: describeSkipped([...skipped.values()], targets), notes: [] };
}
