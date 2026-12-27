// Reads scope files of bug bounty platforms into scope targets. Every reader returns
// { targets, skipped: [{ name, reason }], notes: [text] }, so the review can show what was left out.

export const COMMON_TLDS = ['com', 'net', 'org', 'io', 'app'];

const newTarget = (type, scopeTarget) => ({ type, scope_target: scopeTarget, mode: 'Passive', active: false });

/** The target for one HackerOne asset, or null when its type cannot be scanned here. */
export function targetFromAsset(assetType, identifier) {
  const name = identifier.trim();
  if (assetType === 'WILDCARD' || (assetType === 'URL' && name.startsWith('*.'))) {
    return newTarget('Wildcard', name);
  }
  if (assetType === 'URL') {
    return newTarget('URL', /^https?:\/\//i.test(name) ? name : `https://${name}`);
  }
  return null;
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
  return entries.map(({ name, reason, host }) => {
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

  const targets = [];
  const skipped = [];
  const seen = new Set();
  rows.forEach((cells) => {
    const value = (index) => String(cells[index] || '').trim();
    const name = value(identifierIndex);
    const assetType = value(assetTypeIndex).toUpperCase();
    if (!name) return;
    if (eligibleIndex !== -1 && value(eligibleIndex).toLowerCase() !== 'true') {
      skipped.push({ name, reason: 'Not eligible for submission.', host: hostOf(name) });
      return;
    }
    const target = targetFromAsset(assetType, name);
    if (!target) {
      skipped.push({ name, reason: `Asset type ${assetType || 'unknown'} cannot be scanned here.` });
      return;
    }
    if (seen.has(target.scope_target)) return;
    seen.add(target.scope_target);
    targets.push(...expandTLDWildcard(target));
  });

  return {
    targets,
    skipped: describeSkipped(skipped, targets),
    notes: eligibleIndex === -1
      ? ['This file has no eligible_for_submission column. Check in the program which of these targets are in scope.']
      : [],
  };
}

// Burp writes hosts and ports as patterns, such as ^.*\\.example\\.com$ and ^443$.
const withoutAnchors = (pattern) => String(pattern || '').replace(/^\^/, '').replace(/\$$/, '');
const burpHost = (pattern) => withoutAnchors(pattern).replace(/\\\./g, '.').replace(/\.\*/g, '*').toLowerCase();
// HackerOne writes one entry for port 80 and one for 443. Together they mean the whole host.
const ownPort = (port) => (['80', '443'].includes(port) ? '' : port);

function readBurpExclusion(item) {
  const host = item.host ? burpHost(item.host) : '';
  const port = withoutAnchors(item.port);
  const file = withoutAnchors(item.file);
  const path = ['', '/', '.*', '/.*'].includes(file) ? '' : file;
  return {
    host,
    port,
    path,
    name: `${host || item.prefix || 'Unnamed entry'}${ownPort(port) ? `:${port}` : ''}${path}`,
    reason: ownPort(port) || path ? 'Excluded in Burp for this port or path only.' : 'Excluded in Burp.',
  };
}

function isExcluded(exclusion, host, port) {
  return Boolean(exclusion.host) && !exclusion.path
    && (!exclusion.port || ownPort(exclusion.port) === ownPort(port))
    && patternMatches(exclusion.host, host);
}

export function parseBurpScope(json) {
  const scope = json?.target?.scope || {};
  const targets = [];
  const skipped = [];
  const seenHosts = new Set();
  const exclusions = (scope.exclude || []).filter((item) => item?.enabled).map(readBurpExclusion);

  (scope.include || []).forEach((item) => {
    if (!item) return;
    const host = item.host ? burpHost(item.host) : '';
    if (!host) {
      skipped.push({ name: item.prefix || 'Unnamed entry', reason: 'This entry has no host pattern.' });
      return;
    }
    if (!item.enabled) {
      skipped.push({ name: host, reason: 'Switched off in Burp.' });
      return;
    }
    if (seenHosts.has(host)) return;
    seenHosts.add(host);
    const port = withoutAnchors(item.port);
    if (exclusions.some((exclusion) => isExcluded(exclusion, host, port))) {
      skipped.push({ name: host, reason: 'Excluded in Burp.' });
      return;
    }
    if (host.includes('*')) {
      targets.push(...expandTLDWildcard(newTarget('Wildcard', host)));
      return;
    }
    // Burp also writes "any" here.
    const protocol = item.protocol === 'http' || (item.protocol !== 'https' && port === '80') ? 'http' : 'https';
    const defaultPort = protocol === 'http' ? '80' : '443';
    const suffix = /^\d+$/.test(port) && port !== defaultPort ? `:${port}` : '';
    targets.push(newTarget('URL', `${protocol}://${host}${suffix}`));
  });

  const listed = new Set(skipped.map(({ name }) => name));
  exclusions.forEach(({ name, host, reason }) => {
    if (listed.has(name)) return;
    listed.add(name);
    skipped.push({ name, host, reason });
  });

  return { targets, skipped: describeSkipped(skipped, targets), notes: [] };
}
