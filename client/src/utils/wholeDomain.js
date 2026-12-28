import { PRACTICE_TARGETS } from '../data/practiceTargets';

/**
 * Whether a typed address has a domain to include: { host, domain }, or null when there is nothing to offer.
 * `domain` is empty when only the server can tell it.
 */
export function wholeDomainChoice(typed) {
  const address = String(typed || '').trim();
  if (PRACTICE_TARGETS.some((site) => site.target === address)) return null;
  let host;
  try {
    host = new URL(/^https?:\/\//i.test(address) ? address : `https://${address}`).hostname;
  } catch {
    return null;
  }
  const labels = host.split('.');
  if (labels.length < 2 || labels.includes('') || /^[\d.]+$/.test(host)) return null;
  // Two letters at the end can belong to a longer ending such as co.uk.
  const certain = labels.length === 2 || labels[labels.length - 1].length > 2;
  return { host, domain: certain ? labels.slice(-2).join('.') : '' };
}
