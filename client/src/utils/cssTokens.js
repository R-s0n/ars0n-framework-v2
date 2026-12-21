/**
 * Read a resolved CSS custom property from the document root.
 * Canvas and chart drawing code uses this helper instead of raw colour literals.
 */
export function readToken(name) {
  if (!name || typeof document === 'undefined' || typeof getComputedStyle !== 'function') {
    return '';
  }
  const prop = name.startsWith('--') ? name : `--${name}`;
  return getComputedStyle(document.documentElement).getPropertyValue(prop).trim();
}
