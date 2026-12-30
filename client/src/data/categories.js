/**
 * Shared metadata for the three workflow categories (Recon, Enumeration, Testing).
 * SVG paths match the approved mock-ups (24x24 viewBox, stroke="currentColor").
 */
export const LESSON_CATEGORY_ORDER = ['recon', 'enumeration', 'testing'];

export const LESSON_CATEGORIES = {
  recon: {
    key: 'recon',
    name: 'Recon',
    shortJob: 'Find targets',
    meaning: 'Find what belongs to the target: networks, domains, subdomains, servers, cloud',
    iconPath: 'M10.5 4a6.5 6.5 0 1 0 0 13a6.5 6.5 0 1 0 0-13M15.5 15.5L21 21',
  },
  enumeration: {
    key: 'enumeration',
    name: 'Enumeration',
    shortJob: 'Map one app',
    meaning: 'Take one app and map it: every page, input and login',
    iconPath: 'M4 4v15h5M4 5h5M4 12h5M12 5h8M12 12h8M12 19h8',
  },
  testing: {
    key: 'testing',
    name: 'Testing',
    shortJob: 'Attack it',
    meaning: 'Attack what you mapped, and check each finding',
    iconPath: 'M12 5a7 7 0 1 0 0 14a7 7 0 1 0 0-14M12 2v6M12 16v6M2 12h6M16 12h6',
  },
};

export const LESSON_CATEGORY_LIST = LESSON_CATEGORY_ORDER.map((k) => LESSON_CATEGORIES[k]);

export function isValidLessonCategory(cat) {
  return Boolean(cat && Object.prototype.hasOwnProperty.call(LESSON_CATEGORIES, cat));
}

export function defaultCategoryForBase(base) {
  return String(base || '').toLowerCase() === 'url' ? 'enumeration' : 'recon';
}

export function categoryInfo(cat) {
  return LESSON_CATEGORIES[String(cat || '').toLowerCase()] || null;
}

export function categoryName(cat) {
  return categoryInfo(cat)?.name || '';
}
