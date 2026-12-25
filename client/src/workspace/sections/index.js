import COMPANY_WORKFLOW from './companySections';
import WILDCARD_WORKFLOW from './wildcardSections';
import URL_WORKFLOW, { ATTACK_SECTION_TITLES, ATTACK_SECTION_LEADS } from './urlSections';
import { validateSections } from './schema';
import { orderSections } from './derive';

export const WORKFLOWS = Object.freeze({
  company: COMPANY_WORKFLOW,
  wildcard: WILDCARD_WORKFLOW,
  url: URL_WORKFLOW,
});

if (typeof process === 'undefined' || process.env?.NODE_ENV !== 'production') {
  validateSections(COMPANY_WORKFLOW);
  validateSections(WILDCARD_WORKFLOW);
  validateSections(URL_WORKFLOW, {
    attackTitles: ATTACK_SECTION_TITLES,
    attackLeads: ATTACK_SECTION_LEADS,
  });
}

export function getWorkflow(typeOrKey) {
  if (!typeOrKey) return null;
  const key = String(typeOrKey).toLowerCase();
  return WORKFLOWS[key] || null;
}

export function getSection(workflowKey, sectionId) {
  const wf = getWorkflow(workflowKey);
  if (!wf || !sectionId) return null;
  return wf.sections.find((s) => s.id === sectionId) || null;
}

export function getOrderedSections(workflowKey) {
  const wf = getWorkflow(workflowKey);
  if (!wf) return [];
  return orderSections(wf.sections);
}

/**
 * Resolve any sectionKey ('wildcard/subdomain-scraping', 'wildcard/overview', 'global-scans')
 * to its canonical rail title (BUILD-SPEC 2.11.2, R22).
 */
export function sectionLabelFor(sectionKey) {
  if (!sectionKey) return '';
  if (sectionKey === 'global-scans') return 'Global scans';
  if (sectionKey.endsWith('/overview')) return 'Overview';
  const [wfKey, ...rest] = String(sectionKey).split('/');
  const secId = rest.join('/');
  const sec = getSection(wfKey, secId);
  if (sec) return sec.title;
  return secId ? secId.replace(/-/g, ' ') : String(sectionKey);
}

export {
  validateSections,
  orderSections,
  ATTACK_SECTION_TITLES,
  ATTACK_SECTION_LEADS,
};
export * from './derive';
export default WORKFLOWS;
