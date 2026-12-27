import { useEffect, useState } from 'react';
import { DEFAULT_NUCLEI_SEVERITIES } from '../utils/nucleiDefaults';
import { formatCount } from '../utils/formatters';
import { useDebounce } from './useDebounce';

const listOf = (value) => (Array.isArray(value) ? value : []);

// Measured on one host: the 6,690 templates of the default categories sent 14,684 requests.
const REQUESTS_PER_TEMPLATE = 2.2;

/**
 * nucleiChoices - what these settings ask Nuclei to run. The server runs the categories, the uploaded and the
 * picked templates one after the other (server/utils/nucleiTemplates.go), so each part counts on its own.
 */
export function nucleiChoices(config) {
  const ticked = listOf(config?.templates);
  const advanced = config?.advanced_config || {};
  const uploads = listOf(config?.uploaded_templates).length;
  const uploadsRun = ticked.length === 0 || ticked.includes('custom');
  const categories = ticked.filter((key) => key !== 'custom');
  return {
    categories,
    own: uploadsRun ? uploads : 0,
    idleUploads: uploadsRun ? 0 : uploads,
    picked: listOf(config?.template_ids).length,
    browserByChoice: categories.includes('headless') || listOf(advanced.protocol_types).includes('headless'),
  };
}

function countQuery(config) {
  const { categories } = nucleiChoices(config);
  if (categories.length === 0) return '';
  const severities = listOf(config.severities);
  const advanced = config.advanced_config || {};
  const query = new URLSearchParams();
  const add = (key, values) => listOf(values).forEach((value) => query.append(key, value));
  add('category', categories);
  add('severity', severities.length > 0 ? severities : DEFAULT_NUCLEI_SEVERITIES);
  add('exclude_id', config.exclude_ids);
  add('exclude_tag', config.exclude_tags);
  add('protocol', advanced.protocol_types);
  add('author', advanced.author_filter);
  if (advanced.template_condition) query.set('condition', advanced.template_condition);
  if (advanced.headless) query.set('headless', 'true');
  return query.toString();
}

/**
 * useNucleiPlan - the choices above and how many templates they are. total stays null while Nuclei is asked, and
 * when it does not answer.
 */
export function useNucleiPlan(config, enabled = true) {
  const choices = nucleiChoices(config);
  const query = useDebounce(enabled && config ? countQuery(config) : '', 400);
  const [answer, setAnswer] = useState({ query: '', count: 0, failed: false });

  useEffect(() => {
    if (!query) return undefined;
    let stale = false;
    (async () => {
      let count = null;
      try {
        const response = await fetch(`/api/nuclei-templates/count?${query}`);
        const data = response.ok ? await response.json() : null;
        count = Number.isInteger(data?.count) ? data.count : null;
      } catch {
        // The window says that they were not counted.
      }
      if (!stale) setAnswer({ query, count, failed: count === null });
    })();
    return () => { stale = true; };
  }, [query]);

  const known = choices.categories.length === 0 || (query !== '' && answer.query === query);
  const fromCategories = choices.categories.length === 0 ? 0 : known ? answer.count : null;
  return {
    ...choices,
    fromCategories,
    failed: known && fromCategories === null,
    total: fromCategories === null ? null : fromCategories + choices.own + choices.picked,
  };
}

const some = (count, one, many) => `${formatCount(count)} ${count === 1 ? one : many}`;

/** nucleiPlanText - the plan as one sentence. */
export function nucleiPlanText(plan) {
  const parts = [];
  if (plan.categories.length > 0) {
    const from = some(plan.categories.length, 'category', 'categories');
    if (plan.fromCategories === null) parts.push(plan.failed ? `the templates of ${from}` : `the templates of ${from} (counting)`);
    else parts.push(`${some(plan.fromCategories, 'template', 'templates')} from ${from}`);
  }
  if (plan.own > 0) parts.push(some(plan.own, 'uploaded template', 'uploaded templates'));
  if (plan.picked > 0) parts.push(some(plan.picked, 'picked template', 'picked templates'));
  if (parts.length === 0) return 'Nothing is chosen, so a scan has nothing to run.';
  const last = parts.pop();
  return `A scan runs ${parts.length > 0 ? `${parts.join(', ')} and ${last}` : last}.`;
}

/** nucleiEstimateSeconds - a rough time for a scan, from the number of requests and the rate. */
export function nucleiEstimateSeconds(targets, templates, rate) {
  if (!targets || !templates) return null;
  return Math.max(10, (targets * templates * REQUESTS_PER_TEMPLATE) / Math.max(1, Number(rate) || 150));
}
