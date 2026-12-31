import { TOOL_NAMES } from '../../data/toolNames';
import { resolveSectionByPath } from '../../shell/useHashRoute';
import { countOf } from '../../utils/formatters';
import { formatFreshStepBadge } from '../../utils/freshDates';
import { findLessonProgressAlongTrail } from '../useTargetProgress';
import { getWorkflow } from '../sections';
import { builtInIdsOf, builtInLessons } from '../sections/customWorkflow';
import { displayIndex } from '../sections/derive';
import { progressOf } from '../sections/metricHelpers';

const toolLabel = (key) => TOOL_NAMES[key]?.name || (key.startsWith('consolidate') ? 'Consolidate' : key);

/** Names of the tools that fill this number and run on the open target now. */
export function runningFeeds(metric, ws, store = null) {
  const jobs = (getWorkflow(ws.activeTarget?.type)?.sections || []).flatMap((s) => s.jobs || []);
  return metric.feeds
    .filter((key) => {
      const busy = jobs.find((job) => job.key === key)?.busy;
      if (typeof busy === 'function') return busy(ws);
      const run = store?.get(key);
      return Boolean(run?.isLive) && (!run.targetId || run.targetId === ws.activeTarget?.id);
    })
    .map(toolLabel);
}

/**
 * The numbers this workflow has a lesson for. Each comes with the lessons it is filled by and the one it opens.
 */
export function shownMetrics(workflow) {
  const lessons = builtInLessons(workflow?.sections);
  return (workflow?.kpis || []).flatMap((metric) => {
    const from = metric.from.map((id) => lessons.find((lesson) => lesson.id === id)).filter(Boolean);
    if (from.length === 0) return [];
    return [{ metric, from, opens: from.find((lesson) => lesson.id === metric.opens) || from[0] }];
  });
}

/** The lessons whose changes since the last scan are asked for. */
export const changeSections = (shown) =>
  [...new Set(shown.map(({ metric }) => metric.changes?.section).filter(Boolean))];

function changesText(metric, changes) {
  const answer = metric.changes ? changes[metric.changes.section] : null;
  if (!answer?.kind) return '';
  const counts = metric.changes.step ? answer.steps?.[metric.changes.step] : answer;
  return formatFreshStepBadge(Number(counts?.new) || 0, Number(counts?.back) || 0);
}

const capital = (text) => `${text[0].toUpperCase()}${text.slice(1)}`;

/**
 * The key metrics row as plain data. `changes` has the asset-changes answers by lesson, `candidates` the
 * wildcard-candidates answer. Both may be missing, which only costs their side text.
 */
export function keyMetricItems({ workflow, sectionId, ws, store = null, changes = {}, candidates = null }) {
  if (!workflow || !ws?.activeTarget) return [];
  const shown = shownMetrics(workflow);
  const progress = progressOf(ws);
  const progressAt = (path) =>
    (progress ? findLessonProgressAlongTrail(progress, resolveSectionByPath(workflow, path).trail) : null);

  const openLessons = builtInIdsOf(resolveSectionByPath(workflow, sectionId).section);
  const marked = openLessons
    .map((id) => shown.find(({ metric }) => metric.marks.includes(id)))
    .find(Boolean)?.metric;

  return shown.map(({ metric, from, opens }) => {
    const value = metric.value(ws) ?? null;
    // Until both are there, an empty number only means that it isn't loaded.
    const isKnown = Boolean(progress) && (metric.loaded?.(ws) ?? true);
    const tools = runningFeeds(metric, ws, store);
    const running = tools.length === 1 ? `${tools[0]} is running` : tools.length > 1 ? `${tools.length} tools are running` : '';
    const fresh = changesText(metric, changes);
    const detail = value === null
      ? ''
      : metric.detail?.(ws, { candidates, finished: progressAt(opens.path)?.nested?.finished }) || '';

    let hint = '';
    if (value === null && isKnown) {
      // The number of a lesson inside a nested workflow means nothing on its own, so the outer one is named.
      const next = from.find(({ path }) => !['done', 'skipped'].includes(progressAt(path)?.state));
      if (next) hint = `from lesson ${displayIndex(next.top, workflow)}`;
    }

    const [tone, side] = [['running', running], ['new', fresh], ['detail', detail], ['hint', hint]]
      .find(([, text]) => text) || ['', ''];
    const total = value !== null ? countOf(value, metric.noun) : isKnown ? `No ${metric.noun} yet` : metric.label;
    const note = detail || (value !== null && metric.note?.(ws));

    return {
      kind: metric.kind,
      label: metric.label,
      value,
      side,
      tone,
      active: metric === marked || Boolean(running),
      href: typeof ws.hrefForSection === 'function'
        ? ws.hrefForSection(opens.path)
        : `#/${workflow.workflow}/${opens.path}`,
      title: [total, running, fresh, note && capital(note), hint && capital(hint)]
        .filter(Boolean)
        .map((text) => `${text}.`)
        .join(' '),
    };
  });
}
