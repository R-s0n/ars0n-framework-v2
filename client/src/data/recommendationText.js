import { TOOL_NAMES } from './toolNames';
import { formatCount } from '../utils/formatters';
import { formatDaysAgo } from '../utils/freshDates';
import { displayIndex } from '../workspace/sections/derive';
import { resolveEffectiveWorkflow } from '../workspace/sections/customWorkflow';
import { getWorkflow } from '../workspace/sections';

const STEP_TOOL_FRIENDLY_NAMES = {
  'securitytrails-company': 'SecurityTrails',
  'github-recon': 'GitHub Recon',
  'shodan-company': 'Shodan',
  'censys-company': 'Censys',
  'google-dorking': 'Google dorking',
  'ctl-company': 'Certificate transparency',
  'reverse-whois': 'Reverse Whois',
};

const KEY_STATUS_FIELD_BY_TOOL = {
  'securitytrails-company': 'hasSecurityTrailsApiKey',
  'github-recon': 'hasGitHubApiKey',
  'shodan-company': 'hasShodanApiKey',
  'censys-company': 'hasCensysApiKey',
};

function isMissingApiKey(toolKey, ws, needsSetupTools) {
  const setupSet = needsSetupTools instanceof Set
    ? needsSetupTools
    : (ws?.needsSetupTools instanceof Set ? ws.needsSetupTools : null);
  if (setupSet) return setupSet.has(toolKey);
  const field = KEY_STATUS_FIELD_BY_TOOL[toolKey];
  if (field && typeof ws?.[field] === 'boolean') {
    return ws[field] === false;
  }
  return false;
}

const SMALL_COUNT_WORDS = {
  1: 'one',
  2: 'two',
  3: 'three',
  4: 'four',
};

function joinHumanList(items) {
  const list = (Array.isArray(items) ? items : []).filter(Boolean);
  if (list.length === 0) return '';
  if (list.length === 1) return list[0];
  if (list.length === 2) return `${list[0]} and ${list[1]}`;
  return `${list.slice(0, -1).join(', ')} and ${list[list.length - 1]}`;
}

function stepToolKey(stepKey) {
  const parts = String(stepKey || '').split('/');
  return parts[parts.length - 1] || '';
}

function stepFriendlyName(stepKey) {
  const tk = stepToolKey(stepKey);
  if (STEP_TOOL_FRIENDLY_NAMES[tk]) return STEP_TOOL_FRIENDLY_NAMES[tk];
  if (TOOL_NAMES[tk]?.name) return TOOL_NAMES[tk].name;
  return tk || stepKey;
}

function sectionLeafId(sectionPath) {
  const parts = String(sectionPath || '').split('/').filter(Boolean);
  return parts[parts.length - 1] || '';
}

function resolveLessonIndexForItem(item, { activeWorkflow, ws }) {
  const secPath = String(item?.section || '');
  if (!secPath) return '';
  const leafId = sectionLeafId(secPath);
  const targetId = item?.target_id;
  const activeTargetId = ws?.activeTarget?.id;

  let wfDef = null;
  if (targetId && activeTargetId && targetId === activeTargetId && activeWorkflow) {
    wfDef = activeWorkflow;
  } else {
    const baseKey = String(item?.target_type || '').toLowerCase();
    const targetObj = (ws?.scopeTargets || []).find((t) => t.id === targetId) || null;
    const customWfs = Array.isArray(ws?.customWorkflows) ? ws.customWorkflows : [];
    const matchedCustom = targetObj?.workflow_id
      ? customWfs.find((w) => w.id === targetObj.workflow_id && w.base === baseKey) || null
      : null;
    wfDef = resolveEffectiveWorkflow(baseKey, matchedCustom, customWfs) || getWorkflow(baseKey);
  }
  if (!wfDef) return '';

  // Walk nested custom workflows if section path has segments like "nest/brute-force".
  const segs = secPath.split('/').filter(Boolean);
  let curWf = wfDef;
  let targetSec = null;
  for (let i = 0; i < segs.length; i += 1) {
    const sec = (curWf?.sections || []).find((s) => s.id === segs[i]);
    if (!sec) break;
    if (i === segs.length - 1) {
      targetSec = sec;
    } else if (sec.nestedWorkflow) {
      curWf = sec.nestedWorkflow;
    } else {
      break;
    }
  }
  if (!targetSec) {
    targetSec = (wfDef.sections || []).find((s) => s.id === leafId) || null;
    curWf = wfDef;
  }
  return targetSec ? displayIndex(targetSec, curWf) : '';
}

function openLessonCta(idx) {
  return idx ? `Open lesson ${idx}` : 'Open lesson';
}

function agePhrase(lastRunAt, now) {
  if (!lastRunAt) return '';
  return formatDaysAgo(lastRunAt, now);
}

/**
 * Formats the overview 100% hero headline and explanation sentence for a target type.
 */
export function doneHeroCopy(targetType, targetName, { subdomainCount = null } = {}) {
  const t = String(targetType || '').toLowerCase();
  if (t === 'company') {
    return {
      headline: `${targetName} is done for now. Go back to recon.`,
      why: 'Companies keep adding domains and servers. A second round finds the ones that were not there the first time.',
      recHeading: 'Where to look again',
    };
  }
  if (t === 'wildcard') {
    const known = typeof subdomainCount === 'number' && subdomainCount > 0
      ? `You know ${formatCount(subdomainCount)} of its subdomains. A second round usually turns up more.`
      : 'Subdomains appear and change over time. A second round usually turns up more.';
    return {
      headline: `${targetName} is done for now. Go back to recon.`,
      why: known,
      recHeading: 'Where to look again',
    };
  }
  return {
    headline: 'This app is done for now. Go back to recon.',
    why: 'You mapped it and tested it. Now bring in the next target.',
    recHeading: 'Where to go next',
  };
}

/**
 * Formats one server recommendation object into { title, reason, cta, category, sectionIdx }.
 */
export function formatRecommendation(item, { ws = {}, activeWorkflow = null, needsSetupTools = null, now = new Date() } = {}) {
  const kind = String(item?.kind || '');
  const facts = item?.facts || {};
  const leaf = sectionLeafId(item?.section);
  const idx = resolveLessonIndexForItem(item, { activeWorkflow, ws });
  const targetName = item?.target_name || '';
  const targetType = String(item?.target_type || '').toLowerCase();
  const doneToday = Boolean(item?.done_today);
  const when = agePhrase(facts.last_run_at, now);

  const ageReason = (normalSentence) => {
    if (doneToday) return 'You checked this again today.';
    if (!when) return "You haven't run this yet.";
    return normalSentence;
  };

  if (kind === 'merge') {
    const count = Number(facts.count) || 0;
    if (leaf === 'consolidate-root-domains') {
      return {
        title: 'Consolidate the new root domains',
        reason: `${formatCount(count)} root ${count === 1 ? 'domain' : 'domains'} from your scans ${count === 1 ? 'is' : 'are'} not in the consolidated list yet.`,
        cta: openLessonCta(idx),
        category: item.category || 'recon',
        sectionIdx: idx,
      };
    }
    return {
      title: 'Consolidate the new subdomains',
      reason: `${formatCount(count)} ${count === 1 ? 'subdomain' : 'subdomains'} from your scans ${count === 1 ? 'is' : 'are'} not in the consolidated list yet.`,
      cta: openLessonCta(idx),
      category: item.category || 'recon',
      sectionIdx: idx,
    };
  }

  if (kind === 'behind') {
    const count = Number(facts.count) || 0;
    if (leaf === 'live-web-servers') {
      return {
        title: 'Scan the new network ranges',
        reason: `${formatCount(count)} network ${count === 1 ? 'range' : 'ranges'} came after your last port scan${when ? `, ${when}` : ''}.`,
        cta: openLessonCta(idx),
        category: item.category || 'recon',
        sectionIdx: idx,
      };
    }
    if (leaf === 'consolidate-round-1') {
      return {
        title: 'Probe the new subdomains',
        reason: `${formatCount(count)} ${count === 1 ? 'subdomain' : 'subdomains'} came after your last httpx run${when ? `, ${when}` : ''}.`,
        cta: openLessonCta(idx),
        category: item.category || 'recon',
        sectionIdx: idx,
      };
    }
    if (leaf === 'brute-force') {
      const sources = Array.isArray(facts.sources) ? facts.sources : [];
      const fromJs = sources.some((s) => s === 'gospider' || s === 'subdomainizer');
      const sourceText = fromJs
        ? `It last ran before JavaScript discovery found ${formatCount(count)} more ${count === 1 ? 'subdomain' : 'subdomains'}. Their words were never tried.`
        : `It last ran before ${formatCount(count)} more ${count === 1 ? 'subdomain' : 'subdomains'} turned up. Their words were never tried.`;
      return {
        title: 'Brute force again, with new words',
        reason: sourceText,
        cta: openLessonCta(idx),
        category: item.category || 'recon',
        sectionIdx: idx,
      };
    }
  }

  if (kind === 'skipped') {
    const steps = Array.isArray(facts.steps) ? facts.steps : [];
    const toolKeys = steps.map(stepToolKey).filter(Boolean);
    const names = steps.map(stepFriendlyName).filter(Boolean);
    const allMissingKeys =
      leaf === 'root-domains-api-key' &&
      toolKeys.length > 0 &&
      toolKeys.every((tk) => isMissingApiKey(tk, ws, needsSetupTools));

    const n = names.length;
    const title = n === 1
      ? 'Use the source you skipped'
      : `Use the ${SMALL_COUNT_WORDS[n] || formatCount(n)} sources you skipped`;
    const listText = joinHumanList(names);
    const reason = allMissingKeys
      ? `You had no key for ${listText}. ${n === 1 ? 'It knows' : 'They know'} domains the free sources miss.`
      : `You skipped ${listText}. ${n === 1 ? 'It can find' : 'They can find'} domains your other runs missed.`;

    return {
      title,
      reason,
      cta: openLessonCta(idx),
      category: item.category || 'recon',
      sectionIdx: idx,
    };
  }

  if (kind === 'sibling') {
    const found = Number(facts.found) || 0;
    const finished = Number(facts.finished) || 0;
    const waiting = Number(facts.waiting) || Math.max(0, found - finished);
    if (leaf === 'wildcard-workflow') {
      return {
        title: 'Move to the next root domain',
        reason: `${targetName} has ${formatCount(found)} root ${found === 1 ? 'domain' : 'domains'}. You have finished ${formatCount(finished)}.`,
        cta: `See the other ${formatCount(waiting)}`,
        category: item.category || 'recon',
        sectionIdx: idx,
      };
    }
    const bestClues = Number(facts.best_clues) || 0;
    const cluePart = bestClues > 0
      ? ` The best one has ${formatCount(bestClues)} ${bestClues === 1 ? 'clue' : 'clues'}.`
      : '';
    return {
      title: 'Pick the next web server',
      reason: `${formatCount(waiting)} of the ${formatCount(found)} ${found === 1 ? 'server' : 'servers'} under ${targetName} ${waiting === 1 ? 'is' : 'are'} waiting.${cluePart}`,
      cta: 'Pick a server',
      category: item.category || 'recon',
      sectionIdx: idx,
    };
  }

  if (kind === 'add_parent') {
    if (facts.add_type === 'Company' || targetType === 'wildcard') {
      return {
        title: 'Add the company above this domain',
        reason: `Company recon finds sibling domains, network ranges and cloud assets outside ${targetName}.`,
        cta: 'Add company',
        category: item.category || 'recon',
        sectionIdx: '',
      };
    }
    const wildcard = facts.wildcard || '';
    return {
      title: 'Look for more apps next to this one',
      reason: `${wildcard ? `Add ${wildcard}` : 'Add the wildcard domain'} to find sibling subdomains and web servers. Check first that your program allows it.`,
      cta: wildcard ? `Add ${wildcard}` : 'Add wildcard',
      category: item.category || 'recon',
      sectionIdx: '',
    };
  }

  // kind === 'age'
  if (leaf === 'root-domains-no-key') {
    return {
      title: 'Look for new root domains',
      reason: ageReason(`You last checked ${when}. New certificates are logged every day.`),
      cta: openLessonCta(idx),
      category: item.category || 'recon',
      sectionIdx: idx,
    };
  }
  if (leaf === 'live-web-servers') {
    const count = Number(facts.count) || 0;
    const isParent = Boolean(ws?.activeTarget?.id && item?.target_id && item.target_id !== ws.activeTarget.id);
    if (isParent) {
      return {
        title: `Scan ${targetName}'s network ranges again`,
        reason: ageReason(
          count > 0
            ? `The last port scan on ${targetName} found ${formatCount(count)} ${count === 1 ? 'web server' : 'web servers'}, ${when}. New ones appear without notice.`
            : `The last port scan on ${targetName} ran ${when}. New web servers appear without notice.`
        ),
        cta: openLessonCta(idx),
        category: item.category || 'recon',
        sectionIdx: idx,
      };
    }
    return {
      title: 'Scan the network ranges again',
      reason: ageReason(
        count > 0
          ? `Your last port scan found ${formatCount(count)} ${count === 1 ? 'web server' : 'web servers'}, ${when}. New ones appear without notice.`
          : `Your last port scan ran ${when}. New web servers appear without notice.`
      ),
      cta: openLessonCta(idx),
      category: item.category || 'recon',
      sectionIdx: idx,
    };
  }
  if (leaf === 'cloud-assets-brute-force') {
    return {
      title: 'Check for new cloud assets',
      reason: ageReason(`You last checked ${when}. New buckets and cloud hosts appear as teams ship.`),
      cta: openLessonCta(idx),
      category: item.category || 'recon',
      sectionIdx: idx,
    };
  }
  if (leaf === 'network-ranges') {
    return {
      title: 'Look for new network ranges',
      reason: ageReason(`You last checked ${when}. Companies add ranges and acquisitions over time.`),
      cta: openLessonCta(idx),
      category: item.category || 'recon',
      sectionIdx: idx,
    };
  }
  if (leaf === 'subdomain-scraping') {
    const isParent = Boolean(ws?.activeTarget?.id && item?.target_id && item.target_id !== ws.activeTarget.id);
    if (isParent) {
      return {
        title: 'Find more subdomains',
        reason: ageReason(`${targetName} was last searched ${when}.`),
        cta: openLessonCta(idx),
        category: item.category || 'recon',
        sectionIdx: idx,
      };
    }
    return {
      title: 'Scrape for new subdomains',
      reason: ageReason(`You last checked ${when}. New names are logged every day.`),
      cta: openLessonCta(idx),
      category: item.category || 'recon',
      sectionIdx: idx,
    };
  }
  if (leaf === 'active-enumeration') {
    return {
      title: 'Run active enumeration again',
      reason: ageReason(`You last ran it ${when}. DNS records and subdomains change over time.`),
      cta: openLessonCta(idx),
      category: item.category || 'recon',
      sectionIdx: idx,
    };
  }
  if (leaf === 'javascript-discovery') {
    return {
      title: 'Check live scripts for new subdomains',
      reason: ageReason(`You last checked ${when}. Front-end code picks up new API hosts as it ships.`),
      cta: openLessonCta(idx),
      category: item.category || 'recon',
      sectionIdx: idx,
    };
  }
  if (leaf === 'live-crawling') {
    return {
      title: 'Check this app for new pages',
      reason: ageReason(`Apps change. You last crawled this one ${when}.`),
      cta: openLessonCta(idx),
      category: item.category || 'enumeration',
      sectionIdx: idx,
    };
  }

  return {
    title: 'Go back to recon',
    reason: ageReason(`You last checked ${when}.`),
    cta: openLessonCta(idx),
    category: item?.category || 'recon',
    sectionIdx: idx,
  };
}
