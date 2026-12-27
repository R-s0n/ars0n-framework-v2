const { z } = require('zod');
const { apiGet, apiPost } = require('../api');
const { shapeResults } = require('../utils/vectorResults');
const { DETAIL_LEVELS, detailDescription } = require('../utils/detail');

// The XSS scanners: what each one can actually reach, how it is configured, and what a run found.
//
// SETTINGS ARE THE SAME STORE THE UI WRITES. A value changed here appears in the Config modal
// immediately and the other way round, because there is one copy on the server rather than a UI copy
// and an agent copy. That is also why there is no local list of flags in this file: option_reference
// returns the server's own vocabulary, which is the same map the command composer reads.
//
// THE ONE THING TO UNDERSTAND BEFORE RUNNING ANYTHING: only Dalfox can reach every insertion point.
// domdig fuzzes the query string and the URL hash; its cookie and header flags set STATIC values for
// authentication and it navigates rather than issuing a POST. xssFuzz calls requests.get and nothing
// else. Handed a header, body, cookie or path vector, either one scans the query string, finds
// nothing and exits 0, so "no findings" from them is not evidence about those vectors. eligibility
// reports how many of the target's vectors each tool can test, and results lists the untested ones
// with the reason, which is why both exist.

// The "Targets tab" helper routes, which feed the UI's endpoint picker.
//
// MCP could read NONE of them. All twelve sections share manageVectorTools, whose action list is a
// closed enum, so there was nowhere to put a per-section read. The UI reads all six from one shared
// component (client/src/modals/GraphQLEndpointHelper.js), mounted wherever a tool declares an
// "endpoints" setting, so an agent configuring those tools was working blind: it could WRITE the
// endpoint list with save_settings but could not see the candidates the UI offers it.
//
// Worse, three of these routes are named in the tool DESCRIPTIONS in index.js, so an agent was told
// the route existed and given no way to call it.
//
// Keyed by action, valued by the sections it exists on, because the switch below is shared by all
// twelve and offering found_jwts on manage_xss would be a promise nothing can keep.
const SECTION_TARGET_ACTIONS = {
  candidate_endpoints: {
    categories: ['graphql', 'sensitive-leak', 'exposed-git', 'access-bypass'],
    path: (category, targetId) => `/${category}/${targetId}/candidate-endpoints`,
  },
  denied_endpoints: {
    categories: ['access-bypass'],
    path: (category, targetId) => `/access-bypass/${targetId}/denied-endpoints`,
  },
  known_endpoints: {
    categories: ['graphql'],
    path: (category, targetId) => `/graphql/${targetId}/known-endpoints`,
  },
  git_endpoints: {
    categories: ['exposed-git'],
    path: (category, targetId) => `/exposed-git/${targetId}/git-endpoints`,
  },
  upload_candidates: {
    categories: ['misc'],
    path: (category, targetId) => `/misc/${targetId}/upload-candidates`,
  },
  found_jwts: {
    categories: ['misc'],
    path: (category, targetId) => `/misc/${targetId}/found-jwts`,
  },
};

const BASE_ACTIONS = ['eligibility', 'option_reference', 'settings', 'save_settings',
  'section_settings', 'save_section_settings', 'run', 'status', 'results', 'triage'];

// Named only on the sections that have them.
const TARGET_ACTION_HELP = {
  candidate_endpoints: 'every endpoint known for this target, optionally filtered by search.',
  denied_endpoints: 'the endpoints that already answered 401 or 403, with a by_status summary.',
  known_endpoints: 'endpoints another tool marked as GraphQL but this one did not.',
  git_endpoints: 'the directories where a .git or .svn was already found.',
  upload_candidates: 'the requests marked as file uploads, which are what Upload_Bypass takes.',
  found_jwts: 'every JSON Web Token found in captured traffic, once per token.',
};

const buildSchema = (tools, extraActions = [], sectionNote = '') => z.object({
  action: z.enum([...BASE_ACTIONS, ...extraActions]).describe(
    'eligibility: START HERE. How many of this target\'s attack vectors each tool can test, which ' +
    'insertion points it can reach, and which settings are blinding it. ' +
    'option_reference: every setting a tool honours, with its flag, type and what happens without it. ' +
    'settings: the stored settings for one tool on this target. ' +
    'save_settings: MERGE settings into the store. Send a key as null to remove it. Refused if it ' +
    'names a flag the runner owns. ' +
    'section_settings, save_section_settings: the same for the settings of the whole SECTION, which ' +
    'is where the out-of-band webhook pair lives. A tool that requires one reports every vector as ' +
    `skipped until it is set. ${sectionNote}` +
    'run: scan every eligible attack vector with one tool, one vector at a time. ' +
    'status: how a run is going, including which vector of how many. verdict says what a finished run '
    + 'proves: clean (every vector sent was tested), unverified (some were not) or nothing_tested, with '
    + 'the reason in verdict_reason. Only clean with zero findings is a clean result. ' +
    'results: the findings AND the vectors that were never sent, with the reason. ' +
    'triage: mark one finding new, interesting or dismissed.' +
    (extraActions.length > 0
      ? ' What the UI Targets tab offers, for a tool\'s "endpoints" setting: '
        + extraActions.map((a) => `${a}: ${TARGET_ACTION_HELP[a]}`).join(' ')
      : '')),
  search: z.string().optional().describe(
    'candidate_endpoints only: filter the candidate list, matched by the API as ?q=.'),
  target_id: z.string().optional().describe('Scope target id. Defaults to the active target.'),
  tool: z.enum(tools).optional().describe(
    'Which scanner. Required for everything except eligibility, which covers all of them when omitted.'),
  // A section is run as a section. "Scan this with all three XSS tools" was three calls, and three
  // calls is three chances to start two of them and forget the third, which afterwards looks
  // exactly like a tool that found nothing.
  tools: z.array(z.enum(tools)).optional().describe(
    'run, status and results only: act on several scanners in one call. Each covers its OWN '
    + 'selection and eligibility, so read the per-tool eligible count in the reply.'),
  settings: z.record(z.any()).optional().describe(
    'Settings to store, keyed by the option keys option_reference lists. A null value removes a key.'),
  replace: z.boolean().optional().describe(
    'Make the settings payload authoritative rather than merging it into what is stored.'),
  finding_id: z.string().optional().describe(
    'triage: the finding to mark. results: return only this finding, with everything stored about it.'),
  triage: z.enum(['new', 'interesting', 'dismissed']).optional(),
  max_results: z.number().optional().describe('results: maximum findings per tool (default 50, max 1000).'),
  offset: z.number().optional().describe('results: skip this many findings, to read the next page.'),
  detail: z.enum(DETAIL_LEVELS).optional().describe(detailDescription(
    'one short row per finding, the explanation once per kind, and counts for the rest.',
    'the stored rows: requests, responses, reproduction steps, traces and skipped vectors. Large.')),
});



async function resolveTargetId(params) {
  if (params.target_id) return params.target_id;
  const targets = await apiGet('/scopetarget/read');
  const active = (Array.isArray(targets) ? targets : []).find((t) => t.active);
  return active ? active.id : null;
}

// The API turns a start down when there is nothing to test or when this tool already runs on the
// target. Neither is a failure: the first says what is missing, the second which run to follow.
async function startScan(url) {
  try {
    return await apiPost(url, {});
  } catch (error) {
    const body = String(error && error.message).match(/failed \(4\d\d\): (\{[\s\S]*\})\s*$/);
    let refusal = {};
    try { refusal = JSON.parse(body[1]); } catch { /* not one of these two */ }
    if (refusal.error === 'nothing_to_test') return { started: false, skipped: refusal.message };
    if (refusal.error === 'scan_running') {
      return { started: false, already_running: refusal.scan_id, message: refusal.message };
    }
    throw error;
  }
}

async function manageVectorTools(category, tools, params) {
  const targetId = await resolveTargetId(params);
  if (!targetId && params.action !== 'option_reference' && params.action !== 'triage') {
    return { error: 'No target_id given and no active target set.' };
  }

  // The Targets tab reads. Handled before the switch because they are per-section rather than
  // per-tool: they take no tool argument, and the section decides whether the action exists at all.
  const targetList = SECTION_TARGET_ACTIONS[params.action];
  if (targetList) {
    if (!targetList.categories.includes(category)) {
      return {
        error: `${params.action} does not exist on this section. It is available on: `
          + `${targetList.categories.join(', ')}.`,
      };
    }
    let path = targetList.path(category, targetId);
    if (params.action === 'candidate_endpoints' && params.search) {
      path += `?q=${encodeURIComponent(params.search)}`;
    }
    return apiGet(path);
  }

  // The multi-tool form of run, status and results. Handled before the switch because it is the
  // same three route shapes repeated, and because a partial failure has to be reported per tool
  // rather than thrown: a run that started two of three scanners and then threw would leave the
  // caller believing none of them started.
  const MULTI_ACTIONS = { run: 'scan', status: 'status', results: 'results' };
  const many = Array.isArray(params.tools) && params.tools.length > 0
    ? [...new Set(params.tools)] : null;
  if (many) {
    if (!MULTI_ACTIONS[params.action]) {
      return {
        error: `tools is only accepted by run, status and results. ${params.action} acts on one `
          + 'tool at a time. Use eligibility with no tool to cover the whole section.',
      };
    }
    const strangers = many.filter((t) => !tools.includes(t));
    if (strangers.length > 0) {
      return { error: `${strangers.join(', ')} is not a ${category} scanner. ${category} has: ${tools.join(', ')}.` };
    }
    const results = {};
    for (const tool of many) {
      const segment = MULTI_ACTIONS[params.action];
      const url = `/${category}/${targetId}/${tool}/${segment}`;
      try {
        const answer = params.action === 'run' ? await startScan(url) : await apiGet(url);
        results[tool] = params.action === 'results' ? shapeResults(answer, params, tool) : answer;
      } catch (error) {
        // Recorded against the tool rather than thrown, so the reply says WHICH tool did not start.
        // A thrown error here would be read as "the run failed" for all of them.
        results[tool] = { error: String(error && error.message ? error.message : error) };
      }
    }
    const failed = Object.entries(results).filter(([, r]) => r && (r.error || r.skipped)).map(([t]) => t);
    return {
      tools: many,
      action: params.action,
      results,
      not_started: failed.length > 0 ? failed : undefined,
      note: params.action === 'run'
        ? 'Each tool runs over its own selection and its own eligibility, so the three coverage '
          + 'numbers are three different numbers. Poll with action status and tools, and read '
          + 'eligible per tool before reporting what was covered. A tool listed in not_started '
          + 'never ran, for the reason in its reply, which is not the same as finding nothing.'
        : 'One reply per tool. Compare them rather than merging them: a tool that cannot reach an '
          + 'insertion point reports nothing about it, and that silence looks identical to clean.',
    };
  }

  switch (params.action) {
    case 'option_reference': {
      const registry = await apiGet(`/${category}/tools`);
      const tools = (registry.tools || []).filter((t) => !params.tool || t.key === params.tool);
      return {
        tools: tools.map((t) => ({
          tool: t.key,
          name: t.name,
          insertion_points_it_can_reach: t.insertion_points,
          limitation: t.limitation || undefined,
          groups: t.groups,
          options: t.options,
          // Named so an agent does not waste a round trip trying to set one and getting a 400.
          flags_the_framework_sets: t.owned_flags,
        })),
      };
    }

    case 'eligibility': {
      const wanted = params.tool ? [params.tool] : tools;
      const reports = await Promise.all(
        wanted.map((tool) => apiGet(`/${category}/${targetId}/${tool}/status`)
          .catch((err) => ({ tool, unreadable: err.message }))),
      );
      return {
        tools: reports.map((r) => (r.unreadable ? { tool: r.tool, error: r.unreadable } : {
          tool: r.tool,
          eligible: r.eligibility?.eligible ?? 0,
          total: r.eligibility?.total ?? 0,
          can_reach: r.eligibility?.reachable || [],
          cannot_reach: r.eligibility?.unreachable || [],
          nothing_to_test: r.eligibility?.nothing_to_test,
          skipped_by_insertion_point: r.eligibility?.skipped_by_point || {},
          blinded_by_current_settings: r.eligibility?.blinded || {},
          limitation: r.eligibility?.limitation || undefined,
        })),
        note: 'cannot_reach vectors are never sent. A tool reporting no findings says nothing '
          + 'about them.',
      };
    }

    case 'settings': {
      if (!params.tool) return { error: 'tool is required for settings.' };
      return apiGet(`/${category}/${targetId}/${params.tool}/settings`);
    }

    case 'save_settings': {
      if (!params.tool) return { error: 'tool is required for save_settings.' };
      if (!params.settings) return { error: 'settings is required for save_settings.' };
      return apiPost(`/${category}/${targetId}/${params.tool}/settings`, {
        settings: params.settings,
        replace: params.replace === true,
      });
    }

    // Section settings belong to the SECTION, not to a tool, so they take no tool argument. They
    // were unreachable from here until this existed: REcollapse declares
    // RequiresSectionSetting: "listeningWebhookURL", so with no way to set it every vector was
    // reported skipped and eligibility read 0 of 53 with nothing an agent could do about it.
    //
    // Still the canonical store after the SSRF section was reshaped. The webhook now also appears as
    // three options on REcollapse's own settings, because it belongs to that one tool and the UI puts
    // it on that tool's Config; the server proxies those keys to and from HERE, so the two views can
    // never disagree.
    case 'section_settings':
      return apiGet(`/${category}/${targetId}/section-settings`);

    case 'save_section_settings': {
      if (!params.settings) return { error: 'settings is required for save_section_settings.' };
      // The server REPLACES this store wholesale, so a merge has to happen here or setting one half
      // of the webhook pair would silently delete the other half.
      let merged = params.settings;
      if (params.replace !== true) {
        const current = await apiGet(`/${category}/${targetId}/section-settings`);
        merged = { ...((current && current.settings) || {}), ...params.settings };
      }
      for (const [key, value] of Object.entries(merged)) {
        if (value === null) delete merged[key];
      }
      return apiPost(`/${category}/${targetId}/section-settings`, { settings: merged });
    }

    case 'run': {
      if (!params.tool) return { error: 'tool is required for run.' };
      return startScan(`/${category}/${targetId}/${params.tool}/scan`);
    }

    case 'status': {
      if (!params.tool) return { error: 'tool is required for status.' };
      return apiGet(`/${category}/${targetId}/${params.tool}/status`);
    }

    case 'results': {
      if (!params.tool) return { error: 'tool is required for results.' };
      const data = await apiGet(`/${category}/${targetId}/${params.tool}/results`);
      return shapeResults(data, params, params.tool);
    }

    case 'triage': {
      if (!params.finding_id) return { error: 'finding_id is required for triage.' };
      if (!params.triage) return { error: 'triage is required.' };
      return apiPost(`/${category}/finding/${params.finding_id}/triage`, { triage: params.triage });
    }

    default:
      return { error: `unknown action: ${params.action}` };
  }
}

// One pair per section. The schema differs only in which tool names are valid, and the handler is
// the same code, because the API routes are the same shape under a different prefix.
const XSS_TOOLS = ['dalfox', 'domdig', 'xssfuzz'];
const SQLI_TOOLS = ['sqlmap', 'ghauri', 'sqlidetector'];
const CACHE_TOOLS = ['wcvs', 'cacheboom'];
const CMDI_TOOLS = ['commix', 'sstimap', 'tinja'];
const REDIRECT_TOOLS = ['nuclei-dast', 'recollapse', 'ssrfmap'];
const LFI_TOOLS = ['lfimap', 'lfihunt'];
const SMUGGLING_TOOLS = ['smugglex', 'http2smugl'];
const BYPASS_TOOLS = ['nomore403', 'forbidden'];
const GRAPHQL_TOOLS = ['graphql-cop', 'clairvoyance', 'graphw00f'];
const LEAK_TOOLS = ['snallygaster', 'mantra', 'trufflehog'];
const GIT_TOOLS = ['git-dumper', 'gittools'];
const MISC_TOOLS = ['upload-bypass', 'jwt-tool', 'pphack'];

// Only the sections that HAVE a Targets tab get its actions. Adding them to the shared enum would
// advertise found_jwts on manage_xss and eleven other places it means nothing.
const manageXSSSchema = buildSchema(XSS_TOOLS);
const manageSQLiSchema = buildSchema(SQLI_TOOLS);
const manageCacheSchema = buildSchema(CACHE_TOOLS);
const manageCmdiSchema = buildSchema(CMDI_TOOLS);
const manageRedirectSchema = buildSchema(REDIRECT_TOOLS, [],
  'Here that is the SSRF webhook, which only REcollapse needs: both listeningWebhookURL and ' +
  'resultsWebhookURL, also reachable through settings with tool "recollapse". ');
const manageLfiSchema = buildSchema(LFI_TOOLS);
const manageSmugglingSchema = buildSchema(SMUGGLING_TOOLS);
const manageBypassSchema = buildSchema(BYPASS_TOOLS, ['candidate_endpoints', 'denied_endpoints']);
const manageGraphqlSchema = buildSchema(GRAPHQL_TOOLS, ['candidate_endpoints', 'known_endpoints']);
const manageLeakSchema = buildSchema(LEAK_TOOLS, ['candidate_endpoints']);
const manageGitSchema = buildSchema(GIT_TOOLS, ['candidate_endpoints', 'git_endpoints']);
const manageMiscSchema = buildSchema(MISC_TOOLS, ['upload_candidates', 'found_jwts']);

// The same twelve sections keyed by the category segment their routes live under, exported so other
// tools can walk them without keeping a second copy. requestflows.js needs it to find a finding by
// id: /{category}/{target}/{tool}/results is the only route that returns a finding's raw request,
// and there is no route that resolves a finding id on its own, so a search has to know every
// (category, tool) pair that exists. A duplicated list would drift the first time a tool is added
// here and the finding lookup would then quietly stop finding that tool's results.
const VECTOR_SECTIONS = {
  xss: XSS_TOOLS,
  sqli: SQLI_TOOLS,
  cmdi: CMDI_TOOLS,
  'redirect-ssrf': REDIRECT_TOOLS,
  lfi: LFI_TOOLS,
  cache: CACHE_TOOLS,
  smuggling: SMUGGLING_TOOLS,
  'access-bypass': BYPASS_TOOLS,
  graphql: GRAPHQL_TOOLS,
  'sensitive-leak': LEAK_TOOLS,
  'exposed-git': GIT_TOOLS,
  misc: MISC_TOOLS,
};

const manageXSS = (params) => manageVectorTools('xss', XSS_TOOLS, params);
const manageSQLi = (params) => manageVectorTools('sqli', SQLI_TOOLS, params);
const manageCache = (params) => manageVectorTools('cache', CACHE_TOOLS, params);
const manageCmdi = (params) => manageVectorTools('cmdi', CMDI_TOOLS, params);
const manageRedirect = (params) => manageVectorTools('redirect-ssrf', REDIRECT_TOOLS, params);
const manageLfi = (params) => manageVectorTools('lfi', LFI_TOOLS, params);
const manageSmuggling = (params) => manageVectorTools('smuggling', SMUGGLING_TOOLS, params);
const manageBypass = (params) => manageVectorTools('access-bypass', BYPASS_TOOLS, params);
const manageGraphql = (params) => manageVectorTools('graphql', GRAPHQL_TOOLS, params);
const manageLeak = (params) => manageVectorTools('sensitive-leak', LEAK_TOOLS, params);
const manageGit = (params) => manageVectorTools('exposed-git', GIT_TOOLS, params);
const manageMisc = (params) => manageVectorTools('misc', MISC_TOOLS, params);

module.exports = {
  VECTOR_SECTIONS,
  manageXSSSchema, manageXSS,
  manageSQLiSchema, manageSQLi,
  manageCacheSchema, manageCache,
  manageCmdiSchema, manageCmdi,
  manageRedirectSchema, manageRedirect,
  manageLfiSchema, manageLfi,
  manageSmugglingSchema, manageSmuggling,
  manageBypassSchema, manageBypass,
  manageGraphqlSchema, manageGraphql,
  manageLeakSchema, manageLeak,
  manageGitSchema, manageGit,
  manageMiscSchema, manageMisc,
};
