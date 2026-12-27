const crypto = require('crypto');
const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');
const { SSEServerTransport } = require('@modelcontextprotocol/sdk/server/sse.js');
const { StreamableHTTPServerTransport } = require('@modelcontextprotocol/sdk/server/streamableHttp.js');
const { hostHeaderValidation } = require('@modelcontextprotocol/sdk/server/middleware/hostHeaderValidation.js');
const express = require('express');
const { getPool, query } = require('./db');
const {
  runWithPrincipal,
  getCurrentPrincipal,
  checkToolCapability,
  isWriteToolCall,
  isUntrustedReconTool,
  UNTRUSTED_RECON_BOUNDARY,
  validateMcpDatabasePosture,
  authenticateHttpRequest,
  assertTargetAccessForPrincipal,
} = require('./security');
const { registerOAuthRoutes } = require('./oauth');
const { recordCalls } = require('./assistantEvents');
const { createSessionStore } = require('./sessions');
const { refreshSettings, TURNED_OFF } = require('./mcpSettings');
const { toolSetFrom, inToolSet, toolSetNote } = require('./toolSets');

// Existing query tools
const { listTargetsSchema, listTargets, getTargetSummarySchema, getTargetSummary, getScanStatusSchema, getScanStatus } = require('./tools/targets');
const { querySubdomainsSchema, querySubdomains, queryCompanyDomainsSchema, queryCompanyDomains, queryNetworkRangesSchema, queryNetworkRanges } = require('./tools/subdomains');
const { queryLiveServersSchema, queryLiveServers, queryTargetUrlsSchema, queryTargetUrls } = require('./tools/servers');
const { queryNucleiFindingsSchema, queryNucleiFindings, getNucleiFindingSummarySchema, getNucleiFindingSummary, getScanResultsSchema, getScanResults, queryTechnologiesSchema, queryTechnologies } = require('./tools/findings');
const { queryDnsRecordsSchema, queryDnsRecords, queryDiscoveredIpsSchema, queryDiscoveredIps } = require('./tools/network');
const { findHighValueTargetsSchema, findHighValueTargets, searchAllSchema, searchAll } = require('./tools/analysis');

// New tools
const { addTargetSchema, addTarget, deleteTargetSchema, deleteTarget, activateTargetSchema, activateTarget, getTargetScansSchema, getTargetScans, updateRoiScoreSchema, updateRoiScore, deleteTargetUrlSchema, deleteTargetUrl } = require('./tools/scope');
const { runScanSchema, runScan, checkScanStatusSchema, checkScanStatus, getScanHistorySchema, getScanHistory, cancelScanSchema, cancelScan, deleteScanSchema, deleteScan } = require('./tools/scans');
const { getToolOutputSchema, getToolOutput } = require('./tools/tooloutput');
const { runWildcardWorkflowSchema, runWildcardWorkflow, runCompanyWorkflowSchema, runCompanyWorkflow, runUrlWorkflowSchema, runUrlWorkflow, consolidateDataSchema, consolidateData, startAutoScanSchema, startAutoScan, getAutoScanSessionsSchema, getAutoScanSessions } = require('./tools/workflows');
const { getAttackSurfaceSchema, getAttackSurface, queryCloudAssetsSchema, queryCloudAssets, queryEndpointsSchema, queryEndpoints, queryParametersSchema, queryParameters, getScopeOverviewSchema, getScopeOverview, queryAttackSurfaceAssetsSchema, queryAttackSurfaceAssets } = require('./tools/recon');
const { manageManualCrawlSchema, manageManualCrawl, captureManualCrawlSchema, captureManualCrawl } = require('./tools/manualcrawl');
const { manageScopeRulesSchema, manageScopeRules } = require('./tools/scoperules');
const { manageNotesSchema, manageNotes } = require('./tools/notes');
const { manageGoalsSchema, manageGoals } = require('./tools/goals');
const { apiGet } = require('./api');
const { manageParamEnumSchema, manageParamEnum } = require('./tools/paramenum');
const { manageVectorSelectionSchema, manageVectorSelection } = require('./tools/vectorselection');
const { manageXSSSchema, manageXSS, manageSQLiSchema, manageSQLi, manageCacheSchema, manageCache, manageCmdiSchema, manageCmdi, manageRedirectSchema, manageRedirect, manageLfiSchema, manageLfi, manageSmugglingSchema, manageSmuggling, manageBypassSchema, manageBypass, manageGraphqlSchema, manageGraphql, manageLeakSchema, manageLeak, manageGitSchema, manageGit, manageMiscSchema, manageMisc } = require('./tools/vectortools');
const { manageFuzzSchema, manageFuzz } = require('./tools/fuzz');
const methodology = require('./tools/methodology');
const { manageToolConfigSchema, manageToolConfig, manageWordlistsSchema, manageWordlists,
  getArchiveHostsSchema, getArchiveHosts } = require('./tools/toolconfigs');
const { manageWildcardToolsSchema, manageWildcardTools } = require('./tools/wildcardtools');
const { manageCompanyToolsSchema, manageCompanyTools } = require('./tools/companytools');
const {
  queryAmassResultsSchema, queryAmassResults,
  listNucleiTemplatesSchema, listNucleiTemplates,
  populateBurpSchema, populateBurp,
  getTargetUrlScreenshotSchema, getTargetUrlScreenshot,
  manageDatabaseBundleSchema, manageDatabaseBundle,
  exportScanDataSchema, exportScanData,
  hackeroneScopeSchema, hackeroneScope,
  manageMcpConfigSchema, manageMcpConfig,
} = require('./tools/wildcard');
const {
  manageCompanyDomainsSchema, manageCompanyDomains,
  manageNetworkRangesSchema, manageNetworkRanges,
  queryCompanyEnumerationSchema, queryCompanyEnumeration,
  enrichCompanyAssetsSchema, enrichCompanyAssets,
} = require('./tools/company');
const { manageThreatModelSchema, manageThreatModel, manageThreatModelNotesSchema, manageThreatModelNotes } = require('./tools/threatmodel');
const { getDiscoveredEndpointsSchema, getDiscoveredEndpoints, manageAttackSurfaceAssetsSchema, manageAttackSurfaceAssets, manageClientIdentifiersSchema, manageClientIdentifiers } = require('./tools/urlresults');
const { manageIdentityPatternsSchema, manageIdentityPatterns, managePolicyAccessSchema, managePolicyAccess, manageRoleAccessSchema, manageRoleAccess, manageDiscretionaryAccessSchema, manageDiscretionaryAccess, getAuthzSummarySchema, getAuthzSummary } = require('./tools/authz');
const { manageAuthFlowsSchema, manageAuthFlows, manageAuthRecordingSchema, manageAuthRecording, manageSessionTokensSchema, manageSessionTokens, checkSessionTokensSchema, checkSessionTokens, manageSessionKeeperSchema, manageSessionKeeper } = require('./tools/authsessions');
const { getWafProbeSchemaSchema, getWafProbeSchema, configureWafProbeSchema, configureWafProbe, dryRunWafProbeSchema, dryRunWafProbe, runWafProbeSchema, runWafProbe, listWafProbeTargetsSchema, listWafProbeTargets, getWafProbeRunSchema, getWafProbeRun, getWafProbeStatusSchema, getWafProbeStatus, getWafProbeResultsSchema, getWafProbeResults, manageWafProbeSchema, manageWafProbe } = require('./tools/wafprobe');
const { consolidateEndpointsSchema, consolidateEndpoints, runEndpointScanSchema, runEndpointScan, getEndpointScanStatusSchema, getEndpointScanStatus, getEndpointScanResultsSchema, getEndpointScanResults, manageEndpointsSchema, manageEndpoints, queryConsolidatedEndpointsSchema, queryConsolidatedEndpoints } = require('./tools/endpoints');
const { manageAttackVectorsSchema, manageAttackVectors } = require('./tools/attackvectors');
const { findSubdomainTakeoverSchema, findSubdomainTakeover, findExposedPanelsSchema, findExposedPanels, findApiEndpointsSchema, findApiEndpoints, findInterestingResponsesSchema, findInterestingResponses, findSensitiveFilesSchema, findSensitiveFiles, compareScansSchema, compareScans, getScopeStatsSchema, getScopeStats, findUniqueHostsSchema, findUniqueHosts, queryByCidrSchema, queryByCidr, queryByTechStackSchema, queryByTechStack, searchGlobalSchema, searchGlobal } = require('./tools/bugbounty');
const { getSettingsSchema, getSettings, updateSettingsSchema, updateSettings, setApiKeySchema, setApiKey, deleteApiKeySchema, deleteApiKey, setAiApiKeySchema, setAiApiKey, deleteAiApiKeySchema, deleteAiApiKey, manageOobWebhookSchema, manageOobWebhook } = require('./tools/settings');
const { listAuthFlowsSchema, listAuthFlows, createAuthFlowSchema, createAuthFlow, updateAuthFlowSchema, updateAuthFlow, deleteAuthFlowSchema, deleteAuthFlow, getAuthFlowStepsSchema, getAuthFlowSteps, addAuthFlowStepSchema, addAuthFlowStep, updateAuthFlowStepSchema, updateAuthFlowStep, deleteAuthFlowStepSchema, deleteAuthFlowStep, replayAuthFlowStepSchema, replayAuthFlowStep, replayAuthFlowSchema, replayAuthFlow, classifyAuthFlowRefreshSchema, classifyAuthFlowRefresh, listAuthFlowCandidatesSchema, listAuthFlowCandidates, importAuthFlowFromCapturesSchema, importAuthFlowFromCaptures, buildRefreshFlowSchema, buildRefreshFlow } = require('./tools/authflows');
const { replayRequestSchema, replayRequest, manageRequestVersionsSchema, manageRequestVersions, manageRequestVariantsSchema, manageRequestVariants, manageDetectedFlowsSchema, manageDetectedFlows } = require('./tools/requestflows');
const { manageFlowDetectionSchema, manageFlowDetection, manageFlowConfigSchema, manageFlowConfig, getFlowMetricsSchema, getFlowMetrics } = require('./tools/flowdetection');
const { manageFlowBuilderSchema, manageFlowBuilder } = require('./tools/flowbuilder');
const { browseKnowledgeBaseSchema, browseKnowledgeBase, readKnowledgeFileSchema, readKnowledgeFile, searchKnowledgeBaseSchema, searchKnowledgeBase } = require('./tools/knowledgebase');
const { searchDocsSchema, searchDocs, readDocsSchema, readDocs } = require('./tools/docs');
const { getAttackPlaybookSchema, getAttackPlaybook } = require('./tools/attackplaybook');
const { getSessionRefreshPlaybookSchema, getSessionRefreshPlaybook } = require('./tools/sessionrefresh');
const { listWorkflowsSchema, listWorkflows, getWorkflowSchema, getWorkflow } = require('./tools/workflowbook');
const { manageAgentRolesSchema, manageAgentRoles } = require('./tools/roles');
const { manageContextSchema, manageContext } = require('./tools/context');

const guidance = require('./guidance');
const guidanceSession = require('./guidance/session');
const memory = require('./guidance/memory');
const roles = require('./roles');
const keepHunting = require('./guidance/keepHunting');
const huntCoverage = require('./guidance/coverage');

const pkg = require('../package.json');

const PORT = parseInt(process.env.MCP_PORT || '3001');
// Optional bearer token. When set (env MCP_AUTH_TOKEN), the /sse and /messages endpoints require
// it; when unset, they stay open (backwards-compatible with existing local setups).
const AUTH_TOKEN = process.env.MCP_AUTH_TOKEN || '';
// Hostnames the Host header may name (port-agnostic; env MCP_ALLOWED_HOSTS, comma-separated). This
// is the DNS-rebinding guard: without it any web page the user visits can rebind its own hostname to
// 127.0.0.1 and drive every tool through GET /sse, which the SDK transport does not check. Add your
// LAN IP or hostname here if a client reaches the server by something other than localhost.
const ALLOWED_HOSTS = (process.env.MCP_ALLOWED_HOSTS || 'localhost,127.0.0.1,[::1],mcp-server')
  .split(',').map((h) => h.trim().toLowerCase()).filter(Boolean);
// Ceiling on array elements plus object keys in one tool call's arguments (env
// MCP_MAX_TOOL_INPUT_ELEMENTS). The SDK counts them before zod runs and rejects the call above it.
// Unset, the SDK has no limit, and zod 3 builds one issue object per failing array element with no
// cap (GHSA-46jr-4wx8-v453, CVE-2023-54404). Measured on this image: one 4 MB POST of `[{},{},...]`
// to /messages ran a 2 GB heap out of memory; at 10000 the worst case is about 50 MB of heap and a
// 0.7 MB error. Big wordlists go through the `content` string field, which is one element however
// long it is.
const MAX_TOOL_INPUT_ELEMENTS = (() => {
  const n = Number(process.env.MCP_MAX_TOOL_INPUT_ELEMENTS);
  return Number.isInteger(n) && n >= 1 ? n : 10000;
})();
// Real registered-tool count, set by createServer() (see the server.tool wrapper below) so /health
// can't drift from the actual number the way a hardcoded constant did.
let toolCount = 0;

// Does this handler body read as "nothing found"? This is the quit signal: a run of these is the
// pattern that precedes giving up. CONSERVATIVE on purpose (the loud block must stay rare to mean
// anything): it fires only on clear emptiness, never on a rich read that merely contains one empty
// list. Operates on the handler's own parsed output, before any guidance is merged.
function isEmptyResult(parsed) {
  if (parsed === null) return true;
  if (Array.isArray(parsed)) return parsed.length === 0;
  if (typeof parsed !== 'object') return false;
  if (parsed.count === 0 || parsed.total === 0 || parsed.clean === true) return true;
  // A results-like array that is empty counts as empty ONLY when nothing else in the body carries
  // content, so get_scope_overview (targets[] plus rich counts) and get_target_summary (rich count
  // objects) are never mistaken for dead ends. A summary with total 0 is no content either.
  const RESULT_ARRAYS = ['results', 'findings', 'rows', 'endpoints', 'vectors', 'data', 'targets',
    'hits', 'items', 'threats', 'issues', 'matches'];
  for (const k of RESULT_ARRAYS) {
    if (Array.isArray(parsed[k]) && parsed[k].length === 0) {
      const richElsewhere = Object.keys(parsed).some((kk) => kk !== k && (
        (Array.isArray(parsed[kk]) && parsed[kk].length > 0) ||
        (parsed[kk] && typeof parsed[kk] === 'object' && !Array.isArray(parsed[kk]) && parsed[kk].total !== 0 &&
          Object.keys(parsed[kk]).length > 0)));
      if (!richElsewhere) return true;
    }
  }
  return false;
}

// Merge guidance into one tool result. Returns the envelope UNCHANGED whenever it cannot do this
// safely, which is most of the interesting cases.
//
// The wrapper sits at registration and therefore sees the MCP envelope, not the handler's own object,
// so the text has to be parsed back out, merged, and re-serialised. That is a JSON round trip per
// call and it is the price of not editing 140 handlers. The parse is unavoidable: the rule that a
// tool already answering with a guidance key keeps its own words cannot be checked on the text.
// Re-serialising rather than splicing the key into the original string is a CHOICE, and it has one
// consequence worth knowing: a JSON integer above 2^53 comes back rounded, so 12345678901234567890
// would be re-emitted as 12345678901234567000. Nothing served here produces one (ids are UUID
// strings and the only bigint column is content_length), which is why the simpler code won, but a
// future route returning epoch nanoseconds or a snowflake id would need the splice.
async function attachGuidance(toolName, params, extra, envelope, goalInfo) {
  // Envelope eligibility is checked BEFORE the per-tool lookup now, because two things ride this
  // hook: the per-tool guidance (entry, may be absent) and the always-on keep_hunting heartbeat
  // (never absent). The old code returned early when there was no entry, which is exactly the set of
  // tools - the entry-less ones and the EXEMPT knowledge-base reads - that still need the anti-quit
  // reframe. So the shape guards run first and the entry is optional.
  //
  // Only the single-text envelope every handler in this file returns is touched. isError is left
  // alone on purpose: the client reads that flag, and teaching over a failure is noise on top of a
  // problem the caller is already dealing with.
  if (!envelope || typeof envelope !== 'object' || envelope.isError) return envelope;
  if (!Array.isArray(envelope.content) || envelope.content.length !== 1) return envelope;
  const item = envelope.content[0];
  if (!item || item.type !== 'text' || typeof item.text !== 'string') return envelope;

  let parsed;
  try {
    parsed = JSON.parse(item.text);
  } catch (err) {
    // A handler that returned prose rather than JSON is not one of ours, and rewriting its answer
    // into a JSON wrapper would change the shape a caller is already parsing. Leave it.
    return envelope;
  }

  const isPlainObject = parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed);
  // A handler that already speaks for itself with a guidance key keeps all of its own words, and we
  // do not even add the heartbeat: the few tools that do this are the teaching tools themselves, and
  // a reframe stapled onto a lesson about not stopping would be noise.
  if (isPlainObject && Object.prototype.hasOwnProperty.call(parsed, 'guidance')) {
    if (!isUntrustedReconTool(toolName)) return envelope;
    const marked = { _security_boundary: UNTRUSTED_RECON_BOUNDARY, ...parsed };
    return { ...envelope, content: [{ ...item, text: JSON.stringify(marked, null, 2) }] };
  }

  const sessionId = guidanceSession.principalFor(extra, params);

  // Per-tool guidance (optional). The brief is consumed only now, once it is certain something is
  // going to be attached. Consuming it earlier would mark a tool as taught on a call that taught
  // nothing.
  const entry = guidance.lookup(toolName, params && params.action);
  let payload;
  if (entry) {
    const first = guidanceSession.firstBrief(sessionId, toolName);
    payload = first ? entry : guidance.compactLine(entry);
  }

  // The always-on keep-hunting reframe (never absent). This is the anti-premature-termination layer:
  // an engagement-scope reframe that every tool result carries, so it reaches the model unbidden on
  // the call where it is about to conclude a target is done. It is a SEPARATE field: it never
  // rewrites the handler's own result or the per-scan verdict (honesty-layer guard, keepHunting.js).
  //
  // Two tiers. The heartbeat is one rotating line on every result (constant low pressure). The LOUD
  // block (an object: reframe + verify-the-negative + three untried axes + next move + the
  // legitimate-pause carve-out) replaces it exactly when a "nothing left" conclusion is forming: a
  // terminal-prone summary/results tool returned an empty or clean body, OR this session has hit a
  // run of empty results (consecutiveEmpty >= 2). Conservative: one quiet call is normal, a run is
  // the signal, and a single productive result clears it.
  const rot = guidanceSession.nextHeartbeat(sessionId);
  const empty = isEmptyResult(parsed);
  const quit = guidanceSession.recordEmpty(sessionId, empty);
  // THE SOFT-DONE CASE, which structural emptiness cannot catch. whats_next (the advisor) never
  // returns an empty body: its advice array always carries at least the terminal note, so
  // isEmptyResult sees a rich object and stays quiet. But blocked and gaps both zero is the exact
  // SEMANTIC state in which "I am done on this target" gets concluded - every finite check the
  // advisor runs is satisfied. That is a floor, not a finish (the search space is unbounded), so it
  // has to trigger the loud block just as an empty scan does. Narrowed to this one tool because
  // blocked/gaps are its response shape and no other handler returns them; not fed into recordEmpty
  // because that counter means "a scan found nothing", a different thing from "the advisor is quiet".
  const softDone = toolName === 'whats_next' && isPlainObject &&
    parsed.blocked === 0 && parsed.gaps === 0;
  const loud = (keepHunting.TERMINAL_PRONE.has(toolName) && (empty || softDone)) || quit >= 2;
  const targetId = params && (params.target_id || params.targetId || params.scope_target_id);
  // THE HARD EXHAUSTION GATE rides the loud block. When a goal is active and a "nothing left"
  // conclusion is forming, read the hunt coverage (completed automated runs per required axis) and
  // attach it, so "done" is answered with X of Y axes completed and the exact commands still to
  // launch, not a feeling. Fetched ONLY at the loud moment and ONLY with an active goal, so an
  // ordinary call pays nothing and the no-goal / gate-off path is unchanged. fetchCoverage never
  // throws and fails closed (an unreadable coverage is NOT complete), so this cannot break a tool.
  let coverageFragment;
  if (loud && goalInfo && goalInfo.active) {
    coverageFragment = huntCoverage.coverageBlock(await huntCoverage.fetchCoverage(targetId));
  }
  const heartbeat = loud
    ? keepHunting.loudBlock(targetId, rot, goalInfo && goalInfo.active, coverageFragment)
    : keepHunting.heartbeat(rot);

  // Guidance and the heartbeat go FIRST. A caller that reads the head of a five hundred line result
  // should still see them; appended, they are the thing most likely to be scrolled past or clipped.
  const head = {};
  if (isUntrustedReconTool(toolName)) {
    head._security_boundary = UNTRUSTED_RECON_BOUNDARY;
  }
  if (payload) head.guidance = payload;
  if (heartbeat) head.keep_hunting = heartbeat;
  // Role hint rides every eligible result like the heartbeat, derived from the tool's guidance step.
  // No-ops (null) when there is no entry, or the step is Any/Configuration, or no role owns the step.
  if (entry && entry.step) {
    const roleHint = roles.hintForStep(entry.step);
    if (roleHint) head.role_hint = roleHint;
  }
  // The goal line rides every result once the layer is on (goalInfo defined): the loop's north star,
  // or the NO GOAL SET reminder. A result that already speaks with its own guidance key returned
  // early above, so this only lands on ordinary results.
  if (goalInfo) head.goal = goalLine(goalInfo.active, targetId);

  const merged = isPlainObject
    ? { ...head, ...parsed }
    : { ...head, result: parsed };

  const outText = JSON.stringify(merged, null, 2);
  // Ledger metering (FLOOR, server-output-only). Fail-open: metering must never break a tool.
  // The head fields ride every result and are tiered by what they ARE (keep_hunting/role_hint are
  // PERMANENT, goal is SCOPE_TARGET, guidance is STRATEGY) via recordHead, which keeps them out of
  // byTool so forgetWhere never evicts them; the remaining body bytes are the tool's own output and
  // are tiered by the tool's domain. Splitting this way is what makes by_tier reflect the real cost.
  try {
    const topic = guidance.DOMAIN_OF[toolName] || 'other';
    let headChars = 0;
    for (const field of Object.keys(head)) {
      const c = JSON.stringify(head[field]).length;
      headChars += c;
      guidanceSession.recordHead(sessionId, { tier: memory.tierOfHead(field), topic, chars: c });
    }
    const bodyChars = Math.max(0, outText.length - headChars);
    guidanceSession.recordOut(sessionId, {
      tier: memory.tierOfTool(toolName), topic, tool: toolName, chars: bodyChars });
  } catch (err) { /* fail-open */ }
  return { ...envelope, content: [{ ...item, text: outText }] };
}

// === the per-target GOAL gate =====================================================================
// A goal is the sanctioned objective a hunt converges on, and the one legitimate finish line the
// never-give-up layer otherwise lacks. GOAL_GATE decides enforcement: 'hard' (default) refuses
// hunt-initiating tools until the target has an active goal, 'soft' only reminds, 'off' disables the
// whole goal layer. It is read from the ENVIRONMENT on purpose: the gate must be operator-controlled,
// so the AI driving this server cannot turn it off to bypass itself.
const GATE_MODE = (() => {
  const m = String(process.env.GOAL_GATE || 'hard').toLowerCase();
  return (m === 'soft' || m === 'off') ? m : 'hard';
})();

// Tools that SEND offensive traffic at the target. ALWAYS_HUNT are hunt-starts whatever the action;
// HUNT_ACTIONS only send on the actions named, so their list/results/status/settings reads stay open
// (the gate must never block reading a scan you already ran). Everything not listed - recon, reads,
// replay_request, manage_goals, the session tools - is never gated. A test checks that every action
// here exists, because a name that does not match gates nothing and nobody notices.
const ALWAYS_HUNT = new Set(['run_scan', 'run_url_workflow', 'run_wildcard_workflow',
  'run_company_workflow', 'start_auto_scan', 'run_endpoint_scan', 'run_waf_probe',
  'enrich_company_assets']);
const HUNT_ACTIONS = {
  manage_fuzz: ['run'],
  manage_xss: ['run'],
  manage_sqli: ['run'],
  manage_cmdi: ['run'],
  manage_redirect: ['run'],
  manage_lfi: ['run'],
  manage_cache: ['run'],
  manage_smuggling: ['run'],
  manage_access_bypass: ['run'],
  manage_graphql: ['run'],
  manage_sensitive_leak: ['run'],
  manage_exposed_git: ['run'],
  manage_misc: ['run'],
  manage_flow_detection: ['run'],
  manage_detected_flows: ['run'],
  manage_flow_builder: ['replay', 'replay_step'],
  manage_attack_vectors: ['probe_reflection'],
};

function isHuntAction(toolName, params) {
  if (ALWAYS_HUNT.has(toolName)) return true;
  const action = params && typeof params.action === 'string' ? params.action : '';
  if (!(HUNT_ACTIONS[toolName] || []).includes(action)) return false;
  // A detected flow runs dry unless the call says otherwise.
  return toolName !== 'manage_detected_flows' || params.dry_run === false;
}

// The refusal a hard gate returns INSTEAD of running the tool. NON-isError on purpose: it is not a
// crash, it is actionable data (go set a goal), so the client does not flag it red and the guidance
// layer still rides it. The handler never runs, so no traffic leaves.
function goalGateRefusal(toolName, targetId) {
  return { content: [{ type: 'text', text: JSON.stringify({
    error: 'NO_ACTIVE_GOAL',
    refusal: `${toolName} sends live traffic at the target, but no goal is active for it. Hunting is `
      + 'gated until the engagement has a defined, PoC-backed objective to converge on.',
    target_id: targetId,
    next: 'manage_goals action:"create" with a GIVEN/WHEN/THEN success_criteria, then manage_goals '
      + 'action:"activate". Then re-run this tool.',
    gate: 'GOAL_GATE=hard (operator-controlled; soft only reminds, off disables).',
  }, null, 2) }] };
}

// The goal line that rides every result once the layer is on: the loop's north star. A null active
// goal is the NO GOAL SET reminder. Kept short; the full goal is read with manage_goals.
function goalLine(active, targetId) {
  if (!active) {
    return { status: 'NO GOAL SET', target_id: targetId,
      message: 'No active goal on this target. Set one with manage_goals before hunting; the loop '
        + 'needs an objective to converge on, and it is the one legitimate finish line.' };
  }
  const crit = typeof active.success_criteria === 'string' ? active.success_criteria : '';
  return {
    status: active.status,
    title: active.title,
    vuln_class: active.vuln_class || undefined,
    asset_scope: active.asset_scope || undefined,
    success_criteria: crit.length > 300 ? `${crit.slice(0, 300)} ...` : crit,
    requires_poc: active.requires_poc,
    note: 'The loop converges on THIS. It is reached only when captured artifacts prove the '
      + 'success_criteria (propose then verify) AND the operator signs off to met; you can never set '
      + 'met yourself. blocked==0 && gaps==0, or any "nothing left" feeling, is NOT done while this is '
      + 'unmet.',
  };
}

// Short-TTL cache for the per-call goal-gate read. Every hunting tool call reads /goals/{target}; under
// a fleet of tight-looping agents that is the single biggest amplifier of the shared Go DB pool.
// Caching the active goal per target for a couple of seconds collapses those repeated reads while
// keeping gate staleness tiny, and manage_goals bypasses plus invalidates it so a set or activated goal
// is seen at once. Only successful reads are cached, so a transient error never sticks as "no goal".
const GOAL_CACHE_TTL_MS = 2000;
const goalCache = new Map(); // targetId -> { active, at }
// Test hook: clear the goal-gate cache so a test that mutates the stubbed backend between cases is not
// served a stale entry within the TTL. Not used in production (the TTL + manage_goals invalidation
// cover real mutations).
function _resetGoalCache() { goalCache.clear(); }

// Wrap one handler so its result carries guidance, enforces the goal gate, and carries the goal line.
// Nothing here is allowed to change whether the tool WORKS: a throw from the guidance layer returns
// the untouched envelope, and a throw from the tool itself propagates exactly as it did before. The
// one new behaviour that CAN stop a tool is the hard goal gate, and only for hunt-initiating tools
// with no active goal, and only by returning a non-error pointer instead of running them.
function teach(toolName, handler) {
  return async (params, extra) => {
    const targetId = params && (params.target_id || params.targetId || params.scope_target_id);
    const principal = getCurrentPrincipal();

    // 1. Enforce scoped Bearer token capability profile (mcp:read / mcp:hunt / mcp:secrets)
    if (principal) {
      const cap = checkToolCapability(principal, toolName, params);
      if (!cap.allowed) {
        return {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ error: cap.error, message: cap.message }, null, 2) }],
        };
      }
      // 2. Every target the call names must exist and be open to the caller, before direct DB queries or API calls.
      const named = params && Array.isArray(params.scope_target_ids) ? params.scope_target_ids : [];
      for (const id of targetId ? [targetId, ...named] : named) {
        const acl = await assertTargetAccessForPrincipal(principal, id, query, isWriteToolCall(toolName, params));
        if (!acl.allowed) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ error: acl.error, message: acl.message, target_id: id }, null, 2) }],
          };
        }
      }
    }

    // The per-target goal layer. Fetch the active goal once (reused by the gate and the goal line).
    // Fail-open on a read error: a goals-check glitch must not block real testing, and the soft
    // reminder still rides. undefined goalInfo means the layer is off or there is no target in scope.
    let goalInfo;
    if (GATE_MODE !== 'off' && targetId) {
      // A goals mutation must be seen at once, so manage_goals bypasses and clears the cache.
      const mutatesGoal = toolName === 'manage_goals';
      let active = null;
      const now = Date.now();
      const cached = mutatesGoal ? null : goalCache.get(targetId);
      if (cached && (now - cached.at) < GOAL_CACHE_TTL_MS) {
        active = cached.active;
      } else {
        try {
          const body = await apiGet(`/goals/${targetId}`);
          active = body && body.active_goal ? body.active_goal : null;
          if (!mutatesGoal) {
            if (goalCache.size > 1000) goalCache.clear();
            goalCache.set(targetId, { active, at: now });
          }
        } catch (err) { active = null; }
      }
      if (mutatesGoal) goalCache.delete(targetId);
      goalInfo = { active };
      // HARD gate: a hunt-initiating tool with no active goal is refused WITHOUT running the handler,
      // so no traffic leaves. The refusal still rides the guidance + goal line (hence attachGuidance).
      if (GATE_MODE === 'hard' && !active && isHuntAction(toolName, params)) {
        const refusal = goalGateRefusal(toolName, targetId);
        try { return await attachGuidance(toolName, params, extra, refusal, goalInfo); }
        catch (err) { return refusal; }
      }
    }

    const envelope = await handler(params, extra);
    // Eviction path 1: an explicit target switch clears SCOPE_TARGET + STRATEGY (keeps PERMANENT) and
    // primes a handoff. ONLY activate_target is treated as a switch; a targetless or differing-target
    // ordinary call is never a switch. Fail-open.
    if (toolName === 'activate_target' && !(envelope && envelope.isError)) {
      try {
        guidanceSession.switchTarget(guidanceSession.principalFor(extra, params), params && params.target_id);
      } catch (err) { /* fail-open */ }
    }
    try {
      return await attachGuidance(toolName, params, extra, envelope, goalInfo);
    } catch (err) {
      console.error(`[MCP] guidance failed for ${toolName}, returning result unchanged:`, err && err.message);
      return envelope;
    }
  };
}

function createServer(toolSet = 'all') {
  const server = new McpServer({
    name: 'ars0n-framework',
    version: pkg.version,
  }, { maxToolInputElements: MAX_TOOL_INPUT_ELEMENTS, instructions: toolSetNote(toolSet) });

  // ONE change point for all 140 registrations, not 140 edits.
  //
  // Every server.tool call below has the same four-argument shape, so replacing server.tool reaches
  // every one of them, including the four that tools/methodology.js registers on its own. This
  // assignment already existed to keep the /health tool count honest; guidance rides the same hook.
  // Editing the call sites by hand would have been an enormous diff that drifts the first time
  // someone adds a tool and copies a neighbour that was never wrapped.
  //
  // WRAPPED BY POSITION, NOT BY ARITY. The SDK's tool() is overloaded: (name, cb),
  // (name, description, cb), (name, schema, cb), (name, description, schema, cb), and the variants
  // that take annotations. Every call below uses the four argument form, but a signature fixed at
  // four would hand registerTool a handler in the schema slot the day someone registers a tool
  // without a description, and the failure would be at call time rather than at registration. The
  // callback is always last, so that is what gets replaced and everything else is forwarded
  // untouched.
  let count = 0;
  const registerTool = server.tool.bind(server);
  server.tool = (...args) => {
    count += 1;
    // A tool outside the set is not registered at all, so it cannot be called by name either.
    if (!inToolSet(toolSet, args[0])) return undefined;
    const last = args.length - 1;
    if (typeof args[0] === 'string' && typeof args[last] === 'function') {
      args[last] = recordCalls(args[0], teach(args[0], args[last]));
    }
    return registerTool(...args);
  };

  // ============================================================
  // SCOPE & OVERVIEW (existing)
  // ============================================================
  server.tool('list_targets', 'List scope targets (Company, Wildcard, URL), newest first, with an optional type filter and name search', listTargetsSchema.shape, async (params) => {
    const result = await listTargets(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_target_summary', 'Get overview of a target: asset counts, scan counts, last activity', getTargetSummarySchema.shape, async (params) => {
    const result = await getTargetSummary(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_scan_status', 'Get status of all scans for a target (what tools have run, their status)', getScanStatusSchema.shape, async (params) => {
    const result = await getScanStatus(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // ============================================================
  // SUBDOMAIN & DOMAIN DATA (existing)
  // ============================================================
  server.tool('query_subdomains', 'Search consolidated subdomains for a Wildcard target with optional pattern filter', querySubdomainsSchema.shape, async (params) => {
    const result = await querySubdomains(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('query_company_domains', 'List discovered company domains from Company workflow', queryCompanyDomainsSchema.shape, async (params) => {
    const result = await queryCompanyDomains(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('query_network_ranges', 'List consolidated network ranges (CIDR blocks) with ASN and organization data', queryNetworkRangesSchema.shape, async (params) => {
    const result = await queryNetworkRanges(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // ============================================================
  // LIVE INFRASTRUCTURE (existing)
  // ============================================================
  server.tool('query_live_servers', 'Search live web servers discovered via IP/port scans, filter by technology/status/keyword', queryLiveServersSchema.shape, async (params) => {
    const result = await queryLiveServers(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('query_target_urls', 'Search target URLs with filters for status code, technology, SSL issues, ROI score', queryTargetUrlsSchema.shape, async (params) => {
    const result = await queryTargetUrls(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // ============================================================
  // SCAN RESULTS & FINDINGS (existing)
  // ============================================================
  server.tool('query_nuclei_findings', 'Search Nuclei vulnerability findings with filtering. Use min_severity="medium" to get medium, high, and critical. Parses JSON finding data for structured results.', queryNucleiFindingsSchema.shape, async (params) => {
    const result = await queryNucleiFindings(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_nuclei_finding_summary', 'Get a severity-grouped summary of all Nuclei findings for a target. Returns counts and details grouped by critical/high/medium/low/info.', getNucleiFindingSummarySchema.shape, async (params) => {
    const result = await getNucleiFindingSummary(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_scan_results', 'Get raw scan results for any specific tool (amass, subfinder, nuclei, etc.)', getScanResultsSchema.shape, async (params) => {
    const result = await getScanResults(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('query_technologies', 'List all unique technologies detected across target URLs', queryTechnologiesSchema.shape, async (params) => {
    const result = await queryTechnologies(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // ============================================================
  // NETWORK & DNS (existing)
  // ============================================================
  server.tool('query_dns_records', 'Query DNS records from an Amass scan by record type', queryDnsRecordsSchema.shape, async (params) => {
    const result = await queryDnsRecords(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('query_discovered_ips', 'List discovered live IPs from an IP/port scan', queryDiscoveredIpsSchema.shape, async (params) => {
    const result = await queryDiscoveredIps(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // ============================================================
  // ANALYSIS (existing)
  // ============================================================
  server.tool('find_high_value_targets', 'Find URLs with high ROI scores, SSL issues, or interesting technologies (Jenkins, Swagger, etc.)', findHighValueTargetsSchema.shape, async (params) => {
    const result = await findHighValueTargets(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('search_all', 'Full-text search across subdomains, URLs, company domains, and Nuclei findings for a single target', searchAllSchema.shape, async (params) => {
    const result = await searchAll(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // ============================================================
  // SCOPE MANAGEMENT (new)
  // ============================================================
  server.tool('add_target', 'Add a new scope target (Company, Wildcard, or URL)', addTargetSchema.shape, async (params) => {
    const result = await addTarget(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('delete_target', 'Delete a scope target and all its associated data', deleteTargetSchema.shape, async (params) => {
    const result = await deleteTarget(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('activate_target', 'Set a scope target as the active target', activateTargetSchema.shape, async (params) => {
    const result = await activateTarget(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_target_scans', 'Get all scan records for a specific scope target', getTargetScansSchema.shape, async (params) => {
    const result = await getTargetScans(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('update_roi_score', 'Update the ROI score (0-100) of a target URL to prioritize it for bug bounty', updateRoiScoreSchema.shape, async (params) => {
    const result = await updateRoiScore(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('delete_target_url', 'Delete a target URL from the scope', deleteTargetUrlSchema.shape, async (params) => {
    const result = await deleteTargetUrl(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // ============================================================
  // SCAN EXECUTION (new)
  // ============================================================
  server.tool('run_scan', 'Run any individual scanning tool against a target. Tools: amass, subfinder, sublist3r, assetfinder, gau, ctl, gospider, subdomainizer, shuffledns, cewl, httpx, amass_intel, metabigor_company, securitytrails_company, censys_company, shodan_company, github_recon, cloud_enum, amass_enum_company, dnsx_company, katana_company, metadata, nuclei_screenshot, nuclei, katana_url, linkfinder_url, waybackurls, gau_url, gospider_url, ffuf_url, arjun, x8, ip_port_scan', runScanSchema.shape, async (params) => {
    const result = await runScan(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('check_scan_status', 'Check the status and progress of a specific running scan', checkScanStatusSchema.shape, async (params) => {
    const result = await checkScanStatus(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_scan_history', 'Get scan history for a specific tool and target', getScanHistorySchema.shape, async (params) => {
    const result = await getScanHistory(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('cancel_scan', 'Cancel a running scan: a metadata scan (omit tool), or any Wildcard discovery scan ' +
    '(amass, subfinder, sublist3r, assetfinder, gau, ctl, httpx, shuffledns, shufflednscustom, cewl, gospider, ' +
    'subdomainizer) by passing its tool, which marks it cancelled and kills its process where it runs',
  cancelScanSchema.shape, async (params) => {
    const result = await cancelScan(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('delete_scan', 'Delete one finished Wildcard discovery scan and its stored output, so the next ' +
    'subdomain merge cannot pick it up. Refused while the scan is running; cancel_scan it first. Re-run ' +
    'consolidate_data type:"subdomains" afterwards to drop its hosts from the merged list.',
  deleteScanSchema.shape, async (params) => {
    const result = await deleteScan(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // Reading what a discovery tool PRINTED, which nothing here could do. LinkFinder failed four times
  // against a live target with a usage message and the wrong argv both stored in its scan row, and
  // neither was reachable: check_scan_status wants a scan id the workflow does not hand back, and
  // most discovery status routes do not select stdout or stderr at all. This is the discovery
  // equivalent of the vector scanners' trace records.
  server.tool('get_tool_output', 'What a discovery scan actually ran and actually printed: the command with its credentials masked, stdout, stderr and error for one run, or every run a target has executed with a diagnosis on each. Use this when a tool produced no results and you need to know whether it failed, rejected its own arguments, or genuinely found nothing. Read-only: it runs nothing and re-runs nothing.', getToolOutputSchema.shape, async (params) => {
    const result = await getToolOutput(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // ============================================================
  // WORKFLOWS (new)
  // ============================================================
  server.tool('run_wildcard_workflow', 'Start one phase of the Wildcard recon workflow (subdomain discovery, consolidation, httpx probing, metadata, nuclei). Each phase reads what the one before it found, so wait for it to finish; the answer says what to wait for and which phase comes next.', runWildcardWorkflowSchema.shape, async (params) => {
    const result = await runWildcardWorkflow(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('run_company_workflow', 'Start one phase of the Company recon workflow (network discovery, IP port scan, domain discovery, consolidation, metadata, nuclei). Each phase reads what the one before it found, so wait for it to finish; the answer says what to wait for and which phase comes next.', runCompanyWorkflowSchema.shape, async (params) => {
    const result = await runCompanyWorkflow(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('run_url_workflow', 'Start one phase of the URL recon workflow (URL discovery, endpoint consolidation, endpoint validation, ffuf, parameter discovery, nuclei). Each phase reads what the one before it found, so wait for it to finish; the answer says what to wait for and which phase comes next.', runUrlWorkflowSchema.shape, async (params) => {
    const result = await runUrlWorkflow(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('consolidate_data', 'Run data consolidation for a target (subdomains, company_domains, network_ranges, endpoints, or attack_surface)', consolidateDataSchema.shape, async (params) => {
    const result = await consolidateData(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('start_auto_scan', 'Start the automatic scan of a Wildcard target: the server runs the whole Wildcard workflow in order. For URL and Company targets use run_url_workflow and run_company_workflow.', startAutoScanSchema.shape, async (params) => {
    const result = await startAutoScan(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_auto_scan_sessions', 'Get history of auto-scan sessions', getAutoScanSessionsSchema.shape, async (params) => {
    const result = await getAutoScanSessions(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // ============================================================
  // RECON DATA QUERIES (new)
  // ============================================================
  server.tool('get_attack_surface', 'Get complete attack surface overview for a target: subdomains, URLs, servers, technologies, nuclei findings, status codes', getAttackSurfaceSchema.shape, async (params) => {
    const result = await getAttackSurface(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('query_cloud_assets', 'Query discovered cloud assets (AWS, Azure, GCP) for a target', queryCloudAssetsSchema.shape, async (params) => {
    const result = await queryCloudAssets(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('query_endpoints', 'Query raw endpoints as the crawlers found them (katana, linkfinder, waybackurls, gau, gospider, ffuf). For the consolidated list with validation verdicts, use query_consolidated_endpoints instead.', queryEndpointsSchema.shape, async (params) => {
    const result = await queryEndpoints(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // --- The rest of the URL workflow, so nothing a human can do in it is out of reach ----------
  server.tool('manage_manual_crawl', 'Drive and read the manual crawl: start or stop a recording session, list sessions, and read the captures, the endpoints they produced, and the subset that looks like an authentication exchange. auth_candidates is the input to building an auth flow.', manageManualCrawlSchema.shape, async (params) => {
    const result = await manageManualCrawl(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_scope_rules', 'Author and read the scope rules for a target: the pattern-capable boundary that decides what the crawl records and what the scanners may contact. Supports exact hosts, whole subtrees, subdomains-only (*.example.com), substring and regex matches, and denies that beat every allow. Start with action:"syntax", and always action:"preview" a rule before adding it.', manageScopeRulesSchema.shape, async (params) => {
    const result = await manageScopeRules(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('capture_manual_crawl', 'Write observed requests into a manual crawl session, one at a time or in a batch. Separate from manage_manual_crawl because this adds traffic to the corpus that every later scan will act on.', captureManualCrawlSchema.shape, async (params) => {
    const result = await captureManualCrawl(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_param_enum', 'See and control which endpoints the hidden-parameter tools (Arjun, x8) scan. targets lists the valid endpoints grouped by HTTP verb; the rest select or deselect them per tool. The corpus is endpoints Validate confirmed are real, not every URL known, so read targets before running one of these scans.', manageParamEnumSchema.shape, async (params) => {
    const result = await manageParamEnum(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_vector_selection', 'See and control which attack vectors each vector-testing scanner runs against, per tool, across all twelve sections (xss, sqli, cmdi, redirect-ssrf, lfi, cache, smuggling, access-bypass, graphql, sensitive-leak, exposed-git, misc). The per-vector twin of manage_param_enum. IT RETURNS TWO COUNTS THAT ARE NOT THE SAME NUMBER, and collapsing them is how a scan gets misreported: selected is what the operator chose, and defaults to everything because selection is stored sparsely as deselections only; eligible is what the scan WILL ACTUALLY SEND, and is always smaller when the tool cannot reach an insertion point or a setting has it off. Measured on the reference target, Dalfox is selected for 215 vectors and sends to 78, so selected_but_unreachable is 137 vectors that are unknown rather than clean. Always quote eligible as coverage. Takes category explicitly rather than inferring it from the tool name: the route is category-prefixed, an unknown category 404s at the router, and a valid-but-wrong category returns 200 with data read through the wrong route, so a guess can be silently wrong. Selection is per tool, so deselecting a vector for sqlmap leaves Ghauri still scanning it, and tools: [...] sets several scanners in one call so a section cannot end up pointed at three different sets. select_only makes the selection EXACTLY the set you name and takes a grade or a reflection_status instead of ids, which is how "scan the vectors carrying the XSS label with all three XSS tools" becomes one call. Narrowing by grade leaves everything else UNTESTED rather than clean, including every vector the probe could not answer for.', manageVectorSelectionSchema.shape, async (params) => {
    const result = await manageVectorSelection(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_xss', 'Configure and run the XSS scanners (Dalfox, domdig, xssFuzz) against the unique attack vectors of this target. Settings live in the same server-side store the Config modal writes, so a change here is visible there and the other way round. Start with the eligibility action: only Dalfox can reach header, body, cookie and path insertion points, so a clean result from domdig or xssFuzz says nothing about the vectors they never sent. run, status and results take tools: ["dalfox","domdig","xssfuzz"] to act on all three in one call, each over its own selection and its own eligibility, so the three coverage numbers are three different numbers.', manageXSSSchema.shape, async (params) => {
    const result = await manageXSS(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_sqli', 'Configure and run the SQL injection scanners (sqlmap, Ghauri, SQLiDetector) against the unique attack vectors of this target. Settings live in the same server-side store the Config modal writes, so a change here is visible there and the other way round. sqlmap and Ghauri reach all five insertion points; SQLiDetector is query-only and matches database error messages, so what it reports is a lead to confirm rather than a confirmed injection. Start with the eligibility action.', manageSQLiSchema.shape, async (params) => {
    const result = await manageSQLi(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_cache', 'Configure and run the web cache scanners (Web Cache Vulnerability Scanner, CacheBoom) against this target. These test a URL rather than a parameter, so attack vectors sharing a URL are scanned once between them: read the eligibility action, whose scan_count is the number of URLs a run will actually scan. WCVS confirms poisoning by fetching the poisoned response back from the cache and returns both curl commands. CacheBoom deception is sound, but its poisoning check only proves the header was reflected, so those findings are marked unconfirmed. A WCVS run that reports no_cache_detected tested nothing and is not a clean result.', manageCacheSchema.shape, async (params) => {
    const result = await manageCache(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_cmdi', 'Configure and run the command injection and server-side template injection scanners (Commix, SSTImap, TInjA) against the unique attack vectors of this target. Coverage differs sharply: SSTImap reaches all five insertion points, TInjA reaches query, body and named headers only, and Commix reaches everything except custom headers, since it tests only user-agent, referer and host. Read the eligibility action first; vectors a tool cannot reach are reported as skipped with the reason rather than scanned and reported clean.', manageCmdiSchema.shape, async (params) => {
    const result = await manageCmdi(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_redirect', 'Configure and run the open redirect and SSRF tools (REcollapse framework SSRF/redirect probe, Nuclei DAST, and SSRFmap). REcollapse generates URL mutations around your configured OOB webhook (inherited automatically from Settings > OOB & Webhooks or overridden per target via section_settings), sends per-parameter canary payloads (including wildcard DNS sub-labels when supported by providers such as rs0n.io or Interactsh), and polls the results URL twice (20s settle + 3m delayed stored-SSRF re-poll). Nuclei DAST runs upstream response-based SSRF/redirect templates without needing a webhook. Start with eligibility.', manageRedirectSchema.shape, async (params) => {
    const result = await manageRedirect(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_lfi', 'Configure and run the local file inclusion tools (LFImap, LFIHunt). LFImap marks where the payload goes and reaches all five insertion points including a path segment, though a path result depends on the server as much as the application: Apache rejects an encoded slash and a literal ../ before either reaches the code. LFIHunt runs its batch scanner over a URL list and tests query parameters only, so it runs once per URL rather than once per vector. Most of both tools’ checks are PHP wrappers, so a target that is not PHP will correctly report nothing. Vectors a tool cannot reach are reported as skipped with the reason.', manageLfiSchema.shape, async (params) => {
    const result = await manageLfi(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_smuggling', 'Configure and run the request smuggling and desync scanners (smugglex, http2smugl). Neither tests a parameter: smuggling is a disagreement between the front-end and the back-end about where one request ends, so both scan a URL and every attack vector on a URL collapses into one scan. Read the eligibility action, whose scan_count is the number of URLs a run will actually scan. http2smugl needs an HTTPS target and refuses plain http, because given http it fails every probe, exits 0, and writes a report full of "indistinguishable" that reads exactly like a clean scan. Grade findings by their confidence: a result backed only by a connection timeout usually means the endpoint hangs on a malformed body rather than that it desyncs, and on a lab containing exactly one desync five separate smugglex checks reported it. Treat the check name as the probe that fired, not the class of the bug, and confirm by hand before reporting. smugglex findings of kind scan-incomplete mean checks errored and that URL is untested for them, which is not a clean result.', manageSmugglingSchema.shape, async (params) => {
    const result = await manageSmuggling(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_access_bypass', `Configure and run the 403 and access control bypass tools (nomore403, Forbidden). This section does NOT scan attack vectors: each tool carries its OWN hand-picked list of target URLs in its settings under the key "endpoints", one URL per line, set on the Targets tab. Set that before scanning or the tool has nothing to do, and the two lists are independent by design. the denied_endpoints action returns the URLs that ALREADY answered 401 or 403 to something an earlier tool sent, consolidated from the tables that record an HTTP status, and the candidate_endpoints action returns every endpoint this target has; both are there to make picking the list sane. Denied endpoints are the interesting ones for a bypass attempt. Both tools scan one URL per run. The hard part is false positives: a denial page served under status 200 is not a bypass, so leave nomore403 auto-calibration ON (measured, --no-calibrate took a clean report to three bypasses that did not exist) and leave Forbidden content-length filtering ON. Treat every reported bypass as a lead and confirm the response really contains what the 403 withheld.`, manageBypassSchema.shape, async (params) => {
    const result = await manageBypass(params);
    const guidance = await methodology.stepGuidance('access-bypass');
    return { content: [{ type: 'text', text: JSON.stringify({ ...result, methodology: guidance }, null, 2) }] };
  });

  server.tool('manage_graphql', 'Configure and run the GraphQL tools (graphql-cop, clairvoyance, graphw00f). Targets are NOT discovered: each tool carries its OWN list of GraphQL endpoints in its own settings, under the key "endpoints", one URL per line. Set that before scanning or the tool has nothing to do. The three lists are independent by design, so an endpoint added to one is invisible to the others. graphql-cop: four of its twelve checks generate load (alias overloading sends 101 aliases, plus batching, directive overloading and circular introspection) and are OFF unless enabled; a finding of kind not-tested means it decided the endpoint is not GraphQL and skipped everything, which is not a clean result. Its field-suggestions check probes inside __schema, so it under-reports on endpoints where introspection is disabled but suggestions are on. clairvoyance rebuilds a schema from error-message suggestions and is only worth running when introspection is DISABLED; a result of kind not-recovered means the server returned no suggestions, which is the technique failing rather than the schema being empty. graphw00f names the engine and links its GraphQL Threat Matrix entry; it outputs no CVEs.', manageGraphqlSchema.shape, async (params) => {
    const result = await manageGraphql(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_sensitive_leak', 'Configure and run the discovery tools for leaked data and secrets (snallygaster, Mantra, TruffleHog). Each tool carries its OWN list of target endpoints in its settings under the key "endpoints", one URL per line, set on the Targets tab; nothing is discovered automatically. snallygaster checks an endpoint for files people leave behind (.git, .env, .DS_Store, backups, private keys) and scans the SITE ROOT by default, which is the usual mistake, so point it at the directories the application actually lives in. Note its .env test only matches files containing APP_ENV= or DB_PASSWORD=, so its silence on .env is weak evidence. Mantra reads the JavaScript an endpoint serves and matches credential patterns, which is a lead rather than proof. TruffleHog has no URL source, so the framework fetches the endpoint and scans the body; its detectors parse what they match before reporting, and a VERIFIED result means it used the credential successfully and is graded critical. When snallygaster finds a .git, use manage_exposed_git.', manageLeakSchema.shape, async (params) => {
    const result = await manageLeak(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_exposed_git', 'Configure and run the exposed git recovery tools (git-dumper, GitTools). This is what happens AFTER discovery: run snallygaster first, and the git_endpoints action returns the directories where a version control directory has already been found, converted from the file snallygaster matched (.../.git/config) to the directory the tools need (.../). Targets are set per tool under the key "endpoints" on the Targets tab. Point them at the directory CONTAINING the .git, not at the .git itself. Both download the whole object store, so a secret committed and later deleted is recoverable and is graded critical when found. Neither tool exit code distinguishes success from failure, so a finding is only recorded when files actually came back.', manageGitSchema.shape, async (params) => {
    const result = await manageGit(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_misc', `Configure and run the Miscellaneous tools (Upload_Bypass, jwt_tool, pphack). The three take three DIFFERENT kinds of target, and none of them scans attack vectors the way most sections do. UPLOAD_BYPASS: its targets are request IDs, not URLs, stored under the key "endpoints" on the Targets tab and listed by the upload_candidates action. Only a person can say which request uploads a file, so nothing is marked automatically. It mutates a request that ALREADY uploads successfully, so pick one you know works. It needs the forbidden extension (extension, its -E) and exactly one way to recognise success (success, failure or statusCode), or the run is refused. The framework rewrites each marked request to carry the tool's *filename*, *data* and *mimetype* markers, and refuses any request it cannot rewrite: measured, an unmarked run re-sends the original bytes unchanged and reports a bypass for the first module while the server logs the original filename every time, so every such finding is invented. Web shell mode (exploit) leaves executable code on the target and is off unless set. JWT_TOOL: no targets are configured at all. Every JSON Web Token in this target's captured traffic is found automatically and deduplicated BY TOKEN, so the same token on forty endpoints is one thing to attack; the found_jwts action lists what was found. Reading a token proves nothing, so the checks that matter need somewhere to send a forgery: set targetURL AND canaryValue. Without targetURL the scan modes are refused outright, because jwt_tool prints "cannot scan offline" and does nothing, while the exploits still forge tokens locally and confirm nothing against a server. Without canaryValue a forgery answered 2xx is reported as jwt-forgery-not-rejected at medium rather than as a bypass, because it cannot be told apart from an endpoint that answers 2xx to everything. A finding of kind jwt-observed is a description of the token, not a vulnerability. Its tamper and claim-injection modes are interactive and unavailable here. PPHACK: takes this target's GET attack vectors only. Client-side prototype pollution travels in the URL and is merged by the page's own JavaScript, so body, cookie and header vectors are reported as skipped with the reason rather than scanned and reported clean. It loads each page in headless Chrome and reads the injected value back off Object.prototype, so the pollution itself is proven rather than inferred, but it is a primitive rather than an impact: what the polluted property reaches decides whether it is worth reporting. It finds CLIENT-side pollution only; server-side prototype pollution is a different bug with different tooling.`, manageMiscSchema.shape, async (params) => {
    const result = await manageMisc(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_tool_config', 'Read or write the saved configuration for any URL-workflow tool: ffuf, arjun, x8, nuclei, katana, gospider, linkfinder, waybackurls or gau. Saves merge over the stored config rather than replacing it, because the underlying handlers full-replace and an omitted field would otherwise be blanked.', manageToolConfigSchema.shape, async (params) => {
    const result = await manageToolConfig(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_scan_hosts', 'List the hosts a multi-host URL-workflow scan can cover: the direct host plus every in-scope adjacent host the manual crawl observed. Applies to waybackurls, gau, katana and gospider, and shows which are currently selected. Pair with manage_tool_config to change the selection. The two crawlers additionally re-check scope per host at launch and send each host only the credentials scoped to it.', getArchiveHostsSchema.shape, async (params) => {
    const result = await getArchiveHosts(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_wordlists', 'List, upload and delete the FFUF wordlists available to endpoint, header and cookie fuzzing.', manageWordlistsSchema.shape, async (params) => {
    const result = await manageWordlists(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_wildcard_tools', `Read and change how every tool in the Wildcard workflow is configured: amass, sublist3r, assetfinder, gau, ctl, subfinder, httpx, shuffledns, cewl, gospider, subdomainizer, nuclei-screenshot, metadata and nuclei. ONE STORE, TWO EDITORS: this writes the same rows the Wildcard Settings screen writes, and both render the server's own option vocabulary rather than a copy, so a change made here shows up there and the other way round and the two cannot drift. Start with action tools, then option_reference for the tool you want. Option keys are UI identifiers, not flags: send "timeoutMinutes", not "-timeout".

CHECK runner_reads_settings BEFORE YOU BELIEVE A SETTING TOOK EFFECT. The runners are being wired one at a time, so some tools read this store and some do not, and the field says which per tool rather than as a blanket claim that would go stale. Where it is false, the setting saves, validates and composes (the response shows would_add_args) while the next scan still runs the hardcoded command line: pending_wiring names exactly those tools on every read and every save, and for them a saved setting is a reviewed intention rather than applied scan behaviour.

READ THE DANGER NOTES BEFORE CHANGING ANYTHING, because this workflow's tools do not fail loudly. The dominant failure is exit 0, empty output, and a row stored as a successful scan, which is indistinguishable from a target that genuinely had nothing. Measured examples: subfinder -recursive took a 23362-subdomain domain to exactly zero; a subfinder or gau proxy pointing at 127.0.0.1 means the CONTAINER, not your host, and returns zero with an empty stderr; gau --fp discards all output; gau --mc accepts one status code and returns zero for two; cewl -m 40 emits no words, so the brute force that follows runs on an empty wordlist; shuffledns exits 0 on a missing or empty wordlist; gospider --whitelist REPLACES the scope filter instead of narrowing it; nuclei -ni still reports 6824 templates loaded while excluding the entire blind class.

AMASS SPECIFICALLY, all measured against the installed v4.2.0. -timeout is in MINUTES, not seconds, and the runner passes 60, meaning one hour: a value meant as seconds becomes a multi-hour scan. It also truncates silently, 15 results at -timeout 1 against 18 at -timeout 0, exit 0 both times with nothing marking the short run as partial. -silent is unreachable rather than merely off, because it produces zero bytes on stdout AND stderr and the runner stores that as status success. -exclude and -include parse and do nothing in this build, verified twice with all 45 sources still running, so there is deliberately no source picker. And amass runs as docker run --rm with no volume mount, so every file-path flag is unreachable and is owned with that reason.

PROVENANCE IS ON EVERY OPTION. measured = the behaviour was observed. runner = the runner already passes this flag, but what a different VALUE does was not measured. unverified = accepted, semantics unproven.

OWNED FLAGS ARE NOT OPTIONS. A flag the runner sets itself is refused on save with the reason, because a setting that is stored and then displaced at run time is how someone comes to believe a scan did something it did not. Action owned_flags lists them; the reason says whether the flag is runner-set, blacklisted for what it does, broken in the installed build, or blocked on a volume mount that does not exist. An unknown key and an out-of-range value are refused the same way, and two target-aware refusals exist: an amass blacklist entry equal to or a parent of the scope target, and a subfinder proxy or resolver on loopback, both measured to empty a scan while it still exits 0. save_settings returns the server's refusal verbatim, which is the whole diagnostic.

TWO TOOLS ARE DELIBERATELY DIFFERENT. httpx has NO vocabulary here and delegates to httpx_configs, which already exists and is already read by its runner; configure it with manage_tool_config. nuclei here is ENGINE FLAGS ONLY (pacing, timeouts, HTTP behaviour, OAST, headless); templates, tags, severities, exclusions and targets stay with nuclei_configs and its Configure modal. assetfinder and sublist3r have empty vocabularies as the measured answer rather than as a gap, and ctl has no command line at all, so its options need runner code and say so.`, manageWildcardToolsSchema.shape, async (params) => {
    const result = await manageWildcardTools(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_company_tools', `Read and change how every tool in the Company workflow is configured: amass_intel, metabigor_company, ip_port_scan, ctl_company, securitytrails_company, github_recon, shodan_company, censys_company, amass_enum_company, dnsx_company, cloud_enum, katana_company and nuclei. ONE STORE, TWO EDITORS: this writes the same rows the Company Settings screen writes, and both render the server's own option vocabulary rather than a copy, so a change made here shows up there and the other way round and the two cannot drift. Start with action tools, then option_reference for the tool you want. Option keys are UI identifiers, not flags: send "timeoutMinutes", not "-timeout".

THE ON-PREM LIVE WEB SERVER SCAN (ip_port_scan) IS NOT NMAP AND HAS NO COMMAND LINE. It is first-party Go inside the api container doing TCP connect scans with net.DialTimeout, established four ways: docker-compose.yml contains no nmap, masscan, rustscan or naabu, none of the running containers is a port scanner, there is no exec of an nmap binary anywhere in server/, and ipPortScanUtils.go implements host discovery, port scanning and service identification itself. Do not try to set nmap flags; they do not exist. What this scanner does NOT have: no SYN scan, no ICMP, no UDP, no service or version detection beyond reading the Server and X-Powered-By headers, no OS detection, no scripts, no retries anywhere, no rate limiting, no randomisation of host or port order, and no way to cancel a running scan. Its eight options are the hardcoded ScanConfig and port-list literals the runner reads directly.

UNITS ARE NOT UNIFORM AND GETTING ONE WRONG IS EXPENSIVE. ip_port_scan's hostProbeTimeout, portScanTimeout and webServiceTimeout are MILLISECONDS (defaults 1000, 1000, 5000). amass_enum_company timeoutMinutes and amass_intel timeoutMinutes are MINUTES, and the amass enum runner hardcodes 300, which is FIVE HOURS PER DOMAIN in a sequential per-domain loop with no aggregate cap, so ten selected domains is a worst case of fifty hours while the modal estimates one minute per domain. katana_company crawlDurationSeconds is seconds; metabigor timeoutSeconds has a unit --help never states. Read the unit field, it is never dropped at either detail level.

A PORT LIST THAT IS TOO NARROW MAKES LIVE HOSTS READ AS DEAD, AND IT IS ALREADY HAPPENING AT THE DEFAULTS. hostDiscoveryPorts is the gate: an address that does not answer on one of those ten ports is never port scanned, never probed for a web service and never appears in discovered_live_ips. 8080, 8443 and 3000 are in the default webPorts and in NONE of the default hostDiscoveryPorts, so a host serving only on 8443 is discarded one phase before the scanner that would have found it, and adding ports to webPorts does not fix it. 445 and 3389 are absent too. The settings response reports that mismatch as an advisory, which fires even with nothing configured. maxIpsPerRange defaults to 254 and takes the FIRST 254 addresses, so a /23 loses its entire second half and a /16 loses 99.6%, while the scan reports total_network_ranges equal to processed_network_ranges, which reads as complete coverage.

READ THE DANGER NOTES BEFORE CHANGING ANYTHING, because these tools do not fail loudly. The dominant failure is exit 0, no output, and a row stored as a successful scan, indistinguishable from a company that genuinely had nothing. Measured: amass intel -org exited 0 with zero bytes on stdout AND stderr while metabigor found an ASN for the same company a second later; an invalid GitHub PAT produces exit 0 and zero bytes on both streams; shodan and censys do not percent-encode the query, so a TWO-WORD company returns HTTP 400 with an empty body on every query, all of which are swallowed, and the scan stores zero domains as success; cloud_enum's S3 enumeration is being SKIPPED on this host after its own rate-limit probe and still prints "All done, happy hacking!" and exits 0; ctl_company drops every domain containing the substring "inc" (principal.com, lincoln.com, incident.io, province.co.uk) and every TLD longer than 6 characters (.insurance, .technology); dnsx -retry 0 exits 1 and the runner skips the failed domain with continue, so a saved 0 would drop every domain and still store success; katana -fs notafield and -e ".*" both print nothing and exit 0; and shodan's root-domain reduction turns www.acme.co.uk into "co.uk", which consolidation will offer to promote into a Wildcard scope target.

FIVE TOOLS HAVE NO COMMAND LINE AT ALL: ip_port_scan plus crt.sh, SecurityTrails, Shodan and Censys, which are single HTTP requests from Go. Their options carry no flag, compose no arguments, and would_add_args is correctly empty. Many of those options are marked NOT IMPLEMENTED in their danger note, meaning the runner does not read them yet either; that is stated per option rather than left to be inferred.

CHECK runner_reads_settings BEFORE YOU BELIEVE A SETTING TOOK EFFECT. nuclei is the ONLY Company tool whose runner reads this configuration today, and its settings deliberately live in wildcard_tool_settings rather than company_tool_settings, because one nuclei runner serves both workflows and loads by scope target id alone without reading the target's type; storing them anywhere else would leave the runner reading an empty row. Every response says which store it used. For the other twelve, settings save, validate and compose (the response shows would_add_args) while the next scan still runs the hardcoded behaviour, and pending_wiring names exactly those tools.

TARGET SELECTION IS A DIFFERENT STORE. Which domains, ranges or live servers a tool scans is answered by amass_enum_configs, dnsx_configs, katana_company_configs, amass_intel_configs, cloud_enum_configs or nuclei_configs, not here, and every flag those tables own is declared framework-owned so the same setting can never be written twice. cloud_enum is the one real overlap: twelve columns mapping to 23 flags, which is why its mutationsPreset and bruteListPreset carry no flag at all.

PROVENANCE IS ON EVERY OPTION. measured = the behaviour was observed. runner = the runner already passes this flag, but what a different VALUE does was not measured. unverified = accepted, semantics unproven. Four of these tools have no API key configured in this deployment and crt.sh answered 502 to every probe, so much of that vocabulary is unverified and says so.

OWNED FLAGS ARE NOT OPTIONS. Pass owned_flags true to option_reference; the reason on each says whether the flag is runner-set, blacklisted for what it does, absent from that subcommand (amass intel has no -silent and no -nocolor, both measured exiting 1, and copying the Wildcard amass vocabulary across would hard-error every intel scan), or measured to do nothing (amass -exclude and -include still queried every source; metabigor -x and --proxy were both silently ignored, and a dead proxy still returned full results). Unknown keys, out-of-range values and measured scan-killing values are refused the same way, with the reason verbatim.`, manageCompanyToolsSchema.shape, async (params) => {
    const result = await manageCompanyTools(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  methodology.register(server);

  // Agent roles and the context ledger. Registered here, next to methodology.register, so the
  // server.tool override installed above teach()-wraps both exactly like every other tool. Both
  // handlers take (params, extra) and return the standard single-text envelope, so they ride the
  // wrapper (guidance, goal line, metering) with no special casing.
  server.tool('manage_agent_roles', 'Adopt and read AGENT ROLES: a methodology-anchored catalogue of hunt roles (recon, mapping, scanning, bypass, analysis, support), each with a mandate, advisory tool boundaries, entry/exit criteria, a measured definition of done, and handoffs. list the catalogue, get one role in full, assign one to this session, or release it. Tool scoping is ADVISORY only: the client still sees every tool, and the one hard gate remains the operator GOAL_GATE. Not the authz tool manage_role_access.', manageAgentRolesSchema.shape, manageAgentRoles);

  server.tool('manage_context', 'Read the per-session CONTEXT BUDGET (server-output chars by tier/topic/tool, a FLOOR estimate that never gates) and record a hunting-strategy change. set_strategy is operator-gated by CONTEXT_STRATEGY_GATE (default off/advisory); when on it drops STRATEGY-tier lessons so they re-teach and returns a compaction summary. Stores counts only, never captured bodies.', manageContextSchema.shape, manageContext);

  // ============================================================
  // KNOWLEDGE BASE
  // ============================================================
  // The vendored corpus, read through the Go API. methodology.register above serves the framework's
  // OWN methodology, which is a different thing from the knowledge base's methodology/ directory:
  // one is the workflow this software implements, the other is vendored prose about how web
  // application testing is done in general. Nothing here is named get_methodology for that reason.
  //
  // The three names mirror the standalone rs0n-bug-bounty-mcp-server these replace, so an operator's
  // muscle memory carries over.
  server.tool('browse_knowledge_base', 'What is in the vendored bug bounty knowledge base: every file with its path, title, size and category. START HERE before reading or searching, because the corpus is not one kind of thing. methodology/ and checklists/ are short instructional prose meant to be read whole with read_knowledge_file. reports/accepted/ is 1.26 MB of disclosed reports that paid and reports/rejected/ is why reports get closed as informational or duplicate; those are corpora, not documents, and the way into them is search_knowledge_base. The size on each row is the number that decides which of the two a file wants.', browseKnowledgeBaseSchema.shape, async (params) => {
    const result = await browseKnowledgeBase(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('read_knowledge_file', 'Read one knowledge base file, a window at a time. offset and limit are in LINES and the numbering is the same one search_knowledge_base reports, so the intended move on a report corpus is search first and then read the block around a hit rather than reading from the top. A hard character ceiling applies to every read on top of the line limit and cannot be raised by any caller, so a large limit on a file with long lines returns fewer lines than asked and says so; continue with next_offset instead of raising the limit. Use this on methodology/ and checklists/, which are short enough to read whole.', readKnowledgeFileSchema.shape, async (params) => {
    const result = await readKnowledgeFile(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('search_knowledge_base', 'Search the vendored bug bounty knowledge base by literal substring OR structured facets (attack_id from attackCatalog.json, tech stack, attack surface, auth_state, severity, min_bounty, program) across 732 offline-enriched accepted reports, 119 rejection/false-positive rules, and 4,454 deduplicated HackerOne reports. Always check category="rejected" before writing a report to rule out common N/A or duplicate traps. Pass any hit\'s path and line_number as offset to read_knowledge_file for full context.', searchKnowledgeBaseSchema.shape, async (params) => {
    const result = await searchKnowledgeBase(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('search_docs', 'Search the built-in Ars0n Framework documentation (install, workflows, tools, settings, API, troubleshooting, and lessons). These docs explain how the app works; use search_knowledge_base for bug bounty hunting methodology and disclosed reports. Pass any hit\'s path and line_number as offset to read_docs.', searchDocsSchema.shape, async (params) => {
    const result = await searchDocs(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('read_docs', 'Read one Ars0n Framework documentation page, a window at a time (1-based line offset and limit, with a 20,000-character ceiling). These docs explain how the app works; use read_knowledge_file for bug bounty hunting methodology and disclosed reports.', readDocsSchema.shape, async (params) => {
    const result = await readDocs(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_attack_playbook', 'The per-attack HUNTING PLAYBOOK for a bug class: where the flaw lives, how to actually find it, the concrete tests with example payloads, the edge cases and bypass tricks, and how each STRIDE impact is weaponized. This is the how-to-FIND companion to get_methodology\'s target_fit, which is how to SELECT a target: target_fit decides whether a target is worth picking for class X, this is how you then hunt X. Call with no `attack` for the index of all 37 classes, then pass an id/name/alias (idor, sql-injection, ssrf, "cache poisoning", nosqli, lfi, jwt, oauth) for one full playbook. Same source of truth as the UI Possible Attacks modal.', getAttackPlaybookSchema.shape, async (params) => {
    return getAttackPlaybook(params);
  });

  server.tool('get_session_refresh_playbook', 'HOW TO KEEP A SESSION ALIVE for authenticated testing, per authentication type. A session is a depreciating asset: a scan on an expired token fingerprints the login wall as the app, and cross-account IDOR silently collapses to 401s the moment the second account dies. Tell it the auth type (password, password-mfa, magic-link, oauth-oidc, saml, jwt-bearer, session-cookie, api-key, fingerprint-bound, or a shorthand like oauth/cognito/2fa/cloudflare) and it returns the EXACT framework action to refresh or re-capture (check_session_tokens refresh / provide_refresh_input / recapture / capture_oauth, auth-flow recording), the steps, and whether that is headless, semi-automated, or needs a real browser. Call with NO auth_type for the index plus the standing principles and the signals to identify the type from the recorded login. Carries the hard rule that a live browser session is bridged through the crawl corpus, never by reading the token in JavaScript (the extension redacts it). The session-equivalent of get_attack_playbook.', getSessionRefreshPlaybookSchema.shape, async (params) => {
    return getSessionRefreshPlaybook(params);
  });

  // ============================================================
  // WORKFLOW BOOK
  // ============================================================
  // Stored campaign runbooks, in the repo, pulled by name. The distinction from the knowledge base
  // above is provenance: that corpus is vendored prose about how web application testing is done in
  // general, this one is what THIS framework measured on a real run, with the counts attached.
  //
  // The distinction from the guidance layer is delivery. `lies` is pushed onto every tool result
  // whether or not anyone asked. A workflow is long and is only useful to someone who has already
  // decided to run that kind of campaign, so it is pulled once at the start instead.
  server.tool('list_workflows', 'The workflow book: stored campaign runbooks for the kinds of work that take hours and go wrong in ways a result cannot show. Each row says what the workflow is for, when to reach for it, what it was measured on, what it cost, and how many preconditions, steps, lessons and gotchas it carries. Call this at the START of a campaign, before configuring the first tool, not after a run has already gone wrong. The steps in these entries were never the hard part; the gotchas are, and they are the reason the book exists.', listWorkflowsSchema.shape, async (params) => {
    const result = await listWorkflows(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_workflow', 'Read one stored workflow: its preconditions, its ordered steps as do/assert/verify/looks-like units, the lessons the last run learned, and the gotchas. READ THE GOTCHAS FIRST. Every gotcha carries the measurement that produced it, a source naming where that measurement can be re-checked, the symptom, and the fix, because the failures these workflows record are all of one kind: a tool that was told something it did not understand, exited 0, reported nothing, and was recorded as clean. Nothing here is truncated to fit a budget, since a cut list of gotchas reads exactly like a complete one; a workflow too large for one read is refused with its section sizes so you can ask for one section. This is a knowledge store and reading it starts nothing.', getWorkflowSchema.shape, async (params) => {
    const result = await getWorkflow(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_fuzz', 'The live ffuf fuzz flow: review what a run found, change what a step sends, price it, run it and follow it. This is the implementation the URL workflow actually executes; run_scan "ffuf_url" and manage_tool_config "ffuf" drive an older one whose tables are empty, so use this for anything ffuf. Start with action summary, which reports per step whether the findings are discoveries or one response repeated, and the option that would exclude that response.', manageFuzzSchema.shape, async (params) => {
    const result = await manageFuzz(params);
    // Guidance rides along with the RESULT rather than waiting to be asked for. A caller who knew to
    // ask already knew the thing; the failure this prevents is not knowing a step was missing at all.
    const guidance = await methodology.stepGuidance('content-discovery');
    return { content: [{ type: 'text', text: JSON.stringify({ ...result, methodology: guidance }, null, 2) }] };
  });

  server.tool('manage_company_domains', 'List, add, prune and consolidate the root domains the Company workflow discovered, per discovery tool. Pruning is the most consequential judgement in this workflow: every promoted Wildcard target and the whole attack surface inherit this list. Google Dorking and Reverse Whois are manual flows, so add is the only way their findings ever enter the system.', manageCompanyDomainsSchema.shape, async (params) => {
    const result = await manageCompanyDomains(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_network_ranges', 'Read the CIDR ranges and ASN records one Amass Intel or Metabigor scan discovered, and delete ranges before the IP/port scan consumes them. A network range is the most expensive unit of work in the framework: one wrong /16 is a scan that never finishes.', manageNetworkRangesSchema.shape, async (params) => {
    const result = await manageNetworkRanges(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('query_company_enumeration', 'Read the Company workflow result sets: Amass Enum cloud domains, DNSx records, Katana cloud assets, the on-prem live web servers and discovered IPs, and the Company metadata enrichment, plus the raw per-domain tool output behind them.', queryCompanyEnumerationSchema.shape, async (params) => {
    const result = await queryCompanyEnumeration(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('enrich_company_assets', 'Enrich the consolidated attack-surface FQDNs with DNS, SSL, whois and HTTP, or build a keyword wordlist from every domain discovered for the target. The wordlist is returned, not saved.', enrichCompanyAssetsSchema.shape, async (params) => {
    const result = await enrichCompanyAssets(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('query_amass_results', 'Read what an Amass scan found beyond the subdomain list: cloud domains (the AWS/Azure/GCP takeover and open-bucket candidates), and the Infrastructure Map tiers (ASN, service provider, subnet) that establish whether a netblock genuinely belongs to the target. Also exposes the per-scan DNS, IP and subdomain sets.', queryAmassResultsSchema.shape, async (params) => {
    const result = await queryAmassResults(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('list_nuclei_templates', 'Browse the Nuclei template catalogue to find valid template ids before selecting them. manage_tool_config can write template_ids and exclude_ids but an id that does not exist is accepted on save and then silently not run, so read this first.', listNucleiTemplatesSchema.shape, async (params) => {
    const result = await listNucleiTemplates(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('populate_burp', 'Push discovered live web servers, an arbitrary URL list, or an uploaded API spec through the configured Burp Suite proxy so they land in its sitemap. This is the handoff from automated recon into manual testing.', populateBurpSchema.shape, async (params) => {
    const result = await populateBurp(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_target_url_screenshot', 'Fetch the screenshot MetaData Reconnaissance captured for one target URL, as an image. Frequently the fastest way to tell a parked domain from a login page from an admin panel.', getTargetUrlScreenshotSchema.shape, async (params) => {
    const result = await getTargetUrlScreenshot(params);
    // Returned as a real image block rather than a base64 string in JSON, so the model can see it.
    if (result && result._image) {
      return { content: [{ type: 'image', data: result._image.data, mimeType: result._image.mimeType }] };
    }
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_database_bundle', 'List, export, import and inspect .rs0n database bundles: a whole scope target with EVERY table it touches - recon plus the full URL workflow (crawl, endpoints, replay, flows, auth, vectors, triage, fuzz, findings) and all FK-linked child rows. This is how a target moves between installs. export saves to file_path (or returns base64); import_file/import_url/inspect read a bundle; imports merge by primary key.', manageDatabaseBundleSchema.shape, async (params) => {
    const result = await manageDatabaseBundle(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('export_scan_data', 'Export a scope target as a ZIP of CSVs - one CSV per database table (every column), grouped by workflow (auth/ urls/ findings/ threat/ config/ recon/) with a manifest. Covers the whole target, not just recon. Save to file_path, or use the query_* tools to read rows directly.', exportScanDataSchema.shape, async (params) => {
    const result = await exportScanData(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('hackerone_scope', 'Read a HackerOne program scope by handle, list the programs the stored key can see, or test that key. This is how an in-scope asset list becomes scope targets.', hackeroneScopeSchema.shape, async (params) => {
    const result = await hackeroneScope(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_mcp_config', 'Read or change the MCP server own settings: how many rows and how much scan output a tool returns when you do not ask for a number, and (guarded) whether it answers assistants at all.', manageMcpConfigSchema.shape, async (params) => {
    const result = await manageMcpConfig(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_threat_model', 'Create, read, update and delete threat model entries for a target, and MAP A FLOW ONTO A THREAT so the claim carries the request sequence that demonstrates it. link_flow, list_flow_links and unlink_flow take either kind of flow id: a built flow is a UUID, a detected flow is the composite <session>~<tab>~<root capture>, and neither is validated as a UUID because that would reject the majority of them. The flow side is not a foreign key and the server accepts a link to a flow that no longer exists, so every read here resolves the id against the target current flow list and marks the ones that do not resolve. It also carries AD HOC NOTES ON ONE THREAT, which is where the working goes when a test does not settle cleanly: list_notes and add_note are addressed by threat_id, update_note and delete_note by the note\'s own note_id, and the update route preserves any field you leave out. Those are notes on a single threat and are not the four supporting collections in manage_threat_model_notes, nor the whole-target notes in manage_notes.', manageThreatModelSchema.shape, async (params) => {
    const result = await manageThreatModel(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_threat_model_notes', 'Create, read, update and delete the four supporting threat-model collections: application question answers, mechanism examples, notable objects and security control notes.', manageThreatModelNotesSchema.shape, async (params) => {
    const result = await manageThreatModelNotes(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_notes', 'Create, read, update and delete free-text notes on a scope target: working theories, what has already been tried, what to come back to. Reach for it when something you worked out needs to outlive the conversation, or to catch up on a target somebody else was on. Nothing scans these and no other tool reads them, which is what makes them the place for reasoning that has no schema. list previews the bodies rather than returning them, so find the note there and then get it by id.', manageNotesSchema.shape, async (params) => {
    const result = await manageNotes(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_goals', 'The engagement GOAL for a scope target: the one specific, PoC-backed objective the hunt converges on, and the one legitimate finish line. SET AND ACTIVATE A GOAL BEFORE HUNTING - when the goal gate is on (default), the scan and attack tools refuse to run until this target has an active goal. A goal is a red-team "flag": a human objective plus a GIVEN/WHEN/THEN success_criteria that is binary and checkable against captured artifacts. State machine: create (draft) -> activate (the single active goal, opens the gate) -> propose (the hunter claims it, attaching the captured artifacts) -> verify (an ISOLATED adversarial turn records the verdict) -> met (the OPERATOR signs off, and only the operator). The hunter can reach candidate; it can never mark its own goal met, and a failed verify means keep hunting, not stop. Every goal requires a PoC unless the operator sets requires_poc false.', manageGoalsSchema.shape, async (params) => {
    const result = await manageGoals(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_discovered_endpoints', 'The endpoints one crawler scan found, which is what the Results screen for that tool shows. Give it a target and a tool name and it resolves the newest successful scan itself.', getDiscoveredEndpointsSchema.shape, async (params) => {
    const result = await getDiscoveredEndpoints(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_attack_surface_assets', 'Read the attack surface asset counts and list, add an asset by hand, or remove one.', manageAttackSurfaceAssetsSchema.shape, async (params) => {
    const result = await manageAttackSurfaceAssets(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_client_identifiers', 'The identifier values a caller might be able to change, auto-detected from stored traffic or added by hand. These are the candidates that Client Identity Patterns promotes into a documented pattern. auto_detect reads traffic already captured and sends nothing at the target.', manageClientIdentifiersSchema.shape, async (params) => {
    const result = await manageClientIdentifiers(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // --- Authorization: how the app decides who may do what, so testing knows what to expect ------
  server.tool('manage_identity_patterns', 'Create, read, update and delete the patterns describing how the server identifies a caller, each backed by one real HTTP request and response, and replay them. The category ranks how much of the identity the attacker controls: parameter is the best IDOR target, signed_token needs a signature failure first, user_context_object leaves the attacker nothing to move.', manageIdentityPatternsSchema.shape, async (params) => {
    const result = await manageIdentityPatterns(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_policy_access', 'Model an application that grants each permission individually: policy entities, their full permission list, and specific configured instances. Settings are allow, deny or unset, and unset is deliberately not deny because never granted and explicitly revoked can behave differently.', managePolicyAccessSchema.shape, async (params) => {
    const result = await managePolicyAccess(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_role_access', 'Model role-based access as a matrix of roles by actions. Each cell is can_do, cannot_do or forbidden_to_do; forbidden_to_do means the role must never be able to perform the action under any circumstances, and is the only value whose violation is automatically a finding.', manageRoleAccessSchema.shape, async (params) => {
    const result = await manageRoleAccess(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_discretionary_access', 'Model access a holder can pass on, up to their own level, such as a shared document where an admin can invite admins but a user can only invite users. Levels carry a rank and a grant ceiling; a level granting above its ceiling is the escalation being modelled.', manageDiscretionaryAccessSchema.shape, async (params) => {
    const result = await manageDiscretionaryAccess(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_authz_summary', 'Counts across all four authorization sections for a target: identity patterns by category, policy entities and permissions, roles and actions and forbidden cells, and discretionary objects and levels.', getAuthzSummarySchema.shape, async (params) => {
    const result = await getAuthzSummary(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_attack_vectors', 'Unique Attack Vectors: consolidate the list from everything the other tools found, read it, and correct it. A vector is one HTTP verb, host, path, parameter SET and payload insertion point (query, body, header, cookie, path or fragment); two requests differing only in the VALUE sent are the same vector. A fragment vector is the URL hash: it never reaches the server, so no HTTP tool can test it and only domdig, which drives a browser, is eligible for one. Consolidate sends no traffic at the target, and never rebuilds a vector the operator edited or deleted. ALSO CARRIES THE REFLECTION PROBE, which is a separate step that DOES send traffic: probe_reflection puts a canary through every query, path, cookie, header and body input and records whether it came back and whether any of < > " \' survived unencoded; reflection reads the rows and the census; list filters by grade or reflection_status. It runs PASSIVE FIRST, reading the request/response pairs the crawl already stored and recording every input whose value comes back whole as reflected_observed with NO REQUEST SENT, then ACTIVE. Cookie and header probes stay GET and are idempotent; POST, PATCH, PUT and DELETE are never sent at any setting, so a body vector reads probe_refused on the active pass and is answered by the passive one. The grade is the XSS label and it is graded rather than boolean: xss_candidate_high is reflected raw into an HTML response at an input an attacker can put in a LINK, xss_candidate_chain is the same reflection at a cookie, header or body input, which renders and is self-XSS until a chain that sets the value is named, xss_candidate_low is reflected raw into a non-HTML one and is a real reflection that cannot be rendered (measured: /api/v1/echo returns <svg onload=alert(1)> byte for byte and is pinned to application/json), xss_candidate_none is escaped or absent, and xss_unknown is blocked, error, needs_browser, is_credential, probe_refused or not_probed, which means NOTHING IS KNOWN and never that the vector is safe. is_credential is the input BEING the session, so no request went out: measured on the reference target that is all 49 header vectors and 700 of 1655 cookie slots.', manageAttackVectorsSchema.shape, async (params) => {
    const result = await manageAttackVectors(params);
    const guidance = await methodology.stepGuidance('consolidate-vectors');
    return { content: [{ type: 'text', text: JSON.stringify({ ...result, methodology: guidance }, null, 2) }] };
  });

  // --- Authentication: auth flows, extension recording, and the session tokens they produce ----
  server.tool('manage_auth_flows', 'Create, read, update and delete authentication flows and their ordered steps, and replay a flow against the target. A flow is the sequence of HTTP requests that performs a register, login, MFA, magic link or password reset, and it is what makes a session token refreshable when it expires.', manageAuthFlowsSchema.shape, async (params) => {
    const result = await manageAuthFlows(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_auth_recording', 'Record an authentication flow as it happens, or inspect and import one the browser extension recorded. Recordings capture every request in order regardless of scope, because an auth flow routinely crosses to an identity provider on another domain.', manageAuthRecordingSchema.shape, async (params) => {
    const result = await manageAuthRecording(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_session_tokens', 'Create, read, update and delete session tokens, set which are active, and parse a raw Set-Cookie line, Cookie header or Authorization header into properly scoped tokens. Active tokens are what every other scan sends.', manageSessionTokensSchema.shape, async (params) => {
    const result = await manageSessionTokens(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('check_session_tokens', 'Test whether session tokens are still honoured by the target, and refresh the dead ones by replaying the auth flow they are tied to. Refresh is interactive: a flow with an MFA/OTP step returns status "needs_input" with a run_id, answered by action:"provide_refresh_input". Separate from the CRUD tool because these send real traffic.', checkSessionTokensSchema.shape, async (params) => {
    const result = await checkSessionTokens(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_session_keeper', 'Durable headless session keeper: a framework-run headless browser that holds the IdP session, reloads the UNMODIFIED SPA so the app re-mints its own short-lived bearer, and harvests it into the session-token store on a loop - so a 5-15 minute bearer stops forcing a token paste every few minutes and refresh is hands-free without your browser open. It only ever runs the app\'s own traffic and is egress-locked to {in-scope} UNION {classified auth hosts} (it never scans). Precondition: capture the session cookies first (the keeper seeds from them, via manage_session_tokens/recapture); when the long-lived IdP cookie finally dies the keeper parks as needs_recapture and you re-capture. For two accounts on one target (A and B for a cross-account IDOR), capture A, create keeper A, call adopt_cookies, then do the same for B - each keeper then seeds only its own account and the two sessions never collide. Actions: list/create/start/stop/update/delete/adopt_cookies. Optional hands-free auto-login: configure_login sets a login URL, an ordered form fill sequence and a success probe (generic and form-driven, any app, no built-in identity-provider knowledge); set_credentials stores a reusable account password (write-only, encrypted at rest, never returned by any read) so the keeper re-logs in on its own when the session can no longer be kept warm, instead of parking needs_recapture. Auto-login is attempt-capped and parks the keeper in error on failure, so it can never loop and lock the real account out.', manageSessionKeeperSchema.shape, async (params) => {
    const result = await manageSessionKeeper(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // --- Routing & WAF Probe: the measurement every other request-issuing scan paces against -----
  server.tool('get_waf_probe_schema', 'What the Routing & WAF Probe can be configured to do: the four presets, the resolved defaults, the individual test registry, and the abort rules.', getWafProbeSchemaSchema.shape, async (params) => {
    const result = await getWafProbeSchema(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('configure_waf_probe', 'Read or write the saved Routing & WAF Probe configuration for a target. Saving merges over what is already there, so setting one knob does not reset the rest.', configureWafProbeSchema.shape, async (params) => {
    const result = await configureWafProbe(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('dry_run_waf_probe', 'Price a probe run without sending a single request: how many requests it will make and how many deliberate blocks ("trips") it will spend against the target and this egress address. Run this before authorising a probe.', dryRunWafProbeSchema.shape, async (params) => {
    const result = await dryRunWafProbe(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('list_waf_probe_targets', 'The endpoints eligible for probing: every endpoint the manual crawl observed returning 200 on an in-scope host. The probe cannot characterise a URL nobody has seen return 200, so this is the only valid source of targets. Use one_per_host=true to get the usual starting set for an estate.', listWafProbeTargetsSchema.shape, async (params) => {
    const result = await listWafProbeTargets(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('run_waf_probe', 'Run the Routing & WAF Probe. It characterises routing, caching, not-found behaviour, the auth wall and the WAF, and measures the safe request rate that Validate, Investigate and the fuzzers then pace against. Pass targets (or save them with configure_waf_probe) to probe several endpoints in one run, one at a time; budgets are totals divided across them. Spends deliberate blocks, so price it with dry_run_waf_probe first.', runWafProbeSchema.shape, async (params) => {
    const result = await runWafProbe(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_waf_probe_run', 'Progress and per-endpoint verdicts for a multi-endpoint probe run, one row per endpoint without the transcripts. Use this to compare hosts; use get_waf_probe_results for any one endpoint in full.', getWafProbeRunSchema.shape, async (params) => {
    const result = await getWafProbeRun(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_waf_probe_status', 'Progress and outcome of a probe run, without the several-hundred-entry transcript.', getWafProbeStatusSchema.shape, async (params) => {
    const result = await getWafProbeStatus(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_waf_probe_results', 'Results of a probe run. Start with section=verdict: it carries the posture and the safe request rate every later scan inherits. Then findings, recommendations, tests, budget or log.', getWafProbeResultsSchema.shape, async (params) => {
    const result = await getWafProbeResults(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_waf_probe', 'Abort a running probe, check the 24-hour trip ledger, or list past runs. The probe never writes to a tool config: read what it suggests with get_waf_probe_results section=recommendations, then set those values yourself.', manageWafProbeSchema.shape, async (params) => {
    const result = await manageWafProbe(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // --- Endpoint Consolidation workflow: Consolidate, Investigate, Results, Manage --------------
  server.tool('consolidate_endpoints', 'Fold everything the crawlers, the archives and the manual crawl found into one list of unique endpoint and verb combinations. Waits for completion by default and returns the endpoint count.', consolidateEndpointsSchema.shape, async (params) => {
    const result = await consolidateEndpoints(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('run_endpoint_scan', 'Run the combined endpoint scan: validate each consolidated endpoint against a control taken from its own directory to separate real pages from the target\'s catch-all, then investigate everything validation did not rule out. Only GET, HEAD and OPTIONS are ever sent, never a recorded write verb. Refuses to start while another tool is sending traffic at the target.', runEndpointScanSchema.shape, async (params) => {
    const result = await runEndpointScan(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_endpoint_scan_status', 'Progress of an endpoint scan: which phase is running and how far through it is.', getEndpointScanStatusSchema.shape, async (params) => {
    const result = await getEndpointScanStatus(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_endpoint_scan_results', 'Results of the latest endpoint scan. Start with section=summary: it carries the verdict counts, what the run could and could not establish, and which rule produced each block of rows. Then use section=validation or section=findings with filters.', getEndpointScanResultsSchema.shape, async (params) => {
    const result = await getEndpointScanResults(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('query_consolidated_endpoints', 'The consolidated endpoint list with each row\'s validation verdict, filterable by verdict, testability, content class, discovery source, verb or URL pattern. This is what the Manage Endpoints screen shows.', queryConsolidatedEndpointsSchema.shape, async (params) => {
    const result = await queryConsolidatedEndpoints(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_endpoints', 'Add endpoints by hand, delete or restore them, sweep the measured rule-outs, or override a verdict. Deletes are soft: restore brings rows back with their verdicts intact.', manageEndpointsSchema.shape, async (params) => {
    const result = await manageEndpoints(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('query_parameters', 'Query discovered HTTP parameters from arjun or x8 scans', queryParametersSchema.shape, async (params) => {
    const result = await queryParameters(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_scope_overview', 'Dashboard overview of all scope targets with global statistics', getScopeOverviewSchema.shape, async (params) => {
    const result = await getScopeOverview(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('query_attack_surface_assets', 'Query consolidated attack surface assets for a target', queryAttackSurfaceAssetsSchema.shape, async (params) => {
    const result = await queryAttackSurfaceAssets(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // ============================================================
  // BUG BOUNTY ANALYSIS (new)
  // ============================================================
  server.tool('find_subdomain_takeover', 'Find potential subdomain takeover candidates by checking CNAME records, dead subdomains, and Nuclei takeover findings', findSubdomainTakeoverSchema.shape, async (params) => {
    const result = await findSubdomainTakeover(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('find_exposed_panels', 'Find exposed admin panels, login pages, dashboards, CMS panels, and dev tools (Jenkins, Grafana, etc.)', findExposedPanelsSchema.shape, async (params) => {
    const result = await findExposedPanels(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('find_api_endpoints', 'Find API endpoints: Swagger/OpenAPI, GraphQL, REST APIs, documentation pages, and auth endpoints', findApiEndpointsSchema.shape, async (params) => {
    const result = await findApiEndpoints(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('find_interesting_responses', 'Find URLs with interesting HTTP responses: 403 (bypass candidates), 401 (auth testing), 5xx (info disclosure), redirects (open redirect), large responses, uncommon status codes', findInterestingResponsesSchema.shape, async (params) => {
    const result = await findInterestingResponses(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('find_sensitive_files', 'Find sensitive/interesting files: .env, .git, config files, backups, debug endpoints, dependency manifests, robots.txt, security.txt', findSensitiveFilesSchema.shape, async (params) => {
    const result = await findSensitiveFiles(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('compare_scans', 'Compare results between scan runs for a tool - shows new/removed items between latest and previous scan', compareScansSchema.shape, async (params) => {
    const result = await compareScans(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_scope_stats', 'Get detailed statistics for a target: per-tool scan counts, success rates, execution times, technology count, status code distribution', getScopeStatsSchema.shape, async (params) => {
    const result = await getScopeStats(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('find_unique_hosts', 'Find all unique hostnames across subdomains, stored pages, and company domains for a target', findUniqueHostsSchema.shape, async (params) => {
    const result = await findUniqueHosts(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('query_by_cidr', 'Search network ranges by CIDR block, ASN, or organization name', queryByCidrSchema.shape, async (params) => {
    const result = await queryByCidr(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('query_by_tech_stack', 'Find URLs running specific technology stacks (e.g. find all React+nginx servers, or all PHP+Apache servers)', queryByTechStackSchema.shape, async (params) => {
    const result = await queryByTechStack(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('search_global', 'Search across all scope targets you have access to for a term - searches subdomains, URLs, company domains, network ranges, and Nuclei findings', searchGlobalSchema.shape, async (params) => {
    const result = await searchGlobal(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // ============================================================
  // SETTINGS (new) - parity with the web UI Settings modal. The MCP server section has its own
  // tool, manage_mcp_config.
  // ============================================================
  server.tool('get_settings', 'Read all framework settings: per-tool rate limits, custom HTTP (user-agent/header), Burp Suite config, recon API keys (masked), AI provider API keys (masked), and the MCP server config.', getSettingsSchema.shape, async (params) => {
    const result = await getSettings(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('update_settings', 'Update framework settings - per-tool rate limits, custom user-agent/header, and Burp Suite proxy/API config. Only pass the fields you want to change; the rest are preserved. The MCP server section has its own tool, manage_mcp_config.', updateSettingsSchema.shape, async (params) => {
    const result = await updateSettings(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('set_api_key', 'Add or update a recon-tool API key (e.g. SecurityTrails, Shodan, GitHub, Censys). Idempotent by (tool_name, api_key_name). Use app_id/app_secret for providers like Censys.', setApiKeySchema.shape, async (params) => {
    const result = await setApiKey(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('delete_api_key', 'Delete a recon-tool API key by id, or by tool_name + api_key_name.', deleteApiKeySchema.shape, async (params) => {
    const result = await deleteApiKey(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('set_ai_api_key', 'Add or update an AI provider API key (e.g. OpenAI, Anthropic, Google, Azure OpenAI). Idempotent by (provider, api_key_name). Use endpoint for Azure OpenAI.', setAiApiKeySchema.shape, async (params) => {
    const result = await setAiApiKey(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('delete_ai_api_key', 'Delete an AI provider API key by id, or by provider + api_key_name.', deleteAiApiKeySchema.shape, async (params) => {
    const result = await deleteAiApiKey(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_oob_webhook', 'Read, configure, sync, and test the global Out-of-Band (OOB) & Webhook receiver inherited by SSRF / Open Redirect scans across all targets. Supports rs0n.io OAST (auto-sync *.rs0n.observer subdomains, DNS+HTTP capture parsing, cursor polling), Webhook.site, Interactsh, Burp Collaborator, and any custom HTTP webhook receiver. Secrets are always masked on read.', manageOobWebhookSchema.shape, async (params) => {
    const result = await manageOobWebhook(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // ============================================================
  // AUTH FLOWS (document & replay register/login/mfa_otp/reset HTTP flows)
  // ============================================================
  server.tool('list_auth_flows', 'List a scope target\'s documented authentication flows (register/login/mfa_otp/magic_link/reset), with step counts. Optionally filter by category.', listAuthFlowsSchema.shape, async (params) => {
    const result = await listAuthFlows(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('create_auth_flow', 'Create an auth flow for a target in a category (register/login/mfa_otp/magic_link/reset), optionally tagging the auth mechanism (auth_type) and a base_url the steps replay against.', createAuthFlowSchema.shape, async (params) => {
    const result = await createAuthFlow(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('update_auth_flow', 'Update an auth flow\'s name, description, auth_type, base_url, or category. Only pass fields to change.', updateAuthFlowSchema.shape, async (params) => {
    const result = await updateAuthFlow(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('delete_auth_flow', 'Delete an auth flow and all of its steps.', deleteAuthFlowSchema.shape, async (params) => {
    const result = await deleteAuthFlow(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_auth_flow_steps', 'List the ordered steps of an auth flow, including the raw request and the recorded response (status, headers, truncated body) for each.', getAuthFlowStepsSchema.shape, async (params) => {
    const result = await getAuthFlowSteps(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('add_auth_flow_step', 'Add a step to an auth flow by supplying a full raw HTTP request; by default the app SENDS it to the target and records the live response (cookies/session carry over from earlier steps). Pass interaction to mark a step that needs a user-supplied value on refresh (an MFA/OTP code). This is the primary way for AI to build a flow.', addAuthFlowStepSchema.shape, async (params) => {
    const result = await addAuthFlowStep(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('update_auth_flow_step', 'Update a step\'s raw request, name, order, capture rules (extractions: omit to leave alone, [] to clear), or refresh interaction (interaction: omit to leave alone, {kind:"none"} to clear). Does not re-send it (use replay_auth_flow_step).', updateAuthFlowStepSchema.shape, async (params) => {
    const result = await updateAuthFlowStep(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('delete_auth_flow_step', 'Delete a step from an auth flow.', deleteAuthFlowStepSchema.shape, async (params) => {
    const result = await deleteAuthFlowStep(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('replay_auth_flow_step', 'Re-send a single step to the target and re-record its response, seeding cookies from earlier steps.', replayAuthFlowStepSchema.shape, async (params) => {
    const result = await replayAuthFlowStep(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('replay_auth_flow', 'Run an entire auth flow end-to-end in order using one shared cookie jar (session carries across steps), re-recording every step\'s response.', replayAuthFlowSchema.shape, async (params) => {
    const result = await replayAuthFlow(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('classify_auth_flow_refresh', 'Classify how an auth flow can be refreshed before relying on it: kind "replay" (renews headlessly, safe for a token\'s auto_refresh), "interactive" (pauses each run for an MFA/OTP or push you supply), or "browser_only" (cannot be replayed: crosses a federated identity provider, hits a bot challenge, or carries a single-use OAuth code; re-capture in the browser instead). Also names the provider it crosses when recognised, and lists the reasons.', classifyAuthFlowRefreshSchema.shape, async (params) => {
    const result = await classifyAuthFlowRefresh(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('list_auth_flow_candidates', 'List the manual-crawl captures that look like part of an authentication exchange (login/register/MFA/reset), so they can be turned into a flow with import_auth_flow_from_captures instead of transcribing raw requests by hand.', listAuthFlowCandidatesSchema.shape, async (params) => {
    const result = await listAuthFlowCandidates(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('import_auth_flow_from_captures', 'Build an auth flow (register/login/mfa_otp/magic_link/reset) directly from recorded manual-crawl captures, one step per capture in timestamp order, keeping the real headers/cookies/CSRF values that were observed. The AI-native equivalent of the UI\'s "Import from Manual Crawl".', importAuthFlowFromCapturesSchema.shape, async (params) => {
    const result = await importAuthFlowFromCaptures(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('build_refresh_flow', 'Adopt the app\'s own silent-refresh request (a capture whose oauth_role is "refresh_request" in list_auth_flow_candidates) as a headless refresh flow: it rewrites the captured refresh token to a {{token:refresh_token}} placeholder so replay spends the CURRENT stored refresh token, sets flow_purpose=refresh, and links it to the anchor session token (anchor_token_id) as its refresh_flow_id. Afterwards, check_session_tokens action:"refresh" on that token replays this flow (a headless OAuth refresh grant) instead of the interactive login, minting a new access token and rotating the refresh token. Needs at least one capture carrying grant_type=refresh_token.', buildRefreshFlowSchema.shape, async (params) => {
    const result = await buildRefreshFlow(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  // ============================================================
  // REQUEST FLOW REPLAY - the repeater, detected flows, active detection, and the builder.
  // Same rule as manage_wildcard_tools: everything the Request Flow Replay screens can do is
  // reachable here, and nothing here does something those screens cannot. The feature added 42
  // HTTP routes; these seven tools are the whole of it.
  // ============================================================
  server.tool('replay_request', `The repeater. Search the manual-crawl capture corpus with the full query language, pull one capture out as raw HTTP bytes, edit them and SEND THEM TO THE LIVE TARGET. send puts a real request on somebody's production host. Start with query_syntax if you are about to write a search: the q parameter is a grammar, not a substring, and a bare phrase usually returns nothing. It also loads SCANNER FINDINGS into the repeater: list_findings indexes what the twelve vector sections found without pulling their prose, and load_finding turns one finding into pasteable raw bytes plus the base_url to aim them at, sending nothing. Composed request bytes are stored behind a banner that is not valid HTTP; load_finding strips it and tells you it was there, because "reconstructed" and "captured" are different claims about the same field.`, replayRequestSchema.shape, async (params) => {
    const result = await replayRequest(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_request_versions', `Version history for a replayed request. Nothing is ever overwritten: the capture's unmodified bytes are the ORIGINAL and every edit is a new row that remembers what it was edited from, so there is always a way back to what the target actually said. The ORIGINAL refuses update and delete; it can still be sent.`, manageRequestVersionsSchema.shape, async (params) => {
    const result = await manageRequestVersions(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_request_variants', `The VARIANTS of a target's endpoints. A variant is one distinct recorded request/response of an endpoint (method+host+path); the crawl's captures collapse into variants by a coarse request/response signature. Each variant has a NAME - yours if you set one, otherwise the source it came from ("Active detection", "Manual crawl") - and one variant per endpoint is the PRIMARY, the one the sitemap shows and a leaf click opens. list them (filter by method/host/path), rename one (empty name reverts to the source default), set_primary, delete (HIDE from the list - reversible, keeps the captures for every other tool), or restore (unhide). Names, the primary and the hidden flag are overlay state and never touch the captures, so a new recording that joins a variant keeps your choices. This is the same model the Configure repeater's variants column shows.`, manageRequestVariantsSchema.shape, async (params) => {
    const result = await manageRequestVariants(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_detected_flows', `Every flow on a target, of BOTH kinds: the ones reconstructed from the capture corpus (a form POST and the page its 302 produced, an OAuth dance across three hosts) and the ones an operator assembled in the flow builder. List them, read one as a graph, RENAME the ones worth coming back to, and re-run the whole thing at the live target. An unnamed flow shows a placeholder rather than a title anybody chose, and a derived label taken from the request that rooted it, which repeats across a corpus because a session roots most of its flows at the same few navigations - so naming is what makes a list of forty flows navigable by you or by the operator. THE TWO KINDS HAVE DIFFERENT ID SHAPES: a detected flow id is <session>~<tab>~<root capture> and is NOT a UUID, a built flow id is; the name action accepts either and routes to the right store, everything else here takes detected ids only. Built flows are never filtered by the query, because the query grammar matches captured requests and a built flow holds steps that may never have been sent. run is a DRY RUN unless you pass dry_run:false, and the dry run is the right first call every time.`, manageDetectedFlowsSchema.shape, async (params) => {
    const result = await manageDetectedFlows(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_flow_detection', `Plan and run active flow detection against a target, and manage the endpoints it must never touch. dry_run sends nothing and returns the exact request list, so do that first. run puts real requests on a live bug bounty programme.`, manageFlowDetectionSchema.shape, async (params) => {
    const result = await manageFlowDetection(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_flow_config', `Which endpoints detection may reach, and the per-target programme requirements (mandatory header, User-Agent, rate cap, timeout, redirect depth) with per-field provenance saying whether each value was set here, inherited from the global settings, or is a built-in default.`, manageFlowConfigSchema.shape, async (params) => {
    const result = await manageFlowConfig(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('get_flow_metrics', `The four numbers above the Request Flow Replay buttons: sendable endpoints of everything discovered, detected flows, built flows, saved repeater versions. A number that could not be read is reported as unavailable, never as zero.`, getFlowMetricsSchema.shape, async (params) => {
    const result = await getFlowMetrics(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  server.tool('manage_flow_builder', `Build, edit and run multi-step request flows: the ordered list of raw HTTP requests, with values carried from one step into the next and conditions that branch on what the target answers. This is the shape almost every access-control and business-logic test actually takes, and it is the only way to test a sequence rather than a request. Seed one from a flow the detector already found (seed_from_detected_flow), change the step you care about, preview, then replay. The steps that run are the ones the operator enabled, whatever verb they carry, and scope and the exclusion rules still decide what may be sent. Call action:"grammar" before writing any condition or retry loop: it returns the field/operator/action grammar, the save-time rules, worked examples, and every loop-protection cap with its default and ceiling.`, manageFlowBuilderSchema.shape, async (params) => {
    const result = await manageFlowBuilder(params);
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  });

  toolCount = count;
  return server;
}

function sendAuthChallenge(req, res, authResult) {
  const proto = String(req.headers['x-forwarded-proto'] || req.protocol || 'http').split(',')[0].trim();
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '127.0.0.1:3001').split(',')[0].trim();
  const origin = String(process.env.MCP_PUBLIC_URL || `${proto}://${host}`).replace(/\/+$/, '');
  // Point at the document for the address the client used. See registerOAuthRoutes.
  const reqPath = String(req.path || '');
  const resourcePath = reqPath.startsWith('/mcp') ? '/mcp'
    : (reqPath.startsWith('/sse') || reqPath.startsWith('/messages')) ? '/sse' : '';
  res.setHeader(
    'WWW-Authenticate',
    `Bearer realm="ars0n-mcp", resource_metadata="${origin}/.well-known/oauth-protected-resource${resourcePath}"`
  );
  res.status(authResult.status || 401).json({
    error: authResult.error || 'unauthorized',
    message: authResult.message || 'Authentication required',
  });
}

// The on/off switch in Settings. Asked on every request, so turning it off also stops clients that
// are already connected. /health keeps answering, because the switch is not a fault.
async function refuseWhenTurnedOff(res) {
  const settings = await refreshSettings();
  if (settings.enabled) return false;
  res.status(503).json({ jsonrpc: '2.0', error: { code: -32000, message: TURNED_OFF }, id: null });
  return true;
}

async function main() {
  try {
    validateMcpDatabasePosture(process.env);
  } catch (err) {
    console.error('[MCP] Security posture check failed:', err.message);
    process.exit(1);
  }

  try {
    const pool = getPool();
    await pool.query('SELECT 1');
    console.log('[MCP] Connected to PostgreSQL');
  } catch (err) {
    console.error('[MCP] Failed to connect to database:', err);
    process.exit(1);
  }

  const app = express();
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    next();
  });
  // Before every route, /health included. No global body-parser middleware on transport routes:
  // StreamableHTTPServerTransport and SSEServerTransport parse their own request bodies cleanly.
  app.use(hostHeaderValidation(ALLOWED_HOSTS));

  // OAuth 2.1 Protected Resource Metadata, Discovery, Dynamic Client Registration, and PKCE endpoints
  registerOAuthRoutes(app);

  // Prime toolCount so /health is correct before the first client connection creates a server.
  createServer();

  // Streamable HTTP sessions (/mcp): sessionId -> { transport, server, userId }
  const streamableSessions = createSessionStore();
  streamableSessions.startSweep();
  // Legacy SSE sessions (/sse + /messages): sessionId -> { transport, userId }
  const sseTransports = new Map();
  const enableLegacySSE = String(process.env.MCP_ENABLE_LEGACY_SSE || 'true').toLowerCase() !== 'false';

  async function handleStreamableMCP(req, res) {
    const authResult = await authenticateHttpRequest(req, undefined, process.env);
    if (!authResult.ok) {
      sendAuthChallenge(req, res, authResult);
      return;
    }
    if (await refuseWhenTurnedOff(res)) return;
    const principal = authResult.principal;
    const sessionId = req.headers['mcp-session-id'];

    if (sessionId) {
      const existing = streamableSessions.get(String(sessionId));
      if (!existing) {
        res.status(404).json({ error: 'session_not_found', message: 'MCP session not found or expired' });
        return;
      }
      // Bind every sessionId strictly to the authenticated userId that created it.
      if (existing.userId !== principal.userId) {
        res.status(403).json({ error: 'session_owner_mismatch', message: 'Session belongs to a different user' });
        return;
      }
      streamableSessions.track(sessionId, res);
      await runWithPrincipal(principal, () => existing.transport.handleRequest(req, res));
      if (req.method === 'DELETE') {
        streamableSessions.delete(String(sessionId));
      }
      return;
    }

    if (req.method !== 'POST') {
      res.status(400).json({ error: 'missing_session_id', message: 'Mcp-Session-Id header is required' });
      return;
    }

    const toolSet = toolSetFrom(req);
    if (toolSet.error) {
      res.status(400).json({ error: 'unknown_tool_set', message: toolSet.error });
      return;
    }
    const server = createServer(toolSet.name);
    let createdSessionId = null;
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => crypto.randomUUID(),
      onsessioninitialized: (sid) => {
        createdSessionId = sid;
        streamableSessions.add(sid, { transport, server, userId: principal.userId });
        streamableSessions.track(sid, res);
      },
    });
    transport.onclose = () => {
      if (createdSessionId) streamableSessions.delete(createdSessionId);
    };
    await server.connect(transport);
    await runWithPrincipal(principal, () => transport.handleRequest(req, res));
  }

  app.post('/mcp', (req, res) => {
    handleStreamableMCP(req, res).catch((err) => {
      console.error('[MCP] POST /mcp error:', err);
      if (!res.headersSent) res.status(500).json({ error: 'internal_error' });
    });
  });

  app.get('/mcp', (req, res) => {
    handleStreamableMCP(req, res).catch((err) => {
      console.error('[MCP] GET /mcp error:', err);
      if (!res.headersSent) res.status(500).json({ error: 'internal_error' });
    });
  });

  app.delete('/mcp', (req, res) => {
    handleStreamableMCP(req, res).catch((err) => {
      console.error('[MCP] DELETE /mcp error:', err);
      if (!res.headersSent) res.status(500).json({ error: 'internal_error' });
    });
  });

  if (enableLegacySSE) {
    app.get('/sse', async (req, res) => {
      const authResult = await authenticateHttpRequest(req, undefined, process.env);
      if (!authResult.ok) {
        sendAuthChallenge(req, res, authResult);
        return;
      }
      if (await refuseWhenTurnedOff(res)) return;
      const principal = authResult.principal;
      const toolSet = toolSetFrom(req);
      if (toolSet.error) {
        res.status(400).json({ error: 'unknown_tool_set', message: toolSet.error });
        return;
      }
      const server = createServer(toolSet.name);
      const transport = new SSEServerTransport('/messages', res);
      sseTransports.set(transport.sessionId, { transport, userId: principal.userId });

      res.on('close', () => {
        sseTransports.delete(transport.sessionId);
      });

      await runWithPrincipal(principal, () => server.connect(transport));
    });

    app.post('/messages', async (req, res) => {
      const authResult = await authenticateHttpRequest(req, undefined, process.env);
      if (!authResult.ok) {
        sendAuthChallenge(req, res, authResult);
        return;
      }
      if (await refuseWhenTurnedOff(res)) return;
      const principal = authResult.principal;
      const sessionId = req.query.sessionId;
      const entry = sseTransports.get(sessionId);
      if (!entry) {
        res.status(404).json({ error: 'Session not found' });
        return;
      }
      if (entry.userId !== principal.userId) {
        res.status(403).json({ error: 'session_owner_mismatch', message: 'Session belongs to a different user' });
        return;
      }
      await runWithPrincipal(principal, () => entry.transport.handlePostMessage(req, res));
    });
  }

  app.get('/health', async (_req, res) => {
    const { enabled } = await refreshSettings();
    res.json({
      status: 'ok',
      enabled,
      version: pkg.version,
      tools: toolCount,
      transports: enableLegacySSE ? ['streamable-http', 'legacy-sse'] : ['streamable-http'],
    });
  });

  // Express 5 hands listen errors (EADDRINUSE and the like) to this callback instead of throwing.
  app.listen(PORT, '0.0.0.0', (err) => {
    if (err) {
      console.error('[MCP] Failed to listen:', err);
      process.exit(1);
    }
    console.log(`[MCP] Ars0n Framework MCP server v${pkg.version} running on port ${PORT}`);
    console.log(`[MCP] ${toolCount} tools available`);
    console.log(`[MCP] Streamable HTTP endpoint: http://0.0.0.0:${PORT}/mcp`);
    if (enableLegacySSE) {
      console.log(`[MCP] Legacy SSE endpoint: http://0.0.0.0:${PORT}/sse`);
    }
    console.log(`[MCP] OAuth 2.1 metadata: http://0.0.0.0:${PORT}/.well-known/oauth-protected-resource`);
    console.log(`[MCP] Health check: http://0.0.0.0:${PORT}/health`);
    console.log(`[MCP] Accepted Host names (MCP_ALLOWED_HOSTS): ${ALLOWED_HOSTS.join(', ')}`);
  });
}

// Start only when run as the entrypoint, which is how the container starts it (CMD node src/index.js)
// and how npm start does. Requiring this file instead gives you createServer() without a database
// connection or a listening port, which is what lets the guidance test enumerate the REAL
// registration list rather than a hardcoded copy of it that would go stale the day a tool is added.
if (require.main === module) {
  main().catch(console.error);
}

module.exports = { createServer, attachGuidance, teach, _resetGoalCache, isHuntAction, HUNT_ACTIONS, ALWAYS_HUNT, refuseWhenTurnedOff };
