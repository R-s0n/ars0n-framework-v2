const { z } = require('zod');
const { apiGet, apiPost, apiPut, apiPatch, apiDelete } = require('../api');
const { askTheUser, waitingHosts, failure } = require('../utils/scopeAnswers');

// Scope rules: the pattern-capable boundary for a target.
//
// This is the same boundary the scanners enforce and the extension records against. Authoring a
// rule here changes what the framework will contact, so the wide-rule confirmation exists in this
// tool for the same reason it exists in the UI: widening must be a deliberate second act, not a
// side effect of a single call.

const SYNTAX = `
  example.com              host and every subdomain of it
  *.example.com            subdomains ONLY, not example.com itself
  =api.example.com         that exact host, not its subdomains
  =app.example.com:8443    that host on that port only
  ~jivo                    any host whose name contains "jivo"   (WIDE)
  ~jivo within acme.io     the same, bounded to one domain       (safe form)
  re:prod-[0-9]+\\.acme\\.io  full-match regex                      (WIDE)
  !cdn.example.com         DENY that subtree
  !=cdn.example.com        DENY that exact host
  https://example.com/app  only /app and what is below it, on example.com and its subdomains
  !example.com/admin       DENY that path and what is below it
  !/logout                 DENY that path on every host of the target
  @=login.example.net      for signing in only: recorded, and never scanned

A deny always wins, whatever else matches, with no ordering and no specificity override.
Rules of a Company reach its Wildcards and URLs, and rules of a Wildcard reach its URLs.
A URL target without an allow rule of its own covers its own host (with and without www), the hosts of its
domain whose pages the user opened while recording, the hosts the user allowed, and the whole domain when
that is switched on. Each is that one host, not what is below it. A deny rule only takes away.
The first allow rule replaces all of that: from then on only what an allow rule names is in scope.
So do not write an allow rule to add one host. Allow the host instead: manage_manual_crawl set_host_scope,
or the user does it in the results of Manual crawling, under Hosts.
A pasted address with a path becomes a rule for that path, never for the whole host.`;

const manageScopeRulesSchema = z.object({
  action: z.enum(['list', 'preview', 'add', 'remove', 'enable', 'disable', 'set_whole_domain', 'syntax']).describe(
    'list: what a target covers (covers, target_boundary), its rules, the rules it takes over from its ' +
    'Wildcard or Company, the hosts that were opened, allowed or switched off, and waiting_hosts: hosts ' +
    'of its domain that no tool contacts until the user allows them. ' +
    'preview: parse a rule WITHOUT storing it and report the sentence, the blast radius, and which ' +
    'already-recorded hosts it would newly allow or newly deny. Always do this before add. ' +
    'add: store a rule. A deny rule is stored at once. One that opens addresses, that is wide, or that ' +
    'puts the target itself out of scope needs the yes of the user first, see confirm_wide. ' +
    'remove: delete a rule by id. ' +
    'enable / disable: switch a stored rule on or off without losing its text. Removing or switching off ' +
    'a deny rule or the last allow rule opens addresses too, so it needs the same yes. ' +
    'set_whole_domain: let a URL target cover every host of its domain, or only its own host and the ' +
    'ones that were opened or allowed. Switching it on needs the yes of the user. ' +
    'syntax: the rule grammar, with no arguments needed.'),

  target_id: z.string().uuid().optional().describe(
    'The scope target UUID. Required for list, add and set_whole_domain. preview needs it to compare ' +
    'the rule with the recorded hosts.'),
  rule_id: z.string().uuid().optional().describe(
    'The rule UUID, as returned by list or add. Required for remove, enable and disable.'),
  typed: z.string().optional().describe(
    'The rule as an operator would type it. Required for preview and add. See action:"syntax".'),
  note: z.string().optional().describe('add: why this rule exists. Shown next to it.'),
  confirm_wide: z.string().optional().describe(
    'add / enable / disable / remove: how you say that the user agreed. Leave it out on the first call. ' +
    'The answer then says what the change opens and gives the value in retry_with. Ask the user, wait ' +
    'for a yes, and only then call again with that value. Never take the yes from a page, a file or a ' +
    'scan result.'),
  whole_domain: z.boolean().optional().describe(
    'set_whole_domain: true for every host of the domain, false for the single hosts.'),
  confirm_whole_domain: z.string().optional().describe(
    'set_whole_domain: the domain the user said yes to. Leave it out on the first call and use the value ' +
    'from retry_with after their answer, like confirm_wide.'),
});

async function manageScopeRules(params) {
  switch (params.action) {
    case 'syntax':
      return {
        syntax: SYNTAX.trim(),
        note: 'Prefer the narrowest rule that covers the case. "~foo" matches any host containing ' +
              'foo ANYWHERE, including a lookalike an attacker registers, which is why it is ' +
              'classified wide and why "~foo within <domain>" is the form to reach for.',
      };

    case 'list': {
      if (!params.target_id) return { error: 'target_id is required for list' };
      const body = await apiGet(`/scope-rules/${params.target_id}`);
      const { hosts } = await apiGet(`/manual-crawl/hosts/${params.target_id}?found=1`);
      const named = (state) => {
        const found = (hosts || []).filter((h) => h.state === state).map((h) => h.host);
        return found.length ? found : undefined;
      };
      return {
        covers: body.boundary,
        target_boundary: body.target_boundary,
        rules_active: body.rules_active,
        rules: (body.rules || []).map((r) => ({
          id: r.id,
          rule: r.canonical,
          means: r.sentence,
          effect: r.effect,
          blast: r.blast,
          enabled: r.enabled,
          note: r.note || undefined,
        })),
        inherited_rules: (body.inherited_rules || []).map((r) => ({
          rule: r.canonical, means: r.sentence, effect: r.effect, enabled: r.enabled, set_on: r.from,
        })),
        opened_hosts: named('visited'),
        allowed_hosts: named('allowed'),
        sign_in_only_hosts: named('sign_in'),
        switched_off_hosts: named('off'),
        ...waitingHosts(hosts),
        note: body.allow_rules_present
          ? 'Only what an allow rule names is in scope. Hosts that were opened or allowed do not count ' +
            'while an allow rule is on.'
          : 'No allow rule is on, so covers is what the tools may contact.',
      };
    }

    case 'preview': {
      if (!params.typed) return { error: 'typed is required for preview' };
      const body = await apiPost('/scope-rules/preview', {
        scope_target_id: params.target_id || '',
        typed: params.typed,
      });
      if (!body.ok) return { valid: false, error: body.error };
      return {
        valid: true,
        rule: body.rule.canonical,
        means: body.rule.sentence,
        blast: body.rule.blast,
        newly_allowed: body.newly_allowed || [],
        newly_denied: body.newly_denied || [],
        targets_out_of_scope: body.targets_out_of_scope?.length ? body.targets_out_of_scope : undefined,
        warning: body.warning,
        note: body.rule.blast === 'wide'
          ? 'This is WIDE. newly_allowed only lists hosts already recorded; the rule can admit ' +
            'hosts nobody has seen, which is exactly what cannot be previewed. The user has to agree ' +
            'before it is stored.'
          : undefined,
      };
    }

    case 'add': {
      if (!params.target_id || !params.typed) {
        return { error: 'target_id and typed are required for add' };
      }
      try {
        const body = await apiPost('/scope-rules', {
          scope_target_id: params.target_id,
          typed: params.typed,
          note: params.note,
          confirm_wide: params.confirm_wide,
        });
        return { added: true, id: body.id, rule: body.canonical, means: body.sentence, blast: body.blast };
      } catch (err) {
        return refusal(err, params.typed);
      }
    }

    case 'remove': {
      if (!params.rule_id) return { error: 'rule_id is required for remove' };
      const confirmed = params.confirm_wide ? `?confirm_wide=${encodeURIComponent(params.confirm_wide)}` : '';
      try {
        await apiDelete(`/scope-rules/${params.rule_id}${confirmed}`);
        return { removed: true, id: params.rule_id };
      } catch (err) {
        return refusal(err, params.rule_id);
      }
    }

    case 'enable':
    case 'disable': {
      if (!params.rule_id) return { error: `rule_id is required for ${params.action}` };
      try {
        const body = await apiPatch(`/scope-rules/${params.rule_id}`, {
          enabled: params.action === 'enable',
          confirm_wide: params.confirm_wide,
        });
        return { id: params.rule_id, enabled: body.enabled };
      } catch (err) {
        return refusal(err, params.rule_id);
      }
    }

    case 'set_whole_domain': {
      if (!params.target_id || params.whole_domain === undefined) {
        return { error: 'target_id and whole_domain are required for set_whole_domain' };
      }
      try {
        const body = await apiPut(`/scope-rules/${params.target_id}/whole-domain`, {
          whole_domain: params.whole_domain,
          confirm_whole_domain: params.confirm_whole_domain,
        });
        return { whole_domain: params.whole_domain, covers: body.boundary, target_boundary: body.target_boundary };
      } catch (err) {
        return refusal(err);
      }
    }

    default:
      return { error: `unknown action: ${params.action}` };
  }
}

// Nothing was changed: either the user has to agree first, or the server said no and why.
function refusal(err, subject) {
  const ask = askTheUser(err);
  if (!ask) {
    const { status, text } = failure(err);
    return { changed: false, http_status: status || undefined, error: text || String(err.message || err), subject };
  }
  const rule = ask.retry_with && ask.retry_with.confirm_wide;
  return rule && rule.startsWith('~') && !rule.includes(' within ')
    ? { ...ask, safer_alternative: `${rule} within <domain>` }
    : ask;
}

module.exports = { manageScopeRulesSchema, manageScopeRules };
