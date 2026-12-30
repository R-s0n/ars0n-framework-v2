const { z } = require('zod');
const { apiGet, apiPost } = require('../api');

// Custom tools brought by the operator (BUILD.md section 6).
// MCP may ONLY list installed custom tools, inspect runs/results, and run a tool that is
// already configured inside a step of the target's workflow. Adding, changing, deleting,
// looking up images, and running "Try it" are intentionally excluded from MCP.
const manageCustomToolsSchema = z.object({
  action: z.enum(['list', 'run', 'runs', 'get_run']).describe(
    'Action to perform: list (all installed custom tools), run (start a custom tool configured in a step of the target workflow), runs (list custom tool runs for a target), get_run (read one run and its parsed items).'
  ),
  target_id: z.string().uuid().optional().describe('Scope target UUID (required for run, runs, and get_run).'),
  tool_id: z.string().uuid().optional().describe('Custom tool UUID (required for action=run).'),
  step_key: z.string().max(160).optional().describe('Exact workflow step key containing the tool (required for action=run, optional filter for action=runs).'),
  tool_slug: z.string().max(64).optional().describe('Optional tool slug filter for action=runs.'),
  scan_id: z.string().uuid().optional().describe('Custom tool run scan_id UUID (required for action=get_run).'),
  settings: z.record(z.any()).optional().describe('Optional per-run setting overrides matching the tool specification.'),
});

async function manageCustomTools(params) {
  const { action, target_id, tool_id, step_key, tool_slug, scan_id, settings } = params;

  switch (action) {
    case 'list': {
      const res = await apiGet('/custom-tools');
      return {
        tools: Array.isArray(res?.tools) ? res.tools : [],
      };
    }

    case 'runs': {
      if (!target_id) {
        return { error: 'target_id is required for action=runs.' };
      }
      const qs = new URLSearchParams();
      if (step_key) qs.set('step_key', step_key);
      if (tool_slug) qs.set('tool_slug', tool_slug);
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return apiGet(`/scopetarget/${encodeURIComponent(target_id)}/custom-tools/runs${suffix}`);
    }

    case 'get_run': {
      if (!target_id || !scan_id) {
        return { error: 'target_id and scan_id are required for action=get_run.' };
      }
      return apiGet(`/scopetarget/${encodeURIComponent(target_id)}/custom-tools/runs/${encodeURIComponent(scan_id)}`);
    }

    case 'run': {
      if (!target_id || !tool_id || !step_key) {
        return { error: 'target_id, tool_id, and step_key are required for action=run.' };
      }
      return apiPost(
        `/scopetarget/${encodeURIComponent(target_id)}/custom-tools/${encodeURIComponent(tool_id)}/run`,
        { step_key, settings: settings || undefined },
      );
    }

    default:
      return { error: `Unsupported action: ${action}` };
  }
}

module.exports = {
  manageCustomToolsSchema,
  manageCustomTools,
};
