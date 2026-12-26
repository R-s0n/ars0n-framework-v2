// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { TOOLS, TOOL_NAMES } from './toolNames';
import { ATTACK_TOOL_SECTIONS } from './attackTools';
import { WORKFLOW_CARDS } from './workflowCards';
import { KEY_PROVIDERS } from './keyProviders';
import { DEFAULT_SETTINGS, RATE_LIMIT_SLIDERS } from './rateLimits';
import { CRAWLER_SETTINGS } from './crawlerSettings';
import { COMPANY_WORKFLOW } from '../workspace/sections/companySections';
import { WILDCARD_WORKFLOW } from '../workspace/sections/wildcardSections';
import { URL_WORKFLOW } from '../workspace/sections/urlSections';
import { knownErrorFixIds } from '../scan/scanErrors';
import { docPathForTool } from '../workspace/docs/docsClient';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const OUT_FILE = path.join(ROOT, 'server', 'docs', '_data', 'client-catalog.json');

function summarizeWorkflow(wf) {
  return {
    workflow: wf.workflow,
    label: wf.label,
    sections: (wf.sections || []).map((s) => ({
      id: s.id,
      title: s.title,
      parent: s.parent || null,
      needs: s.needs || null,
      gives: s.gives || null,
      kind: s.kind || 'tools',
      summary: s.summary || '',
      inputs: s.inputs || [],
      helpKey: s.helpKey || null,
    })),
  };
}

describe('Client docs catalog export', () => {
  it('matches server/docs/_data/client-catalog.json (run UPDATE_DOCS=1 to refresh)', () => {
    const tools = Object.values(TOOLS)
      .map((t) => ({
        id: t.id,
        name: t.name,
        oneLine: t.oneLine || '',
        upstream: t.upstream || null,
        verb: t.verb || 'Scan',
        requires: t.requires || [],
        enhancedBy: t.enhancedBy || [],
        stage: t.stage || 'stable',
        invocation: t.invocation || null,
        docPath: docPathForTool(t.id),
      }))
      .sort((a, b) => a.id.localeCompare(b.id));

    const attackTools = ATTACK_TOOL_SECTIONS.flatMap((sec) =>
      sec.tools.map((t) => ({
        key: t.key,
        name: t.name,
        section: sec.key,
        sectionTitle: sec.title,
        oneLine: t.desc || t.oneLine || TOOL_NAMES[t.key]?.oneLine || '',
        upstream: t.upstream || TOOL_NAMES[t.key]?.upstream || null,
        docPath: docPathForTool(t.key),
      }))
    );

    const placements = WORKFLOW_CARDS.map((p) => ({
      id: p.id,
      tool: p.tool || null,
      workflow: p.workflow,
      section: p.section,
      kind: p.kind,
      consumes: p.consumes || null,
      produces: p.produces || null,
      autoScan: p.autoScan || null,
      docPath: p.tool ? docPathForTool(p.tool) : null,
    }));

    const payload = {
      tools,
      attack_tools: attackTools,
      placements,
      workflows: [
        summarizeWorkflow(COMPANY_WORKFLOW),
        summarizeWorkflow(WILDCARD_WORKFLOW),
        summarizeWorkflow(URL_WORKFLOW),
      ],
      rate_limits: RATE_LIMIT_SLIDERS,
      default_settings: DEFAULT_SETTINGS,
      crawler_settings: CRAWLER_SETTINGS,
      key_providers: KEY_PROVIDERS.map((kp) => ({
        id: kp.id,
        name: kp.name,
        category: kp.category,
        store: kp.store,
        fields: kp.fields || [],
        tools: kp.tools || [],
        description: kp.description || '',
      })),
      scan_error_fix_ids: knownErrorFixIds().sort(),
    };

    const json = JSON.stringify(payload, null, 2) + '\n';
    if (process.env.UPDATE_DOCS === '1') {
      fs.mkdirSync(path.dirname(OUT_FILE), { recursive: true });
      fs.writeFileSync(OUT_FILE, json, 'utf8');
      return;
    }
    expect(fs.existsSync(OUT_FILE)).toBe(true);
    const existing = fs.readFileSync(OUT_FILE, 'utf8').replace(/\r\n/g, '\n');
    expect(existing).toBe(json);
  });
});
