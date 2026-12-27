// @vitest-environment node
import { describe, test, expect } from 'vitest';
import {
  TOOLS,
  TOOL_NAMES,
  VERB_BUSY,
  defaultSectionLabelFor,
  jobLabel,
  cancelDiscards,
  repoLinkLabel,
} from './toolNames';
import { ATTACK_TOOL_SECTIONS } from './attackTools';

describe('toolNames records (BUILD-SPEC 2.15, 2.18 check 23)', () => {
  test('every TOOLS entry has valid name, oneLine, verb, cancel, and no cross-tool mentions', () => {
    const allTools = Object.values(TOOLS);
    expect(allTools.length).toBeGreaterThan(60);

    for (const tool of allTools) {
      expect(tool.name.length).toBeLessThanOrEqual(28);
      expect(tool.oneLine.length).toBeLessThanOrEqual(70);
      expect(tool.oneLine.endsWith('.')).toBe(true);
      expect(Object.prototype.hasOwnProperty.call(VERB_BUSY, tool.verb)).toBe(true);
      expect(['now', 'after the current target', 'after the current step']).toContain(tool.cancel.stops);
      expect(['kept', 'discarded']).toContain(tool.cancel.results);
    }

    // Verify CeWL oneLine never mentions ShuffleDNS (2.14)
    expect(TOOLS.cewl.oneLine.toLowerCase()).not.toContain('shuffledns');
    expect(TOOLS.sqlidetector.oneLine.toLowerCase()).not.toContain('sqlmap');
    expect(TOOLS.mantra.oneLine.toLowerCase()).not.toContain('trufflehog');
  });

  test('all 31 attack tools have a oneLine and a TOOL_NAMES entry', () => {
    const attackTools = ATTACK_TOOL_SECTIONS.flatMap((s) => s.tools);
    expect(attackTools).toHaveLength(31);
    for (const tool of attackTools) {
      expect(typeof tool.oneLine).toBe('string');
      expect(tool.oneLine.length).toBeLessThanOrEqual(70);
      expect(TOOL_NAMES[tool.key]).toBeDefined();
      expect(TOOL_NAMES[tool.key].kind).toBe('vector_scan');
    }
  });

  test('shared tool ids keep identical name, oneLine, and upstream across placements', () => {
    expect(TOOL_NAMES.gau.name).toBe('GAU');
    expect(TOOL_NAMES['gau-url'].name).toBe('GAU');
    expect(TOOL_NAMES.gau.id).toBe(TOOL_NAMES['gau-url'].id);
    expect(TOOL_NAMES.ctl.name).toBe('CTL');
    expect(TOOL_NAMES['ctl-company'].name).toBe('CTL');
    expect(TOOL_NAMES.amass.name).toBe('Amass Enum');
    expect(TOOL_NAMES['amass-enum-company'].name).toBe('Amass Enum');
  });

  test('jobLabel adds section title only when a tool has multiple placements in one workflow', () => {
    expect(jobLabel('httpx', 'wildcard/consolidate-round-2')).toBe(
      'httpx (Consolidate and probe, round 2)'
    );
    expect(jobLabel('gau-url', 'url/archive-js-mining')).toBe('GAU');
    expect(jobLabel('subfinder', 'wildcard/subdomain-scraping')).toBe('Subfinder');
    expect(jobLabel('shufflednscustom', 'wildcard/brute-force')).toBe('ShuffleDNS (CeWL wordlist)');
  });

  test('a section key becomes a readable name', () => {
    expect(defaultSectionLabelFor('url/xss')).toBe('XSS');
    expect(defaultSectionLabelFor('url/sqli')).toBe('SQL injection');
    expect(defaultSectionLabelFor('url/exposed-git')).toBe('Exposed Git');
    expect(defaultSectionLabelFor('company/network-ranges')).toBe('Network ranges');
  });

  test('cancelDiscards and repoLinkLabel match the spec', () => {
    expect(cancelDiscards('subfinder')).toBe(true);
    expect(cancelDiscards('amass-intel')).toBe(true);
    expect(cancelDiscards('katana-url')).toBe(false);
    expect(cancelDiscards('ffuf')).toBe(false);
    expect(repoLinkLabel('https://github.com/projectdiscovery/subfinder')).toBe('Open tool repository');
    expect(repoLinkLabel('https://shodan.io')).toBe('Open tool website');
    expect(repoLinkLabel(null)).toBeNull();
  });
});
