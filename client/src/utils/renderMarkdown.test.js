import { describe, expect, it } from 'vitest';
import { markdownLineToText, renderMarkdown } from './renderMarkdown';

describe('renderMarkdown safety and docs extensions', () => {
  it('escapes raw HTML and rejects javascript: URLs before creating markup', () => {
    const out = renderMarkdown(
      '<script>alert(1)</script> [click](javascript:alert(1)) [ok](https://northwind.example/a)',
      { enableDocsLinks: true, enableCallouts: true, enableTables: true, enableImages: true }
    );
    expect(out).not.toContain('<script>');
    expect(out).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(out).not.toContain('href="javascript:');
    expect(out).toContain('href="https://northwind.example/a"');
  });

  it('resolves relative .md links, heading ids, callouts, tables, tabs, and local doc images', () => {
    const src = [
      '## Before you start',
      '',
      '> [!WARNING]',
      '> Do not run raw compose build.',
      '',
      'See [Back up](../run/back-up.md#key) and ![Shot](../images/tour.png).',
      '',
      '| Setting | Default |',
      '| --- | --- |',
      '| Depth | 5 |',
      '',
      '```tabs:os',
      '=== Windows',
      'update.ps1',
      '=== macOS and Linux',
      './update.sh',
      '```',
    ].join('\n');

    const html = renderMarkdown(src, {
      basePath: 'start/install',
      enableDocsLinks: true,
      enableImages: true,
      enableCallouts: true,
      enableTables: true,
      enableHeadingIds: true,
      enableCodeChrome: true,
      activeTabs: { os: 'macOS and Linux' },
    });

    expect(html).toContain('id="before-you-start"');
    expect(html).toContain('af-md-callout--warning');
    expect(html).toContain('href="#/docs/run/back-up?h=key"');
    expect(html).toContain('src="/api/docs/image?name=tour.png"');
    expect(html).toContain('<table class="af-md-table">');
    expect(html).toContain('./update.sh');
    expect(html).toContain('data-tab-label="macOS and Linux" aria-pressed="true"');
  });

  it('keeps the written step number after a code block splits a list', () => {
    const html = renderMarkdown(['1. Back up', '', '```bash', './backup.sh', '```', '', '2. Pull', '3. Start'].join('\n'));
    expect(html).toContain('<ol>\n<li data-kb-line="1">Back up</li>');
    expect(html).toContain('<ol start="2">\n<li data-kb-line="7">Pull</li>\n<li data-kb-line="8">Start</li>');
  });

  it('treats an escaped pipe as text inside a table cell', () => {
    const html = renderMarkdown(['| Setting | Default | Note |', '| --- | --- | --- |', '| Match | `a\\|b` | Either one |'].join('\n'), {
      enableTables: true,
    });
    expect(html).toContain('<td><code>a|b</code></td><td>Either one</td>');
  });

  it('turns one line of Markdown into plain preview text', () => {
    expect(markdownLineToText('- **Impact:** see [Roles](../reference/roles.md) and `401`')).toBe('Impact: see Roles and 401');
    expect(markdownLineToText('| `401` | unauthorized |')).toBe('401, unauthorized');
    expect(markdownLineToText('## Map features')).toBe('Map features');
  });
});
