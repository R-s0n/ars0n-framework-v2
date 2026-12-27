import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { HelpPanelProvider, useOptionalHelpPanel } from '../contexts/HelpPanelContext';
import HelpPanel from './HelpPanel';
import RunStrip from '../components/ui/RunStrip';
import { WILDCARD_WORKFLOW } from '../workspace/sections/wildcardSections';
import { resetDocsCache } from '../workspace/docs/docsClient';

function Trigger({ errorId = 'crt-sh-rate-limit', toolKey = 'ctl' }) {
  const help = useOptionalHelpPanel();
  return (
    <div>
      <button type="button" onClick={() => help.toggleHelp()}>Toggle</button>
      <RunStrip
        toolKey={toolKey}
        name="CTL"
        scan={{
          status: 'failed',
          error: { summary: 'crt.sh rate-limited the request.', detail: 'HTTP 429', fix: errorId },
        }}
      />
    </div>
  );
}

describe('HelpPanel and failed scan How to fix it flow', () => {
  beforeEach(() => {
    window.localStorage.clear();
    resetDocsCache();
    global.fetch = vi.fn(async (url) => {
      const s = String(url);
      if (s === '/api/docs') {
        return {
          ok: true,
          json: async () => ({
            version: '2.0.0-beta.1',
            contents: { sections: [] },
            pages: [],
            errors: [
              {
                id: 'crt-sh-rate-limit',
                match: 'crt.sh rate-limited the request',
                area: 'Scan',
                what_you_see: 'CTL returned HTTP 429 from crt.sh',
                why: 'crt.sh blocks bursts above 10 rps.',
                fix: 'Lower CTL rate limit to 5 in Settings.',
                tools: ['ctl'],
                settings_tab: 'rate-limits',
              },
            ],
          }),
        };
      }
      return {
        ok: true,
        json: async () => ({
          path: 'workflows/wildcard/subdomain-scraping',
          title: 'Subdomain scraping',
          summary: 'Collect subdomains from public sources.',
          content: '## Do this\n\nPress Scan.',
        }),
      };
    });
  });

  it('opens on Problems with the matching fix and Settings link when How to fix it is clicked', async () => {
    const onOpenSettings = vi.fn();
    render(
      <HelpPanelProvider>
        <Trigger />
        <HelpPanel
          route={{ view: 'workspace', workflow: 'wildcard', sectionId: 'subdomain-scraping' }}
          activeWorkflowDef={WILDCARD_WORKFLOW}
          onOpenSettings={onOpenSettings}
        />
      </HelpPanelProvider>
    );

    fireEvent.click(screen.getByRole('button', { name: 'How to fix it' }));
    expect(await screen.findByText('CTL returned HTTP 429 from crt.sh')).toBeInTheDocument();
    expect(screen.getByText('Lower CTL rate limit to 5 in Settings.')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Open Settings, Rate limits' }));
    expect(onOpenSettings).toHaveBeenCalledWith('rate-limits');
  });

  it('switches between This step and Tools tabs and remembers open state', async () => {
    render(
      <HelpPanelProvider>
        <Trigger />
        <HelpPanel
          route={{ view: 'workspace', workflow: 'wildcard', sectionId: 'subdomain-scraping' }}
          activeWorkflowDef={WILDCARD_WORKFLOW}
        />
      </HelpPanelProvider>
    );

    fireEvent.click(screen.getByRole('button', { name: 'Toggle' }));
    expect(await screen.findByText('Subdomain scraping')).toBeInTheDocument();
    expect(window.localStorage.getItem('ars0n.help.open')).toBe('1');

    fireEvent.click(screen.getByRole('tab', { name: 'Tools' }));
    await waitFor(() => expect(screen.getByText('Subfinder')).toBeInTheDocument());
  });

  it('goes back to This step when the operator moves to another step, and keeps its state otherwise', async () => {
    const panel = (sectionId) => (
      <HelpPanelProvider>
        <Trigger />
        <HelpPanel
          route={{ view: 'workspace', workflow: 'wildcard', sectionId }}
          activeWorkflowDef={WILDCARD_WORKFLOW}
        />
      </HelpPanelProvider>
    );
    const { rerender } = render(panel('subdomain-scraping'));
    fireEvent.click(screen.getByRole('button', { name: 'How to fix it' }));
    expect(screen.getByRole('tab', { name: 'Problems' })).toHaveAttribute('aria-selected', 'true');

    rerender(panel('subdomain-scraping'));
    expect(screen.getByRole('tab', { name: 'Problems' })).toHaveAttribute('aria-selected', 'true');

    fireEvent.click(screen.getByRole('tab', { name: 'Tools' }));
    rerender(panel('brute-force'));
    expect(screen.getByRole('tab', { name: 'This step' })).toHaveAttribute('aria-selected', 'true');
    await waitFor(() =>
      expect(global.fetch).toHaveBeenLastCalledWith(
        expect.stringContaining(encodeURIComponent('workflows/wildcard/brute-force'))
      )
    );
  });
});
