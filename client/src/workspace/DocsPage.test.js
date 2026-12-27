import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import DocsPage from './DocsPage';
import { resetDocsCache } from './docs/docsClient';

vi.mock('../contexts/AuthContext', () => ({
  useAuth: () => ({ user: { id: 'u1', email: 'test@northwind.example', role: 'admin' }, isAdmin: true }),
}));

const MOCK_INDEX = {
  version: '2.0.0-beta.1',
  total_pages: 2,
  contents: {
    sections: [
      {
        id: 'workflows',
        title: 'Workflows',
        groups: [
          { title: '', pages: [{ path: 'workflows/how-workflows-work', title: 'How workflows work', type: 'concept', summary: 'Steps and locks.' }] },
          { title: 'Company', pages: [{ path: 'workflows/company/network-ranges', title: 'ASN and network ranges', type: 'step', summary: 'Ranges.' }] },
          { title: 'Wildcard', pages: [{ path: 'workflows/wildcard/subdomain-scraping', title: 'Subdomain scraping', type: 'step', summary: 'Public sources.' }] },
        ],
      },
      {
        id: 'fix-a-problem',
        title: 'Fix a problem',
        groups: [
          { title: '', pages: [{ path: 'fix/find-your-error-message', title: 'Find your error message', type: 'troubleshooting', summary: 'Paste an error.' }] },
        ],
      },
    ],
  },
  pages: [
    { path: 'workflows/wildcard/subdomain-scraping', title: 'Subdomain scraping', type: 'step', summary: 'Public sources.', section: 'Workflows', group: 'Wildcard', headings: [{ id: 'do-this', text: 'Do this', level: 2 }] },
    { path: 'fix/find-your-error-message', title: 'Find your error message', type: 'troubleshooting', summary: 'Paste an error.', section: 'Fix a problem', headings: [{ id: 'not-in-the-list', text: 'Not in the list?', level: 2 }] },
  ],
  errors: [
    {
      id: 'crt-sh-rate-limit',
      match: 'crt.sh rate-limited the request',
      area: 'Scan',
      what_you_see: 'CTL returned 429',
      why: 'crt.sh limits burst queries.',
      fix: 'Lower CTL rate limit to 5.',
      tools: ['ctl'],
    },
  ],
};

describe('DocsPage', () => {
  beforeEach(() => {
    resetDocsCache();
    global.fetch = vi.fn(async (url) => {
      const s = String(url);
      if (s === '/api/docs') {
        return { ok: true, json: async () => MOCK_INDEX };
      }
      if (s.startsWith('/api/docs/file')) {
        return {
          ok: true,
          json: async () => ({
            version: '2.0.0-beta.1',
            path: 'workflows/wildcard/subdomain-scraping',
            title: 'Subdomain scraping',
            type: 'step',
            summary: 'Public sources.',
            section: 'Workflows',
            headings: [{ id: 'do-this', text: 'Do this', level: 2 }],
            content: '## Do this\n\nPress **Scan**.',
          }),
        };
      }
      return { ok: true, json: async () => ({ hits: [], items: [] }) };
    });
  });

  it('renders Docs Home with Get started row and opens Ctrl K search', async () => {
    const onNav = vi.fn();
    render(<DocsPage onNavigateDoc={onNav} />);
    expect(await screen.findByRole('heading', { name: 'Docs' })).toBeInTheDocument();
    expect(screen.getByText('Get started')).toBeInTheDocument();
    expect(screen.getByText('What do you want to do?')).toBeInTheDocument();

    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    const input = await screen.findByLabelText('Search documentation');
    fireEvent.change(input, { target: { value: 'crt.sh' } });
    expect(await screen.findByText('crt.sh rate-limited the request')).toBeInTheDocument();
  });

  it('shows dynamic step number from the step tree on workflow step pages', async () => {
    render(<DocsPage docPath="workflows/wildcard/subdomain-scraping" />);
    await waitFor(() => expect(screen.getByText('Wildcard workflow, step 2')).toBeInTheDocument());
    expect(screen.getByRole('button', { name: 'Copy as Markdown' })).toBeInTheDocument();
  });
});
