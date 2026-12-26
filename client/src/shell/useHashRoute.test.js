import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import {
  parseHashRoute,
  serializeHashRoute,
  isValidSectionId,
  resolveRememberedSection,
  writeLastSection,
} from './useHashRoute';
import Pager from './Pager';
import SectionHeader from './SectionHeader';
import CopyText from './CopyText';
import { WORKFLOWS, getSection } from '../workspace/sections';
import { createScanStore } from '../scan/scanStore';
import ScanStateProvider from '../scan/ScanStateProvider';

beforeEach(() => {
  window.localStorage.clear();
});

afterEach(() => {
  cleanup();
});

describe('Hash routing, SectionHeader, SectionHelp, CopyText, and Pager (BUILD-SPEC 1.17 A3)', () => {
  it('parses and validates every route including #/tools and slug section hashes', () => {
    expect(parseHashRoute('#/company/overview')).toEqual({
      view: 'workspace',
      workflow: 'company',
      sectionId: 'overview',
    });
    expect(parseHashRoute('#/url/xss')).toEqual({
      view: 'workspace',
      workflow: 'url',
      sectionId: 'xss',
    });
    expect(parseHashRoute('#/tools')).toEqual({
      view: 'tools',
      workflow: null,
      sectionId: null,
    });
    expect(parseHashRoute('#/global-scans')).toEqual({
      view: 'global-scans',
      workflow: null,
      sectionId: null,
    });
    expect(parseHashRoute('#/knowledge-base')).toEqual({
      view: 'knowledge-base',
      workflow: null,
      sectionId: null,
    });

    const article = parseHashRoute('#/knowledge-base/reports/accepted/top%20reports.md');
    expect(article).toEqual({
      view: 'knowledge-base',
      workflow: null,
      sectionId: 'reports/accepted/top reports.md',
    });
    expect(serializeHashRoute(article)).toBe('#/knowledge-base/reports/accepted/top%20reports.md');
    expect(parseHashRoute('#/knowledge-base/%E0%A4%A')).toMatchObject({ sectionId: '%E0%A4%A' });

    expect(isValidSectionId('url', 'xss')).toBe(true);
    expect(isValidSectionId('url', 'overview')).toBe(true);
    expect(isValidSectionId('url', 'no-such-section')).toBe(false);
    expect(serializeHashRoute({ view: 'workspace', workflow: 'wildcard', sectionId: 'brute-force' })).toBe(
      '#/wildcard/brute-force'
    );
    expect(parseHashRoute('#/wildcard/overview?t=abc-123')).toEqual({
      view: 'workspace',
      workflow: 'wildcard',
      sectionId: 'overview',
      targetId: 'abc-123',
    });
    expect(serializeHashRoute({ view: 'workspace', workflow: 'wildcard', sectionId: 'overview', targetId: 'abc-123' })).toBe(
      '#/wildcard/overview?t=abc-123'
    );
  });

  it('persists remembered section per target and falls back to overview on invalid saved ids', () => {
    expect(resolveRememberedSection('wildcard', 't1')).toBe('overview');
    writeLastSection('t1', 'subdomain-scraping');
    expect(resolveRememberedSection('wildcard', 't1')).toBe('subdomain-scraping');
    // Different workflow -> invalid id -> overview
    expect(resolveRememberedSection('company', 't1')).toBe('overview');
  });

  it('renders CopyText tokens for {{section:<id>}} and {{target}}', () => {
    render(
      <CopyText
        text="See {{section:root-domains-no-key}} for {{target}}."
        workflow="company"
        workflowDef={WORKFLOWS.company}
        target="Northwind"
      />
    );
    const link = screen.getByRole('link', { name: 'Root domains (no API key)' });
    expect(link).toHaveAttribute('href', '#/company/root-domains-no-key');
    expect(screen.getByText('Northwind')).toBeInTheDocument();
  });

  it('renders Pager with dotted tree numbers across URL steps', () => {
    const { rerender } = render(<Pager workflow={WORKFLOWS.url} sectionId="attack-vectors" />);
    expect(screen.getByRole('link', { name: /5\.6 Exposed Git directories/i })).toHaveAttribute(
      'href',
      '#/url/exposed-git'
    );
    expect(screen.getByRole('link', { name: /6\.1 Cross-site scripting/i })).toHaveAttribute(
      'href',
      '#/url/xss'
    );

    rerender(<Pager workflow={WORKFLOWS.url} sectionId="xss" />);
    expect(screen.getByRole('link', { name: /6 Consolidate attack vectors/i })).toHaveAttribute(
      'href',
      '#/url/attack-vectors'
    );
    expect(screen.getByRole('link', { name: /6\.2 SQL and NoSQL injection/i })).toHaveAttribute(
      'href',
      '#/url/sqli'
    );
  });

  it('renders SectionHeader count line, Wildcard Auto scan order hint, and lazy SectionHelp panel', async () => {
    const store = createScanStore({ persist: false });
    const sec = getSection('wildcard', 'subdomain-scraping');
    render(
      <ScanStateProvider store={store} targetId="t1">
        <SectionHeader
          section={sec}
          workflow={WORKFLOWS.wildcard}
          ws={{ activeTarget: { id: 't1', scope_target: '*.example.com' } }}
        />
      </ScanStateProvider>
    );

    expect(screen.getByRole('heading', { level: 1, name: /Subdomain scraping/i })).toBeInTheDocument();
    expect(screen.getByText(/5 tools/i)).toBeInTheDocument();
    expect(screen.getByText('Card order is the Auto scan order.')).toBeInTheDocument();

    const toggle = screen.getByRole('button', { name: /How this step works/i });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(window.localStorage.getItem('ars0n.workspace.help.wildcard.subdomain-scraping')).toBe('1');

    // Lazy-loaded Q&A and Inputs/Feeds appear
    await waitFor(() => {
      expect(screen.getByText(/Feeds:/i)).toBeInTheDocument();
    });
  });
});
