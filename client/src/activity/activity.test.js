import React from 'react';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import ActivityPage from './ActivityPage';
import AiModePage from './AiModePage';
import { assistantCallTitle, groupAssistantEvents } from './assistantText';
import { mergeEvents } from './useAssistantEvents';
import useAssistantNotice from './useAssistantNotice';
import { writeOpenByItself } from './aiModePreference';
import ActivityProvider from '../shell/ActivityProvider';
import ToolbarMenu from '../shell/ToolbarMenu';
import { parseHashRoute, serializeHashRoute } from '../shell/useHashRoute';
import { createScanStore } from '../scan/scanStore';
import ScanStateProvider from '../scan/ScanStateProvider';
import { ToastProvider, TreeGuides } from '../components/ui';
import { computeTreeGuides } from '../workspace/sections/derive';

const TARGETS = [
  { id: 't-1', scope_target: '*.northwind.example', type: 'Wildcard' },
  { id: 't-2', scope_target: 'https://app.northwind.example', type: 'URL' },
];
const NOW = '2026-12-27T12:00:00Z';

const scan = (id, over = {}) => ({
  id: `subfinder:${id}`, kind: 'subfinder', run_id: id, label: 'Subfinder', state: 'completed',
  scope_target: { id: 't-1', type: 'Wildcard', name: '*.northwind.example' },
  section_key: 'wildcard/subdomain-scraping', started_at: '2026-12-27T11:50:00Z', finished_at: '2026-12-27T11:51:00Z',
  duration_ms: 60000, result: { count: 1, noun: 'subdomains' }, started_by: { via: 'browser', name: 'Lab', you: true },
  ...over,
});

const step = (id, over = {}) => ({
  id, client: 'claude-code', tool: 'query_subdomains', action: '', detail: '', status: 'ok', error: '',
  duration_ms: 12, started_at: NOW, finished_at: NOW, scope_target: { id: 't-1', type: 'Wildcard', name: '*.northwind.example' }, ...over,
});

let requests;
let answers;

beforeEach(() => {
  requests = [];
  answers = {};
  vi.stubGlobal('fetch', vi.fn(async (url) => {
    requests.push(String(url));
    const key = Object.keys(answers).find((k) => String(url).startsWith(k));
    const body = typeof answers[key] === 'function' ? answers[key](String(url)) : answers[key];
    return { ok: Boolean(key), status: key ? 200 : 404, json: async () => body || {} };
  }));
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
  localStorage.clear();
  sessionStorage.clear();
  window.location.hash = '';
});

function renderPage(page) {
  return render(
    <ToastProvider>
      <ScanStateProvider store={createScanStore()} targetId="t-1" targetLabel="*.northwind.example" targetType="Wildcard">
        <ActivityProvider activeTarget={TARGETS[0]} scopeTargets={TARGETS} pollServer={false} hasSectionRoutes>
          {page}
        </ActivityProvider>
      </ScanStateProvider>
    </ToastProvider>
  );
}

describe('assistant step wording', () => {
  test('tool names become plain words', () => {
    expect(assistantCallTitle({ tool: 'run_url_workflow' })).toBe('Run URL workflow');
    expect(assistantCallTitle({ tool: 'manage_sqli', action: 'start_scan' })).toBe('SQL injection: start scan');
    expect(assistantCallTitle({ tool: 'whats_next' })).toBe("What's next");
  });

  test('repeats of one call join, a running call and a different error stay on their own', () => {
    const groups = groupAssistantEvents([
      step(6, { status: 'running' }), step(5), step(4), step(3), step(2, { status: 'error', error: 'a' }), step(1, { status: 'error', error: 'b' }),
    ]);
    expect(groups.map((g) => [g.event.id, g.count])).toEqual([[6, 1], [5, 3], [2, 1], [1, 1]]);
  });

  test('a fresh page replaces the step it already has and keeps the older ones', () => {
    const merged = mergeEvents([step(2, { status: 'running' }), step(1)], [step(3), step(2)]);
    expect(merged.map((e) => [e.id, e.status])).toEqual([[3, 'ok'], [2, 'ok'], [1, 'ok']]);
  });
});

describe('Activity page', () => {
  test('lists finished scans, filters on the server and pages with the cursor', async () => {
    answers['/api/activity/history'] = (url) => (url.includes('cursor=')
      ? { server_time: NOW, items: [scan('old')], next_cursor: '' }
      : { server_time: NOW, items: [scan('new', { state: 'failed', error: 'DNS did not answer' })], next_cursor: 'c1', total: 2, tools: [{ key: 'subfinder', label: 'Subfinder', count: 2 }] });
    renderPage(<ActivityPage />);

    expect(await screen.findByText(/DNS did not answer \u00b7 1 subdomain$/)).toBeInTheDocument();
    expect(screen.getByText('2 scans')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Show older scans' }));
    await waitFor(() => expect(screen.getAllByText('Subfinder')).toHaveLength(2));
    expect(screen.queryByRole('button', { name: 'Show older scans' })).toBeNull();

    fireEvent.change(screen.getByRole('combobox', { name: 'Tool' }), { target: { value: 'subfinder' } });
    await waitFor(() => expect(requests.at(-1)).toContain('tool=subfinder'));
    expect(requests.at(-1)).not.toContain('cursor=');
  });

  test('says what went wrong when the history cannot be read', async () => {
    renderPage(<ActivityPage />);
    expect(await screen.findByText(/HTTP 404/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Retry/ })).toBeInTheDocument();
  });
});

describe('AI mode', () => {
  test('shows the step in progress, earlier steps and new results of the target', async () => {
    let subdomains = 4;
    answers['/api/assistant/events'] = {
      server_time: NOW, has_more: false, assistant: { client: 'claude-code', last_event_at: NOW, scope_target_id: 't-1' },
      events: [step(3, { tool: 'run_scan', detail: 'httpx', status: 'running', duration_ms: null }), step(2, { status: 'error', error: 'No subdomains yet' })],
    };
    answers['/api/scope-target-metrics'] = () => ({ metrics: { 't-1': { subdomains } }, definitions: { Wildcard: [{ key: 'subdomains', label: 'Subdomains' }] } });
    vi.useFakeTimers({ shouldAdvanceTime: true });
    renderPage(<AiModePage exitHref="#/targets" />);

    await screen.findByText('claude-code');
    expect(within(screen.getByRole('status', { name: '' })).getByText('Run scan')).toBeInTheDocument();
    expect(screen.getByText('No subdomains yet')).toBeInTheDocument();
    await screen.findByText('4');

    subdomains = 9;
    await act(async () => { await vi.advanceTimersByTimeAsync(11000); });
    expect(screen.getByText('5 new')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Exit' }));
    expect(window.location.hash).toBe('#/targets');
  });

  test('tells someone without an assistant how to connect one', async () => {
    answers['/api/assistant/events'] = { server_time: NOW, events: [], has_more: false, assistant: null };
    renderPage(<AiModePage />);
    expect(await screen.findByRole('link', { name: 'How to connect an assistant' })).toHaveAttribute('href', '#/docs/assistants/connect-claude-code');
  });
});

describe('notice when an assistant starts', () => {
  function Notice({ assistant, navigate }) {
    useAssistantNotice(assistant, navigate);
    return <input aria-label="Typing here" />;
  }
  const view = (assistant, navigate) => <ToastProvider><Notice assistant={assistant} navigate={navigate} /></ToastProvider>;
  const working = { client: 'claude-code', last_event_at: NOW };

  test('offers AI mode once, not again for every step', async () => {
    const navigate = vi.fn();
    const { rerender } = render(view(null, navigate));
    rerender(view(working, navigate));
    fireEvent.click(await screen.findByRole('button', { name: 'Open AI mode' }));
    expect(navigate).toHaveBeenCalledWith('#/ai');
    rerender(view(null, navigate));
    rerender(view({ ...working, last_event_at: '2026-12-27T12:01:00Z' }, navigate));
    expect(screen.queryByText('An AI assistant is working')).toBeNull();
  });

  test('opens by itself when asked to, but never while someone is typing', () => {
    writeOpenByItself(true);
    const navigate = vi.fn();
    const first = render(view(working, navigate));
    expect(navigate).toHaveBeenCalledTimes(1);
    first.unmount();

    sessionStorage.clear();
    const { rerender } = render(view(null, navigate));
    screen.getByRole('textbox', { name: 'Typing here' }).focus();
    rerender(view(working, navigate));
    expect(navigate).toHaveBeenCalledTimes(1);
    expect(screen.getByText('An AI assistant is working')).toBeInTheDocument();
  });
});

test('Activity and AI mode have addresses of their own', () => {
  for (const view of ['activity', 'ai']) {
    expect(parseHashRoute(`#/${view}`)).toEqual({ view, workflow: null, sectionId: null });
    expect(serializeHashRoute({ view })).toBe(`#/${view}`);
  }
});

test('the menu links to the rs0n sites by what they offer', () => {
  render(<ToolbarMenu user={{ display_name: 'Lab', email: 'lab@example.com' }} />);
  fireEvent.click(screen.getByRole('button', { name: /account/i }));
  const href = (name) => screen.getByRole('menuitem', { name }).getAttribute('href');
  expect(href(/Who is rs0n\?/)).toBe('https://rs0n.xyz');
  expect(href(/Ask the community/)).toBe('https://rs0n.win');
  expect(href(/Webhooks, scanners and payloads/)).toBe('https://rs0n.io');
});

test('a tree row with children gets a stem, and a filtered-out child does not leave one', () => {
  const items = [{ id: 'a', parent: null }, { id: 'b', parent: 'a' }, { id: 'c', parent: 'a' }, { id: 'd', parent: 'c' }];
  const all = computeTreeGuides(items);
  expect([...all].map(([id, g]) => [id, g.guides.join(), g.hasChildren])).toEqual([['a', '', true], ['b', 't', false], ['c', 'e', true], ['d', 'sp,e', false]]);
  expect(computeTreeGuides(items.slice(0, 3)).get('c').hasChildren).toBe(false);
  const { container } = render(<TreeGuides guides={['sp', 'e']} stem />);
  expect(container.querySelectorAll('.af-gd')).toHaveLength(2);
  expect(container.querySelector('.af-gd-stem')).not.toBeNull();
});
