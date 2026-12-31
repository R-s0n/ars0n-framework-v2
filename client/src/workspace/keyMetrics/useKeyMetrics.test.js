import React from 'react';
import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ScanStateProvider from '../../scan/ScanStateProvider';
import { createScanStore } from '../../scan/scanStore';
import { WORKFLOWS } from '../sections';
import useKeyMetrics from './useKeyMetrics';

const progressOn = (id, percent = 10) => ({ target_id: id, percent, lessons: [] });
const wildcardWs = (id, more = {}) => ({
  activeTarget: { id, type: 'Wildcard', scope_target: '*.northwind.example' },
  assetRefreshKey: 0,
  consolidatedCount: 20,
  targetProgress: progressOn(id),
  ...more,
});
const companyWs = (id, more = {}) => ({
  activeTarget: { id, type: 'Company', scope_target: 'Northwind' },
  assetRefreshKey: 0,
  consolidatedCompanyDomainsCount: 275,
  targetProgress: progressOn(id),
  ...more,
});
const round = (subdomains, servers = 0) => ({
  kind: 'web_servers',
  new: servers,
  back: 0,
  steps: { 'wildcard/consolidate-round-1/consolidate': { new: subdomains, back: 0 } },
});

let requests;
const flush = () => act(async () => { await new Promise((resolve) => { setTimeout(resolve, 0); }); });
const answer = async (request, body, ok = true) => {
  request.resolve({ ok, json: async () => body });
  await flush();
};
const asked = () => requests.map((request) => request.url);
const urlOf = (id, section) => `/api/scopetarget/${id}/asset-changes?section=${section}`;

beforeEach(() => {
  requests = [];
  vi.stubGlobal('fetch', vi.fn((url, { signal } = {}) => new Promise((resolve, reject) => {
    requests.push({ url, signal, resolve, reject });
  })));
});

afterEach(() => {
  vi.unstubAllGlobals();
});

function open(ws, workflow = WORKFLOWS.wildcard, props = {}) {
  const store = createScanStore({ persist: false });
  const wrapper = ({ children }) => <ScanStateProvider store={store}>{children}</ScanStateProvider>;
  const view = renderHook(
    (p) => useKeyMetrics(p.ws, p.workflow, p.sectionId, { enabled: p.enabled }),
    { wrapper, initialProps: { ws, workflow, sectionId: 'overview', enabled: true, ...props } }
  );
  const base = { ws, workflow, sectionId: 'overview', enabled: true, ...props };
  return {
    store,
    show: (next) => view.rerender(Object.assign(base, next)),
    item: (kind) => view.result.current.find((entry) => entry.kind === kind),
    items: () => view.result.current,
    unmount: view.unmount,
  };
}

describe('useKeyMetrics', () => {
  it('is empty and asks nothing when it is disabled or no target is open', async () => {
    const off = open(wildcardWs('w1'), WORKFLOWS.wildcard, { enabled: false });
    expect(off.items()).toEqual([]);
    const none = open({ activeTarget: null });
    expect(none.items()).toEqual([]);
    expect(open(undefined, null).items()).toEqual([]);
    await flush();
    expect(requests).toEqual([]);
  });

  it('asks once for a target, not once per render or lesson', async () => {
    const row = open(wildcardWs('w1'));
    expect(asked()).toEqual([urlOf('w1', 'consolidate-round-1')]);
    await answer(requests[0], round(14, 3));
    expect(row.item('subdomains')).toMatchObject({ value: 20, side: '14 new' });
    expect(row.item('live-web-servers').side).toBe('3 new');

    for (const sectionId of ['brute-force', 'consolidate-round-2', 'overview']) {
      row.show({ sectionId, ws: wildcardWs('w1', { consolidatedCount: 21 }) });
      await flush();
    }
    expect(requests).toHaveLength(1);
    expect(row.item('subdomains').value).toBe(21);
  });

  it('asks again when results or the progress change, and keeps the old text until then', async () => {
    const row = open(wildcardWs('w1'));
    await answer(requests[0], round(14));
    row.show({ ws: wildcardWs('w1', { assetRefreshKey: 1 }) });
    await flush();
    expect(requests).toHaveLength(2);
    expect(row.item('subdomains').side).toBe('14 new');
    await answer(requests[1], round(2));
    expect(row.item('subdomains').side).toBe('2 new');
    row.show({ ws: wildcardWs('w1', { assetRefreshKey: 1, targetProgress: progressOn('w1', 20) }) });
    await flush();
    expect(requests).toHaveLength(3);
  });

  it('asks again when a run ends, also when nothing else changed', async () => {
    const row = open(wildcardWs('w1', { isConsolidating: true }));
    await answer(requests[0], round(14));
    expect(row.item('subdomains')).toMatchObject({ side: 'Consolidate is running', active: true });
    row.show({ ws: wildcardWs('w1', { isConsolidating: false }) });
    await flush();
    expect(requests).toHaveLength(2);
  });

  it('waits for the progress of the target, but not when that request failed', async () => {
    const row = open(wildcardWs('w1', { targetProgress: null }));
    await flush();
    expect(requests).toEqual([]);
    expect(row.item('subdomains')).toMatchObject({ value: 20, side: '' });
    row.show({ ws: wildcardWs('w1', { targetProgress: null, targetProgressState: { error: 'failed' } }) });
    await flush();
    expect(requests).toHaveLength(1);
  });

  it('drops a late answer of the target before this one', async () => {
    const row = open(wildcardWs('w1'));
    row.show({ ws: wildcardWs('w2') });
    await flush();
    expect(asked()).toEqual([urlOf('w1', 'consolidate-round-1'), urlOf('w2', 'consolidate-round-1')]);
    expect(requests[0].signal.aborted).toBe(true);
    await answer(requests[0], round(99));
    expect(row.item('subdomains').side).toBe('');
    await answer(requests[1], round(2));
    expect(row.item('subdomains').side).toBe('2 new');
    await answer(requests[0], round(99));
    expect(row.item('subdomains').side).toBe('2 new');
  });

  it('drops an answer that comes after a newer one', async () => {
    const row = open(wildcardWs('w1'));
    row.show({ ws: wildcardWs('w1', { assetRefreshKey: 1 }) });
    await flush();
    await answer(requests[1], round(2));
    await answer(requests[0], round(99));
    expect(row.item('subdomains').side).toBe('2 new');
  });

  it('keeps the answer of the open target when one of the last target comes late', async () => {
    const row = open(wildcardWs('w1'));
    row.show({ ws: wildcardWs('w2') });
    await flush();
    await answer(requests[1], round(2));
    await answer(requests[0], round(99));
    expect(row.item('subdomains').side).toBe('2 new');
  });

  it('does not show the text of the last target while the new one is asked for', async () => {
    const row = open(wildcardWs('w1'));
    await answer(requests[0], round(14));
    row.show({ ws: wildcardWs('w2') });
    expect(row.item('subdomains').side).toBe('');
    await flush();
    expect(row.item('subdomains').side).toBe('');
  });

  it('a failed request only costs the side text', async () => {
    const row = open(wildcardWs('w1'));
    await answer(requests[0], { error: 'x' }, false);
    expect(row.item('subdomains')).toMatchObject({ value: 20, side: '', tone: '' });
    row.show({ ws: wildcardWs('w1', { assetRefreshKey: 1 }) });
    await flush();
    requests[1].reject(new Error('offline'));
    await flush();
    expect(row.item('subdomains')).toMatchObject({ value: 20, side: '' });
    expect(requests).toHaveLength(2);
  });

  it('asks whose the root domains are only after Investigate ran, and again when it ends', async () => {
    const whose = '/api/scopetarget/c1/wildcard-candidates';
    const row = open(companyWs('c1'), WORKFLOWS.company);
    await flush();
    expect(asked()).not.toContain(whose);

    const investigate = (status) => companyWs('c1', { mostRecentInvestigateScan: { scan_id: 'i1', status } });
    row.show({ ws: investigate('running') });
    await flush();
    const first = requests.filter((request) => request.url === whose);
    expect(first).toHaveLength(1);
    await answer(first[0], { run: null, counts: { theirs: 0 } });
    expect(row.item('root-domains').side).toBe('');

    row.show({ ws: investigate('success') });
    await flush();
    const second = requests.filter((request) => request.url === whose);
    expect(second).toHaveLength(2);
    await answer(second[1], { run: { status: 'success' }, counts: { theirs: 94 } });
    expect(row.item('root-domains')).toMatchObject({ value: 275, side: '94 are theirs' });

    row.show({ ws: investigate('success'), sectionId: 'nuclei' });
    await flush();
    expect(requests.filter((request) => request.url === whose)).toHaveLength(2);
  });

  it('follows a tool in the scan store', async () => {
    const row = open(wildcardWs('w1'));
    const publish = (status, targetId) =>
      act(() => { row.store.publish('shuffledns', { toolKey: 'shuffledns', runId: 'r1', status, targetId }); });
    publish('running', 'w1');
    expect(row.item('subdomains')).toMatchObject({ side: 'ShuffleDNS is running', tone: 'running', active: true });
    publish('running', 'w2');
    expect(row.item('subdomains')).toMatchObject({ side: '', active: false });
  });

  it('stops listening when it goes away', async () => {
    const row = open(wildcardWs('w1'));
    row.unmount();
    expect(requests[0].signal.aborted).toBe(true);
  });
});
