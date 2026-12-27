import { renderHook, waitFor } from '@testing-library/react';
import { nucleiChoices, nucleiPlanText, useNucleiPlan } from './useNucleiPlan';

afterEach(() => { vi.restoreAllMocks(); });

test('uploads run without a tick only when nothing else is ticked, like on the server', () => {
  const uploaded = [{ name: 'a.yaml' }];
  expect(nucleiChoices({ templates: [], uploaded_templates: uploaded })).toMatchObject({ own: 1, idleUploads: 0 });
  expect(nucleiChoices({ templates: ['cves'], uploaded_templates: uploaded })).toMatchObject({ own: 0, idleUploads: 1 });
  expect(nucleiChoices({ templates: ['cves', 'custom'], uploaded_templates: uploaded })).toMatchObject({ own: 1, categories: ['cves'] });
});

test('the plan adds up the three choices and asks for exactly the stored filters', async () => {
  global.fetch = vi.fn(async () => ({ ok: true, json: async () => ({ count: 960 }) }));
  const config = {
    templates: ['technologies'], severities: ['info'], template_ids: ['one', 'two'], exclude_ids: ['x'], exclude_tags: ['dos'],
    advanced_config: { headless: true, protocol_types: ['http'], author_filter: ['me'], template_condition: "contains(tags,'a')" },
  };
  const { result } = renderHook(() => useNucleiPlan(config));
  expect(result.current.total).toBeNull();
  await waitFor(() => expect(result.current.total).toBe(962));
  expect(nucleiPlanText(result.current)).toBe('A scan runs 960 templates from 1 category and 2 picked templates.');
  const query = new URL(global.fetch.mock.calls[0][0], 'http://localhost').searchParams;
  expect(Object.fromEntries(query)).toEqual({
    category: 'technologies', severity: 'info', exclude_id: 'x', exclude_tag: 'dos', protocol: 'http', author: 'me',
    condition: "contains(tags,'a')", headless: 'true',
  });
});

test('a count that failed is not shown as zero', async () => {
  global.fetch = vi.fn(async () => ({ ok: false, json: async () => ({}) }));
  const config = { templates: ['cves'] };
  const { result } = renderHook(() => useNucleiPlan(config));
  await waitFor(() => expect(result.current.failed).toBe(true));
  expect(result.current.total).toBeNull();
  expect(nucleiPlanText(result.current)).toBe('A scan runs the templates of 1 category.');
});
