/* eslint-disable testing-library/no-unnecessary-act */
import { createRoot } from 'react-dom/client';
import { act } from 'react-dom/test-utils';
import ManualCrawlResultsModal from './ManualCrawlResultsModal';

// The window used to load every body of every request each time it opened: over a hundred megabytes on
// a long crawl.

global.IS_REACT_ACT_ENVIRONMENT = true;

const TARGET_ID = '0a11ce00-e8ca-41ac-9da3-000000000001';
const LISTED = {
  id: 'cap-1', url: 'https://app.example.test/login', endpoint: '/login', method: 'POST', status_code: 200,
  is_direct: true, sources: ['hook'], headers: {}, response_headers: {}, has_post_data: true, has_response_body: true,
  timestamp: '2026-01-02T03:04:05Z',
};
let container;
let root;
let urls;
let opened;

const settle = () => act(async () => { for (let i = 0; i < 6; i++) await Promise.resolve(); });

async function openFirstRow() {
  urls = [];
  global.fetch = vi.fn((url) => {
    urls.push(String(url));
    if (String(url).includes('capture=')) return Promise.resolve(opened);
    return Promise.resolve({ ok: true, json: () => Promise.resolve(String(url).includes('/captures/') ? [LISTED] : []) });
  });
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
  act(() => { root.render(<ManualCrawlResultsModal show onHide={() => {}} scopeTargetId={TARGET_ID} />); });
  await settle();
  const row = [...document.querySelectorAll('tbody tr')].find((el) => el.textContent.includes('/login'));
  await act(async () => { row.dispatchEvent(new MouseEvent('click', { bubbles: true })); });
  await settle();
}

afterEach(() => {
  if (root) act(() => { root.unmount(); });
  if (container) container.remove();
  root = undefined;
  container = undefined;
  vi.resetAllMocks();
});

test('the list comes without bodies and an opened row loads its own', async () => {
  opened = { ok: true, json: () => Promise.resolve([{ ...LISTED, post_data: 'user=alice', response_body: 'welcome alice' }]) };
  await openFirstRow();
  expect(urls).toContain(`/api/manual-crawl/captures/target/${TARGET_ID}?bodies=false`);
  expect(urls).toContain(`/api/manual-crawl/captures/target/${TARGET_ID}?capture=cap-1`);
  expect(document.body.textContent).toContain('user=alice');
  expect(document.body.textContent).toContain('welcome alice');
});

test('a body that cannot be loaded is not shown as an empty one', async () => {
  opened = { ok: false, status: 500 };
  await openFirstRow();
  expect(document.body.textContent).toContain('Could not load the body: the framework answered 500');
});
