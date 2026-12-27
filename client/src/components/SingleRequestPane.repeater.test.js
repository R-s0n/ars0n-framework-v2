/* eslint-disable testing-library/no-unnecessary-act */
import { createRoot } from 'react-dom/client';
import { act } from 'react';
import ReplayRequestsModal from '../modals/ReplayRequestsModal';

// The repeater's display controls, proved to be display controls.
//
// Wrap, the line-ending view and the pretty/raw response toggle all change what is PAINTED. The one
// control that changes bytes is "Format JSON body", and it is only correct if it also recomputes
// Content-Length: a reformatted body under its old length is a truncated request, and the operator
// reads the 400 that comes back as the target rejecting their payload.
//
// Everything here asserts on the SENT body, not on the DOM, because the DOM is not what reaches the
// target. jsdom reads a textarea's value with bare LF, so the CRLF forms are compared on the wire.

global.IS_REACT_ACT_ENVIRONMENT = true;

const target = { id: '0f5495e6-28d7-4946-bcfc-ed6ab00aa482', scope_target: 'https://example.com' };
const CAPTURE = 'c1e1b0a2-1111-2222-3333-444444444444';
const ORIGINAL = 'c1e1b0a2-1111-2222-3333-555555555555';
const EDIT = 'c1e1b0a2-1111-2222-3333-666666666666';

// One very long line, which is the only case the wrap toggle changes anything about.
const LONG = 'x'.repeat(400);
const RAW = `GET /a?q=${LONG} HTTP/1.1\r\nHost: lucerne.example\r\nCookie: a=1\r\n\r\n`;

const JSON_BODY = '{"a":1,"b":[1,2,3],"c":{"d":"e"}}';
const JSON_RAW = 'POST /api/x HTTP/1.1\r\nHost: lucerne.example\r\n'
  + `Content-Type: application/json\r\nContent-Length: ${JSON_BODY.length}\r\n\r\n${JSON_BODY}`;

const BROKEN_BODY = '{"a":1,,}';
const BROKEN_RAW = 'POST /api/x HTTP/1.1\r\nHost: lucerne.example\r\n'
  + `Content-Type: application/json\r\nContent-Length: ${BROKEN_BODY.length}\r\n\r\n${BROKEN_BODY}`;

const JSON_RESPONSE = 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n'
  + '{"ok":true,"nested":{"a":[1,2,3]}}';

function respond(body, status = 200) {
  return Promise.resolve({
    ok: status >= 200 && status < 300,
    status,
    text: () => Promise.resolve(typeof body === 'string' ? body : JSON.stringify(body)),
  });
}

describe('the repeater display controls do not change the bytes', () => {
  let container;
  let root;
  let calls;
  let captureRaw;
  let versions;
  let captures;

  beforeEach(() => {
    vi.useFakeTimers();
    calls = [];
    captureRaw = RAW;
    versions = [];
    captures = [];
    global.fetch = vi.fn((url, init) => {
      const u = String(url);
      const method = (init && init.method) || 'GET';
      calls.push({ url: u, method, body: init && init.body ? JSON.parse(init.body) : null });
      if (u.includes('/captures?')) return respond({ captures, matched: captures.length, total: captures.length });
      if (u.includes(`/capture/${CAPTURE}/raw`)) {
        return respond({
          id: CAPTURE, url: 'https://lucerne.example/api/x', method: 'GET',
          base_url: 'https://lucerne.example', raw_request: captureRaw,
        });
      }
      if (u.endsWith(`/versions/${EDIT}/response`)) {
        return respond({
          status: 403, raw_response: 'HTTP/1.1 403 Forbidden\r\n\r\nno access', size_bytes: 9, time_ms: 31,
          note: 'The response is longer than 2 MB. Only the first 2 MB are shown', received_at: '2026-04-01T12:00:00Z',
        });
      }
      if (u.includes('/versions')) return respond({ versions });
      if (u.endsWith('/replay-request/send')) {
        return respond({
          raw_response: JSON_RESPONSE, status: 200, size_bytes: 34, time_ms: 12,
          version_id: init && init.body ? JSON.parse(init.body).version_id : undefined,
        });
      }
      return respond({});
    });
    container = document.createElement('div');
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(() => {
    act(() => { root.unmount(); });
    container.remove();
    vi.useRealTimers();
  });

  const settle = async (ms = 400) => {
    for (let i = 0; i < 3; i += 1) {
      // eslint-disable-next-line no-await-in-loop
      await act(async () => { vi.advanceTimersByTime(ms); });
    }
  };

  const open = async () => {
    await act(async () => {
      root.render(
        <ReplayRequestsModal
          show
          handleClose={() => {}}
          activeTarget={target}
          initialCaptureId={CAPTURE}
        />
      );
    });
    await settle();
  };

  const click = async (el) => {
    await act(async () => { el.dispatchEvent(new MouseEvent('click', { bubbles: true })); });
    await settle();
  };

  const button = (text) => Array.from(document.querySelectorAll('button'))
    .find((b) => b.textContent.includes(text));

  const clickReplay = () => click(button('Replay'));

  const sends = () => calls.filter((c) => c.url.endsWith('/replay-request/send'));

  // THE HEADLINE. Wrap on and wrap off must put identical bytes on the wire. A textarea with
  // wrap="hard" inserts the line breaks it drew into the value that gets submitted, which would put
  // real newlines into a 400-character query string and change the request.
  test('wrap on and wrap off send byte-identical requests', async () => {
    await open();

    await clickReplay();
    const firstSend = sends()[0].body.raw_request;

    // Wrap now defaults ON (the operator asked for it), so this flips it to the other state rather
    // than assuming it starts off. Either way the bytes must be identical.
    const toggle = document.querySelector('#replay-wrap-toggle');
    expect(toggle).toBeTruthy();
    const initial = toggle.checked;
    await act(async () => { toggle.click(); });
    expect(document.querySelector('#replay-wrap-toggle').checked).toBe(!initial);

    await clickReplay();
    const secondSend = sends()[1].body.raw_request;

    expect(secondSend).toBe(firstSend);
    expect(secondSend).toBe(RAW);
    // And there is no line break anywhere inside the long query string.
    expect(secondSend).toContain(`/a?q=${LONG} HTTP/1.1`);
  });

  const editor = () => document.querySelector('textarea[aria-label="Request"]');
  const type = async (value) => {
    const { set } = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value');
    await act(async () => {
      set.call(editor(), value);
      editor().dispatchEvent(new Event('input', { bubbles: true }));
    });
  };
  const lastSent = () => sends()[sends().length - 1].body.raw_request;
  const post = (body) => `POST /save HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\n${body}`;

  // Opening a request used to parse its JSON body and write it again, and that copy was sent.
  test.each([
    ['odd spacing', '{"a" :1,\t"b":[ ]}\n'],
    ['unicode escapes', '{"q":"\\u003cb\\u003e"}'],
    ['big numbers', '{"id":1234567890123456789,"price":1.0}'],
    ['repeated keys', '{"role":"user","role":"admin"}'],
    ['CRLF line breaks', '{\r\n"a":1\r\n}\r\n'],
    ['mixed line breaks', 'a\nb\r\nc\r'],
    ['a binary body', 'base64,iVBORw0KGgr//gAB'],
  ])('a request with %s is sent as it was recorded', async (kind, body) => {
    captureRaw = post(body);
    await open();
    await clickReplay();
    expect(lastSent()).toBe(captureRaw);
    expect(document.body.textContent.includes('This body is binary')).toBe(body.startsWith('base64,'));

    // An edit of a header changes that header and nothing else.
    await act(async () => { document.querySelector('#replay-formatted-view').click(); });
    await type(editor().value.replace('Host: h', 'Host: h2'));
    await clickReplay();
    expect(lastSent()).toBe(captureRaw.replace('Host: h', 'Host: h2'));
  });

  test('the formatted view is only a view until it is edited, and then says so', async () => {
    captureRaw = post('{"id":1234567890123456789,"id":2}');
    await open();
    const shown = editor().value;
    expect(shown).toContain('{\n  "id": 1234567890123456789,\n  "id": 2\n}');
    expect(document.body.textContent).not.toContain('You edited the formatted view');

    await type(shown.replace('Host: h', 'Host: h2'));
    expect(document.body.textContent).not.toContain('You edited the formatted view');
    await clickReplay();
    expect(lastSent()).toBe(captureRaw.replace('Host: h', 'Host: h2'));
    await type(shown);

    await type(shown.replace('"id": 2', '"id": 3'));
    expect(document.body.textContent).toContain('You edited the formatted view');
    expect(editor().value).toBe(shown.replace('"id": 2', '"id": 3'));
    await clickReplay();
    expect(lastSent()).toBe(post('{\r\n  "id": 1234567890123456789,\r\n  "id": 3\r\n}'));

    await type(shown);
    expect(document.body.textContent).not.toContain('You edited the formatted view');
    await clickReplay();
    expect(lastSent()).toBe(captureRaw);
  });

  test('raw mode shows the exact bytes', async () => {
    captureRaw = post('{"a":1}');
    await open();
    await act(async () => { document.querySelector('#replay-raw-mode').click(); });
    expect(editor().value).toBe(captureRaw.replace(/\r\n/g, '\n'));
  });

  // The one control that IS allowed to change bytes. It must change the length header too.
  test('Format JSON body rewrites the body and recomputes Content-Length', async () => {
    captureRaw = JSON_RAW;
    await open();

    await click(button('Format JSON body'));

    await clickReplay();
    const sent = sends()[0].body.raw_request;

    const sep = sent.indexOf('\r\n\r\n');
    expect(sep).toBeGreaterThan(-1);
    const head = sent.slice(0, sep);
    const body = sent.slice(sep + 4);

    // Reformatted: indented, and no longer the one-line original.
    expect(body).not.toBe(JSON_BODY);
    expect(body).toContain('\r\n');
    expect(JSON.parse(body)).toEqual(JSON.parse(JSON_BODY));

    // And the header now describes those bytes, in BYTES not characters.
    const declared = /content-length:\s*(\d+)/i.exec(head);
    expect(declared).toBeTruthy();
    expect(Number(declared[1])).toBe(Buffer.byteLength(body, 'utf8'));
    expect(Number(declared[1])).not.toBe(JSON_BODY.length);
  });

  // Malformed JSON is the common case: the operator is halfway through editing. It must report and
  // leave the buffer alone, never throw and never send a mangled body.
  test('malformed JSON does not throw and changes nothing', async () => {
    captureRaw = BROKEN_RAW;
    await open();

    await click(button('Format JSON body'));

    expect(document.body.textContent).toContain('did not parse as JSON');

    await clickReplay();
    expect(sends()[0].body.raw_request).toBe(BROKEN_RAW);
  });

  // A JSON response is formatted for reading, and Raw gives back the exact bytes that arrived.
  test('a JSON response auto-formats and Raw shows the original bytes', async () => {
    captureRaw = JSON_RAW;
    await open();
    await clickReplay();

    // The response pane is the one <pre> that is not the request mirror.
    const pane = () => document.querySelector('pre:not([aria-hidden])');
    expect(pane()).toBeTruthy();
    // Pretty is the default for a JSON response: indented, so it has line breaks the original lacks.
    expect(pane().textContent).toContain('"ok"');
    expect(pane().textContent).not.toContain('{"ok":true,"nested":{"a":[1,2,3]}}');

    await click(button('Raw'));
    expect(pane().textContent).toContain('{"ok":true,"nested":{"a":[1,2,3]}}');
  });

  // Opening a version showed an empty response pane, although the guide says the response is saved.
  test('the last response is saved with the open version and shown again', async () => {
    versions = [
      { id: ORIGINAL, label: 'Original', raw_request: RAW, base_url: '', is_original: true },
      { id: EDIT, label: 'Cookie edited', raw_request: RAW.replace('a=1', 'a=2'), base_url: '', response_status: 403 },
    ];
    await open();

    await clickReplay();
    expect(sends()[0].body).toMatchObject({ scope_target_id: target.id, version_id: ORIGINAL });

    const row = Array.from(document.querySelectorAll('*'))
      .filter((el) => el.textContent.trim() === 'Cookie edited').pop();
    await click(row);
    const pane = document.querySelector('pre:not([aria-hidden])');
    expect(pane.textContent).toContain('403 Forbidden');
    expect(document.body.textContent).toContain('Only the first 2 MB are shown');
    expect(document.body.textContent).toMatch(/Saved .*2026/);
    expect(document.body.textContent).toContain('31 ms');

    // The next answer replaces it, and stays when nothing else is opened.
    await clickReplay();
    expect(sends()[1].body.version_id).toBe(EDIT);
    expect(document.querySelector('pre:not([aria-hidden])').textContent).toContain('"ok"');
    expect(document.body.textContent).not.toMatch(/Saved .*2026/);
  });

  test('a request the crawl has no response for shows the one an earlier replay got', async () => {
    versions = [{ id: EDIT, label: 'Original', raw_request: RAW, is_original: true, response_status: 403 }];
    await open();
    expect(document.querySelector('pre:not([aria-hidden])').textContent).toContain('403 Forbidden');
  });

  test('every option of the repeater is in one panel that Escape closes', async () => {
    await open();
    const panel = document.querySelector('[role="dialog"][aria-label="Options"]');
    expect(panel.hidden).toBe(true);
    await click(button('Options'));
    expect(panel.hidden).toBe(false);
    ['#replay-formatted-view', '#replay-wrap-toggle', '#replay-eol-toggle', '#replay-follow-redirects',
      '#replay-raw-mode', '#replay-eol', 'select[aria-label="Most redirects to follow"]']
      .forEach((id) => expect(panel.querySelector(id), id).toBeTruthy());

    await act(async () => {
      panel.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    });
    expect(panel.hidden).toBe(true);
    // The window stays open, and the keyboard is back where it was.
    expect(editor()).toBeTruthy();
    expect(document.activeElement).toBe(button('Options'));
  });

  test('raw mode, redirects and line endings are sent as they are set in the panel', async () => {
    captureRaw = post('a');
    await open();
    await clickReplay();
    expect(sends()[0].body).toMatchObject({ raw_mode: false, follow_redirects: true, max_redirects: 10 });

    await act(async () => { document.querySelector('#replay-raw-mode').click(); });
    await act(async () => { document.querySelector('#replay-follow-redirects').click(); });
    await act(async () => {
      const select = document.querySelector('#replay-eol');
      select.value = 'LF';
      select.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await clickReplay();
    expect(sends()[1].body).toMatchObject({
      raw_mode: true, follow_redirects: false, raw_request: captureRaw.replace(/\r\n/g, '\n'),
    });
  });

  test('the site map joins its rows with lines and works with the arrow keys', async () => {
    const at = '2026-04-01T12:00:00Z';
    captures = [
      { id: CAPTURE, url: 'https://lucerne.example/shop/cart', method: 'GET', status_code: 200, timestamp: at },
      { id: ORIGINAL, url: 'https://lucerne.example/shop/pay', method: 'POST', status_code: 403, timestamp: at },
    ];
    await open();
    const rows = () => Array.from(document.querySelectorAll('[role="treeitem"]'));
    const lines = (row) => Array.from(row.querySelectorAll('.af-gd')).map((el) => el.className.slice(-1));
    const press = async (row, key) => {
      await act(async () => { row.focus(); });
      await act(async () => { row.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true })); });
      await settle();
    };

    expect(rows().map((row) => row.textContent)).toEqual(['lucerne.example2', 'shop2']);
    await press(rows()[0], 'ArrowDown');
    expect(document.activeElement).toBe(rows()[1]);
    await press(rows()[1], 'ArrowRight');
    expect(rows().map((row) => row.textContent)).toEqual(['lucerne.example2', 'shop2', 'GETcart200', 'POSTpay403']);
    // The host and the folder start a line, the first request branches off it and the last one ends it.
    expect(rows().map((row) => Boolean(row.querySelector('.af-gd-stem')))).toEqual([true, true, false, false]);
    expect(rows().map(lines)).toEqual([[], ['e'], ['p', 't'], ['p', 'e']]);

    await press(rows()[2], 'Enter');
    expect(rows()[2].getAttribute('aria-selected')).toBe('true');
    await press(rows()[2], 'ArrowLeft');
    expect(document.activeElement).toBe(rows()[1]);
  });
});
