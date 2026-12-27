import { afterEach, describe, it, expect, vi } from 'vitest';
import { parseUrlList, sendRequestToBurp, sendUrlsToBurp } from './burpProxy';

describe('parseUrlList', () => {
  it('sends a URL as it was typed', () => {
    const typed = [
      'http://plain.example.test:8080/admin',
      'https://a.example.test/x?ids=1,2,3',
      'https://q.example.test?next=/a',
      'https://my_app.example.test/',
      'HTTPS://b.example.test/%2e%2e/A?x=%2C#top',
    ];
    expect(parseUrlList(typed.join('\n'), 'https')).toEqual({ urls: typed, invalid: [] });
    expect(parseUrlList(typed.join(','), 'https').urls).toEqual(typed);
  });

  it('puts the protocol in front of entries without one, and only there', () => {
    const text = 'a.example.test,b.example.test:8443/v1?ids=1,2\r\nhttp://c.example.test\na.example.test';
    expect(parseUrlList(text, 'http').urls).toEqual([
      'http://a.example.test', 'http://b.example.test:8443/v1?ids=1,2', 'http://c.example.test',
    ]);
    expect(parseUrlList('a.example.test, b.example.test/x', 'Both').urls).toEqual([
      'https://a.example.test', 'http://a.example.test', 'https://b.example.test/x', 'http://b.example.test/x',
    ]);
  });

  it('names the entries that are no web address', () => {
    expect(parseUrlList('ftp://a.example.test\ntwo words\nhttp://\n,\nok.example.test')).toEqual({
      urls: ['https://ok.example.test'], invalid: ['ftp://a.example.test', 'two words', 'http://'],
    });
  });
});

describe('sending', () => {
  afterEach(() => { vi.restoreAllMocks(); });
  const answer = (status, body) => {
    global.fetch = vi.fn(async () => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status }));
  };

  it('counts what got no real answer as failed, with the reason', async () => {
    answer(502, { status: 'error', error: 'x', result: { attempted: 1, succeeded: 0, failed: 1, errors: ['a: answered 502'] } });
    expect(await sendUrlsToBurp(['a'])).toEqual({ sent: 0, failed: 1, errors: ['a: answered 502'] });
    answer(200, { status: 'success', attempted: 2, succeeded: 1, failed: 1, errors: ['b: refused'] });
    expect(await sendUrlsToBurp(['a', 'b'])).toEqual({ sent: 1, failed: 1, errors: ['b: refused'] });
    answer(200, { succeeded: 1, out_of_scope: 1 });
    expect(await sendUrlsToBurp(['a', 'b'], 't-1')).toEqual({ sent: 1, failed: 0, errors: [], leftOut: 1 });
    expect(JSON.parse(global.fetch.mock.calls[0][1].body).scope_target_id).toBe('t-1');
    answer(403, { error: 'local_burp_disabled', message: 'Off on this server' });
    expect(await sendUrlsToBurp(['a'])).toEqual({ sent: 0, failed: 1, errors: ['Off on this server'] });
    answer(502, { error: 'burp_no_answer', message: 'Burp did not answer' });
    expect(await sendRequestToBurp({})).toEqual({ sent: 0, failed: 1, errors: ['Burp did not answer'] });
  });
});
