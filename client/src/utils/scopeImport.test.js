import { describe, expect, test } from 'vitest';
import { parseBurpScope, parseCsvRows, parseHackerOneCsv, targetFromAsset } from './scopeImport';

const names = (result) => result.targets.map((t) => `${t.type} ${t.scope_target}`);

describe('HackerOne CSV', () => {
  const FILE = [
    '\uFEFFidentifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission',
    '*.example.com,WILDCARD,,true,true',
    '"https://app.example.com/a,b",URL,"Use a ""test"" account.\nevil.example.com,URL,,true,true\nThanks",true,true',
    'www.example.com,URL,,true,TRUE',
    'www.example.com,URL,,true,true',
    'status.example.com,URL,Hosted elsewhere,false,false',
    '*.corp.example.net,WILDCARD,,false,false',
    'com.example.app,GOOGLE_PLAY_APP_ID,,true,true',
    'com.example.old,GOOGLE_PLAY_APP_ID,,false,false',
    '',
  ].join('\r\n');

  test('reads quotes, commas and newlines inside a field', () => {
    expect(parseCsvRows('a,"b,1\n""x"" y",c\r\nd,,"e"')).toEqual([['a', 'b,1\n"x" y', 'c'], ['d', '', 'e']]);
    expect(() => parseCsvRows('a,b\n1,"open')).toThrow('the quoted text in row 2 never ends.');
  });

  test('imports only what is eligible for submission and says why the rest is left out', () => {
    const result = parseHackerOneCsv(FILE);
    expect(names(result)).toEqual([
      'Wildcard *.example.com', 'URL https://app.example.com/a,b', 'URL https://www.example.com',
    ]);
    expect(result.skipped).toEqual([
      { name: 'status.example.com', reason: 'Not eligible for submission.', outOfScope: 'status.example.com' },
      { name: '*.corp.example.net', reason: 'Not eligible for submission.', outOfScope: '*.corp.example.net' },
      { name: 'com.example.app', reason: 'Asset type GOOGLE_PLAY_APP_ID cannot be scanned here.' },
      { name: 'com.example.old', reason: 'Not eligible for submission.' },
    ]);
    expect(result.notes).toEqual([]);
  });

  test('without the eligibility column it keeps the rows and says that eligibility is unknown', () => {
    const result = parseHackerOneCsv('identifier,asset_type\napi.example.com,URL\n');
    expect(names(result)).toEqual(['URL https://api.example.com']);
    expect(result.notes[0]).toMatch(/no eligible_for_submission column/);
  });

  test('the API import gives a bare host the same scheme', () => {
    expect(targetFromAsset('URL', 'api.example.com').scope_target).toBe('https://api.example.com');
    expect(targetFromAsset('URL', 'http://api.example.com').scope_target).toBe('http://api.example.com');
    expect(targetFromAsset('CIDR', '192.0.2.0/24')).toBeNull();
  });
});

describe('Burp scope', () => {
  const entry = (host, extra = {}) => ({ enabled: true, host, protocol: 'https', port: '^443$', file: '^/.*', ...extra });
  const read = (include, exclude = []) => parseBurpScope({ target: { scope: { include, exclude } } });

  test('any becomes https, and a port is written only when it is not the default', () => {
    expect(names(read([
      entry('^.*\\.example\\.com$', { protocol: 'any' }),
      entry('^one\\.example\\.net$', { protocol: 'any', port: '' }),
      entry('^two\\.example\\.net$', { protocol: 'http', port: '^80$' }),
      entry('^three\\.example\\.net$', { protocol: 'http', port: '' }),
      entry('^four\\.example\\.net$', { port: '^8443$' }),
    ]))).toEqual([
      'Wildcard *.example.com', 'URL https://one.example.net', 'URL http://two.example.net',
      'URL http://three.example.net', 'URL https://four.example.net:8443',
    ]);
  });

  test('exclusions remove their includes, and the others are listed', () => {
    const result = read(
      [
        entry('^.*\\.example\\.com$'), entry('^support\\.example\\.net$'), entry('^vpn\\.corp\\.example\\.net$'),
        entry('^shop\\.example\\.net$'), entry('^old\\.example\\.com$', { enabled: false }),
      ],
      [
        entry('^support\\.example\\.net$'), entry('^support\\.example\\.net$', { protocol: 'http', port: '^80$' }),
        entry('^.*\\.corp\\.example\\.net$'), entry('^help\\.example\\.com$'),
        entry('^shop\\.example\\.net$', { file: '^/check-out\\.php.*' }),
        entry('^off\\.example\\.net$', { enabled: false }),
      ]
    );
    expect(names(result)).toEqual(['Wildcard *.example.com', 'URL https://shop.example.net']);
    expect(result.skipped).toEqual([
      { name: 'support.example.net', reason: 'Excluded in Burp.', outOfScope: 'support.example.net' },
      { name: 'vpn.corp.example.net', reason: 'Excluded in Burp.', outOfScope: 'vpn.corp.example.net' },
      {
        name: 'old.example.com',
        reason: 'Switched off in Burp. *.example.com still covers it, so scans can reach it.',
        covered: true,
      },
      { name: '*.corp.example.net', reason: 'Excluded in Burp.', outOfScope: '*.corp.example.net' },
      { name: 'help.example.com', reason: 'Excluded in Burp.', outOfScope: 'help.example.com' },
      {
        name: 'shop.example.net/check-out.php',
        reason: 'Excluded in Burp for this port or path only.',
        outOfScope: 'shop.example.net/check-out.php',
      },
    ]);
  });

  test('every port of a host is a target of its own, and an exclusion removes only its own port', () => {
    const both = (host) => [entry(host), entry(host, { protocol: 'http', port: '^80$' })];
    const result = read(
      [
        ...both('^.*\\.example\\.com$'),
        ...both('^app\\.example\\.net$'), entry('^app\\.example\\.net$', { port: '^8443$' }), entry('^app\\.example\\.net$'),
        ...both('^half\\.example\\.net$'), entry('^api\\.example\\.net$', { port: '^9443$' }),
      ],
      [entry('^half\\.example\\.net$'), entry('^api\\.example\\.net$', { port: '^9443$' })]
    );
    expect(names(result)).toEqual([
      'Wildcard *.example.com',
      'URL https://app.example.net', 'URL http://app.example.net', 'URL https://app.example.net:8443',
      'URL http://half.example.net',
    ]);
    expect(result.skipped).toEqual([
      { name: 'half.example.net:443', reason: 'Excluded in Burp.', outOfScope: 'half.example.net:443' },
      { name: 'api.example.net:9443', reason: 'Excluded in Burp.', outOfScope: 'api.example.net:9443' },
    ]);
  });
});
