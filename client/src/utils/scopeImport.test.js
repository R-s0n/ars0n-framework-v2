import { describe, expect, test } from 'vitest';
import { parseBurpScope, parseCsvRows, parseHackerOneCsv, readHackerOneAssets } from './scopeImport';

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

  const read = (type, name) => {
    const result = readHackerOneAssets([{ type, name, eligible: true }]);
    return [...names(result), ...result.skipped.map((entry) => `left out ${entry.name}`)];
  };

  test('a name that holds a list, a path or a scheme becomes targets that work', () => {
    expect(read('URL', 'api.example.com')).toEqual(['URL https://api.example.com']);
    expect(read('URL', 'http://api.example.com')).toEqual(['URL http://api.example.com']);
    expect(read('URL', '192.0.2.10:8080')).toEqual(['URL https://192.0.2.10:8080']);
    expect(read('WILDCARD', '*.one.example,*.two.example')).toEqual(['Wildcard *.one.example', 'Wildcard *.two.example']);
    expect(read('URL', 'https://three.example, four.example\nfive.example'))
      .toEqual(['URL https://three.example', 'URL https://four.example', 'URL https://five.example']);
    expect(read('WILDCARD', 'https://*.api.example.com/*')).toEqual(['Wildcard *.api.example.com']);
    expect(read('URL', 'https://*.app.example.com')).toEqual(['Wildcard *.app.example.com']);
    expect(read('WILDCARD', 'example.com')).toEqual(['Wildcard *.example.com']);
    expect(read('URL', 'https://app.example.com/api/*')).toEqual(['URL https://app.example.com/api/']);
    expect(read('WILDCARD', '*.example.*')).toContain('Wildcard *.example.net');
  });

  test('a list that is out of scope is split, and a sentence stays whole', () => {
    const out = (name) => readHackerOneAssets([{ type: 'OTHER', name, eligible: false }]).skipped.map((entry) => entry.outOfScope);
    expect(out('a.example.com, *.b.example.com')).toEqual(['a.example.com', '*.b.example.com']);
    expect(out('Everything about our staff')).toEqual(['Everything about our staff']);
  });

  test('what cannot become a target is left out with its name', () => {
    expect(read('WILDCARD', 'acme*.example.com')).toEqual(['left out acme*.example.com']);
    expect(read('WILDCARD', '*.*.example.com, *.good.example.com')).toEqual(['Wildcard *.good.example.com', 'left out *.*.example.com']);
    expect(read('URL', 'ftp://files.example.com')).toEqual(['left out ftp://files.example.com']);
    expect(read('URL', 'localhost')).toEqual(['left out localhost']);
    expect(read('CIDR', '192.0.2.0/24')).toEqual(['left out 192.0.2.0/24']);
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

  test('a pattern that is no host name is left out', () => {
    const result = read([entry('^(a|b)\\.example\\.com$'), entry('^.*example\\.org$'), entry('^app\\.example\\.net$')]);
    expect(names(result)).toEqual(['URL https://app.example.net']);
    expect(result.skipped.map((s) => s.name)).toEqual(['(a|b).example.com', '*example.org']);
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
