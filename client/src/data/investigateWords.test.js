import { describe, expect, test } from 'vitest';
import {
  answerBuckets,
  confirmHeading,
  frontPageText,
  groupHeading,
  isStrongShodanReason,
  primaryProofLine,
  shodanHowLabel,
  shodanMatchedText,
  signSentence,
  splitProgressItem,
  whoseLabel,
  whyWorthYourTime,
} from './investigateWords';

const DASH_RE = /[\u2014\u2013]/;

describe('investigateWords', () => {
  test('translates every server sign code cleanly without em/en dashes', () => {
    const codes = [
      { says: 'yes', code: 'registered', value: 'NWT Holdings, Inc.' },
      { says: 'yes', code: 'confirmed', value: 'northwind.example' },
      { says: 'yes', code: 'own_network', value: '198.51.100.0/24, Northwind Traders Co.' },
      { says: 'no', code: 'registered_other', value: 'Northwind Liquors Inc.' },
      { says: 'yes', code: 'site_certificate', value: 'Northwind Traders Co., Inc.' },
      { says: 'yes', code: 'certificate', value: 'Northwind Traders Co., Inc.' },
      { says: 'yes', code: 'had_certificate', value: 'Northwind Traders Co., Inc.' },
      { says: 'no', code: 'not_registered', value: '' },
      { says: 'no', code: 'registered_again', value: '2024' },
      { says: 'yes', code: 'certificate_no_date', value: 'Northwind Traders Co., Inc.' },
      { says: 'yes', code: 'redirects_to', value: 'northwind.example' },
      { says: 'yes', code: 'same_ns', value: 'northwind.example' },
      { says: 'yes', code: 'same_ip', value: 'northwind.example' },
      { says: 'yes', code: 'same_tracking', value: 'northwind.example' },
      { says: 'yes', code: 'same_icon', value: 'northwind.example' },
      { says: 'yes', code: 'similar_certificate', value: 'Northwind Health, Inc.' },
      { says: 'no', code: 'only_page_words', value: 'Northwind' },
      { says: 'neutral', code: 'owner_hidden', value: '' },
      { says: 'neutral', code: 'no_record', value: '' },
      { says: 'neutral', code: 'no_owner_in_record', value: '' },
      { says: 'yes', code: 'old_certificate', value: 'Northwind Traders Co., Inc., last in 2017' },
      { says: 'yes', code: 'same_registrar', value: 'northwind.example' },
      { says: 'yes', code: 'similar_owner', value: 'Northwind Canada Ltd.' },
      { says: 'no', code: 'goes_elsewhere', value: 'gamesite.example' },
      { says: 'neutral', code: 'owner_unread', value: '' },
    ];

    for (const sign of codes) {
      const text = signSentence(sign, 'Northwind');
      expect(text.length).toBeGreaterThan(5);
      expect(DASH_RE.test(text)).toBe(false);
      expect(text.endsWith('..')).toBe(false);
    }
    expect(signSentence(codes[8], 'Northwind')).toContain('2024');
    // Every code has words of its own, and does not fall back to the code itself.
    for (const sign of codes.filter((s) => s.code.includes('_'))) {
      expect(signSentence(sign, 'Northwind')).not.toContain(sign.code);
      expect(primaryProofLine({ whose: 'maybe', signs: [sign] }, 'Northwind')).not.toContain(sign.code);
    }
  });

  test('formats all visit answers and front page states', () => {
    expect(frontPageText({ answer: 'ok', status: 200, title: 'Sign in' })).toBe('200, "Sign in"');
    expect(frontPageText({ answer: 'ok', status: 403, empty: true })).toBe('403, empty page');
    expect(frontPageText({ answer: 'ok', status: 301, goes_to: 'northwind.example' })).toBe('301 to northwind.example');
    expect(frontPageText({ answer: 'no_address' })).toBe('No address on the bare name');
    expect(frontPageText({ answer: 'no_answer' })).toBe('No answer within 10 seconds');
    expect(frontPageText({ answer: 'refused' })).toBe('Connection refused');
    expect(frontPageText({ answer: 'cut_off' })).toBe('No answer: the site cuts our connection');
    expect(frontPageText({ answer: 'left_out' })).toBe('Left out by scope rules');
    expect(frontPageText({ answer: 'failed' })).toBe('Could not connect');
  });

  test('formats Shodan match reasons and highlights certificate and network as strong', () => {
    expect(shodanHowLabel('certificate')).toBe('Certificate owner');
    expect(isStrongShodanReason('certificate')).toBe(true);
    expect(shodanMatchedText('certificate', 'Northwind Traders Co.')).toBe('Issued to Northwind Traders Co.');

    expect(shodanHowLabel('network')).toBe('Network owner');
    expect(isStrongShodanReason('network')).toBe(true);
    expect(shodanMatchedText('network', '198.51.100.0/24, Northwind')).toBe('Server in 198.51.100.0/24, Northwind');

    expect(shodanHowLabel('title')).toBe('Page title');
    expect(isStrongShodanReason('title')).toBe(false);
    expect(shodanMatchedText('title', 'Northwind Cabinets')).toBe('"Northwind Cabinets"');

    expect(shodanHowLabel('words')).toBe('Words on the page');
    expect(isStrongShodanReason('words')).toBe(false);

    expect(shodanHowLabel('provider')).toBe('Provider of the server');
    expect(isStrongShodanReason('provider')).toBe(false);
    expect(shodanMatchedText('provider', 'host-17.fibernet.example')).toBe(
      "The server's own name is host-17.fibernet.example"
    );
  });

  test('produces crisp row summaries, buckets, confirm copy, and progress splitting', () => {
    expect(whoseLabel('proven')).toBe('Proven');
    expect(whoseLabel('was_theirs')).toBe('Was theirs');
    expect(confirmHeading('other', 'Northwind')).toBe('This domain belongs to someone else.');
    expect(confirmHeading('none', 'Northwind')).toBe("Nothing shows that this domain is Northwind's.");

    expect(
      whyWorthYourTime(
        { whose: 'proven', names_below: 880, test_names: 301, parts: { names: 30, test_names: 20 } },
        'Northwind'
      )
    ).toBe('880 names below it, 301 look like test or admin');

    expect(
      primaryProofLine(
        { whose: 'proven', signs: [{ says: 'yes', code: 'own_network', value: '198.51.100.0/24, NWT' }] },
        'Northwind'
      )
    ).toBe("On Northwind's own network");

    const buckets = answerBuckets({ ok: 160, no_address: 71, no_answer: 39, cut_off: 5, refused: 2 });
    expect(buckets.map((b) => b.key)).toEqual(['ok', 'no_address', 'no_answer', 'cut_off', 'refused']);
    expect(buckets[0].widthPct).toBe(100);

    expect(splitProgressItem('a.example, b.example and 7 more')).toEqual({
      hosts: 'a.example, b.example',
      tail: ' and 7 more',
    });

    expect(groupHeading('start', 4, 'Northwind')).toEqual({
      name: 'Start here',
      sub: '4 domains, 40 points or more',
      accent: true,
    });
  });
});
