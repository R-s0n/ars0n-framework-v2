import { describe, it, expect } from 'vitest';
import { countAddresses, rangeSourceNames } from './rangeSource';

describe('rangeSource', () => {
  it('names every source of a range', () => {
    expect(rangeSourceNames('amass_intel, metabigor')).toBe('Amass Intel, Metabigor');
    expect(rangeSourceNames('ripestat')).toBe('RIPEstat');
    expect(rangeSourceNames('something else')).toBe('something else');
    expect(rangeSourceNames(null)).toBe('');
  });

  it('counts an address once, however many ranges it is in', () => {
    expect(countAddresses([])).toBe(0);
    expect(countAddresses([{ first: 100, count: 50 }, { first: 0, count: 254 }])).toBe(254);
    expect(countAddresses([{ first: 0, count: 100 }, { first: 50, count: 100 }])).toBe(150);
    expect(countAddresses([{ first: 300, count: 10 }, { first: 0, count: 10 }, { first: 300, count: 10 }])).toBe(20);
    expect(countAddresses([{ first: 0, count: 10 }, { first: 10, count: 10 }])).toBe(20);
  });
});
