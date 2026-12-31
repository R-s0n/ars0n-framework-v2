import { render } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { buildMetadataSections } from '../modals/MetaDataModal';
import { renderServerUrl } from './NoLongerLive';

const marks = (server) => {
  const { container, unmount } = render(renderServerUrl({ url: 'https://a.example.test', ...server }, {}));
  const found = Array.from(container.querySelectorAll('.af-pill, .af-cell-mark')).map((mark) => mark.textContent);
  unmount();
  return found;
};

describe('a server that did not answer', () => {
  const missed = { metadata_missed_at: '2026-01-02T10:00:00Z' };

  it('has one quiet mark in the list', () => {
    expect(marks({})).toEqual([]);
    expect(marks(missed)).toEqual(['older data']);
    expect(marks({ ...missed, no_longer_live: true })).toEqual(['No longer live']);
  });

  it('says in its details which run it did not answer', () => {
    expect(buildMetadataSections({ url: 'https://a.example.test' })).toEqual([]);
    const [first] = buildMetadataSections({ url: 'https://a.example.test', ...missed });
    expect(first.title).toBe('Older data');
    expect(first.content[0].value).toMatch(/^This server did not answer the Metadata run of .*2026.*\. What you see here is from before\.$/);
  });
});
