import { describe, expect, test } from 'vitest';
import { render } from '@testing-library/react';
import RunStrip from '../components/ui/RunStrip';
import { fromMetadataRow } from './adapters';

const line = (row, toolKey = 'company-metadata') => {
  const snapshot = fromMetadataRow({ toolKey, targetId: 't-1', row: { scan_id: 's-1', status: 'running', total_urls: 13, processed_urls: 0, ...row } });
  const { container, unmount } = render(<RunStrip scan={{ ...snapshot, isLive: true }} toolKey={toolKey} />);
  const out = { text: container.querySelector('.af-run-line').textContent, counts: container.querySelector('[role="progressbar"]').hasAttribute('aria-valuenow') };
  unmount();
  return out;
};

describe('the progress line of a metadata scan', () => {
  test('names the step, so that a count which starts over does not look like a restart', () => {
    expect(line({ current_step: 'Katana crawl', processed_urls: 13 }).text).toBe('Step 3 of 6: Crawling with Katana · 13 of 13 done');
    expect(line({ current_step: 'ffuf scan', processed_urls: 2 }).text).toBe('Step 6 of 6: Fuzzing directories · 2 of 13 done');
  });

  test('shows no count in a step that gives all servers to one tool at once', () => {
    expect(line({ current_step: 'Technologies' })).toEqual({ text: 'Step 5 of 6: Detecting technologies', counts: false });
    expect(line({ current_step: 'TLS certificates' })).toEqual({ text: 'Step 4 of 6: Checking TLS certificates', counts: false });
  });

  test('a Wildcard scan can leave steps out, so its line has the name without a number', () => {
    expect(line({ current_step: 'katana', processed_urls: 4 }, 'metadata').text).toBe('Crawling with Katana · 4 of 13 done');
    expect(line({ current_step: 'technology' }, 'metadata').text).toBe('Detecting technologies');
  });
});
