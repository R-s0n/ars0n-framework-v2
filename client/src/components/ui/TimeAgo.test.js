import React from 'react';
import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import TimeAgo from './TimeAgo';

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

test('something that finished in the current minute reads "just now", never "in 1 minute"', () => {
  vi.useFakeTimers();
  vi.setSystemTime(Date.UTC(2026, 11, 26, 11, 46, 55));
  render(<TimeAgo value="2026-12-26T11:46:50Z" />);
  expect(screen.getByText('just now')).toBeTruthy();
});
