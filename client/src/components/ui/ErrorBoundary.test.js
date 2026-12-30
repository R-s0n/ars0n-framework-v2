import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import ErrorBoundary from './ErrorBoundary';

function Broken({ message }) {
  throw new Error(message);
}

const GONE = 'Failed to fetch dynamically imported module: http://localhost/assets/Results-abc.js';
const show = (message, onReload) => {
  cleanup();
  render(<ErrorBoundary onReload={onReload}><Broken message={message} /></ErrorBoundary>);
};

beforeEach(() => {
  sessionStorage.clear();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

test('a page that was open during an update reloads itself, but not again and again', () => {
  const reload = vi.fn();
  show(GONE, reload);
  expect(reload).toHaveBeenCalledTimes(1);
  show(GONE, reload);
  expect(reload).toHaveBeenCalledTimes(1);
  expect(screen.getByRole('heading', { name: 'Reload this page' })).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Reload page' }));
  expect(reload).toHaveBeenCalledTimes(2);
});

test('any other error stays on the screen', () => {
  const reload = vi.fn();
  show('x is undefined', reload);
  expect(reload).not.toHaveBeenCalled();
  expect(screen.getByText('x is undefined')).toBeInTheDocument();
});
