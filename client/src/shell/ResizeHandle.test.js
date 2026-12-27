import React from 'react';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import { useResizablePane } from './useResizablePane';
import ResizeHandle from './ResizeHandle';

function Harness({
  storageKey = 'test.pane.width',
  defaultWidth = 320,
  minWidth = 220,
  maxWidth = 440,
  side = 'left',
  getDynamicMax = null,
}) {
  const pane = useResizablePane({
    storageKey,
    defaultWidth,
    minWidth,
    maxWidth,
    side,
    getDynamicMax,
  });

  return (
    <div>
      <aside id="test-pane" data-testid="pane" style={{ width: `${pane.width}px` }}>
        <ResizeHandle
          {...pane.handleProps}
          controlsId="test-pane"
          label="Resize test sidebar"
        />
      </aside>
    </div>
  );
}

beforeEach(() => {
  window.localStorage.clear();
  document.documentElement.classList.remove('af-resizing-col');
});

afterEach(() => {
  cleanup();
  document.documentElement.classList.remove('af-resizing-col');
});

describe('useResizablePane and ResizeHandle', () => {
  it('initializes with defaultWidth, restores clamped localStorage values, and exposes WAI-ARIA separator attributes', () => {
    const { unmount } = render(<Harness />);
    const sep = screen.getByRole('separator', { name: 'Resize test sidebar' });
    expect(sep).toHaveAttribute('aria-orientation', 'vertical');
    expect(sep).toHaveAttribute('aria-controls', 'test-pane');
    expect(sep).toHaveAttribute('aria-valuenow', '320');
    expect(sep).toHaveAttribute('aria-valuemin', '220');
    expect(sep).toHaveAttribute('aria-valuemax', '440');
    expect(sep).toHaveAttribute('tabindex', '0');
    expect(screen.getByTestId('pane')).toHaveStyle({ width: '320px' });
    unmount();

    // Out-of-range stored width is clamped cleanly to maxWidth
    window.localStorage.setItem('test.pane.width', '900');
    render(<Harness />);
    expect(screen.getByRole('separator', { name: 'Resize test sidebar' })).toHaveAttribute('aria-valuenow', '440');
  });

  it('supports pointer dragging with min/max clamping, document resizing class, and persistence on release', () => {
    render(<Harness side="left" defaultWidth={320} minWidth={220} maxWidth={440} />);
    const sep = screen.getByRole('separator', { name: 'Resize test sidebar' });

    // Right-click should not start a resize drag
    fireEvent.pointerDown(sep, { pointerId: 1, pointerType: 'mouse', button: 2, clientX: 320 });
    expect(document.documentElement.classList.contains('af-resizing-col')).toBe(false);

    // Primary drag right by +60px -> 380px
    fireEvent.pointerDown(sep, { pointerId: 1, pointerType: 'mouse', button: 0, clientX: 320 });
    expect(document.documentElement.classList.contains('af-resizing-col')).toBe(true);
    expect(sep).toHaveClass('is-dragging');

    fireEvent.pointerMove(sep, { pointerId: 1, clientX: 380 });
    expect(sep).toHaveAttribute('aria-valuenow', '380');

    // Drag past max -> clamped at 440px
    fireEvent.pointerMove(sep, { pointerId: 1, clientX: 700 });
    expect(sep).toHaveAttribute('aria-valuenow', '440');

    // Drag back to 360px and release
    fireEvent.pointerMove(sep, { pointerId: 1, clientX: 360 });
    fireEvent.pointerUp(sep, { pointerId: 1 });
    expect(document.documentElement.classList.contains('af-resizing-col')).toBe(false);
    expect(sep).not.toHaveClass('is-dragging');
    expect(window.localStorage.getItem('test.pane.width')).toBe('360');
  });

  it('inverts drag and arrow direction for right-hand panels (dragging left widens)', () => {
    render(<Harness side="right" defaultWidth={432} minWidth={320} maxWidth={640} />);
    const sep = screen.getByRole('separator', { name: 'Resize test sidebar' });

    fireEvent.pointerDown(sep, { pointerId: 2, pointerType: 'mouse', button: 0, clientX: 1000 });
    fireEvent.pointerMove(sep, { pointerId: 2, clientX: 900 });
    fireEvent.pointerUp(sep, { pointerId: 2 });
    expect(sep).toHaveAttribute('aria-valuenow', '532');

    // ArrowRight moves divider right -> narrows right panel by 16px
    fireEvent.keyDown(sep, { key: 'ArrowRight' });
    expect(sep).toHaveAttribute('aria-valuenow', '516');

    // Shift+ArrowLeft moves divider left -> widens right panel by 40px
    fireEvent.keyDown(sep, { key: 'ArrowLeft', shiftKey: true });
    expect(sep).toHaveAttribute('aria-valuenow', '556');
  });

  it('supports keyboard Arrow, Shift+Arrow, Home, End, Enter reset, and double-click reset', () => {
    render(<Harness side="left" defaultWidth={320} minWidth={220} maxWidth={440} />);
    const sep = screen.getByRole('separator', { name: 'Resize test sidebar' });

    fireEvent.keyDown(sep, { key: 'ArrowRight' });
    expect(sep).toHaveAttribute('aria-valuenow', '336');

    fireEvent.keyDown(sep, { key: 'ArrowLeft', shiftKey: true });
    expect(sep).toHaveAttribute('aria-valuenow', '296');

    fireEvent.keyDown(sep, { key: 'Home' });
    expect(sep).toHaveAttribute('aria-valuenow', '220');

    fireEvent.keyDown(sep, { key: 'End' });
    expect(sep).toHaveAttribute('aria-valuenow', '440');
    expect(window.localStorage.getItem('test.pane.width')).toBe('440');

    fireEvent.keyDown(sep, { key: 'Enter' });
    expect(sep).toHaveAttribute('aria-valuenow', '320');
    expect(window.localStorage.getItem('test.pane.width')).toBeNull();

    fireEvent.keyDown(sep, { key: 'ArrowRight', shiftKey: true });
    expect(sep).toHaveAttribute('aria-valuenow', '360');

    fireEvent.doubleClick(sep);
    expect(sep).toHaveAttribute('aria-valuenow', '320');
    expect(window.localStorage.getItem('test.pane.width')).toBeNull();
  });

  it('keeps the saved width when the handle is only clicked in a squeezed layout', () => {
    window.localStorage.setItem('test.pane.width', '420');
    render(<Harness getDynamicMax={() => 300} />);
    const sep = screen.getByRole('separator', { name: 'Resize test sidebar' });
    expect(sep).toHaveAttribute('aria-valuenow', '300');

    fireEvent.pointerDown(sep, { pointerId: 3, pointerType: 'mouse', button: 0, clientX: 300 });
    fireEvent.pointerUp(sep, { pointerId: 3 });
    expect(window.localStorage.getItem('test.pane.width')).toBe('420');
  });

  it('respects dynamic viewport max without losing saved preferred width', () => {
    window.localStorage.setItem('test.pane.width', '420');
    let cap = 350;
    const { rerender } = render(
      <Harness defaultWidth={320} minWidth={220} maxWidth={440} getDynamicMax={() => cap} />
    );
    const sep = screen.getByRole('separator', { name: 'Resize test sidebar' });
    expect(sep).toHaveAttribute('aria-valuenow', '350');
    expect(sep).toHaveAttribute('aria-valuemax', '350');

    cap = 440;
    fireEvent(window, new Event('resize'));
    rerender(<Harness defaultWidth={320} minWidth={220} maxWidth={440} getDynamicMax={() => cap} />);
    expect(sep).toHaveAttribute('aria-valuenow', '420');
  });
});
