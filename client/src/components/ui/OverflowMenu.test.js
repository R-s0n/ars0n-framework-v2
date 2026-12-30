import { afterEach, describe, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import OverflowMenu from './OverflowMenu';

const MENU = { width: 220, height: 160 };

// jsdom has no layout, so the button and the menu get their sizes here.
function openAt(button, props = {}) {
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockReturnValue({ ...button, right: button.left + 40, bottom: button.top + 40 });
  vi.spyOn(HTMLElement.prototype, 'offsetWidth', 'get').mockReturnValue(MENU.width);
  vi.spyOn(Element.prototype, 'scrollHeight', 'get').mockReturnValue(MENU.height);
  render(
    <div style={{ overflow: 'hidden' }}>
      <OverflowMenu items={[{ label: 'Run again', onClick: () => {} }]} {...props} />
    </div>
  );
  fireEvent.click(screen.getByRole('button', { name: 'More actions' }));
  const { left, top, maxHeight } = document.querySelector('[role="menu"]').style;
  return { left, top, maxHeight };
}

describe('OverflowMenu lies above the page, next to its button', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    delete HTMLElement.prototype.showPopover;
  });

  test('it opens below, with its right side under the right side of the button', () => {
    expect(openAt({ left: 900, top: 300 })).toEqual({ left: '720px', top: '344px', maxHeight: `${window.innerHeight - 8 - 344}px` });
  });

  test('it opens upwards when there is no room below', () => {
    const top = window.innerHeight - 60;
    expect(openAt({ left: 900, top }).top).toBe(`${top - 4 - MENU.height}px`);
  });

  test('it stays inside the window at both sides', () => {
    expect(openAt({ left: 10, top: 300 }).left).toBe('8px');
    cleanup();
    expect(openAt({ left: 1000, top: 300 }, { align: 'left' }).left).toBe(`${window.innerWidth - MENU.width - 8}px`);
  });

  test('it goes to the top layer of the browser, where no box can cut it off', () => {
    const show = vi.fn();
    HTMLElement.prototype.showPopover = show;
    openAt({ left: 900, top: 300 });
    expect(show).toHaveBeenCalledTimes(1);
    expect(document.querySelector('[role="menu"]')).toHaveAttribute('popover', 'manual');
  });
});
