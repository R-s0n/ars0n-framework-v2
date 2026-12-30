import { createContext, useContext } from 'react';

const EMPTY_SET = new Set();
const EMPTY_MOVED = Object.freeze({ movedOut: EMPTY_SET, movedIn: [] });

/** Tool keys the target's custom workflow leaves out of the open step. */
const SectionOffToolsContext = createContext(EMPTY_SET);

export const SectionOffToolsProvider = SectionOffToolsContext.Provider;

export function useSectionOffTools() {
  return useContext(SectionOffToolsContext) || EMPTY_SET;
}

/**
 * Built-in scan card keys moved between steps in the active custom workflow:
 * - movedOut: Set of cardKeys moved into SOME step (so their original section hides them).
 * - movedIn: ordered list of cardKeys moved INTO the currently open section.
 */
const SectionMovedToolsContext = createContext(EMPTY_MOVED);

export const SectionMovedToolsProvider = SectionMovedToolsContext.Provider;

export function useSectionMovedTools() {
  return useContext(SectionMovedToolsContext) || EMPTY_MOVED;
}
