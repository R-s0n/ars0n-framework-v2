import { createContext, useContext } from 'react';

const EMPTY = new Set();

/** Tool keys the target's custom workflow leaves out of the open step. */
const SectionOffToolsContext = createContext(EMPTY);

export const SectionOffToolsProvider = SectionOffToolsContext.Provider;

export function useSectionOffTools() {
  return useContext(SectionOffToolsContext) || EMPTY;
}
