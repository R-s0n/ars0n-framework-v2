import { useState } from 'react';
import { splitNames } from './scopeImport';

const SHOWN_REASONS = 5;

/**
 * Adds every domain in a pasted text, one after the other. `post` sends one of them. Answers what was
 * added, and what was left out with the server's reason.
 */
export async function addCompanyDomains(post, text) {
  const added = [];
  const leftOut = [];
  for (const name of new Set(splitNames(text))) {
    try {
      // eslint-disable-next-line no-await-in-loop
      const response = await post(name);
      // eslint-disable-next-line no-await-in-loop
      const answer = await response.json().catch(() => null);
      if (response.ok) added.push(name);
      else leftOut.push({ name, reason: answer?.message || `${name}: HTTP ${response.status}.` });
    } catch (error) {
      leftOut.push({ name, reason: `${name}: ${error.message}` });
    }
  }
  return { added, leftOut };
}

export function describeLeftOut(leftOut) {
  if (leftOut.length === 0) return '';
  const more = leftOut.length - SHOWN_REASONS;
  return [
    `Not added: ${leftOut.map((entry) => entry.name).join(', ')}.`,
    ...leftOut.slice(0, SHOWN_REASONS).map((entry) => entry.reason),
    ...(more > 0 ? [`And ${more} more.`] : []),
  ].join(' ');
}

/** The input of an "add domains" form. What was left out stays in it, to correct. */
export function usePastedDomains(onAdd) {
  const [text, setText] = useState('');
  const [adding, setAdding] = useState(false);
  const submit = async (event) => {
    event?.preventDefault();
    if (!text.trim() || adding) return;
    setAdding(true);
    try {
      setText(((await onAdd?.(text)) || []).join(', '));
    } finally {
      setAdding(false);
    }
  };
  return { text, setText, adding, submit };
}
