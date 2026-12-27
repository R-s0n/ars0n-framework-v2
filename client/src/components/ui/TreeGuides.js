import React from 'react';

/**
 * The connecting lines of one tree row. `guides` comes from computeTreeGuides ('v' line passing by,
 * 't' branch, 'e' last branch, 'sp' nothing). `stem` draws the piece that runs from this row's own
 * label down to its first child, so a parent with visible children never floats above a loose line.
 */
export default function TreeGuides({ guides = [], stem = false }) {
  if (guides.length === 0 && !stem) return null;
  return (
    <span className={`af-gds${guides.length > 0 ? ' af-gds--in' : ''}`} aria-hidden="true">
      {guides.map((g, i) => (
        <span key={i} className={`af-gd af-gd--${g}`} />
      ))}
      {stem && <span className="af-gd-stem" />}
    </span>
  );
}
