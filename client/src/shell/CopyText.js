import React from 'react';
import { getSection } from '../workspace/sections';

const TOKEN_RE = /\{\{(section:[^}]+|target)\}\}/g;

/**
 * Renders copy containing {{section:<id>}} and {{target}} tokens (BUILD-SPEC 1.15.4).
 * Section tokens draw as live links with the section's rail title (never a number).
 */
export default function CopyText({ text, workflow, workflowDef = null, target = '' }) {
  if (text === null || text === undefined) return null;
  const str = String(text);
  if (!str.includes('{{')) return str;

  const nodes = [];
  let lastIndex = 0;
  let match;
  TOKEN_RE.lastIndex = 0;

  while ((match = TOKEN_RE.exec(str)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(str.slice(lastIndex, match.index));
    }
    const token = match[1];
    if (token === 'target') {
      nodes.push(
        <span key={`t-${match.index}`} className="af-mono">
          {target || 'Target'}
        </span>
      );
    } else if (token.startsWith('section:')) {
      const secId = token.slice('section:'.length);
      const sec = workflowDef?.sections?.find((s) => s.id === secId)
        || getSection(workflow, secId);
      const wfKey = workflowDef?.workflow || workflow || sec?.workflow || '';
      const title = sec?.title || secId;
      nodes.push(
        <a
          key={`s-${match.index}-${secId}`}
          className="af-inline-link"
          href={`#/${wfKey}/${secId}`}
        >
          {title}
        </a>
      );
    }
    lastIndex = TOKEN_RE.lastIndex;
  }

  if (lastIndex < str.length) {
    nodes.push(str.slice(lastIndex));
  }
  return <>{nodes}</>;
}
