import React, { useEffect, useMemo, useRef, useState } from 'react';
import { renderMarkdown } from '../../utils/renderMarkdown';
import { copyToClipboard } from '../../utils/miscUtils';
import { readDocsTabs, subscribeDocsTabs, writeDocsTab } from './docsClient';

/**
 * Safe Markdown article renderer with synced OS/API-language tabs, code copy buttons,
 * and internal doc link delegation.
 */
export default function DocsMarkdown({
  content = '',
  basePath = '',
  onNavigateDoc = null,
  className = '',
}) {
  const [activeTabs, setActiveTabs] = useState(() => readDocsTabs());
  const containerRef = useRef(null);

  useEffect(() => subscribeDocsTabs(setActiveTabs), []);

  const html = useMemo(
    () =>
      renderMarkdown(content, {
        basePath,
        enableDocsLinks: true,
        enableImages: true,
        enableCallouts: true,
        enableTables: true,
        enableHeadingIds: true,
        enableCodeChrome: true,
        activeTabs,
      }),
    [content, basePath, activeTabs]
  );

  const handleClick = (e) => {
    const tabBtn = e.target.closest?.('button[data-tab-group]');
    if (tabBtn) {
      e.preventDefault();
      const group = tabBtn.getAttribute('data-tab-group');
      const label = tabBtn.getAttribute('data-tab-label');
      writeDocsTab(group, label);
      return;
    }

    const copyBtn = e.target.closest?.('button[data-copy-code]');
    if (copyBtn) {
      e.preventDefault();
      const box = copyBtn.closest('.af-docs-codebox');
      const codeEl = box?.querySelector('pre code');
      if (codeEl) {
        copyToClipboard(codeEl.textContent || '');
        const prev = copyBtn.textContent;
        copyBtn.textContent = 'Copied';
        setTimeout(() => {
          if (copyBtn.isConnected) copyBtn.textContent = prev || 'Copy';
        }, 1500);
      }
      return;
    }

    if (onNavigateDoc) {
      const link = e.target.closest?.('a[data-doc-path]');
      if (link) {
        e.preventDefault();
        const docPath = link.getAttribute('data-doc-path');
        const heading = link.getAttribute('data-doc-heading') || '';
        onNavigateDoc(docPath, heading);
      }
    }
  };

  return (
    <div
      ref={containerRef}
      className={`af-docs-md ${className}`.trim()}
      onClick={handleClick}
      dangerouslySetInnerHTML={{ __html: html }}
    />
  );
}
