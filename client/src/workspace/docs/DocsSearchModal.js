import React, { useEffect, useMemo, useRef, useState } from 'react';
import useDebounce from '../../hooks/useDebounce';
import { markdownLineToText } from '../../utils/renderMarkdown';
import {
  loadDocsIndex,
  rankLocalDocsSearch,
  searchDocsServer,
  searchKnowledgeServer,
} from './docsClient';

const SUGGESTED_PATHS = [
  'start/your-first-target',
  'run/update-the-framework',
  'fix/find-your-error-message',
  'guides/keep-a-session-alive',
  'assistants/connect-claude-code',
];

function hitPreview(hit) {
  const text = markdownLineToText(hit.line);
  const heading = markdownLineToText(hit.heading);
  return heading && heading !== text ? `${heading}: ${text}` : text;
}

/**
 * Ctrl K / Cmd K docs and knowledge-base search overlay (Board 10).
 * Ranks titles, headings, settings, and errors locally from GET /docs while typing,
 * then appends debounced full-text hits from /api/docs/search and /api/knowledge-base/search.
 */
export default function DocsSearchModal({
  open = false,
  onClose,
  onSelectDoc,
  onSelectKnowledge,
  indexData = null,
}) {
  const [index, setIndex] = useState(indexData);
  const [query, setQuery] = useState('');
  const debouncedQuery = useDebounce(query, 200);
  const [serverDocsHits, setServerDocsHits] = useState([]);
  const [serverKbHits, setServerKbHits] = useState([]);
  const [searchingServer, setSearchingServer] = useState(false);

  const inputRef = useRef(null);
  const prevFocusRef = useRef(null);

  useEffect(() => {
    if (indexData) setIndex(indexData);
  }, [indexData]);

  useEffect(() => {
    if (!open) return;
    prevFocusRef.current = document.activeElement;
    if (!index) {
      loadDocsIndex().then(setIndex).catch(() => {});
    }
    const timer = setTimeout(() => {
      inputRef.current?.focus();
    }, 0);
    return () => {
      clearTimeout(timer);
    };
  }, [open, index]);

  const handleClose = () => {
    onClose?.();
    const prev = prevFocusRef.current;
    if (prev && typeof prev.focus === 'function') {
      setTimeout(() => prev.focus(), 0);
    }
  };

  useEffect(() => {
    if (!open) return;
    const q = debouncedQuery.trim();
    if (q.length < 2) {
      setServerDocsHits([]);
      setServerKbHits([]);
      setSearchingServer(false);
      return;
    }
    let cancelled = false;
    setSearchingServer(true);
    Promise.all([searchDocsServer(q, 12), searchKnowledgeServer(q, 6)])
      .then(([docsRes, kbRes]) => {
        if (cancelled) return;
        setServerDocsHits(Array.isArray(docsRes?.hits) ? docsRes.hits : []);
        setServerKbHits(Array.isArray(kbRes?.hits) ? kbRes.hits : []);
      })
      .finally(() => {
        if (!cancelled) setSearchingServer(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, debouncedQuery]);

  const groups = useMemo(() => {
    const q = query.trim();
    if (!q) {
      const byPath = new Map((index?.pages || []).map((p) => [p.path, p]));
      const items = SUGGESTED_PATHS.map((p) => byPath.get(p))
        .filter(Boolean)
        .map((p) => ({
          key: `sug:${p.path}`,
          title: p.title,
          detail: p.summary,
          where: p.section || 'Docs',
          kind: 'doc',
          path: p.path,
        }));
      return items.length ? [{ title: 'Suggested', items }] : [];
    }

    const local = rankLocalDocsSearch(index, q);
    const seenPaths = new Set([
      ...local.pages.map((p) => p.path),
      ...local.tools.map((t) => t.path),
    ]);

    const extraPages = [];
    for (const h of serverDocsHits) {
      if (seenPaths.has(h.path)) continue;
      seenPaths.add(h.path);
      extraPages.push({
        key: `text:${h.path}:${h.line_number}`,
        title: h.title,
        detail: hitPreview(h),
        where: h.section || 'Docs',
        kind: 'doc',
        path: h.path,
        heading: h.heading_id || '',
      });
      if (extraPages.length >= 4) break;
    }

    const pageItems = [
      ...local.pages.map((p) => ({
        key: `page:${p.path}`,
        title: p.title,
        detail: p.detail,
        where: p.where,
        kind: 'doc',
        path: p.path,
      })),
      ...local.tools.map((t) => ({
        key: `tool:${t.path}`,
        title: t.title,
        detail: t.detail,
        where: t.where,
        kind: 'doc',
        path: t.path,
      })),
      ...extraPages,
    ];

    const settingItems = local.settings.map((s) => ({
      key: `set:${s.title}`,
      title: s.title,
      detail: s.detail,
      where: s.where,
      kind: 'doc',
      path: s.path,
    }));

    const errorItems = local.errors.map((e) => ({
      key: `err:${e.id}`,
      title: e.title,
      detail: e.detail,
      where: e.where,
      kind: 'error',
      path: e.path,
      errorId: e.errorId,
    }));

    const kbSeen = new Set();
    const kbItems = [];
    for (const h of serverKbHits) {
      if (kbSeen.has(h.path)) continue;
      kbSeen.add(h.path);
      kbItems.push({
        key: `kb:${h.path}:${h.line_number}`,
        title: h.title || h.path,
        detail: hitPreview(h),
        where: 'Knowledge base',
        kind: 'kb',
        path: h.path,
      });
      if (kbItems.length >= 4) break;
    }

    return [
      { title: 'Pages', items: pageItems },
      { title: 'Settings', items: settingItems },
      { title: 'Error messages', items: errorItems },
      { title: 'Knowledge base', items: kbItems },
    ].filter((g) => g.items.length > 0);
  }, [query, index, serverDocsHits, serverKbHits]);

  const firstHit = groups[0]?.items[0] || null;

  const activateHit = (hit) => {
    if (!hit) return;
    handleClose();
    if (hit.kind === 'kb') {
      if (onSelectKnowledge) {
        onSelectKnowledge(hit.path);
      } else {
        window.location.hash = `#/knowledge-base/${window.encodeURI(hit.path)}`;
      }
      return;
    }
    if (onSelectDoc) {
      onSelectDoc(hit.path, { heading: hit.heading || '', errorId: hit.errorId || '' });
    } else {
      const qParts = [];
      if (hit.heading) qParts.push(`h=${encodeURIComponent(hit.heading)}`);
      if (hit.errorId) qParts.push(`err=${encodeURIComponent(hit.errorId)}`);
      window.location.hash = `#/docs/${hit.path}${qParts.length ? `?${qParts.join('&')}` : ''}`;
    }
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      handleClose();
    } else if (e.key === 'Enter' && firstHit) {
      e.preventDefault();
      activateHit(firstHit);
    }
  };

  if (!open) return null;

  return (
    <div
      className="af-docs-sover"
      onClick={(e) => {
        if (e.target === e.currentTarget) handleClose();
      }}
    >
      <div className="af-docs-sbox" role="dialog" aria-modal="true" aria-label="Search the docs">
        <div className="af-docs-sin">
          <i className="bi bi-search af-docs-sicon" aria-hidden="true" />
          <label className="visually-hidden" htmlFor="af-docs-search-input">
            Search documentation
          </label>
          <input
            ref={inputRef}
            id="af-docs-search-input"
            type="text"
            placeholder="Type a word, a setting or an error message"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleKeyDown}
          />
          <button type="button" className="af-tb-btn" onClick={handleClose}>
            Close
          </button>
        </div>

        <div className="af-docs-sres">
          {groups.map((grp, gIdx) => (
            <div key={grp.title}>
              <div className="af-docs-ssub">{grp.title}</div>
              {grp.items.map((hit, hIdx) => (
                <button
                  key={hit.key}
                  type="button"
                  className={`af-docs-hit${gIdx === 0 && hIdx === 0 && query.trim() ? ' is-first' : ''}`}
                  onClick={() => activateHit(hit)}
                >
                  <span className="af-docs-hit-g">
                    <strong>{hit.title}</strong>
                    {hit.detail && <span className="af-docs-hit-d">{hit.detail}</span>}
                  </span>
                  <span className="af-docs-hit-w">{hit.where}</span>
                </button>
              ))}
            </div>
          ))}

          {query.trim() && groups.length === 0 && !searchingServer && (
            <div className="af-docs-snome">
              <strong>Nothing found for &ldquo;{query.trim()}&rdquo;</strong>
              <p>
                Try one word, or open{' '}
                <button
                  type="button"
                  className="af-inline-link af-docs-link-btn"
                  onClick={() =>
                    activateHit({
                      kind: 'doc',
                      path: 'fix/find-your-error-message',
                    })
                  }
                >
                  Find your error message
                </button>
                .
              </p>
            </div>
          )}
        </div>

        <div className="af-docs-sfoot">
          <span>
            <kbd className="af-docs-kbd">Enter</kbd> opens the first result
          </span>
          <span>
            <kbd className="af-docs-kbd">Esc</kbd> closes
          </span>
          <span>Works without internet</span>
        </div>
      </div>
    </div>
  );
}
