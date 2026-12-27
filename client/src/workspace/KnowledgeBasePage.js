import React, { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { Form } from 'react-bootstrap';
import {
  Button,
  Callout,
  EmptyState,
  LoadingState,
  showToast,
} from '../components/ui';
import useDebounce from '../hooks/useDebounce';
import { copyToClipboard } from '../utils/miscUtils';
import { renderMarkdown } from '../utils/renderMarkdown';
import ResizeHandle from '../shell/ResizeHandle';
import { useResizablePane } from '../shell/useResizablePane';

const GROUPS = [
  { key: 'methodology', label: 'Methodology', prefix: 'methodology/', icon: 'bi-compass' },
  { key: 'checklists', label: 'Checklists', prefix: 'checklists/', icon: 'bi-check2-square' },
  { key: 'reports/accepted', label: 'Accepted Reports', prefix: 'reports/accepted/', icon: 'bi-trophy' },
  { key: 'reports/rejected', label: 'Rejected Reports', prefix: 'reports/rejected/', icon: 'bi-x-octagon' },
];
const OTHER_GROUP = { key: 'other', label: 'Other', icon: 'bi-file-earmark-text' };

function groupOf(file) {
  const category = String((file && file.category) || '').toLowerCase();
  if (GROUPS.some((g) => g.key === category)) return category;
  const p = String((file && file.path) || '').replace(/^\.?\//, '');
  const hit = GROUPS.find((g) => p.startsWith(g.prefix));
  return hit ? hit.key : 'other';
}

function titleOf(file) {
  if (file && file.title) return file.title;
  const base = String((file && file.path) || '').split('/').pop().replace(/\.md$/i, '');
  return base.replace(/[-_]/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

function humanSize(bytes) {
  const n = Number(bytes) || 0;
  if (n >= 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + ' MB';
  if (n >= 1024) return Math.round(n / 1024) + ' KB';
  return n + ' B';
}

const docCache = new Map();
let treeCache = null;
let treeInFlight = null;

function loadKnowledgeTree() {
  if (treeCache) return Promise.resolve(treeCache);
  if (!treeInFlight) {
    treeInFlight = fetch('/api/knowledge-base')
      .then((r) => {
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return r.json();
      })
      .then((data) => {
        treeCache = Array.isArray(data) ? data : (data.files || data.tree || []);
        return treeCache;
      })
      .catch((e) => {
        treeInFlight = null;
        throw e;
      });
  }
  return treeInFlight;
}

/**
 * Knowledge base at #/knowledge-base, a page in the main container like Global scans. The open
 * article is part of the address (#/knowledge-base/<path>), so reload, back and forward keep it.
 */
export default function KnowledgeBasePage({ articlePath = null, onOpenArticle = null }) {
  const [tree, setTree] = useState(treeCache || []);
  const [treeError, setTreeError] = useState('');
  const [treeLoading, setTreeLoading] = useState(false);

  const [selected, setSelected] = useState(null);
  const [doc, setDoc] = useState(null);
  const [docLoading, setDocLoading] = useState(false);
  const [docError, setDocError] = useState('');

  const [query, setQuery] = useState('');
  const debouncedQuery = useDebounce(query, 300);
  const [hits, setHits] = useState(null);
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState('');

  const pendingLine = useRef(null);
  const wantedPath = useRef(null);
  const docRef = useRef(null);
  const layoutRef = useRef(null);
  const kbPane = useResizablePane({
    storageKey: 'ars0n.layout.kbSidebarWidth',
    defaultWidth: 352,
    minWidth: 220,
    maxWidth: 440,
    side: 'left',
    containerRef: layoutRef,
    // Keeps 320px for the article, also with the help panel open.
    getDynamicMax: () => (layoutRef.current?.clientWidth || window.innerWidth) - 320,
  });

  useEffect(() => {
    let cancelled = false;
    setTreeLoading(true);
    setTreeError('');
    loadKnowledgeTree()
      .then((files) => {
        if (!cancelled) setTree(files);
      })
      .catch((e) => {
        if (!cancelled) setTreeError('Could not load the knowledge base: ' + e.message);
      })
      .finally(() => {
        if (!cancelled) setTreeLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const showFile = useCallback((path) => {
    wantedPath.current = path;
    setSelected(path);
    setDocError('');

    const cached = docCache.get(path);
    if (cached) {
      setDocLoading(false);
      setDoc({ ...cached });
      return;
    }

    setDoc(null);
    setDocLoading(true);
    fetch('/api/knowledge-base/file?full=true&path=' + encodeURIComponent(path))
      .then((r) => {
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return r.json();
      })
      .then((data) => {
        const content = typeof data === 'string' ? data : (data.content || '');
        const entry = {
          path,
          title: (data && data.title) || '',
          corpus: !!(data && data.corpus),
          totalLines: (data && data.total_lines) || 0,
          truncated: !!(data && data.truncated),
          html: renderMarkdown(content),
        };
        docCache.set(path, entry);
        if (wantedPath.current === path) setDoc(entry);
      })
      .catch((e) => {
        if (wantedPath.current === path) setDocError('Could not load ' + path + ': ' + e.message);
      })
      .finally(() => {
        if (wantedPath.current === path) setDocLoading(false);
      });
  }, []);

  // The address decides which article is open. Without one, the page shows the start state.
  useEffect(() => {
    if (articlePath) {
      showFile(articlePath);
      return;
    }
    wantedPath.current = null;
    setSelected(null);
    setDoc(null);
    setDocError('');
    setDocLoading(false);
  }, [articlePath, showFile]);

  const openFile = (path, line) => {
    if (!path) return;
    pendingLine.current = line || null;
    if (path !== articlePath && onOpenArticle) onOpenArticle(path);
    else showFile(path);
  };

  useEffect(() => {
    const q = debouncedQuery.trim();
    if (q.length < 2) {
      setHits(null);
      setSearchError('');
      setSearching(false);
      return undefined;
    }
    let cancelled = false;
    setSearching(true);
    setSearchError('');
    fetch('/api/knowledge-base/search?max=60&q=' + encodeURIComponent(q))
      .then((r) => {
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return r.json();
      })
      .then((data) => {
        if (cancelled) return;
        setHits(Array.isArray(data) ? data : (data.results || data.hits || []));
      })
      .catch((e) => {
        if (!cancelled) {
          setHits([]);
          setSearchError('Search failed: ' + e.message);
        }
      })
      .finally(() => {
        if (!cancelled) setSearching(false);
      });
    return () => {
      cancelled = true;
    };
  }, [debouncedQuery]);

  useEffect(() => {
    const root = docRef.current;
    if (!doc || !root) return undefined;
    if (pendingLine.current === null) {
      root.scrollTop = 0;
      return undefined;
    }
    const want = pendingLine.current;
    pendingLine.current = null;

    const nodes = root.querySelectorAll('[data-kb-line]');
    let target = null;
    for (let i = 0; i < nodes.length; i++) {
      if (Number(nodes[i].getAttribute('data-kb-line')) >= want) {
        target = nodes[i];
        break;
      }
    }
    if (!target && nodes.length) target = nodes[nodes.length - 1];
    if (!target) return undefined;

    target.scrollIntoView({ block: 'center' });
    target.classList.add('kb-hit-flash');
    const timer = setTimeout(() => target.classList.remove('kb-hit-flash'), 2400);
    return () => clearTimeout(timer);
  }, [doc]);

  const grouped = useMemo(() => {
    const buckets = {};
    for (const f of tree) {
      const g = groupOf(f);
      (buckets[g] = buckets[g] || []).push(f);
    }
    return buckets;
  }, [tree]);

  const selectedMeta = useMemo(
    () => tree.find((f) => f.path === selected) || null,
    [tree, selected]
  );

  const handleCopyPath = async (p) => {
    const ok = await copyToClipboard(p);
    if (ok) showToast({ tone: 'info', title: 'Document path copied.' });
  };

  const renderHit = (hit, i) => {
    const meta = tree.find((f) => f.path === hit.path);
    return (
      <button
        key={hit.path + ':' + hit.line_number + ':' + i}
        type="button"
        className="kb-hit"
        onClick={() => openFile(hit.path, hit.line_number)}
      >
        <div className="kb-hit-text">{hit.line}</div>
        <div className="kb-hit-meta">
          {meta ? titleOf(meta) : hit.path}
          {hit.heading ? <span className="kb-hit-heading"> &middot; {hit.heading}</span> : null}
          <span> &middot; line {hit.line_number}</span>
        </div>
      </button>
    );
  };

  return (
    <div className="af-global-page af-kb-page">
      <header className="af-global-head">
        <div>
          <h1 className="af-global-title">Knowledge base</h1>
          <p className="af-global-lead">
            Methodology, checklists and disclosed reports.
            {tree.length > 0 && ` ${tree.length} ${tree.length === 1 ? 'file' : 'files'}, all stored on this install.`}
          </p>
        </div>
      </header>

      <div className="kb-layout" ref={layoutRef} style={{ '--kb-sidebar-w': `${kbPane.width}px` }}>
        <aside id="af-kb-sidebar" className="kb-sidebar" aria-label="Knowledge base files">
          <div className="kb-search">
            <Form.Control
              size="sm"
              type="search"
              placeholder="Search every file"
              aria-label="Search every file"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <div className="af-a5-hint mt-1">
              {searching
                ? 'Searching...'
                : hits
                  ? hits.length + ' matching line' + (hits.length === 1 ? '' : 's')
                  : 'Line-level search across the whole corpus.'}
            </div>
          </div>

          <div className="kb-sidebar-scroll">
            {treeError && <Callout tone="danger" compact className="mb-2">{treeError}</Callout>}
            {searchError && <Callout tone="danger" compact className="mb-2">{searchError}</Callout>}

            {treeLoading && !tree.length ? (
              <LoadingState label="Loading knowledge base..." />
            ) : hits ? (
              hits.length === 0 && !searching ? (
                <div className="af-a5-hint py-2">
                  Nothing matched. This is a substring search, so a shorter term will find more.
                </div>
              ) : (
                <div className="kb-hits">{hits.map(renderHit)}</div>
              )
            ) : (
              GROUPS.concat([OTHER_GROUP]).map((g) => {
                const files = grouped[g.key] || [];
                if (!files.length) return null;
                return (
                  <div key={g.key} className="mb-3">
                    <div className="kb-group-label">
                      <i className={'bi ' + g.icon + ' me-2'} aria-hidden="true" />
                      <span>{files[0].category_label || g.label}</span>
                      <span className="af-a5-tag ms-2">{files.length}</span>
                    </div>
                    {files.map((f) => (
                      <button
                        key={f.path}
                        type="button"
                        className={'kb-file' + (selected === f.path ? ' kb-file-active' : '')}
                        aria-current={selected === f.path ? 'true' : undefined}
                        onClick={() => openFile(f.path)}
                        title={
                          f.path +
                          (f.lines ? '\n' + f.lines + ' lines' : '') +
                          (f.corpus ? '\nA corpus. Searching it beats reading it.' : '')
                        }
                      >
                        <span className="kb-file-title">{titleOf(f)}</span>
                        <span className="kb-file-size">{humanSize(f.size_bytes)}</span>
                      </button>
                    ))}
                  </div>
                );
              })
            )}
          </div>
          <ResizeHandle
            {...kbPane.handleProps}
            controlsId="af-kb-sidebar"
            label="Resize knowledge base sidebar"
            className="af-resize-handle--kb"
          />
        </aside>

        <div className="kb-doc" ref={docRef}>
          {docError ? (
            <Callout tone="danger" compact className="mt-3">{docError}</Callout>
          ) : docLoading ? (
            <LoadingState label="Loading document..." />
          ) : !doc ? (
              <EmptyState
                icon="bi-book"
                title="Pick a file or search the corpus"
                body="Methodology and checklists are instructional prose. Report files are a searchable corpus of disclosed findings."
              />
          ) : (
            <>
              <div className="kb-doc-head">
                <div className="af-a5-split-head">
                  <h2 className="kb-doc-title">
                    {doc.title || titleOf(selectedMeta) || doc.path}
                  </h2>
                  <Button tier="secondary" size="sm" icon="bi-clipboard" onClick={() => handleCopyPath(doc.path)}>
                    Copy path
                  </Button>
                </div>
                <div className="af-a5-hint">
                  <code className="af-mono">{doc.path}</code>
                  {doc.totalLines ? ' \u00b7 ' + doc.totalLines.toLocaleString() + ' lines' : ''}
                  {doc.corpus ? ' \u00b7 a corpus, searching beats scrolling' : ''}
                </div>
                {doc.truncated && (
                  <Callout tone="warning" compact className="mt-2">
                    The API returned this file truncated. You are not seeing all of it.
                  </Callout>
                )}
              </div>
              <div
                className="kb-markdown af-kb-prose"
                dangerouslySetInnerHTML={{ __html: doc.html }}
              />
            </>
          )}
        </div>
      </div>
    </div>
  );
}
