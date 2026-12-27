import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Callout, ErrorBanner, LoadingState, showToast } from '../components/ui';
import { useAuth } from '../contexts/AuthContext';
import { useOptionalWorkspace } from './WorkspaceContext';
import { getWorkflow } from './sections';
import { displayIndex } from './sections/derive';
import { copyToClipboard } from '../utils/miscUtils';
import DocsMarkdown from './docs/DocsMarkdown';
import DocsSearchModal from './docs/DocsSearchModal';
import ResizeHandle from '../shell/ResizeHandle';
import { useResizablePane } from '../shell/useResizablePane';
import {
  DOC_TYPE_LABELS,
  hasOpenedResultsModal,
  loadDocsIndex,
  loadDocsPage,
} from './docs/docsClient';

const GITHUB_REPO = 'https://github.com/R-s0n/ars0n-framework-v2';

const POPULAR_LINKS = [
  { path: 'run/update-the-framework', label: 'Update' },
  { path: 'start/create-your-account', label: 'Setup token' },
  { path: 'guides/keep-a-session-alive', label: 'Stay signed in to a target' },
  { path: 'assistants/connect-claude-code', label: 'Connect Claude Code' },
  { path: 'run/back-up', label: 'Back up' },
];

const JOBS_LEFT = [
  { path: 'workflows/company/network-ranges', title: 'Find everything a company owns', detail: 'Start from its name: networks, domains and cloud.' },
  { path: 'workflows/wildcard/subdomain-scraping', title: 'Find the subdomains of a domain', detail: 'Collect from public sources without touching the target.' },
  { path: 'workflows/url/starting-point', title: 'Test one web app', detail: 'Crawl it, list its inputs, then test them.' },
  { path: 'guides/record-a-login', title: 'Scan while signed in', detail: 'Turn a real sign-in into steps that can be replayed.' },
  { path: 'guides/import-a-scope-from-hackerone-or-a-csv-file', title: 'Bring in a program or a file', detail: 'HackerOne scope or a CSV file, all at once.' },
  { path: 'guides/replay-and-change-a-request', title: 'Change a request and send it again', detail: 'Edit a recorded request and send it again.' },
];

const JOBS_RIGHT = [
  { path: 'assistants/connect-claude-code', title: 'Let an AI assistant help', detail: 'Connect Claude Code or another assistant.' },
  { path: 'run/add-people-and-set-roles', title: 'Work with a teammate', detail: 'Invite links, admins and members.' },
  { path: 'run/run-it-on-a-server', title: 'Put it on a server', detail: 'Your own domain, HTTPS and secrets.' },
  { path: 'run/update-the-framework', title: 'Update, back up or move', detail: 'Get the newest version and keep your data.' },
  { path: 'api/get-a-token-and-make-a-call', title: 'Write a script against the API', detail: 'Create a token, choose read or write, send one request.' },
  { path: 'fix/find-your-error-message', title: 'Fix an error', detail: 'Paste the text and get the fix.' },
];

function dynamicStepWhere(pagePath) {
  const m = String(pagePath || '').match(/^workflows\/(company|wildcard|url)\/([a-z0-9-]+)$/);
  if (!m) return null;
  const wfKey = m[1];
  const secId = m[2];
  const wf = getWorkflow(wfKey);
  if (!wf) return null;
  const sec = (wf.sections || []).find((s) => s.id === secId);
  if (!sec) return null;
  const idx = displayIndex(sec, wf);
  const label = wfKey === 'url' ? 'URL' : wfKey === 'wildcard' ? 'Wildcard' : 'Company';
  return {
    workflowKey: wfKey,
    sectionId: secId,
    index: idx,
    label: idx ? `${label} workflow, step ${idx}` : `${label} workflow`,
  };
}

function InteractiveErrorFinder({ errors = [], initialErrorId = '' }) {
  const [query, setQuery] = useState('');
  const [area, setArea] = useState('All');
  const [expandedId, setExpandedId] = useState(initialErrorId || (errors[0]?.id ?? ''));

  useEffect(() => {
    if (initialErrorId) {
      setExpandedId(initialErrorId);
      setArea('All');
      setQuery('');
    }
  }, [initialErrorId]);

  const areas = useMemo(() => {
    const counts = new Map();
    for (const e of errors) {
      counts.set(e.area, (counts.get(e.area) || 0) + 1);
    }
    return [{ label: 'All', count: errors.length }, ...Array.from(counts.entries()).map(([label, count]) => ({ label, count }))];
  }, [errors]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return errors.filter((e) => {
      if (area !== 'All' && e.area !== area) return false;
      if (!q) return true;
      const cleanMatch = String(e.match || '').toLowerCase().replace(/[".]/g, '').trim();
      const hay = `${e.match} ${e.what_you_see} ${e.area} ${e.why} ${e.fix} ${(e.tools || []).join(' ')}`.toLowerCase();
      return (cleanMatch && q.includes(cleanMatch)) || hay.includes(q);
    });
  }, [errors, area, query]);

  useEffect(() => {
    if (filtered.length > 0 && !filtered.some((e) => e.id === expandedId)) {
      setExpandedId(filtered[0].id);
    }
  }, [filtered, expandedId]);

  return (
    <div className="af-docs-errfinder">
      <div className="af-docs-errfield">
        <label htmlFor="af-docs-err-input">Your error message</label>
        <input
          id="af-docs-err-input"
          type="text"
          className="af-input af-docs-err-input"
          placeholder="Paste the text here"
          value={query}
          onChange={(e) => {
            const v = e.target.value;
            setQuery(v);
            setArea('All');
          }}
        />
      </div>

      <div className="af-docs-errchips" role="group" aria-label="Filter errors by area">
        {areas.map((a) => (
          <button
            key={a.label}
            type="button"
            className="af-docs-chip"
            aria-pressed={area === a.label}
            onClick={() => setArea(a.label)}
          >
            {a.label} <span className="af-docs-chip-n">{a.count}</span>
          </button>
        ))}
      </div>

      <div className="af-docs-rows">
        {filtered.map((err) => {
          const isOpen = expandedId === err.id;
          return (
            <div key={err.id} className="af-docs-rowbox">
              <button
                type="button"
                className="af-docs-row"
                aria-expanded={isOpen}
                onClick={() => setExpandedId(isOpen ? '' : err.id)}
              >
                <span className="af-docs-row-g">
                  <strong className="af-docs-mono">{err.match}</strong>
                  <span className="af-docs-row-d">{err.what_you_see}</span>
                </span>
                <span className="af-badge">{err.area}</span>
              </button>
              {isOpen && (
                <div className="af-docs-errdetail">
                  <p>
                    <strong>Why.</strong> {err.why}
                  </p>
                  <p>
                    <strong>Fix.</strong> {err.fix}
                  </p>
                  {err.code && (
                    <div className="af-docs-codebox">
                      <pre>
                        <code>{err.code}</code>
                      </pre>
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
        {filtered.length === 0 && (
          <div className="af-docs-errempty">
            <strong>No match yet</strong>
            <p>Run the doctor script below, or open Report a bug so we can add this error.</p>
          </div>
        )}
      </div>
    </div>
  );
}

/**
 * In-app Documentation tab (#/docs and #/docs/<path>?h=<heading>).
 * Reads embedded Markdown from /api/docs so docs stay offline and version-locked.
 */
export default function DocsPage({
  docPath = null,
  headingId = null,
  errorId = null,
  onNavigateDoc,
}) {
  const { user } = useAuth();
  const ws = useOptionalWorkspace();

  const [index, setIndex] = useState(null);
  const [indexLoading, setIndexLoading] = useState(true);
  const [indexError, setIndexError] = useState('');

  const [doc, setDoc] = useState(null);
  const [docLoading, setDocLoading] = useState(false);
  const [docError, setDocError] = useState('');

  const [filterText, setFilterText] = useState('');
  const [openSections, setOpenSections] = useState({});
  const [openGroups, setOpenGroups] = useState({});
  const [treeMobileOpen, setTreeMobileOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [activeHeading, setActiveHeading] = useState(headingId || '');
  const [copiedPage, setCopiedPage] = useState(false);
  const [hasScanRun, setHasScanRun] = useState(false);

  const mainRef = useRef(null);
  const treePane = useResizablePane({
    storageKey: 'ars0n.layout.docsTreeWidth',
    defaultWidth: 292,
    minWidth: 220,
    maxWidth: 440,
    side: 'left',
    getDynamicMax: () => (typeof window === 'undefined' ? 440 : window.innerWidth - 420),
  });

  const openDoc = useCallback(
    (targetPath, opts = {}) => {
      setTreeMobileOpen(false);
      setCopiedPage(false);
      if (onNavigateDoc) {
        onNavigateDoc(targetPath, opts);
      } else {
        const q = [];
        if (opts.heading) q.push(`h=${encodeURIComponent(opts.heading)}`);
        if (opts.errorId) q.push(`err=${encodeURIComponent(opts.errorId)}`);
        window.location.hash = targetPath
          ? `#/docs/${targetPath}${q.length ? `?${q.join('&')}` : ''}`
          : '#/docs';
      }
    },
    [onNavigateDoc]
  );

  // Load docs index once.
  useEffect(() => {
    let cancelled = false;
    setIndexLoading(true);
    loadDocsIndex()
      .then((data) => {
        if (cancelled) return;
        setIndex(data);
        setIndexError('');
      })
      .catch((err) => {
        if (!cancelled) setIndexError(err?.message || 'Could not load documentation index.');
      })
      .finally(() => {
        if (!cancelled) setIndexLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Check whether any scan has ever run for Get started row on Docs home.
  useEffect(() => {
    if (docPath) return;
    let cancelled = false;
    fetch('/api/activity?limit=1')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (cancelled || !data) return;
        const items = Array.isArray(data.items) ? data.items : [];
        if (items.length > 0 || (data.running_count || 0) > 0) {
          setHasScanRun(true);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [docPath]);

  // Name the browser tab after the open page, so several docs tabs can be told apart.
  const openTitle = docPath ? doc?.title || '' : '';
  useEffect(() => {
    document.title = openTitle
      ? `${openTitle} \u00b7 Docs \u00b7 Ars0n Framework`
      : 'Docs \u00b7 Ars0n Framework';
  }, [openTitle]);

  // Ctrl+K / Cmd+K opens search anywhere inside Docs tab.
  useEffect(() => {
    const onKey = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen(true);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  // Auto-open the section containing the current page.
  useEffect(() => {
    if (!docPath || !index?.contents?.sections) return;
    for (const sec of index.contents.sections) {
      for (const grp of sec.groups || []) {
        if ((grp.pages || []).some((p) => p.path === docPath)) {
          setOpenSections((prev) => (prev[sec.id] ? prev : { ...prev, [sec.id]: true }));
          if (grp.title) {
            const gKey = `${sec.id}:${grp.title}`;
            setOpenGroups((prev) => (prev[gKey] === true ? prev : { ...prev, [gKey]: true }));
          }
          return;
        }
      }
    }
  }, [docPath, index]);

  // Fetch current Markdown document when docPath changes.
  useEffect(() => {
    if (!docPath) {
      setDoc(null);
      setDocError('');
      setDocLoading(false);
      return;
    }
    let cancelled = false;
    setDocLoading(true);
    setDocError('');
    loadDocsPage(docPath)
      .then((data) => {
        if (cancelled) return;
        setDoc(data);
        setActiveHeading(headingId || data.headings?.[0]?.id || '');
      })
      .catch((err) => {
        if (!cancelled) {
          setDoc(null);
          setDocError(err?.message || 'Could not load documentation page.');
        }
      })
      .finally(() => {
        if (!cancelled) setDocLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [docPath, headingId]);

  // Scroll to deep-linked ?h=<heading> after doc renders.
  useEffect(() => {
    if (!doc || !headingId) return;
    setActiveHeading(headingId);
    const el = document.getElementById(headingId);
    if (el && typeof el.scrollIntoView === 'function') {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, [doc, headingId]);

  // Flatten contents pages for Previous/Next links.
  const flatPages = useMemo(() => {
    const out = [];
    for (const sec of index?.contents?.sections || []) {
      for (const grp of sec.groups || []) {
        for (const p of grp.pages || []) {
          out.push({ ...p, sectionId: sec.id, sectionTitle: sec.title, groupTitle: grp.title });
        }
      }
    }
    return out;
  }, [index]);

  const currentIdx = useMemo(() => flatPages.findIndex((p) => p.path === docPath), [flatPages, docPath]);
  const prevPage = currentIdx > 0 ? flatPages[currentIdx - 1] : null;
  const nextPage = currentIdx >= 0 && currentIdx + 1 < flatPages.length ? flatPages[currentIdx + 1] : null;

  const isHome = !docPath;
  const versionLabel = String(index?.version || '').replace(/^v/i, '');
  const stepMeta = useMemo(() => dynamicStepWhere(docPath), [docPath]);

  // Compute Get started 5-step real install progress.
  const getStartedSteps = useMemo(() => {
    const signedIn = Boolean(user);
    const hasTarget = Array.isArray(ws?.scopeTargets) && ws.scopeTargets.length > 0;
    const openedResults = hasOpenedResultsModal();

    const raw = [
      { path: 'start/install', title: 'Install', detail: 'Containers are running.', done: true },
      { path: 'start/create-your-account', title: 'Create your account', detail: signedIn ? 'You are signed in.' : 'Sign in with your account.', done: signedIn },
      { path: 'start/your-first-target', title: 'Add your first target', detail: hasTarget ? 'Scope target added.' : 'Or import a program.', done: hasTarget },
      { path: 'start/which-workflow-do-i-need', title: 'Run a scan', detail: hasScanRun ? 'At least one scan has run.' : 'Start with one tool.', done: hasScanRun },
      { path: 'guides/read-filter-and-export-results', title: 'Read the results', detail: openedResults ? 'Results window opened.' : 'Filter, compare, export.', done: openedResults },
    ];
    let assignedNext = false;
    return raw.map((s) => {
      if (s.done) return { ...s, state: 'Done', tone: 'success' };
      if (!assignedNext) {
        assignedNext = true;
        return { ...s, state: 'Next', tone: 'info', isNext: true };
      }
      return { ...s, state: 'To do', tone: 'neutral' };
    });
  }, [user, ws?.scopeTargets, hasScanRun]);

  // Build filtered sidebar tree.
  const treeSections = useMemo(() => {
    const f = filterText.trim().toLowerCase();
    return (index?.contents?.sections || [])
      .map((sec) => {
        const total = (sec.groups || []).reduce((sum, g) => sum + (g.pages || []).length, 0);
        const isOpen = f ? true : Boolean(openSections[sec.id]);
        const groupsCount = (sec.groups || []).length;
        let found = 0;
        const rows = [];

        for (const grp of sec.groups || []) {
          const matching = (grp.pages || []).filter((p) => {
            if (!f) return true;
            return (
              p.title.toLowerCase().includes(f) ||
              (p.summary || '').toLowerCase().includes(f) ||
              p.path.toLowerCase().includes(f)
            );
          });
          found += matching.length;
          if (!isOpen || matching.length === 0) continue;

          const folds = Boolean(grp.title) && groupsCount > 2;
          const gKey = `${sec.id}:${grp.title}`;
          const containsCurrent = matching.some((p) => p.path === docPath);
          const groupShown =
            !folds || Boolean(f) || (openGroups[gKey] === undefined ? containsCurrent : Boolean(openGroups[gKey]));

          if (grp.title) {
            if (folds) {
              rows.push({
                kind: 'fold',
                key: gKey,
                title: grp.title,
                count: matching.length,
                open: groupShown,
                toggle: () => setOpenGroups((prev) => ({ ...prev, [gKey]: !groupShown })),
              });
            } else {
              rows.push({ kind: 'sub', key: gKey, title: grp.title });
            }
          }
          if (groupShown) {
            for (const p of matching) {
              const stepInfo = dynamicStepWhere(p.path);
              const label = stepInfo?.index ? `${stepInfo.index} ${p.title}` : p.title;
              rows.push({
                kind: 'page',
                key: p.path,
                path: p.path,
                title: label,
                indented: folds,
                current: p.path === docPath,
              });
            }
          }
        }
        return { id: sec.id, title: sec.title, count: f ? found : total, found, isOpen, rows };
      })
      .filter((s) => !filterText.trim() || s.found > 0);
  }, [index, filterText, openSections, openGroups, docPath]);

  const handleCopyMarkdown = () => {
    if (!doc) return;
    const md = `# ${doc.title}\n\n${doc.summary ? `${doc.summary}\n\n` : ''}${doc.content || ''}`;
    copyToClipboard(md);
    setCopiedPage(true);
    showToast('Copied page as Markdown', 'success');
    setTimeout(() => setCopiedPage(false), 1800);
  };

  const tocHeadings = useMemo(
    () => (doc?.headings || []).filter((h) => h.level === 2),
    [doc]
  );

  const editUrl = docPath ? `${GITHUB_REPO}/edit/main/server/docs/${docPath}.md` : GITHUB_REPO;
  const reportUrl = docPath
    ? `${GITHUB_REPO}/issues/new?title=${encodeURIComponent(`Docs mistake: ${doc?.title || docPath} (${docPath}.md)`)}`
    : `${GITHUB_REPO}/issues/new`;

  const workspaceStepHref = stepMeta
    ? `#/${stepMeta.workflowKey}/${stepMeta.sectionId}`
    : null;

  return (
    <div className="af-docs">
      <div className={`af-docs-bar${isHome ? ' is-home' : ''}`}>
        <button type="button" className="af-docs-titlebtn" onClick={() => openDoc(null)}>
          Docs
        </button>
        {versionLabel && <span className="af-badge af-docs-ver">v{versionLabel}</span>}

        <button
          type="button"
          className="af-docs-sbtn"
          onClick={() => setSearchOpen(true)}
          aria-label="Search pages, tools, settings and error messages"
        >
          <i className="bi bi-search" aria-hidden="true" />
          <span className="af-docs-sbtn-t">Search pages, tools, settings and error messages</span>
          <kbd className="af-docs-kbd">Ctrl K</kbd>
        </button>

        <span className="af-tb-spacer" />

        <button
          type="button"
          className="af-tb-btn af-docs-wide-only"
          onClick={() => openDoc('whats-new/release-notes')}
        >
          What&apos;s new
        </button>
        <button
          type="button"
          className="af-tb-btn af-docs-wide-only"
          onClick={() => openDoc('fix/get-help')}
        >
          Get help
        </button>
        <button
          type="button"
          className="af-tb-btn af-docs-phone-only"
          aria-expanded={treeMobileOpen}
          onClick={() => setTreeMobileOpen((v) => !v)}
        >
          Contents
        </button>
      </div>

      {indexLoading && !index ? (
        <div className="af-docs-pad">
          <LoadingState message="Loading documentation..." />
        </div>
      ) : indexError ? (
        <div className="af-docs-pad">
          <ErrorBanner error={indexError} />
        </div>
      ) : (
        <div className="af-docs-work" style={{ '--docs-tree-w': `${treePane.width}px` }}>
          <nav
            id="af-docs-tree"
            className={`af-docs-tree${treeMobileOpen ? ' is-open' : ''}`}
            aria-label="Docs contents"
          >
            <label className="visually-hidden" htmlFor="af-docs-filter">
              Filter pages
            </label>
            <input
              id="af-docs-filter"
              type="text"
              className="af-input af-docs-filter"
              placeholder="Filter pages"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
            />
            {treeSections.map((sec) => (
              <div key={sec.id} className="af-docs-secwrap">
                <button
                  type="button"
                  className={`af-docs-sec${sec.isOpen ? ' is-open' : ''}`}
                  aria-expanded={sec.isOpen}
                  title={sec.title}
                  onClick={() =>
                    setOpenSections((prev) => ({ ...prev, [sec.id]: !prev[sec.id] }))
                  }
                >
                  <i
                    className={`bi ${sec.isOpen ? 'bi-chevron-down' : 'bi-chevron-right'} af-docs-sec-ico`}
                    aria-hidden="true"
                  />
                  <span className="af-docs-sec-label">{sec.title}</span>
                  <span className="af-docs-sec-n">{sec.count}</span>
                </button>

                {sec.rows.map((r) => {
                  if (r.kind === 'sub') {
                    return (
                      <div key={r.key} className="af-docs-sub">
                        {r.title}
                      </div>
                    );
                  }
                  if (r.kind === 'fold') {
                    return (
                      <button
                        key={r.key}
                        type="button"
                        className={`af-docs-sec af-docs-gp${r.open ? ' is-open' : ''}`}
                        aria-expanded={r.open}
                        title={r.title}
                        onClick={r.toggle}
                      >
                        <i
                          className={`bi ${r.open ? 'bi-chevron-down' : 'bi-chevron-right'} af-docs-sec-ico`}
                          aria-hidden="true"
                        />
                        <span className="af-docs-sec-label">{r.title}</span>
                        <span className="af-docs-sec-n">{r.count}</span>
                      </button>
                    );
                  }
                  return (
                    <button
                      key={r.key}
                      type="button"
                      className={`af-docs-pg${r.indented ? ' is-in' : ''}${r.current ? ' is-cur' : ''}`}
                      aria-current={r.current ? 'page' : undefined}
                      title={r.title}
                      onClick={() => openDoc(r.path)}
                    >
                      {r.title}
                    </button>
                  );
                })}
              </div>
            ))}
            <ResizeHandle
              {...treePane.handleProps}
              controlsId="af-docs-tree"
              label="Resize docs sidebar"
              className="af-resize-handle--docs"
            />
          </nav>

          <div className="af-docs-main" ref={mainRef}>
            {isHome ? (
              <div className="af-docs-home">
                <div className="af-docs-hero">
                  <h1>Docs</h1>
                  <p className="af-docs-lead">
                    Install it, use it, run it and fix it. These docs are part of the app: they match your version and work without internet.
                  </p>
                  <button
                    type="button"
                    className="af-docs-sbtn af-docs-sbtn--hero"
                    onClick={() => setSearchOpen(true)}
                  >
                    <i className="bi bi-search" aria-hidden="true" />
                    <span className="af-docs-sbtn-t">
                      Search pages, tools, settings and error messages
                    </span>
                    <kbd className="af-docs-kbd">Ctrl K</kbd>
                  </button>
                  <div className="af-docs-pop">
                    <span>Often opened</span>
                    {POPULAR_LINKS.map((item) => (
                      <button
                        key={item.path}
                        type="button"
                        className="af-docs-chip"
                        onClick={() => openDoc(item.path)}
                      >
                        {item.label}
                      </button>
                    ))}
                  </div>
                </div>

                <section>
                  <h2>Get started</h2>
                  <div className="af-docs-five">
                    {getStartedSteps.map((st) => (
                      <button
                        key={st.path}
                        type="button"
                        className={`af-docs-fv${st.isNext ? ' is-now' : ''}`}
                        onClick={() => openDoc(st.path)}
                      >
                        <span className={`af-docs-pill af-docs-pill--${st.tone}`}>{st.state}</span>
                        <strong>{st.title}</strong>
                        <span className="af-docs-fv-d">{st.detail}</span>
                      </button>
                    ))}
                  </div>
                  <p className="af-docs-hint">
                    The checkmarks come from your own install, so this row always shows your real next step.
                  </p>
                </section>

                <section>
                  <h2>What do you want to do?</h2>
                  <div className="af-docs-two">
                    <div className="af-docs-rows">
                      {JOBS_LEFT.map((j) => (
                        <button
                          key={j.path}
                          type="button"
                          className="af-docs-row"
                          onClick={() => openDoc(j.path)}
                        >
                          <span className="af-docs-row-g">
                            <strong>{j.title}</strong>
                            <span className="af-docs-row-d">{j.detail}</span>
                          </span>
                          <i className="bi bi-chevron-right af-docs-row-ico" aria-hidden="true" />
                        </button>
                      ))}
                    </div>
                    <div className="af-docs-rows">
                      {JOBS_RIGHT.map((j) => (
                        <button
                          key={j.path}
                          type="button"
                          className="af-docs-row"
                          onClick={() => openDoc(j.path)}
                        >
                          <span className="af-docs-row-g">
                            <strong>{j.title}</strong>
                            <span className="af-docs-row-d">{j.detail}</span>
                          </span>
                          <i className="bi bi-chevron-right af-docs-row-ico" aria-hidden="true" />
                        </button>
                      ))}
                    </div>
                  </div>
                </section>

                <section>
                  <h2>All sections</h2>
                  <div className="af-docs-toclist">
                    {(index?.contents?.sections || []).map((sec) => {
                      const allSecPages = (sec.groups || []).flatMap((g) => g.pages || []);
                      const firstPage = allSecPages[0];
                      const namedGroups = (sec.groups || []).filter((g) => g.title);
                      const topLinks =
                        namedGroups.length > 1
                          ? (sec.groups || [])
                              .filter((g) => g.pages?.length)
                              .slice(0, 6)
                              .map((g) => ({
                                path: g.pages[0].path,
                                label:
                                  sec.id === 'workflows'
                                    ? g.title
                                      ? `${g.title}, step by step`
                                      : g.pages[0].title
                                    : g.title || g.pages[0].title,
                              }))
                          : allSecPages.slice(0, 4).map((p) => ({ path: p.path, label: p.title }));

                      return (
                        <div key={sec.id}>
                          <h3>
                            <button
                              type="button"
                              onClick={() => firstPage && openDoc(firstPage.path)}
                            >
                              {sec.title}
                            </button>
                          </h3>
                          {topLinks.map((lk) => (
                            <button
                              key={lk.path + lk.label}
                              type="button"
                              className="af-docs-lk"
                              onClick={() => openDoc(lk.path)}
                            >
                              {lk.label}
                            </button>
                          ))}
                          {firstPage && (
                            <button
                              type="button"
                              className="af-docs-lk af-docs-lk--all"
                              onClick={() => openDoc(firstPage.path)}
                            >
                              All {allSecPages.length} pages
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </section>

                <Callout tone="info">
                  <strong>Looking for hunting methods or example reports?</strong> Those are in the{' '}
                  <a className="af-inline-link" href="#/knowledge-base">
                    Knowledge base
                  </a>
                  . The docs explain the app, the Knowledge base explains the craft, and the search here covers both.
                </Callout>
              </div>
            ) : docLoading ? (
              <LoadingState message="Loading page..." />
            ) : docError ? (
              <ErrorBanner error={docError} />
            ) : doc ? (
              <div className="af-docs-article-layout">
                <article className={`af-docs-art${doc.type === 'api' ? ' is-wide' : ''}`}>
                  <div className="af-docs-arthead">
                    <nav className="af-docs-crumbs" aria-label="Breadcrumb">
                      <button type="button" onClick={() => openDoc(null)}>
                        Docs
                      </button>
                      <span aria-hidden="true">/</span>
                      <span>{doc.section || (doc.lesson ? 'Lessons' : 'Docs')}</span>
                    </nav>
                    <h1>{doc.title}</h1>
                    {doc.summary && <p className="af-docs-lead">{doc.summary}</p>}
                    <div className="af-docs-meta">
                      <span className="af-docs-kind">
                        {DOC_TYPE_LABELS[doc.type] || doc.type || 'Page'}
                      </span>
                      {stepMeta && <span>{stepMeta.label}</span>}
                      {versionLabel && <span>Checked for v{versionLabel}</span>}
                      {workspaceStepHref && (
                        <a className="af-inline-link" href={workspaceStepHref}>
                          Open this step in the workspace
                        </a>
                      )}
                    </div>
                  </div>

                  {doc.path === 'fix/find-your-error-message' && (
                    <InteractiveErrorFinder
                      errors={index?.errors || []}
                      initialErrorId={errorId || ''}
                    />
                  )}

                  <DocsMarkdown
                    content={doc.content}
                    basePath={doc.path}
                    onNavigateDoc={(p, h) => openDoc(p, { heading: h })}
                  />

                  <div className="af-docs-nextprev">
                    {prevPage ? (
                      <button
                        type="button"
                        className="af-docs-np"
                        onClick={() => openDoc(prevPage.path)}
                      >
                        <span className="af-docs-np-l">Previous</span>
                        {prevPage.title}
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="af-docs-np"
                        onClick={() => openDoc(null)}
                      >
                        <span className="af-docs-np-l">Previous</span>
                        Docs home
                      </button>
                    )}
                    {nextPage && (
                      <button
                        type="button"
                        className="af-docs-np is-right"
                        onClick={() => openDoc(nextPage.path)}
                      >
                        <span className="af-docs-np-l">Next</span>
                        {nextPage.title}
                      </button>
                    )}
                  </div>
                </article>

                <aside className="af-docs-toc" aria-label="This page">
                  {tocHeadings.length > 0 && (
                    <>
                      <span className="af-docs-toc-cap">On this page</span>
                      {tocHeadings.map((h) => (
                        <a
                          key={h.id}
                          className={`af-docs-toclink${activeHeading === h.id ? ' is-on' : ''}`}
                          href={`#/docs/${doc.path}?h=${encodeURIComponent(h.id)}`}
                          onClick={(e) => {
                            e.preventDefault();
                            openDoc(doc.path, { heading: h.id });
                          }}
                        >
                          {h.text}
                        </a>
                      ))}
                    </>
                  )}

                  <div className="af-docs-toc-actions">
                    <button
                      type="button"
                      className="af-docs-act"
                      onClick={handleCopyMarkdown}
                    >
                      <i className="bi bi-clipboard" aria-hidden="true" />
                      {copiedPage ? 'Copied as Markdown' : 'Copy as Markdown'}
                    </button>
                    <a
                      className="af-docs-act"
                      href={editUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <i className="bi bi-pencil" aria-hidden="true" />
                      Edit on GitHub
                    </a>
                    <a
                      className="af-docs-act"
                      href={reportUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <i className="bi bi-flag" aria-hidden="true" />
                      Report a mistake
                    </a>
                  </div>
                </aside>
              </div>
            ) : null}
          </div>
        </div>
      )}

      <DocsSearchModal
        open={searchOpen}
        onClose={() => setSearchOpen(false)}
        indexData={index}
        onSelectDoc={(p, opts) => openDoc(p, opts)}
      />
    </div>
  );
}
