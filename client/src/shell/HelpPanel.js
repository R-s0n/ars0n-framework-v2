import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Button, Callout, LoadingState } from '../components/ui';
import { useOptionalHelpPanel } from '../contexts/HelpPanelContext';
import ResizeHandle from './ResizeHandle';
import { placementsFor } from '../workspace/sections/derive';
import { TOOL_NAMES } from '../data/toolNames';
import DocsMarkdown from '../workspace/docs/DocsMarkdown';
import DocsSearchModal from '../workspace/docs/DocsSearchModal';
import {
  docPathForAppView,
  docPathForTool,
  loadDocsIndex,
  loadDocsPage,
} from '../workspace/docs/docsClient';

const SETTINGS_TAB_LABELS = {
  'rate-limits': 'Open Settings, Rate limits',
  'api-keys': 'Open Settings, API keys',
  'custom-http': 'Open Settings, Custom HTTP',
  integrations: 'Open Settings, Integrations',
  'oob-webhook': 'Open Settings, OOB and webhooks',
  'mcp-server': 'Open Settings, MCP server',
  data: 'Open Settings, Data',
};

/**
 * Right-hand 432px Help panel sitting alongside the workspace (Boards 8 & 9).
 * Stays open as you move between steps, offers This step / Tools / Problems tabs,
 * and opens directly on Problems when "How to fix it" is pressed on a failed scan.
 */
export default function HelpPanel({
  route = null,
  activeWorkflowDef = null,
  onNavigate,
  onOpenSettings = null,
  resizeHandleProps = null,
}) {
  const help = useOptionalHelpPanel();
  const [index, setIndex] = useState(null);
  const [doc, setDoc] = useState(null);
  const [loading, setLoading] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);

  const isStepView =
    route?.view === 'workspace' &&
    Boolean(route?.workflow) &&
    Boolean(route?.sectionId) &&
    route.sectionId !== 'overview';

  const currentSection = useMemo(() => {
    if (!isStepView || !activeWorkflowDef) return null;
    return (activeWorkflowDef.sections || []).find((s) => s.id === route.sectionId) || null;
  }, [isStepView, activeWorkflowDef, route?.sectionId]);

  const stepTools = useMemo(() => {
    if (!currentSection) return [];
    const seen = new Set();
    const out = [];
    for (const p of placementsFor(currentSection, { includeSteps: true })) {
      if (!p.tool || seen.has(p.tool)) continue;
      seen.add(p.tool);
      const rec = TOOL_NAMES[p.tool] || null;
      out.push({
        key: p.tool,
        name: rec?.name || p.name || p.tool,
        oneLine: rec?.oneLine || '',
        docPath: docPathForTool(p.tool),
      });
    }
    return out;
  }, [currentSection]);

  const defaultDocPath = useMemo(
    () => docPathForAppView(route?.view, route?.workflow, route?.sectionId),
    [route?.view, route?.workflow, route?.sectionId]
  );

  const activeDocPath = useMemo(() => {
    if (!help?.open) return null;
    if (help.overrideDocPath) return help.overrideDocPath;
    if (isStepView && help.tab === 'tools' && help.selectedToolKey) {
      // Consolidate runs in three rounds, and each round's step page is its help.
      if (help.selectedToolKey === 'consolidate') return defaultDocPath;
      return docPathForTool(help.selectedToolKey);
    }
    if (isStepView && help.tab === 'problems') {
      return null;
    }
    return defaultDocPath;
  }, [help?.open, help?.overrideDocPath, help?.tab, help?.selectedToolKey, isStepView, defaultDocPath]);

  // Help follows the open step. Compared with the last step so that the first render keeps its state.
  const stepKey = `${route?.view || ''}/${route?.workflow || ''}/${route?.sectionId || ''}`;
  const lastStepKey = useRef(stepKey);
  useEffect(() => {
    if (!help || lastStepKey.current === stepKey) return;
    lastStepKey.current = stepKey;
    help.resetToStep();
  }, [stepKey]); // eslint-disable-line react-hooks/exhaustive-deps

  // Load docs index whenever panel opens.
  useEffect(() => {
    if (!help?.open || index) return;
    loadDocsIndex().then(setIndex).catch(() => {});
  }, [help?.open, index]);

  // Ctrl+K / Cmd+K opens search while the help panel is open (outside Docs tab which binds its own).
  useEffect(() => {
    if (!help?.open || route?.view === 'docs') return undefined;
    const onKey = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen(true);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [help?.open, route?.view]);

  // Load active Markdown page when activeDocPath changes.
  useEffect(() => {
    if (!help?.open || !activeDocPath) {
      setDoc(null);
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    loadDocsPage(activeDocPath)
      .then((data) => {
        if (!cancelled) setDoc(data);
      })
      .catch(() => {
        if (!cancelled) setDoc(null);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [help?.open, activeDocPath]);

  const relevantErrors = useMemo(() => {
    const all = Array.isArray(index?.errors) ? index.errors : [];
    const stepToolKeys = new Set(stepTools.map((t) => t.key.toLowerCase()));
    if (help?.selectedToolKey) stepToolKeys.add(String(help.selectedToolKey).toLowerCase());

    const prioritized = [];
    const seen = new Set();
    if (help?.selectedErrorId) {
      const exact = all.find((e) => e.id === help.selectedErrorId);
      if (exact) {
        prioritized.push(exact);
        seen.add(exact.id);
      }
    }
    for (const err of all) {
      if (seen.has(err.id)) continue;
      const errTools = (err.tools || []).map((t) => String(t).toLowerCase());
      if (errTools.some((t) => stepToolKeys.has(t))) {
        prioritized.push(err);
        seen.add(err.id);
      }
    }
    // Always include generic scan errors so the tab is never empty.
    for (const fallbackId of ['generic-rate-limit', 'generic-scan-timeout', 'generic-invalid-api-key', 'scan-generic-error']) {
      if (seen.has(fallbackId)) continue;
      const e = all.find((x) => x.id === fallbackId);
      if (e) {
        prioritized.push(e);
        seen.add(e.id);
      }
    }
    return prioritized;
  }, [index, stepTools, help?.selectedErrorId, help?.selectedToolKey]);

  if (!help?.open || route?.view === 'docs') return null;

  const fullPageHref =
    help.tab === 'problems' && !help.overrideDocPath
      ? `#/docs/fix/find-your-error-message${help.selectedErrorId ? `?err=${encodeURIComponent(help.selectedErrorId)}` : ''}`
      : `#/docs/${activeDocPath || defaultDocPath}`;

  return (
    <>
      <aside id="af-help-panel" className="af-help-panel" aria-label="Help">
        {resizeHandleProps && (
          <ResizeHandle
            {...resizeHandleProps}
            controlsId="af-help-panel"
            label="Resize help panel"
            className="af-resize-handle--help"
          />
        )}
        <div className="af-help-head">
          <h2>Help</h2>
          <button
            type="button"
            className="af-tb-btn af-tb-icon-btn"
            aria-label="Search the docs"
            title="Search the docs (Ctrl K)"
            onClick={() => setSearchOpen(true)}
          >
            <i className="bi bi-search" aria-hidden="true" />
          </button>
          <button
            type="button"
            className="af-tb-btn af-tb-icon-btn"
            aria-label="Close help"
            title="Close help"
            onClick={help.closeHelp}
          >
            <i className="bi bi-x-lg" aria-hidden="true" />
          </button>
        </div>

        {isStepView && !help.overrideDocPath && (
          <div className="af-help-tabs" role="tablist" aria-label="Help sections">
            <button
              type="button"
              role="tab"
              className="af-help-tab"
              aria-selected={help.tab === 'step'}
              onClick={() => {
                help.setSelectedToolKey(null);
                help.setTab('step');
              }}
            >
              This step
            </button>
            <button
              type="button"
              role="tab"
              className="af-help-tab"
              aria-selected={help.tab === 'tools'}
              onClick={() => help.setTab('tools')}
            >
              Tools
            </button>
            <button
              type="button"
              role="tab"
              className="af-help-tab"
              aria-selected={help.tab === 'problems'}
              onClick={() => help.setTab('problems')}
            >
              Problems
            </button>
          </div>
        )}

        <div className="af-help-body">
          {help.overrideDocPath && (
            <div>
              <Button tier="link" size="sm" onClick={help.clearOverrideDoc}>
                Back to {currentSection ? currentSection.title : 'step help'}
              </Button>
            </div>
          )}

          {isStepView && !help.overrideDocPath && help.tab === 'tools' && !help.selectedToolKey ? (
            <>
              <p className="mb-0">
                Choose a tool from <strong>{currentSection?.title}</strong> to read its settings, speed notes, and known errors.
              </p>
              {stepTools.length === 0 ? (
                <p className="mb-0">This step has no individual tool cards.</p>
              ) : (
                <div className="af-docs-rows">
                  {stepTools.map((t) => (
                    <button
                      key={t.key}
                      type="button"
                      className="af-docs-row"
                      onClick={() => help.setSelectedToolKey(t.key)}
                    >
                      <span className="af-docs-row-g">
                        <strong>{t.name}</strong>
                        {t.oneLine && <span className="af-docs-row-d">{t.oneLine}</span>}
                      </span>
                      <i className="bi bi-chevron-right af-docs-row-ico" aria-hidden="true" />
                    </button>
                  ))}
                </div>
              )}
            </>
          ) : isStepView && !help.overrideDocPath && help.tab === 'problems' ? (
            <>
              {relevantErrors.map((err) => {
                const isSelected = help.selectedErrorId === err.id;
                return (
                  <div key={err.id} className="af-help-err">
                    <Callout tone={isSelected ? 'danger' : 'info'} compact>
                      <strong>{err.what_you_see}</strong>
                    </Callout>
                    <div>
                      <h3 className="af-help-err-h">Why</h3>
                      <p className="mb-0">{err.why}</p>
                    </div>
                    <div>
                      <h3 className="af-help-err-h">Fix</h3>
                      <p className="mb-0">{err.fix}</p>
                      {err.settings_tab && onOpenSettings && (
                        <div className="mt-2">
                          <Button
                            tier="secondary"
                            size="sm"
                            onClick={() => onOpenSettings(err.settings_tab)}
                          >
                            {SETTINGS_TAB_LABELS[err.settings_tab] || 'Open Settings'}
                          </Button>
                        </div>
                      )}
                      {err.code && (
                        <div className="af-docs-codebox mt-2">
                          <pre>
                            <code>{err.code}</code>
                          </pre>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </>
          ) : (
            <>
              {isStepView && !help.overrideDocPath && help.tab === 'tools' && help.selectedToolKey && (
                <div>
                  <Button
                    tier="link"
                    size="sm"
                    onClick={() => help.setSelectedToolKey(null)}
                  >
                    All tools in this step
                  </Button>
                </div>
              )}
              {loading ? (
                <LoadingState message="Loading help..." />
              ) : doc ? (
                <>
                  <div>
                    <h3 className="mb-1">{doc.title}</h3>
                    {doc.summary && <p className="mb-0">{doc.summary}</p>}
                  </div>
                  <DocsMarkdown
                    content={doc.content}
                    basePath={doc.path}
                    onNavigateDoc={(p) => help.openDocInPanel(p)}
                  />
                </>
              ) : (
                <p className="mb-0">
                  Help for this page could not be loaded. Open All docs below to browse every page.
                </p>
              )}
            </>
          )}
        </div>

        <div className="af-help-foot">
          <a
            className="af-btn af-btn--secondary af-btn--sm"
            href={fullPageHref}
            onClick={(e) => {
              if (onNavigate) {
                e.preventDefault();
                onNavigate(fullPageHref);
              }
            }}
          >
            Open the full page
          </a>
          <a
            className="af-btn af-btn--link af-btn--sm"
            href="#/docs"
            onClick={(e) => {
              if (onNavigate) {
                e.preventDefault();
                onNavigate('#/docs');
              }
            }}
          >
            All docs
          </a>
        </div>
      </aside>

      <DocsSearchModal
        open={searchOpen}
        onClose={() => setSearchOpen(false)}
        indexData={index}
        onSelectDoc={(p, opts = {}) => {
          if (opts.errorId) {
            help.openErrorFix(opts.errorId);
          } else {
            help.openDocInPanel(p);
          }
        }}
      />
    </>
  );
}
