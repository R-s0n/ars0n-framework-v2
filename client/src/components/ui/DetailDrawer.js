import React, { useEffect, useId, useMemo, useRef, useState } from 'react';
import Button from './Button';

const SAFE_IMAGE_PREFIXES = ['/api/', 'data:image/'];

function extractSafeUrl(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('/api/')) {
    return { href: trimmed, host: null, internal: true };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return { href: parsed.href, host: parsed.host, internal: false };
    }
  } catch {
    return null;
  }
  return null;
}

function isSafeFrameworkImage(src) {
  if (typeof src !== 'string') return false;
  const trimmed = src.trim();
  return SAFE_IMAGE_PREFIXES.some((prefix) => trimmed.startsWith(prefix));
}

function serializeValue(value) {
  if (value === null || value === undefined || value === '') return '-';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function CopyButton({ text, label = 'Copy', size = 'sm' }) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return undefined;
    const t = setTimeout(() => setCopied(false), 1800);
    return () => clearTimeout(t);
  }, [copied]);

  const handleCopy = async () => {
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(String(text));
      }
      setCopied(true);
    } catch {
      // Ignore clipboard restrictions
    }
  };

  return (
    <Button
      tier="ghost"
      size={size}
      icon={copied ? 'bi-check2' : 'bi-clipboard'}
      aria-label={copied ? 'Copied' : label}
      title={copied ? 'Copied' : label}
      onClick={handleCopy}
    >
      {copied ? 'Copied' : label}
    </Button>
  );
}

function renderSafeMarkdownText(source) {
  const text = String(source || '');
  const blocks = text.split(/\n{2,}/);
  return (
    <div className="af-drawer-md">
      {blocks.map((block, idx) => {
        const trimmed = block.trim();
        if (!trimmed) return null;
        if (trimmed.startsWith('### ')) {
          return <h5 key={idx} className="af-drawer-md-h">{trimmed.slice(4)}</h5>;
        }
        if (trimmed.startsWith('## ')) {
          return <h4 key={idx} className="af-drawer-md-h">{trimmed.slice(3)}</h4>;
        }
        const lines = trimmed.split('\n');
        if (lines.every((l) => /^[-*]\s+/.test(l.trim()))) {
          return (
            <ul key={idx} className="af-drawer-md-list">
              {lines.map((l, li) => (
                <li key={li}>{l.trim().replace(/^[-*]\s+/, '')}</li>
              ))}
            </ul>
          );
        }
        return <p key={idx} className="af-drawer-md-p">{trimmed}</p>;
      })}
    </div>
  );
}

// Text that a list leaves out because it is large. A section names it with loadKey, and load() reads it
// when the row is opened.
function useLoadedText({ loadKey, load }) {
  const [loaded, setLoaded] = useState({ key: null, text: '' });
  const loadRef = useRef(load);
  loadRef.current = load;
  useEffect(() => {
    if (!loadKey) return undefined;
    let current = true;
    const show = (text) => current && setLoaded({ key: loadKey, text });
    loadRef.current().then(show, (error) => show(`This could not be loaded: ${error.message}`));
    return () => {
      current = false;
    };
  }, [loadKey]);
  if (!loadKey) return '';
  return loaded.key === loadKey ? loaded.text : 'Loading…';
}

function DrawerSection({ section }) {
  const { type = 'code', title, content } = section;
  const loadedText = useLoadedText(section);
  const rawString = typeof content === 'string' ? content : loadedText;

  let body = null;
  let actions = null;

  switch (type) {
    case 'http-request': {
      const lines = rawString.split(/\r?\n/);
      const firstLine = lines[0] || '';
      const rest = lines.slice(1).join('\n');
      body = (
        <pre className="af-well">
          <strong>{firstLine}</strong>
          {rest ? `\n${rest}` : ''}
        </pre>
      );
      actions = (
        <div className="af-drawer-sec-actions">
          <CopyButton text={rawString} label="Copy" />
          {section.curl && <CopyButton text={section.curl} label="Copy curl" />}
          {!section.curl && section.onCopyCurl && (
            <Button tier="ghost" size="sm" onClick={section.onCopyCurl}>
              Copy curl
            </Button>
          )}
          {section.onSendToReplay && (
            <Button tier="ghost" size="sm" onClick={section.onSendToReplay}>
              Send to replay
            </Button>
          )}
        </div>
      );
      break;
    }

    case 'http-response': {
      body = <pre className="af-well">{rawString}</pre>;
      actions = <CopyButton text={rawString} label="Copy" />;
      break;
    }

    case 'diff': {
      const diffLines = rawString.split(/\r?\n/);
      body = (
        <pre className="af-well af-diff-well">
          {diffLines.map((line, i) => {
            const cls = line.startsWith('+')
              ? 'af-diff-line is-add'
              : line.startsWith('-')
                ? 'af-diff-line is-del'
                : 'af-diff-line';
            return (
              <span key={i} className={cls}>
                {line}
                {i < diffLines.length - 1 ? '\n' : ''}
              </span>
            );
          })}
        </pre>
      );
      actions = <CopyButton text={rawString} label="Copy" />;
      break;
    }

    case 'image': {
      const src = typeof content === 'string' ? content : content?.src || '';
      const alt = (typeof content === 'object' && content?.alt) || title || 'Captured image';
      if (isSafeFrameworkImage(src)) {
        body = (
          <div className="af-drawer-img-wrap">
            <img src={src} alt={alt} className="af-drawer-img" />
          </div>
        );
        actions = src.startsWith('/api/') ? (
          <a
            href={src}
            target="_blank"
            rel="noopener noreferrer"
            className="af-ui-btn af-ui-btn--ghost af-ui-btn--sm"
          >
            Open in new tab
          </a>
        ) : null;
      } else {
        const safeLink = extractSafeUrl(src);
        body = safeLink ? (
          <a
            href={safeLink.href}
            target="_blank"
            rel="noopener noreferrer"
            className="af-inline-link af-mono"
          >
            {alt} ({safeLink.host})
          </a>
        ) : (
          <span className="af-cell-muted">{serializeValue(src)}</span>
        );
      }
      break;
    }

    case 'markdown': {
      body = renderSafeMarkdownText(rawString);
      break;
    }

    case 'key-value': {
      const entries = Array.isArray(content)
        ? content
        : (content && typeof content === 'object'
            ? Object.entries(content).map(([label, value]) => ({ label, value }))
            : []);
      const copyText = entries.map((e) => `${e.label}: ${serializeValue(e.value)}`).join('\n');
      body = entries.length > 0 ? (
        <dl className="af-facts">
          {entries.map((item, idx) => (
            <React.Fragment key={item.label || idx}>
              <dt>{item.label}</dt>
              <dd className={item.mono ? 'af-mono' : undefined}>
                {React.isValidElement(item.value) ? item.value : serializeValue(item.value)}
              </dd>
            </React.Fragment>
          ))}
        </dl>
      ) : (
        <span className="af-cell-muted">-</span>
      );
      actions = entries.length > 0 ? <CopyButton text={copyText} label="Copy" /> : null;
      break;
    }

    case 'url-list': {
      const urls = Array.isArray(content)
        ? content.map((u) => String(u || '').trim()).filter(Boolean)
        : rawString.split(/\r?\n/).map((u) => u.trim()).filter(Boolean);
      body = urls.length > 0 ? (
        <ul className="af-drawer-url-list">
          {urls.map((u, idx) => (
            <li key={`${u}-${idx}`} className="af-mono">
              {u}
            </li>
          ))}
        </ul>
      ) : (
        <span className="af-cell-muted">-</span>
      );
      actions = urls.length > 0 ? <CopyButton text={urls.join('\n')} label="Copy all" /> : null;
      break;
    }

    case 'code':
    default: {
      body = <pre className="af-well">{rawString || serializeValue(content)}</pre>;
      actions = <CopyButton text={rawString || serializeValue(content)} label="Copy" />;
      break;
    }
  }

  return (
    <section className="af-drawer-section">
      {(title || actions) && (
        <div className="af-drawer-sec-head">
          {title && <h4 className="af-drawer-sec-title">{title}</h4>}
          {actions}
        </div>
      )}
      {body}
    </section>
  );
}

/**
 * Right-side row detail drawer inside sheets and workspaces (BUILD-SPEC 3.1.6).
 * Enforces max 6 facts, closed 8 section block types, safe text rendering, and collapsed All fields.
 */
export default function DetailDrawer({
  open = false,
  onClose = null,
  title = null,
  tone = null,
  actions = null,
  facts = [],
  sections = [],
  allFields = null,
  footer = null,
  onPrevious = null,
  onNext = null,
  width = '28rem',
  emptyText = 'Select a row to see details',
  ariaLabel = 'Row details',
  className = '',
  children = null,
}) {
  const [allOpen, setAllOpen] = useState(false);
  const allFieldsId = useId();
  const titleId = useId();

  useEffect(() => {
    setAllOpen(false);
  }, [title]);

  const cappedFacts = useMemo(() => {
    const list = Array.isArray(facts) ? facts : [];
    if (
      list.length > 6 &&
      typeof process !== 'undefined' &&
      process.env?.NODE_ENV !== 'production' &&
      process.env?.NODE_ENV !== 'test'
    ) {
      console.warn(`[DetailDrawer] Received ${list.length} facts; capping to 6. Move extra fields to allFields.`);
    }
    return list.slice(0, 6);
  }, [facts]);

  const normalizedAllFields = useMemo(() => {
    if (!allFields) return [];
    if (Array.isArray(allFields)) return allFields;
    if (typeof allFields === 'object') {
      return Object.entries(allFields).map(([label, value]) => ({ label, value }));
    }
    return [];
  }, [allFields]);

  if (!open) return null;

  const handleKeyDown = (event) => {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      onClose?.();
      return;
    }
    const tag = event.target?.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
    if (event.key === 'ArrowUp' && onPrevious) {
      event.preventDefault();
      onPrevious();
    } else if (event.key === 'ArrowDown' && onNext) {
      event.preventDefault();
      onNext();
    }
  };

  return (
    <aside
      className={`af-detail-drawer ${className}`.trim()}
      style={{ '--af-detail-w': width }}
      aria-label={title ? undefined : ariaLabel}
      aria-labelledby={title ? titleId : undefined}
      onKeyDown={handleKeyDown}
    >
      <div className="af-detail-drawer-head">
        <div className="af-detail-drawer-title-wrap">
          {tone}
          {title ? (
            <h3 id={titleId} className="af-detail-drawer-title">
              {title}
            </h3>
          ) : (
            <span className="af-cell-muted">{emptyText}</span>
          )}
        </div>
        <div className="af-detail-drawer-head-actions">
          {actions}
          {onClose && (
            <Button
              tier="ghost"
              size="sm"
              icon="bi-x-lg"
              className="af-detail-drawer-close"
              aria-label="Close details"
              title="Close details"
              onClick={onClose}
            />
          )}
        </div>
      </div>

      <div className="af-detail-drawer-body">
        {!title && !children && cappedFacts.length === 0 && (!sections || sections.length === 0) ? (
          <div className="af-detail-drawer-empty">{emptyText}</div>
        ) : (
          <>
            {cappedFacts.length > 0 && (
              <dl className="af-facts">
                {cappedFacts.map((fact, idx) => (
                  <React.Fragment key={fact.label || idx}>
                    <dt>{fact.label}</dt>
                    <dd className={fact.mono ? 'af-mono' : undefined}>
                      {React.isValidElement(fact.value) ? fact.value : serializeValue(fact.value)}
                    </dd>
                  </React.Fragment>
                ))}
              </dl>
            )}

            {Array.isArray(sections) && sections.map((sec, idx) => (
              <DrawerSection key={sec.key || sec.title || idx} section={sec} />
            ))}

            {children}

            {normalizedAllFields.length > 0 && (
              <div className="af-drawer-all-fields">
                <button
                  type="button"
                  className="af-drawer-all-toggle"
                  aria-expanded={allOpen}
                  aria-controls={allFieldsId}
                  onClick={() => setAllOpen((prev) => !prev)}
                >
                  <i
                    className={`bi ${allOpen ? 'bi-chevron-down' : 'bi-chevron-right'}`}
                    aria-hidden="true"
                  />
                  <span>All fields {normalizedAllFields.length}</span>
                </button>
                {allOpen && (
                  <dl id={allFieldsId} className="af-facts af-facts--all">
                    {normalizedAllFields.map((item, idx) => (
                      <React.Fragment key={item.label || idx}>
                        <dt>{item.label}</dt>
                        <dd className="af-mono">{serializeValue(item.value)}</dd>
                      </React.Fragment>
                    ))}
                  </dl>
                )}
              </div>
            )}
          </>
        )}
      </div>

      {footer && <div className="af-detail-drawer-foot">{footer}</div>}
    </aside>
  );
}
