/* Shared safe Markdown renderer for Knowledge base, Docs tab, and right Help panel.
   Ironclad safety rule: escapeHtml() runs on ALL raw input BEFORE any markup is produced.
   Only safe http(s) URLs, validated internal hash routes, resolved relative .md doc links,
   and plain PNG/WebP filenames under /api/docs/image?name= survive. */

export function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function slugifyHeading(text) {
  const s = String(text || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return s || 'section';
}

function safeExternalHref(url) {
  const trimmed = String(url || '').trim();
  if (/^https?:\/\/[^\s]+$/i.test(trimmed)) return trimmed;
  return null;
}

function hostFromHref(href) {
  try {
    return new URL(href).hostname;
  } catch {
    return '';
  }
}

function resolveRelativePath(baseDocPath, relTarget) {
  const baseDir = String(baseDocPath || '').includes('/')
    ? String(baseDocPath).split('/').slice(0, -1)
    : [];
  const rawParts = String(relTarget || '').split('/');
  const out = [...baseDir];
  for (const seg of rawParts) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      if (out.length === 0) return null;
      out.pop();
    } else if (/^[a-zA-Z0-9._-]+$/.test(seg)) {
      out.push(seg);
    } else {
      return null;
    }
  }
  if (!out.length) return null;
  return out.join('/').replace(/\.md$/i, '');
}

function resolveDocLink(rawUrl, basePath) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return null;

  // In-page heading link: #heading-id
  if (/^#[a-zA-Z0-9_-]+$/.test(trimmed)) {
    const h = trimmed.slice(1);
    if (basePath) {
      return { href: `#/docs/${basePath}?h=${encodeURIComponent(h)}`, internal: true, docPath: basePath, heading: h };
    }
    return { href: trimmed, internal: true };
  }

  // Explicit app hash route (#/docs/..., #/knowledge-base/..., #/workflows, #/company/..., etc.)
  if (/^#\/[a-zA-Z0-9_./?=&%-]*$/.test(trimmed)) {
    return { href: trimmed, internal: true };
  }

  // Relative markdown link (../run/back-up.md, ./go-back.md#section, tools/katana.md)
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !trimmed.startsWith('//')) {
    const [pathPart, hashPart] = trimmed.split('#');
    if (pathPart && /\.md$/i.test(pathPart)) {
      const resolved = resolveRelativePath(basePath || '', pathPart);
      if (!resolved) return null;
      const heading = hashPart && /^[a-zA-Z0-9_-]+$/.test(hashPart) ? hashPart : '';
      const href = heading
        ? `#/docs/${resolved}?h=${encodeURIComponent(heading)}`
        : `#/docs/${resolved}`;
      return { href, internal: true, docPath: resolved, heading };
    }
  }

  const ext = safeExternalHref(trimmed);
  if (ext) return { href: ext, internal: false };
  return null;
}

function resolveDocImage(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) || trimmed.startsWith('//')) {
    return null;
  }
  const clean = trimmed.replace(/^(\.\.\/)+/, '').replace(/^\.\//, '');
  const m = clean.match(/^(?:images\/)?([a-zA-Z0-9._-]+\.(?:png|webp))$/i);
  if (!m) return null;
  return `/api/docs/image?name=${encodeURIComponent(m[1])}`;
}

function renderInline(escaped, opts = {}) {
  const { basePath = '', enableDocsLinks = false, enableImages = false } = opts;
  const codes = [];
  let out = escaped.replace(/`([^`]+)`/g, (m, code) => {
    codes.push(code);
    return '<C' + (codes.length - 1) + '>';
  });

  const anchors = [];
  const hold = (html) => {
    anchors.push(html);
    return '<A' + (anchors.length - 1) + '>';
  };

  if (enableImages) {
    out = out.replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, (m, alt, url) => {
      const src = resolveDocImage(url);
      if (!src) return m;
      return hold(
        '<figure class="af-md-figure"><img class="af-md-img" src="' +
          src +
          '" alt="' +
          alt +
          '" loading="lazy" />' +
          (alt ? '<figcaption>' + alt + '</figcaption>' : '') +
          '</figure>'
      );
    });
  }

  out = out.replace(/\[((?:[^[\]]|\[[^\]]*\])*)\]\(([^)\s]+)\)/g, (m, text, url) => {
    if (enableDocsLinks) {
      const resolved = resolveDocLink(url, basePath);
      if (!resolved) return m;
      if (resolved.internal) {
        const docAttr = resolved.docPath ? ' data-doc-path="' + escapeHtml(resolved.docPath) + '"' : '';
        const headAttr = resolved.heading ? ' data-doc-heading="' + escapeHtml(resolved.heading) + '"' : '';
        return hold('<a class="af-md-link" href="' + resolved.href + '"' + docAttr + headAttr + '>' + text + '</a>');
      }
      const host = hostFromHref(resolved.href);
      const labelHasHost = host && text.toLowerCase().includes(host.toLowerCase());
      const displayLabel = host && !labelHasHost ? `${text} (${escapeHtml(host)})` : text;
      return hold('<a href="' + resolved.href + '" target="_blank" rel="noopener noreferrer">' + displayLabel + '</a>');
    }
    const href = safeExternalHref(url);
    if (!href) return m;
    const host = hostFromHref(href);
    const labelHasHost = host && text.toLowerCase().includes(host.toLowerCase());
    const displayLabel = host && !labelHasHost ? `${text} (${escapeHtml(host)})` : text;
    return hold('<a href="' + href + '" target="_blank" rel="noopener noreferrer">' + displayLabel + '</a>');
  });

  out = out.replace(/(^|[\s>(])(https?:\/\/[^\s<)]*[^\s<).,;:!?])/g, (m, pre, url) => {
    return pre + hold('<a href="' + url + '" target="_blank" rel="noopener noreferrer">' + url + '</a>');
  });

  out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  out = out.replace(/(^|[^*\w])\*([^*\n]+)\*(?!\*)/g, '$1<em>$2</em>');
  out = out.replace(/(^|[^_\w])_([^_\n]+)_(?![_\w])/g, '$1<em>$2</em>');

  out = out.replace(/<A(\d+)>/g, (m, i) => anchors[Number(i)]);
  out = out.replace(/<C(\d+)>/g, (m, i) => '<code>' + codes[Number(i)] + '</code>');
  return out;
}

/** One line of Markdown as plain text, for search results and other one-line previews. */
export function markdownLineToText(line) {
  let s = String(line || '').trim();
  if (/^\|/.test(s) || /\|$/.test(s)) {
    s = splitTableRow(s).filter(Boolean).join(', ');
  }
  return s
    .replace(/^(\.\.\. )?(?:#{1,6}|>|[-*+]|\d+[.)])\s+/, '$1')
    .replace(/!?\[([^\]]*)\]\([^)\s]*\)/g, '$1')
    .replace(/\*\*|`/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

const ESCAPED_PIPE = '\u0000';

function splitTableRow(raw) {
  // A pipe written as \| is text inside a cell, not a cell border.
  const trimmed = raw.trim().replace(/\\\|/g, ESCAPED_PIPE).replace(/^\|/, '').replace(/\|$/, '');
  return trimmed.split('|').map((c) => c.split(ESCAPED_PIPE).join('|').trim());
}

function isTableSeparator(raw) {
  const trimmed = raw.trim();
  if (!trimmed.includes('|') || !trimmed.includes('-')) return false;
  const cells = splitTableRow(trimmed);
  return cells.length >= 2 && cells.every((c) => /^:?-{2,}:?$/.test(c));
}

function renderCodeBlock(codeText, lang, lineNo, opts) {
  const { enableCodeChrome = false, activeTabs = {} } = opts;
  const langClean = String(lang || '').trim();

  // Tabbed code block: ```tabs:os or ```tabs:lang with "=== Tab Label" sections.
  if (enableCodeChrome && /^tabs:[a-z0-9_-]+$/i.test(langClean)) {
    const group = langClean.split(':')[1].toLowerCase();
    const tabs = [];
    let current = null;
    for (const line of codeText.split('\n')) {
      const m = line.match(/^===\s+(.+)$/);
      if (m) {
        current = { label: m[1].trim(), lines: [] };
        tabs.push(current);
      } else if (current) {
        current.lines.push(line);
      }
    }
    if (tabs.length > 0) {
      const wanted = activeTabs[group];
      let activeIdx = tabs.findIndex((t) => t.label.toLowerCase() === String(wanted || '').toLowerCase());
      if (activeIdx < 0) activeIdx = 0;
      const active = tabs[activeIdx];
      const activeCode = active.lines.join('\n').trimEnd();
      const tabButtons = tabs
        .map((t, idx) => {
          const pressed = idx === activeIdx ? 'true' : 'false';
          return (
            '<button type="button" class="af-docs-ctab" data-tab-group="' +
            escapeHtml(group) +
            '" data-tab-label="' +
            escapeHtml(t.label) +
            '" aria-pressed="' +
            pressed +
            '">' +
            escapeHtml(t.label) +
            '</button>'
          );
        })
        .join('');
      return (
        '<div class="af-docs-codebox" data-kb-line="' +
        lineNo +
        '"><div class="af-docs-codebar">' +
        tabButtons +
        '<span class="af-docs-codebar-sp"></span>' +
        '<button type="button" class="af-docs-copybtn" data-copy-code="1">Copy</button>' +
        '</div><pre><code>' +
        escapeHtml(activeCode) +
        '</code></pre></div>'
      );
    }
  }

  if (enableCodeChrome) {
    const label = langClean && langClean !== 'text' ? langClean : 'Code';
    return (
      '<div class="af-docs-codebox" data-kb-line="' +
      lineNo +
      '"><div class="af-docs-codebar">' +
      '<span class="af-docs-codelbl">' +
      escapeHtml(label) +
      '</span><span class="af-docs-codebar-sp"></span>' +
      '<button type="button" class="af-docs-copybtn" data-copy-code="1">Copy</button>' +
      '</div><pre><code>' +
      escapeHtml(codeText) +
      '</code></pre></div>'
    );
  }

  return '<pre data-kb-line="' + lineNo + '"><code>' + escapeHtml(codeText) + '</code></pre>';
}

export function renderMarkdown(src, options = {}) {
  const opts = {
    basePath: options.basePath || '',
    enableDocsLinks: Boolean(options.enableDocsLinks),
    enableImages: Boolean(options.enableImages),
    enableCallouts: Boolean(options.enableCallouts),
    enableTables: Boolean(options.enableTables),
    enableHeadingIds: Boolean(options.enableHeadingIds),
    enableCodeChrome: Boolean(options.enableCodeChrome),
    activeTabs: options.activeTabs || {},
  };

  const lines = String(src || '').split(/\r?\n/);
  const html = [];

  let listStack = [];
  let inCode = false;
  let codeLang = '';
  let codeBuf = [];
  let codeLine = 0;
  let paraBuf = [];
  let paraLine = 0;
  let quoteBuf = [];
  let quoteLine = 0;
  const headingSeen = new Map();

  const closeLists = () => {
    while (listStack.length) html.push('</' + listStack.pop().tag + '>');
  };
  const flushPara = () => {
    if (!paraBuf.length) return;
    html.push('<p data-kb-line="' + paraLine + '">' + renderInline(paraBuf.join(' '), opts) + '</p>');
    paraBuf = [];
  };
  const flushQuote = () => {
    if (!quoteBuf.length) return;
    if (opts.enableCallouts) {
      const first = quoteBuf[0].trim();
      const alertMatch = first.match(/^\[!(NOTE|WARNING|IMPORTANT|TIP|CAUTION)\]$/i);
      if (alertMatch) {
        const rawKind = alertMatch[1].toUpperCase();
        const tone = rawKind === 'WARNING' || rawKind === 'CAUTION' ? 'warning' : 'info';
        const icon = tone === 'warning' ? 'bi-exclamation-triangle' : 'bi-info-circle';
        const bodyLines = quoteBuf.slice(1).filter((l) => l.trim() !== '');
        html.push(
          '<div class="af-md-callout af-md-callout--' +
            tone +
            '" data-kb-line="' +
            quoteLine +
            '"><i class="bi ' +
            icon +
            '" aria-hidden="true"></i><div class="af-md-callout-body">' +
            bodyLines.map((q) => '<p>' + renderInline(q, opts) + '</p>').join('') +
            '</div></div>'
        );
        quoteBuf = [];
        return;
      }
    }
    html.push(
      '<blockquote data-kb-line="' +
        quoteLine +
        '">' +
        quoteBuf.map((q) => '<p>' + renderInline(q, opts) + '</p>').join('') +
        '</blockquote>'
    );
    quoteBuf = [];
  };
  const flushAll = () => {
    flushPara();
    flushQuote();
    closeLists();
  };

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const lineNo = i + 1;

    // Strip HTML comments (e.g. <!-- generated:settings --> markers).
    if (!inCode && /^\s*<!--.*-->\s*$/.test(raw)) {
      continue;
    }

    const fence = raw.match(/^\s*```(.*)$/);
    if (fence) {
      if (inCode) {
        html.push(renderCodeBlock(codeBuf.join('\n'), codeLang, codeLine, opts));
        codeBuf = [];
        codeLang = '';
        inCode = false;
      } else {
        flushAll();
        inCode = true;
        codeLang = (fence[1] || '').trim();
        codeLine = lineNo;
      }
      continue;
    }
    if (inCode) {
      codeBuf.push(raw);
      continue;
    }

    if (!raw.trim()) {
      flushPara();
      flushQuote();
      continue;
    }

    const heading = raw.match(/^(#{1,6})\s+(.*)$/);
    if (heading) {
      flushAll();
      const level = heading[1].length;
      const rawText = heading[2].replace(/\s*#+\s*$/, '');
      let idAttr = '';
      if (opts.enableHeadingIds) {
        const base = slugifyHeading(rawText);
        const count = headingSeen.get(base) || 0;
        const id = count > 0 ? `${base}-${count + 1}` : base;
        headingSeen.set(base, count + 1);
        idAttr = ' id="' + escapeHtml(id) + '"';
      }
      html.push(
        '<h' +
          level +
          idAttr +
          ' data-kb-line="' +
          lineNo +
          '">' +
          renderInline(escapeHtml(rawText), opts) +
          '</h' +
          level +
          '>'
      );
      continue;
    }

    if (/^\s*([-*_])\s*\1\s*\1[-*_\s]*$/.test(raw)) {
      flushAll();
      html.push('<hr />');
      continue;
    }

    if (opts.enableTables && raw.includes('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      flushAll();
      const headers = splitTableRow(raw);
      i += 1; // consume separator
      const rows = [];
      while (i + 1 < lines.length && lines[i + 1].trim() && lines[i + 1].includes('|')) {
        i += 1;
        rows.push(splitTableRow(lines[i]));
      }
      const thead =
        '<thead><tr>' +
        headers.map((h) => '<th scope="col">' + renderInline(escapeHtml(h), opts) + '</th>').join('') +
        '</tr></thead>';
      const tbody =
        '<tbody>' +
        rows
          .map(
            (r) =>
              '<tr>' +
              headers
                .map((_, ci) => '<td>' + renderInline(escapeHtml(r[ci] ?? ''), opts) + '</td>')
                .join('') +
              '</tr>'
          )
          .join('') +
        '</tbody>';
      html.push('<div class="af-md-table-wrap"><table class="af-md-table">' + thead + tbody + '</table></div>');
      continue;
    }

    const quote = raw.match(/^\s*>\s?(.*)$/);
    if (quote) {
      flushPara();
      closeLists();
      if (!quoteBuf.length) quoteLine = lineNo;
      quoteBuf.push(escapeHtml(quote[1]));
      continue;
    }
    flushQuote();

    const bullet = raw.match(/^(\s*)[-*+]\s+(.*)$/);
    const numbered = raw.match(/^(\s*)\d+[.)]\s+(.*)$/);
    const listNumber = numbered ? parseInt(raw.trim(), 10) : 1;
    if (bullet || numbered) {
      flushPara();
      const m = bullet || numbered;
      const indent = m[1].length;
      const tag = bullet ? 'ul' : 'ol';
      // A code block or paragraph between two steps closes the list, so the next one
      // starts at the number the author wrote.
      const openTag = tag === 'ol' && listNumber > 1 ? '<ol start="' + listNumber + '">' : '<' + tag + '>';
      while (listStack.length && listStack[listStack.length - 1].indent > indent) {
        html.push('</' + listStack.pop().tag + '>');
      }
      const top = listStack[listStack.length - 1];
      if (!top || top.indent < indent) {
        listStack.push({ tag, indent });
        html.push(openTag);
      } else if (top.tag !== tag) {
        html.push('</' + listStack.pop().tag + '>');
        listStack.push({ tag, indent });
        html.push(openTag);
      }
      html.push('<li data-kb-line="' + lineNo + '">' + renderInline(escapeHtml(m[2]), opts) + '</li>');
      continue;
    }
    closeLists();

    if (!paraBuf.length) paraLine = lineNo;
    paraBuf.push(escapeHtml(raw.trim()));
  }

  if (inCode) {
    html.push(renderCodeBlock(codeBuf.join('\n'), codeLang, codeLine, opts));
  }
  flushAll();
  return html.join('\n');
}

export default renderMarkdown;
