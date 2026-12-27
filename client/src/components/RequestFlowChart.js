import { useMemo, useState } from 'react';
import { Button, HttpStatusCode, StatusPill, TreeGuides } from './ui';
import { computeTreeGuides } from '../workspace/sections/derive';
import { countOf, formatExactTime } from '../utils/formatters';

// RequestFlowChart: the requests of one recorded flow as a tree. The point is the links, not the
// requests: every row says how the browser came to it, such as a redirect with its status, and the
// lines join it to the request it came from.
//
// The filter is never silent. The caller leaves page resources out of `nodes` and says how many with
// `hiddenCount`. That number stands at the top, next to the button that shows them.

const RENDER_CAP = 300; // the view says so when it draws fewer rows than there are

// Why a request is linked to the one above it.
const EDGE_KINDS = {
  redirect: { word: 'Redirect', hint: 'The response of the request above redirected here.' },
  initiator: { word: 'Loaded by the page', hint: 'The request above loaded this one.' },
  preflight: { word: 'Cleared by a CORS preflight', hint: 'The browser asked with a preflight request first.' },
  // The common case, so it gets no word on the row.
  sequence: { word: '', hint: 'Sent later in this flow. The recording does not say what caused it.' },
};

// Higher wins when a node has more than one incoming edge. A redirect is an explicit fact, a
// sequence edge is only a temporal guess, so the redirect must be the one that shapes the tree.
const EDGE_PRIORITY = { redirect: 4, preflight: 3, initiator: 2, sequence: 1 };

function edgeKindOf(kind) {
  return EDGE_KINDS[kind] ? kind : 'sequence';
}

function formatBytes(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return null;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function formatDuration(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return null;
  if (n < 1000) return `${Math.round(n)} ms`;
  return `${(n / 1000).toFixed(1)} s`;
}

// Middle truncation, because CSS truncation always eats the tail and the tail of a path is where
// the object id lives. The full url is on the card's tooltip either way.
function shortenPath(path, limit = 96) {
  const text = String(path == null ? '' : path);
  if (text.length <= limit) return text || '/';
  const head = Math.ceil((limit - 3) * 0.45);
  const tail = limit - 3 - head;
  return `${text.slice(0, head)}...${text.slice(text.length - tail)}`;
}

function hostOf(node) {
  if (!node) return '';
  if (node.host) return String(node.host);
  try {
    return new URL(String(node.url || '')).host;
  } catch (err) {
    return '';
  }
}

// Builds the drawing order. Nodes are laid out depth-first from the roots so a child always sits
// directly under its parent, and siblings keep the order the caller supplied (which is timestamp
// order). With no edges at all this degenerates to the caller's own order, which is exactly what a
// flat, unlinked flow should look like.
function buildRows(nodes, edges) {
  const byId = new Map();
  let duplicates = 0;
  nodes.forEach((node, i) => {
    const key = String(node && node.id);
    // Ids are the graph's identity: they key the edges, the selection and the repeater callback,
    // so a repeat has to collapse. It is counted rather than swallowed, because a node that
    // vanishes from the chart looks exactly like a request that was never captured.
    if (byId.has(key)) {
      duplicates += 1;
      return;
    }
    byId.set(key, { node, order: i });
  });

  const parentOf = new Map();  // childId -> { parentId, kind }
  const extraKinds = new Map(); // childId -> [kind, ...] for the edges that lost the priority race

  const noteExtra = (childId, kind) => {
    const list = extraKinds.get(childId) || [];
    if (!list.includes(kind)) list.push(kind);
    extraKinds.set(childId, list);
  };

  (edges || []).forEach((edge) => {
    if (!edge) return;
    const to = String(edge.to);
    const from = String(edge.from);
    if (to === from || !byId.has(to) || !byId.has(from)) return;
    const kind = edgeKindOf(edge.kind);
    const current = parentOf.get(to);
    if (!current) {
      parentOf.set(to, { parentId: from, kind });
      return;
    }
    if (EDGE_PRIORITY[kind] > EDGE_PRIORITY[current.kind]) {
      noteExtra(to, current.kind);
      parentOf.set(to, { parentId: from, kind });
    } else {
      noteExtra(to, kind);
    }
  });

  // A cycle in the edge set would hang the walk below, so break any parent chain that loops.
  // The node that closes the loop becomes a root: visible and honest, rather than missing.
  byId.forEach((_entry, id) => {
    const seen = new Set([id]);
    let cursor = parentOf.get(id);
    let guard = 0;
    while (cursor && guard <= byId.size) {
      if (seen.has(cursor.parentId)) {
        parentOf.delete(id);
        break;
      }
      seen.add(cursor.parentId);
      cursor = parentOf.get(cursor.parentId);
      guard += 1;
    }
  });

  const childrenOf = new Map();
  const roots = [];
  byId.forEach((entry, id) => {
    const link = parentOf.get(id);
    if (!link) {
      roots.push(id);
      return;
    }
    const list = childrenOf.get(link.parentId) || [];
    list.push(id);
    childrenOf.set(link.parentId, list);
  });

  const byOrder = (a, b) => byId.get(a).order - byId.get(b).order;
  roots.sort(byOrder);
  childrenOf.forEach((list) => list.sort(byOrder));

  const rows = [];
  const visited = new Set();
  const stack = roots.slice().reverse();
  const push = (id) => {
    visited.add(id);
    const link = parentOf.get(id);
    rows.push({
      node: byId.get(id).node,
      id,
      edgeKind: link ? link.kind : null,
      parent: link ? byId.get(link.parentId).node : null,
      extras: extraKinds.get(id) || [],
    });
  };

  while (stack.length) {
    const id = stack.pop();
    if (visited.has(id)) continue;
    push(id);
    stack.push(...(childrenOf.get(id) || []).filter((kid) => !visited.has(kid)).reverse());
  }

  return { rows, duplicates };
}

// What the second line of a row says about the link: a redirect with its status, or what loaded it.
function linkOf(row) {
  const spec = EDGE_KINDS[row.edgeKind];
  if (row.edgeKind === 'redirect') {
    const code = Number(row.parent && row.parent.status_code);
    return code >= 300 && code < 400
      ? { word: `Redirect (${code})`, hint: `The request above answered ${code} and pointed here.` }
      : spec;
  }
  if (row.edgeKind === 'initiator') {
    const init = String((row.node && row.node.initiator) || '').trim();
    if (init === 'script') return { word: 'Loaded by a script', hint: 'A script on the page above sent this request.' };
    if (init && init !== 'parser') return { word: `Initiator: ${init}`, hint: spec.hint };
  }
  return spec;
}

const RequestFlowChart = ({
  nodes = [],
  edges = [],
  selectedId = null,
  onSelect,
  hiddenCount = 0,
  showAll = false,
  onToggleShowAll,
  redirectsPromised = false,
}) => {
  const [renderAll, setRenderAll] = useState(false);

  const { rows, duplicates } = useMemo(() => buildRows(
    Array.isArray(nodes) ? nodes.filter(Boolean) : [],
    Array.isArray(edges) ? edges : [],
  ), [nodes, edges]);

  const guidesById = useMemo(() => computeTreeGuides(
    rows.map((row) => ({ id: row.id, parent: row.parent ? String(row.parent.id) : null })),
  ), [rows]);

  const hidden = Number(hiddenCount) > 0 ? Number(hiddenCount) : 0;
  const rootHost = hostOf(rows.length ? rows[0].node : null);
  const capped = !renderAll && rows.length > RENDER_CAP;
  const visibleRows = capped ? rows.slice(0, RENDER_CAP) : rows;

  // The flow summary says redirects happened and not one could be drawn. The recorder can store a
  // redirect with the same URL on both ends, and its target can be missing from the recording. The
  // list says "redirects", so a map without one needs a sentence.
  const redirectsMissing = redirectsPromised
    && rows.length > 0
    && !rows.some((row) => row.edgeKind === 'redirect');

  return (
    <div>
      {rows.length > 0 && (hidden > 0 || showAll) && (
        <div className="af-rq-note af-rq-line">
          <span className="af-rq-text">
            {showAll
              ? 'Every request of this flow is shown, with images, styles and other page resources.'
              : `${countOf(hidden, 'page resources')} ${hidden === 1 ? 'is' : 'are'} hidden, such as images and styles.`}
          </span>
          {onToggleShowAll && (
            <Button tier="link" size="sm" onClick={onToggleShowAll}>
              {showAll ? 'Hide page resources' : 'Show all'}
            </Button>
          )}
        </div>
      )}
      {redirectsMissing && (
        <p className="af-rq-note af-rq-text">
          This flow has a redirect that is not drawn here, because the recording does not hold the
          request it led to.
        </p>
      )}
      {duplicates > 0 && (
        <p className="af-rq-note af-rq-text">
          {countOf(duplicates, 'requests')} {duplicates === 1 ? 'has' : 'have'} the same ID as another
          one, so each pair is drawn once.
        </p>
      )}

      {rows.length === 0 && (
        <div className="af-rq-pad af-rq-text">
          {hidden > 0
            ? 'This flow has only page resources, such as images and styles.'
            : 'This flow has no requests.'}
          {hidden > 0 && onToggleShowAll && (
            <div className="mt-2">
              <Button tier="secondary" size="sm" onClick={onToggleShowAll}>Show all</Button>
            </div>
          )}
        </div>
      )}

      <div className="af-rq-steps">
        {visibleRows.map((row, index) => {
          const node = row.node || {};
          const { guides = [], hasChildren = false } = guidesById.get(row.id) || {};
          const selected = selectedId != null && String(selectedId) === row.id;
          const host = hostOf(node);
          const path = node.path || node.url || '/';
          const link = row.edgeKind ? linkOf(row) : null;
          const facts = [
            row.edgeKind ? null : (node.is_root || index === 0) && 'First request',
            node.resource_type,
            node.has_body && 'Request body',
            host && host !== rootHost && host,
            formatBytes(node.size),
            formatDuration(node.duration_ms),
          ].filter(Boolean);
          return (
            <div
              key={`${row.id}-${index}`}
              role="button"
              tabIndex={0}
              aria-pressed={selected}
              className={`af-rq-step${selected ? ' is-active' : ''}`}
              title={[node.url || path, node.mime_type, node.timestamp && formatExactTime(node.timestamp), link && link.hint]
                .filter(Boolean).join('\n')}
              onClick={() => onSelect && onSelect(row.id)}
              onKeyDown={(e) => {
                if (e.key !== 'Enter' && e.key !== ' ') return;
                e.preventDefault();
                if (onSelect) onSelect(row.id);
              }}
            >
              <TreeGuides guides={guides} stem={hasChildren} />
              <span className="af-rq-node" aria-hidden="true" />
              <div className="af-rq-step-body">
                <div className="af-rq-line is-tight">
                  <span className="af-rq-method">{node.method || '?'}</span>
                  <span className="af-rq-mono af-rq-strong af-rq-clip">{shortenPath(path)}</span>
                  <span className="af-rq-end af-rq-line is-tight">
                    {node.run_state
                      ? (
                        <span title={node.run_state.hint}>
                          <StatusPill label={node.run_state.label} tone={node.run_state.tone} spinner={Boolean(node.run_state.busy)} />
                        </span>
                      )
                      : <HttpStatusCode code={node.status_code} />}
                  </span>
                </div>
                {((link && link.word) || facts.length > 0) && (
                  <div className="af-rq-line af-rq-meta">
                    {link && link.word && <span>{link.word}</span>}
                    {row.extras.filter((kind) => EDGE_KINDS[kind].word).map((kind) => (
                      <span key={kind} title={EDGE_KINDS[kind].hint}>{`Also: ${EDGE_KINDS[kind].word}`}</span>
                    ))}
                    {facts.map((fact) => <span key={fact}>{fact}</span>)}
                  </div>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {capped && (
        <div className="af-rq-note af-rq-line">
          <span className="af-rq-text">
            The first {RENDER_CAP} of {countOf(rows.length, 'requests')} are drawn.
          </span>
          <Button tier="secondary" size="sm" onClick={() => setRenderAll(true)}>
            Draw all {rows.length.toLocaleString()}
          </Button>
        </div>
      )}
    </div>
  );
};

export default RequestFlowChart;
