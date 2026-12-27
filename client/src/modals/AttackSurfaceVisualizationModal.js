import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import ForceGraph2D from 'react-force-graph-2d';
import {
  AppModal,
  Button,
  Callout,
  EmptyState,
  FilterBar,
  LoadingState,
} from '../components/ui';
import { DRAWN_PER_TYPE, OPEN_UP_TO, assetLinks, graphView } from '../utils/attackSurfaceGraph';
import fetchAttackSurfaceAssets from '../utils/fetchAttackSurfaceAssets';
import { formatCount } from '../utils/formatters';
import { readToken } from '../utils/cssTokens';

const ASSET_TYPE_TOKEN = {
  asn: '--graph-asn',
  network_range: '--graph-network',
  ip_address: '--graph-ip',
  live_web_server: '--graph-server',
  cloud_asset: '--graph-cloud',
  fqdn: '--graph-fqdn',
};

const ASSET_TYPE_LABELS = {
  asn: 'ASN',
  network_range: 'Network range',
  ip_address: 'IP address',
  live_web_server: 'Live web server',
  cloud_asset: 'Cloud asset',
  fqdn: 'Domain',
};

const ASSET_TYPE_PLURALS = {
  asn: 'ASNs',
  network_range: 'Network ranges',
  ip_address: 'IP addresses',
  live_web_server: 'Live web servers',
  cloud_asset: 'Cloud assets',
  fqdn: 'Domains',
};
const pluralOf = (type) => ASSET_TYPE_PLURALS[type] || type;

const LINK_COLOR_TOKEN = {
  contains: '--graph-asn',
  hosted_on: '--graph-network',
  resolves_to: '--graph-ip',
  belongs_to: '--graph-server',
  hosts: '--graph-link-host',
  runs_on: '--graph-link-run',
  cloud_service: '--graph-link-service',
  cloud_hosted: '--graph-link-cloud',
};

function graphColor(tokenName) {
  return readToken(tokenName) || readToken('--graph-fallback');
}

// Lines between assets are pale, so that the assets stand out.
const pale = (color) => (/^#[0-9a-f]{6}$/i.test(color) ? `${color}70` : color);

const colorsOf = (tokens) => Object.fromEntries(Object.entries(tokens).map(([key, token]) => [key, graphColor(token)]));

// The names of a graph are fixed to the size of the screen, so they only have room if there are few or if
// somebody zooms in.
const LABELS_FROM_ZOOM = 1.8;
const nodeRadius = (node) => (node.group ? 10 + 4 * Math.log10(node.total + 1) : 5);

// The graph library reads a text as HTML, and names come from the scanned targets.
const tooltip = (text) => Object.assign(document.createElement('span'), { textContent: text });

function drawText(ctx, text, x, y, size, color, background) {
  ctx.font = `${size}px Sans-Serif`;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  if (background) {
    const width = ctx.measureText(text).width + size * 0.6;
    ctx.fillStyle = background;
    ctx.fillRect(x - width / 2, y - size * 0.65, width, size * 1.3);
  }
  ctx.fillStyle = color;
  ctx.fillText(text, x, y);
}

export default function AttackSurfaceVisualizationModal({
  show,
  onHide,
  handleClose,
  scopeTargetId,
  scopeTargetName,
}) {
  const closeFn = onHide || handleClose;
  const [assets, setAssets] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [nodeDetails, setNodeDetails] = useState(null);
  const [filterType, setFilterType] = useState('');
  const [searchTerm, setSearchTerm] = useState('');
  const [openedByHand, setOpenedByHand] = useState({});
  const graphRef = useRef();
  const [size, setSize] = useState(null);
  const knownNodes = useRef(new Map());
  const fitWhenSettled = useRef(true);

  const fetchAttackSurfaceData = useCallback(async () => {
    if (!scopeTargetId) return;
    setLoading(true);
    setError(null);
    try {
      const data = await fetchAttackSurfaceAssets({ id: scopeTargetId });
      setAssets(data.assets || []);
    } catch {
      setError('Could not load attack surface data. Try again.');
    } finally {
      setLoading(false);
    }
  }, [scopeTargetId]);

  useEffect(() => {
    if (show && scopeTargetId) {
      fetchAttackSurfaceData();
    }
  }, [show, scopeTargetId, fetchAttackSurfaceData]);

  const matching = useMemo(() => {
    const term = searchTerm.trim().toLowerCase();
    return assets.filter((asset) =>
      (!filterType || asset.asset_type === filterType)
      && (!term
        || String(asset.asset_identifier || '').toLowerCase().includes(term)
        || String(asset.asset_type || '').toLowerCase().includes(term)));
  }, [assets, filterType, searchTerm]);

  const openByDefault = Boolean(filterType) || matching.length <= OPEN_UP_TO;
  const isOpen = useCallback((type) => openedByHand[type] ?? openByDefault, [openedByHand, openByDefault]);
  const toggleType = useCallback(
    (type) => setOpenedByHand((prev) => ({ ...prev, [type]: !(prev[type] ?? openByDefault) })),
    [openByDefault]
  );

  // A type that was closed by hand must not hide what a new search finds.
  const applyFilter = useCallback((term, type) => {
    setSearchTerm(term);
    setFilterType(type);
    setOpenedByHand((prev) => Object.fromEntries(Object.entries(prev).filter(([, open]) => open)));
  }, []);

  const links = useMemo(() => assetLinks(assets), [assets]);
  const view = useMemo(
    () => graphView({ assets: matching, links, isOpen, known: knownNodes.current }),
    [matching, links, isOpen]
  );
  const groups = view.nodes.filter((node) => node.group);
  const drawnAssets = view.nodes.length - groups.length;

  const colors = useMemo(() => ({
    type: colorsOf(ASSET_TYPE_TOKEN),
    link: colorsOf(LINK_COLOR_TOKEN),
    other: graphColor('--graph-fallback'),
    text: graphColor('--text-secondary'),
    labelBackground: graphColor('--graph-label-bg'),
  }), []);
  const nodeColor = (node) => colors.type[node.type] || colors.other;

  const zoomToFit = useCallback(() => {
    if (graphRef.current) {
      graphRef.current.zoomToFit(400, 60);
    }
  }, []);

  // The graph library takes the size of the browser window unless it gets one, and then a part is cut off.
  const canvasArea = useCallback((el) => {
    if (!el || typeof ResizeObserver === 'undefined') return undefined;
    const observer = new ResizeObserver(() => setSize({ width: el.clientWidth, height: el.clientHeight }));
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // The library takes over the new size a moment later.
  useEffect(() => {
    const timer = setTimeout(zoomToFit, 50);
    return () => clearTimeout(timer);
  }, [size, zoomToFit]);

  // Only the link to its type holds an asset in place. The other links and the pull to the center would
  // draw all types into one heap.
  useEffect(() => {
    fitWhenSettled.current = true;
    const graph = graphRef.current;
    if (!graph?.d3Force) return;
    graph.d3Force('center', null);
    graph.d3Force('charge').strength((node) => (node.group ? -200 : -60));
    graph.d3Force('link').distance(80).strength((link) => (link.member ? 0.6 : 0.01));
  }, [view]);

  const handleNodeClick = useCallback((node) => {
    if (node.group) toggleType(node.type);
    else setNodeDetails(node.asset);
  }, [toggleType]);

  const handleBackgroundClick = useCallback(() => {
    setNodeDetails(null);
  }, []);

  const drawNode = (node, ctx, zoom) => {
    const radius = nodeRadius(node);
    if (node.group) {
      drawText(ctx, node.drawn ? '\u2212' : '+', node.x, node.y, radius * 1.4, colors.labelBackground);
      const count = node.drawn && node.drawn < node.total
        ? `${formatCount(node.drawn)} of ${formatCount(node.total)}`
        : formatCount(node.total);
      drawText(ctx, `${pluralOf(node.type)}: ${count}`, node.x, node.y + radius + 11 / zoom, 14 / zoom, nodeColor(node), colors.labelBackground);
    } else if (drawnAssets <= OPEN_UP_TO || zoom >= LABELS_FROM_ZOOM) {
      drawText(ctx, node.label, node.x, node.y + radius + 9 / zoom, 12 / zoom, nodeColor(node), colors.labelBackground);
    }
  };

  const betweenGroups = (link) => Boolean(link.source.group && link.target.group);
  const drawLinkCount = (link, ctx, zoom) => {
    if (!betweenGroups(link)) return;
    drawText(ctx, formatCount(link.count), (link.source.x + link.target.x) / 2, (link.source.y + link.target.y) / 2, 12 / zoom, colors.text, colors.labelBackground);
  };

  const typeOptions = useMemo(() => {
    const counts = new Map();
    for (const asset of assets) {
      counts.set(asset.asset_type, (counts.get(asset.asset_type) || 0) + 1);
    }
    return [
      { value: '', label: 'All asset types' },
      ...Object.entries(ASSET_TYPE_LABELS).map(([key, label]) => ({
        value: key,
        label,
        count: counts.get(key) || 0,
      })),
    ];
  }, [assets]);

  const resetView = useCallback(() => {
    if (graphRef.current) {
      graphRef.current.zoom(1);
      graphRef.current.centerAt(0, 0);
    }
  }, []);

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="full"
      surface="workspace"
      bodyFlush
      title="Attack surface visualization"
      lead={scopeTargetName || 'Explore consolidated assets and relationships'}
      headerActions={
        <>
          <Button tier="secondary" size="sm" icon="bi-zoom-in" onClick={zoomToFit}>
            Fit view
          </Button>
          <Button tier="secondary" size="sm" icon="bi-arrow-clockwise" onClick={resetView}>
            Reset view
          </Button>
          <Button tier="ghost" size="sm" icon="bi-arrow-repeat" onClick={fetchAttackSurfaceData} aria-label="Refresh graph" />
        </>
      }
    >
      <div className="af-a6-body">
        <div className="af-a6-bar">
          <FilterBar
            preset="faceted"
            query={searchTerm}
            onQueryChange={(term) => applyFilter(term, filterType)}
            searchPlaceholder="Filter assets..."
            facets={[
              {
                key: 'type',
                label: 'Asset type',
                value: filterType,
                options: typeOptions,
                onChange: (type) => applyFilter(searchTerm, type),
              },
            ]}
            shown={matching.length}
            total={assets.length}
            noun={{ one: 'asset', many: 'assets' }}
            onClearFilters={() => applyFilter('', '')}
          />
          <div className="af-a5-inline" role="group" aria-label="Asset types in the graph">
            {groups.map((group) => (
              <button
                key={group.type}
                type="button"
                className={`af-chip${group.drawn ? ' is-active' : ''}`}
                aria-pressed={group.drawn > 0}
                onClick={() => toggleType(group.type)}
              >
                <span
                  aria-hidden="true"
                  style={{
                    width: '10px',
                    height: '10px',
                    borderRadius: '999px',
                    backgroundColor: `var(${ASSET_TYPE_TOKEN[group.type] || '--graph-fallback'})`,
                  }}
                />
                <span>{pluralOf(group.type)}</span>
                <span className="af-chip-n">{formatCount(group.total)}</span>
              </button>
            ))}
            {groups.length > 0 && (
              <span className="af-a5-hint">
                {groups.some((group) => group.drawn && group.drawn < group.total)
                  ? `The graph shows the ${DRAWN_PER_TYPE} best connected assets of a type. Filter to see others.`
                  : 'Click a type to show or hide its assets.'}
              </span>
            )}
          </div>
        </div>

        {loading ? (
          <div className="af-a6-scroll">
            <LoadingState label="Loading attack surface data..." />
          </div>
        ) : error ? (
          <div className="af-a6-scroll">
            <Callout tone="danger" title="Could not load attack surface">
              <div className="af-a5-inline">
                <span>{error}</span>
                <Button tier="secondary" size="sm" onClick={fetchAttackSurfaceData}>
                  Retry
                </Button>
              </div>
            </Callout>
          </div>
        ) : assets.length === 0 ? (
          <div className="af-a6-scroll">
            <EmptyState
              icon="bi-diagram-3"
              title="No attack surface assets yet"
              body="Consolidate company assets first to populate the graph."
            />
          </div>
        ) : matching.length === 0 ? (
          <div className="af-a6-scroll">
            <EmptyState icon="bi-search" title="No assets match these filters" body="Change or clear them to see the graph again." />
          </div>
        ) : (
          <div style={{ display: 'flex', flex: '1 1 auto', minHeight: 0, overflow: 'hidden' }}>
            <div ref={canvasArea} style={{ flex: '1 1 auto', position: 'relative', minWidth: 0, overflow: 'hidden' }}>
              <ForceGraph2D
                ref={graphRef}
                {...size}
                graphData={view}
                nodeLabel={(node) => tooltip(node.group
                  ? `${pluralOf(node.type)}: ${formatCount(node.total)}. Click to ${node.drawn ? 'hide' : 'show'} them.`
                  : node.label)}
                nodeColor={nodeColor}
                nodeRelSize={1}
                nodeVal={(node) => nodeRadius(node) ** 2}
                linkLabel={(link) => (link.member ? null : tooltip(betweenGroups(link)
                  ? `${pluralOf(link.source.type)} and ${pluralOf(link.target.type)}: ${formatCount(link.count)} links`
                  : String(link.type || '').replace(/_/g, ' ')))}
                linkColor={(link) => (betweenGroups(link) ? colors.other : pale(link.member ? colors.other : colors.link[link.type] || colors.other))}
                linkWidth={(link) => (betweenGroups(link) ? 1 + Math.log10(link.count) : 1)}
                linkCanvasObject={drawLinkCount}
                linkCanvasObjectMode={() => 'after'}
                onNodeClick={handleNodeClick}
                onBackgroundClick={handleBackgroundClick}
                onEngineStop={() => {
                  if (fitWhenSettled.current) zoomToFit();
                  fitWhenSettled.current = false;
                }}
                cooldownTicks={120}
                maxZoom={8}
                nodeCanvasObject={drawNode}
                nodeCanvasObjectMode={() => 'after'}
              />
            </div>

            {nodeDetails && (
              <aside
                style={{
                  width: '22rem',
                  flex: '0 0 22rem',
                  borderLeft: '1px solid var(--border-hairline)',
                  backgroundColor: 'var(--surface-panel)',
                  overflowY: 'auto',
                  display: 'flex',
                  flexDirection: 'column',
                }}
                aria-label="Asset details"
              >
                <div className="af-a6-pane-head">
                  <span>Asset details</span>
                  <Button
                    tier="ghost"
                    size="sm"
                    icon="bi-x-lg"
                    aria-label="Close asset details"
                    onClick={() => setNodeDetails(null)}
                  />
                </div>
                <div className="af-a6-scroll">
                  <div className="af-a5-stack">
                    <span className="af-a5-tag">
                      {ASSET_TYPE_LABELS[nodeDetails.asset_type] || nodeDetails.asset_type}
                    </span>
                    <strong className="af-mono" style={{ wordBreak: 'break-all' }}>
                      {nodeDetails.asset_identifier}
                    </strong>
                  </div>

                  <div className="af-a5-card">
                    <strong className="af-a5-card-title">Properties</strong>
                    <div className="af-a5-stack" style={{ gap: 'var(--space-1)', fontSize: 'var(--font-size-13)' }}>
                      {nodeDetails.asn_number && (
                        <div><span className="af-a5-muted">ASN:</span> {nodeDetails.asn_number}</div>
                      )}
                      {nodeDetails.asn_organization && (
                        <div><span className="af-a5-muted">Organization:</span> {nodeDetails.asn_organization}</div>
                      )}
                      {nodeDetails.cidr_block && (
                        <div><span className="af-a5-muted">CIDR:</span> <span className="af-mono">{nodeDetails.cidr_block}</span></div>
                      )}
                      {nodeDetails.ip_address && (
                        <div><span className="af-a5-muted">IP:</span> <span className="af-mono">{nodeDetails.ip_address}</span></div>
                      )}
                      {nodeDetails.url && (
                        <div>
                          <span className="af-a5-muted">URL:</span>{' '}
                          <a href={nodeDetails.url} target="_blank" rel="noopener noreferrer">
                            {nodeDetails.url}
                          </a>
                        </div>
                      )}
                      {nodeDetails.domain && (
                        <div><span className="af-a5-muted">Domain:</span> <span className="af-mono">{nodeDetails.domain}</span></div>
                      )}
                      {nodeDetails.cloud_provider && (
                        <div><span className="af-a5-muted">Cloud provider:</span> {nodeDetails.cloud_provider}</div>
                      )}
                      {nodeDetails.port && (
                        <div><span className="af-a5-muted">Port:</span> {nodeDetails.port}</div>
                      )}
                      {nodeDetails.protocol && (
                        <div><span className="af-a5-muted">Protocol:</span> {nodeDetails.protocol}</div>
                      )}
                      {nodeDetails.status_code && (
                        <div><span className="af-a5-muted">Status:</span> {nodeDetails.status_code}</div>
                      )}
                      {nodeDetails.title && (
                        <div><span className="af-a5-muted">Title:</span> {nodeDetails.title}</div>
                      )}
                      {nodeDetails.web_server && (
                        <div><span className="af-a5-muted">Server:</span> {nodeDetails.web_server}</div>
                      )}
                    </div>
                  </div>

                  {Array.isArray(nodeDetails.technologies) && nodeDetails.technologies.length > 0 && (
                    <div className="af-a5-card">
                      <strong className="af-a5-card-title">Technologies</strong>
                      <div className="af-a5-inline">
                        {nodeDetails.technologies.slice(0, 8).map((tech, index) => (
                          <span key={index} className="af-a5-tag">{tech}</span>
                        ))}
                        {nodeDetails.technologies.length > 8 && (
                          <span className="af-a5-hint">+{nodeDetails.technologies.length - 8} more</span>
                        )}
                      </div>
                    </div>
                  )}

                  {Array.isArray(nodeDetails.relationships) && nodeDetails.relationships.length > 0 && (
                    <div className="af-a5-card">
                      <strong className="af-a5-card-title">
                        Relationships ({formatCount(nodeDetails.relationships.length)})
                      </strong>
                      <div className="af-a5-stack" style={{ gap: 'var(--space-1)' }}>
                        {nodeDetails.relationships.slice(0, 5).map((rel, index) => (
                          <div key={index} className="af-a5-inline">
                            <span className="af-a5-tag">{rel.relationship_type}</span>
                            <span className="af-a5-hint af-mono">
                              {rel.child_asset_id?.substring(0, 8)}...
                            </span>
                          </div>
                        ))}
                        {nodeDetails.relationships.length > 5 && (
                          <span className="af-a5-hint">
                            +{nodeDetails.relationships.length - 5} more relationships
                          </span>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              </aside>
            )}
          </div>
        )}
      </div>
    </AppModal>
  );
}
