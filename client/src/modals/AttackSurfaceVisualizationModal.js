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

const ASSET_TYPE_COLORS = Object.fromEntries(
  Object.entries(ASSET_TYPE_TOKEN).map(([k, tok]) => [k, `var(${tok})`])
);

function graphColor(tokenName) {
  return readToken(tokenName) || readToken('--graph-fallback');
}

const ASSET_TYPE_LABELS = {
  asn: 'ASN',
  network_range: 'Network range',
  ip_address: 'IP address',
  live_web_server: 'Live web server',
  cloud_asset: 'Cloud asset',
  fqdn: 'Domain',
};

const NODE_SIZES = {
  asn: 8,
  network_range: 6,
  ip_address: 4,
  live_web_server: 5,
  cloud_asset: 5,
  fqdn: 4,
};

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

export default function AttackSurfaceVisualizationModal({
  show,
  onHide,
  handleClose,
  scopeTargetId,
  scopeTargetName,
}) {
  const closeFn = onHide || handleClose;
  const [graphData, setGraphData] = useState({ nodes: [], links: [] });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [nodeDetails, setNodeDetails] = useState(null);
  const [filterType, setFilterType] = useState('');
  const [searchTerm, setSearchTerm] = useState('');
  const graphRef = useRef();

  const fetchAttackSurfaceData = useCallback(async () => {
    if (!scopeTargetId) return;
    setLoading(true);
    setError(null);
    try {
      const data = await fetchAttackSurfaceAssets({ id: scopeTargetId });
      if (data.assets && data.assets.length > 0) {
        const nodes = data.assets.map((asset) => ({
          id: asset.id,
          label: asset.asset_identifier,
          type: asset.asset_type,
          asset,
          color: graphColor(ASSET_TYPE_TOKEN[asset.asset_type] || '--graph-fallback'),
          size: NODE_SIZES[asset.asset_type] || 4,
        }));

        const links = [];
        const linkSet = new Set();

        data.assets.forEach((asset) => {
          if (asset.relationships) {
            asset.relationships.forEach((rel) => {
              const linkKey = `${rel.parent_asset_id}-${rel.child_asset_id}-${rel.relationship_type}`;
              if (!linkSet.has(linkKey)) {
                links.push({
                  source: rel.parent_asset_id,
                  target: rel.child_asset_id,
                  type: rel.relationship_type,
                  color: graphColor(LINK_COLOR_TOKEN[rel.relationship_type] || '--graph-fallback'),
                  label: rel.relationship_type,
                });
                linkSet.add(linkKey);
              }
            });
          }
        });

        data.assets.forEach((asset) => {
          data.assets.forEach((otherAsset) => {
            if (asset.id === otherAsset.id) return;
            if (asset.asset_type === 'ip_address' && otherAsset.asset_type === 'fqdn') {
              if (otherAsset.resolved_ips && otherAsset.resolved_ips.includes(asset.ip_address)) {
                const linkKey = `${otherAsset.id}-${asset.id}-resolves_to`;
                if (!linkSet.has(linkKey)) {
                  links.push({
                    source: otherAsset.id,
                    target: asset.id,
                    type: 'resolves_to',
                    color: graphColor('--graph-link-resolve'),
                    label: 'resolves to',
                  });
                  linkSet.add(linkKey);
                }
              }
            }
            if (asset.asset_type === 'live_web_server' && otherAsset.asset_type === 'fqdn') {
              if (asset.domain === otherAsset.fqdn) {
                const linkKey = `${otherAsset.id}-${asset.id}-hosts`;
                if (!linkSet.has(linkKey)) {
                  links.push({
                    source: otherAsset.id,
                    target: asset.id,
                    type: 'hosts',
                    color: graphColor('--graph-link-host'),
                    label: 'hosts',
                  });
                  linkSet.add(linkKey);
                }
              }
            }
            if (asset.asset_type === 'live_web_server' && otherAsset.asset_type === 'ip_address') {
              if (asset.ip_address === otherAsset.ip_address) {
                const linkKey = `${otherAsset.id}-${asset.id}-runs_on`;
                if (!linkSet.has(linkKey)) {
                  links.push({
                    source: otherAsset.id,
                    target: asset.id,
                    type: 'runs_on',
                    color: graphColor('--graph-link-host'),
                    label: 'runs on',
                  });
                  linkSet.add(linkKey);
                }
              }
            }
            if (asset.asset_type === 'cloud_asset' && otherAsset.asset_type === 'fqdn') {
              if (asset.domain && asset.domain.includes(otherAsset.fqdn)) {
                const linkKey = `${otherAsset.id}-${asset.id}-cloud_service`;
                if (!linkSet.has(linkKey)) {
                  links.push({
                    source: otherAsset.id,
                    target: asset.id,
                    type: 'cloud_service',
                    color: graphColor('--graph-link-service'),
                    label: 'cloud service',
                  });
                  linkSet.add(linkKey);
                }
              }
            }
          });
        });

        setGraphData({ nodes, links });
      } else {
        setGraphData({ nodes: [], links: [] });
      }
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

  const handleNodeClick = useCallback((node) => {
    setNodeDetails(node.asset);
  }, []);

  const handleBackgroundClick = useCallback(() => {
    setNodeDetails(null);
  }, []);

  const currentData = useMemo(() => {
    let filteredNodes = graphData.nodes;
    let filteredLinks = graphData.links;

    if (filterType) {
      filteredNodes = filteredNodes.filter((node) => node.type === filterType);
      const nodeIds = new Set(filteredNodes.map((n) => n.id));
      filteredLinks = filteredLinks.filter(
        (link) => nodeIds.has(link.source.id || link.source) && nodeIds.has(link.target.id || link.target)
      );
    }

    if (searchTerm.trim()) {
      const searchLower = searchTerm.trim().toLowerCase();
      filteredNodes = filteredNodes.filter(
        (node) =>
          String(node.label || '').toLowerCase().includes(searchLower) ||
          String(node.type || '').toLowerCase().includes(searchLower)
      );
      const nodeIds = new Set(filteredNodes.map((n) => n.id));
      filteredLinks = filteredLinks.filter(
        (link) => nodeIds.has(link.source.id || link.source) && nodeIds.has(link.target.id || link.target)
      );
    }

    return { nodes: filteredNodes, links: filteredLinks };
  }, [graphData, filterType, searchTerm]);

  const typeOptions = useMemo(() => {
    const counts = new Map();
    for (const n of graphData.nodes) {
      counts.set(n.type, (counts.get(n.type) || 0) + 1);
    }
    return [
      { value: '', label: 'All asset types' },
      ...Object.entries(ASSET_TYPE_LABELS).map(([key, label]) => ({
        value: key,
        label,
        count: counts.get(key) || 0,
      })),
    ];
  }, [graphData.nodes]);

  const zoomToFit = useCallback(() => {
    if (graphRef.current) {
      graphRef.current.zoomToFit(400);
    }
  }, []);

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
            onQueryChange={setSearchTerm}
            searchPlaceholder="Filter assets..."
            facets={[
              {
                key: 'type',
                label: 'Asset type',
                value: filterType,
                options: typeOptions,
                onChange: setFilterType,
              },
            ]}
            shown={currentData.nodes.length}
            total={graphData.nodes.length}
            noun={{ one: 'asset', many: 'assets' }}
            onClearFilters={() => {
              setFilterType('');
              setSearchTerm('');
            }}
          />
          <div className="af-a5-inline">
            {Object.entries(ASSET_TYPE_LABELS).map(([key, label]) => (
              <span key={key} className="af-a5-inline" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                <span
                  aria-hidden="true"
                  style={{
                    width: '10px',
                    height: '10px',
                    borderRadius: '999px',
                    display: 'inline-block',
                    backgroundColor: ASSET_TYPE_COLORS[key],
                  }}
                />
                {label}
              </span>
            ))}
            <span className="af-a5-hint af-tabular">
              {formatCount(currentData.nodes.length)} nodes &middot; {formatCount(currentData.links.length)} links
            </span>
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
        ) : graphData.nodes.length === 0 ? (
          <div className="af-a6-scroll">
            <EmptyState
              icon="bi-diagram-3"
              title="No attack surface assets yet"
              body="Consolidate company assets first to populate the graph."
            />
          </div>
        ) : (
          <div style={{ display: 'flex', flex: '1 1 auto', minHeight: 0, overflow: 'hidden' }}>
            <div style={{ flex: '1 1 auto', position: 'relative', minWidth: 0 }}>
              <ForceGraph2D
                ref={graphRef}
                graphData={currentData}
                nodeLabel="label"
                nodeColor="color"
                nodeVal="size"
                linkColor="color"
                linkWidth={2}
                linkDirectional={true}
                linkDirectionalArrowLength={6}
                linkDirectionalArrowRelPos={1}
                linkDirectionalParticles={2}
                linkDirectionalParticleSpeed={0.006}
                onNodeClick={handleNodeClick}
                onBackgroundClick={handleBackgroundClick}
                cooldownTicks={200}
                d3AlphaDecay={0.02}
                d3VelocityDecay={0.3}
                linkStrength={0.5}
                nodeStrength={-400}
                chargeStrength={-200}
                nodeCanvasObject={(node, ctx, globalScale) => {
                  const label = node.label;
                  const fontSize = 12 / globalScale;
                  ctx.font = `${fontSize}px Sans-Serif`;
                  const textWidth = ctx.measureText(label).width;
                  const bckgDimensions = [textWidth, fontSize].map((n) => n + fontSize * 0.2);
                  ctx.fillStyle = graphColor('--graph-label-bg');
                  ctx.fillRect(
                    node.x - bckgDimensions[0] / 2,
                    node.y - bckgDimensions[1] / 2,
                    ...bckgDimensions
                  );
                  ctx.textAlign = 'center';
                  ctx.textBaseline = 'middle';
                  ctx.fillStyle = node.color;
                  ctx.fillText(label, node.x, node.y);
                  node.__bckgDimensions = bckgDimensions;
                }}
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
