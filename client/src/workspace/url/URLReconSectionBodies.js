import React from 'react';
import { StatusPill } from '../../components/ui';
import { formatCount } from '../../utils/formatters';
import FlowCardMetric from '../shared/FlowCardMetric';
import { VECTOR_INSERTION_POINTS, insertionPointLabel } from '../shared/threatHelpers';
import URLToolCard from '../shared/URLToolCard';
import { Alert, Button, Card, Col, ProgressBar, Row, Spinner } from 'react-bootstrap';

export function URLStartingPointBody({ ws }) {
  const {
    WAF_POSTURE,
    activeTarget,
    handleOpenExtensionInstallModal,
    handleOpenManualCrawlResultsModal,
    handleOpenTargetUrl,
    handleOpenWAFProbeResultsModal,
    isWAFProbeScanning,
    manualCrawlAdjacentCount,
    manualCrawlAdjacentHostCount,
    manualCrawlAuthHostCount,
    manualCrawlConnected,
    manualCrawlDirectCount,
    setShowWAFProbeConfigModal,
    setWafProbeRunError,
    startWAFProbeScan,
    wafProbeCard,
    wafProbeRunError,
    wafProbeScans,
    wafProbeTargetCount,
  } = ws;
  return (
    <>
<Row className="mb-4 g-3">
                  <Col md={6}>
                    <Card className={`h-100 text-center af-tool-card ${manualCrawlConnected ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="mb-2 fs-6">Manual Crawling</Card.Title>
                        <Card.Text className="small mb-2" style={{ color: 'var(--af-text-secondary)' }}>
                          Manually browse the application to discover authenticated areas, dynamic content, and endpoints that automated tools miss. Navigate as a real user to capture hidden functionality and attack surfaces.
                        </Card.Text>
                        <div className="text-center mb-3">
                          <StatusPill
                            status={manualCrawlConnected ? 'completed' : 'idle'}
                            label={manualCrawlConnected ? 'Actively Recording Session' : 'No Active Recording'}
                          />
                        </div>
                        <div className="mt-auto">
                          <div className="af-metric-grid mb-3 card-metric">
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${manualCrawlDirectCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(manualCrawlDirectCount)}</div>
                              <div className="af-metric-label card-metric-label">Direct Endpoints</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${manualCrawlAdjacentCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(manualCrawlAdjacentCount)}</div>
                              <div className="af-metric-label card-metric-label">Adjacent Endpoints</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${manualCrawlAdjacentHostCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(manualCrawlAdjacentHostCount)}</div>
                              <div className="af-metric-label card-metric-label">Adjacent Hosts</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${manualCrawlAuthHostCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(manualCrawlAuthHostCount)}</div>
                              <div className="af-metric-label card-metric-label">Auth Hosts</div>
                            </div>
                          </div>
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenExtensionInstallModal}>
                              Install Extension
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenManualCrawlResultsModal}>
                              Results
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-scan"
                              onClick={handleOpenTargetUrl}
                              disabled={!activeTarget || !activeTarget.scope_target}
                            >
                              Crawl Target URL
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                  <Col md={6}>
                    <Card className={`h-100 text-center af-tool-card ${isWAFProbeScanning ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="mb-2 fs-6">Routing &amp; WAF Probe</Card.Title>
                        <Card.Text className="small mb-2" style={{ color: 'var(--af-text-secondary)' }}>
                          Characterize how the target routes requests, handles volume, and blocks traffic, then apply the measured limits to every tool in the workflow.
                        </Card.Text>
                        <div className="text-center mt-1 mb-2">
                          {isWAFProbeScanning ? (
                            <div className="d-inline-flex align-items-center gap-2">
                              <StatusPill status="running" label="Probing the target" />
                              <Spinner animation="border" size="sm" />
                            </div>
                          ) : wafProbeCard.topBlocker ? (
                            <div className="text-danger small fw-semibold">
                              <i className="bi bi-exclamation-triangle-fill me-2" aria-hidden="true" />
                              {wafProbeCard.topBlocker}
                            </div>
                          ) : wafProbeCard.state === 'ok' && wafProbeCard.blockers > 0 ? (
                            <div className="text-danger small fw-semibold">
                              <i className="bi bi-exclamation-triangle-fill me-2" aria-hidden="true" />
                              {wafProbeCard.blockers} finding(s) will break your scans
                            </div>
                          ) : wafProbeCard.posture && WAF_POSTURE[wafProbeCard.posture] ? (
                            <div className={`small fw-semibold ${WAF_POSTURE[wafProbeCard.posture].className}`}>
                              <i className={`bi ${WAF_POSTURE[wafProbeCard.posture].icon} me-2`} aria-hidden="true" />
                              {WAF_POSTURE[wafProbeCard.posture].text}
                            </div>
                          ) : (
                            <StatusPill status="idle" label="Never probed" />
                          )}
                        </div>

                        {wafProbeCard.state === 'ok' && (
                          <div className="text-center mb-2 d-flex flex-column gap-1">
                            {wafProbeCard.rateLimited !== null && (
                              <div style={{ fontSize: '0.75rem', color: 'var(--af-text-secondary)' }}>
                                <i className="bi bi-speedometer2 me-2" aria-hidden="true" />
                                {wafProbeCard.rateLimited
                                  ? 'Rate limiting observed under load'
                                  : 'No rate limiting observed under load'}
                                {wafProbeCard.concurrency
                                  ? ` | throughput plateaus at ${wafProbeCard.concurrency} concurrent`
                                  : ''}
                              </div>
                            )}
                            {wafProbeCard.hostRoutingText && (
                              <div style={{ fontSize: '0.75rem', color: 'var(--af-text-secondary)' }}>
                                <i className="bi bi-diagram-3 me-2" aria-hidden="true" />
                                {wafProbeCard.hostRoutingText}
                              </div>
                            )}
                          </div>
                        )}

                        <div className="mt-auto">
                          <div className="af-metric-grid mb-3 card-metric">
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${(wafProbeCard.targetsInFlightRun || wafProbeTargetCount) ? '' : 'is-zero'}`.trim()}>
                                {wafProbeCard.targetsInFlightRun
                                  ? formatCount(wafProbeCard.targetsInFlightRun)
                                  : (wafProbeTargetCount === null ? '-' : formatCount(wafProbeTargetCount))}
                              </div>
                              <div className="af-metric-label card-metric-label">Targets Configured</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${wafProbeCard.targetsScanned ? '' : 'is-zero'}`.trim()}>
                                {wafProbeCard.targetsScanned ? formatCount(wafProbeCard.targetsScanned) : '-'}
                              </div>
                              <div className="af-metric-label card-metric-label">Targets Scanned</div>
                            </div>
                            <div className="af-metric-cell" title={wafProbeCard.rateNote || undefined}>
                              <div className={`af-metric-val ${wafProbeCard.rateMeasured ? '' : 'is-zero'}`.trim()}>
                                {wafProbeCard.rate ? `${wafProbeCard.rate}` : '-'}
                              </div>
                              <div className="af-metric-label card-metric-label">Recommended Req/s</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${wafProbeCard.blockers ? 'is-critical' : 'is-zero'}`.trim()}>
                                {wafProbeCard.state === 'ok' ? formatCount(wafProbeCard.blockers) : '-'}
                              </div>
                              <div className="af-metric-label card-metric-label">Blockers</div>
                              {wafProbeCard.blockers > 0 && (
                                <div style={{ fontSize: '0.68rem', color: 'var(--af-danger-text)' }}>
                                  will break scans
                                </div>
                              )}
                            </div>
                          </div>

                          {wafProbeRunError && (
                            <Alert variant="danger" className="py-1 px-2 mb-2"
                                   style={{ fontSize: '0.75rem' }}
                                   dismissible onClose={() => setWafProbeRunError('')}>
                              {wafProbeRunError}
                            </Alert>
                          )}
                          <div className="af-card-actions">
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-secondary"
                              onClick={() => setShowWAFProbeConfigModal(true)}
                              disabled={!activeTarget || isWAFProbeScanning}
                            >
                              Configure
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-secondary"
                              onClick={handleOpenWAFProbeResultsModal}
                              disabled={!wafProbeScans.some((s) => s?.result)}
                            >
                              Results
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-scan"
                              onClick={() => startWAFProbeScan()}
                              disabled={!activeTarget || isWAFProbeScanning}
                            >
                              <span className="btn-content">
                                {isWAFProbeScanning ? <Spinner animation="border" size="sm" /> : 'Scan'}
                              </span>
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
    </>
  );
}

export function URLRequestFlowsBody({ ws }) {
  const {
    activeTarget,
    detectRun,
    detectRunLive,
    flowCardMetrics,
    handleOpenFlowConfigureModal,
    handleOpenReplayRequestsModal,
    handleOpenRequestFlowBuilderModal,
    handleOpenRequestFlowsModal,
    handleRunDetectFlows,
    renderDetectRunStatus,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col md={12}>
                    <Card className={`h-100 text-center af-tool-card ${detectRunLive ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">Request Flow Replay</Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Every request the crawl recorded, and what you can do with it. Send one back to the target byte for byte, editing it first if you want to. Open the whole flow it belonged to: the navigation, the redirects it followed and the requests the page issued, drawn as one graph you can click through. Chain requests into a flow of your own, passing values from one response into the next. Or go and find the routing the crawl never walked, by sending for it, with whichever verbs you choose - a dry run is there when you want to see what would go out first, and nothing you have excluded or marked out of scope is ever touched.
                        </Card.Text>
                        <div className="mt-auto">
                          <div className="af-metric-grid mb-3 card-metric">
                            <FlowCardMetric
                              metric={flowCardMetrics?.endpoints}
                              label="Endpoints"
                              title="What Detect Flows would send to. Configure changes the selection; scope and your exclusions do the rest."
                              sub={flowCardMetrics?.endpoints?.parts
                                ? `of ${(flowCardMetrics.endpoints.parts.total || 0).toLocaleString()} discovered`
                                : null}
                              sub2={(() => {
                                const p = flowCardMetrics?.endpoints?.parts;
                                if (!p) return null;
                                const held = [
                                  p.deselected ? `${p.deselected.toLocaleString()} deselected` : '',
                                  p.out_of_scope ? `${p.out_of_scope.toLocaleString()} out of scope` : '',
                                  p.excluded ? `${p.excluded.toLocaleString()} excluded` : '',
                                ].filter(Boolean);
                                return held.length ? held.join(', ') : null;
                              })()}
                            />
                            <FlowCardMetric
                              metric={flowCardMetrics?.flows}
                              label="Flows"
                              title="Reconstructed from the captures this target has recorded."
                              sub={flowCardMetrics?.flows?.parts
                                && (flowCardMetrics.flows.parts.active || flowCardMetrics.flows.parts.both)
                                ? `${flowCardMetrics.flows.parts.active || 0} active, ${flowCardMetrics.flows.parts.both || 0} both`
                                : null}
                            />
                            <FlowCardMetric
                              metric={flowCardMetrics?.built_flows}
                              label="Built Flows"
                              title="Assembled by hand in the Request Flow Builder."
                              sub={flowCardMetrics?.built_flows?.parts
                                ? `${(flowCardMetrics.built_flows.parts.steps || 0).toLocaleString()} steps`
                                : null}
                            />
                            <FlowCardMetric
                              metric={flowCardMetrics?.versions}
                              label="Edits"
                              title="Saved edits of recorded requests in the repeater. The recordings themselves are variants, opened from the sitemap."
                              sub={flowCardMetrics?.versions?.parts
                                ? `of ${(flowCardMetrics.versions.parts.total || 0).toLocaleString()} saved`
                                : null}
                            />
                          </div>
                          <div
                            className="mb-2 d-flex flex-column justify-content-center"
                            style={{ minHeight: '36px' }}
                          >
                            {detectRun && renderDetectRunStatus()}
                          </div>
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenReplayRequestsModal} disabled={!activeTarget}>
                              Replay Requests
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenFlowConfigureModal} disabled={!activeTarget}>
                              Configure
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenRequestFlowBuilderModal} disabled={!activeTarget}>
                              Request Flow Builder
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenRequestFlowsModal} disabled={!activeTarget}>
                              Request Flows
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-scan"
                              onClick={handleRunDetectFlows}
                              disabled={!activeTarget || detectRunLive}
                              title="Send for the routing the crawl never walked, using the verbs and guards saved in Configure. Configure it first if you have not."
                            >
                              {detectRunLive
                                ? <><Spinner as="span" animation="border" size="sm" className="me-1" />Detecting</>
                                : 'Detect Flows'}
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
    </>
  );
}

export function URLAuthenticationBody({ ws }) {
  const {
    activeTarget,
    authFlowCounts,
    handleOpenManageSessionsModal,
    handleOpenManualAuthFlowModal,
    handleOpenRecordAuthFlowsModal,
    handleOpenRefreshSessionModal,
    handleOpenSessionInvestigateModal,
    sessionTokenCounts,
    sessionTtl,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col md={12}>
                    <Card className="h-100 text-center af-tool-card" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">Authentication</Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Record a real authentication against the target with the browser extension, or write the requests out by hand, then keep the session tokens those flows produce. Link a token to the login flow that issues it and the framework can re-mint it when the session dies instead of quietly testing a login wall; for a session with no replayable flow, refresh it by pasting a fresh value.
                        </Card.Text>
                        <div className="mt-auto">
                          <div className="af-metric-grid mb-3 card-metric">
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${(authFlowCounts.total ?? 0) > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(authFlowCounts.total ?? 0)}</div>
                              <div className="af-metric-label card-metric-label">Auth Flows</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${(authFlowCounts.recorded ?? 0) > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(authFlowCounts.recorded ?? 0)}</div>
                              <div className="af-metric-label card-metric-label">Recorded</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${(sessionTokenCounts.total ?? 0) > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(sessionTokenCounts.total ?? 0)}</div>
                              <div className="af-metric-label card-metric-label">Session Tokens</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${
                                (sessionTokenCounts.active ?? 0) === 0
                                  ? 'is-zero'
                                  : (sessionTokenCounts.expired ?? 0) >= (sessionTokenCounts.active ?? 0)
                                    ? 'is-warning'
                                    : ''
                              }`.trim()}>
                                {formatCount(sessionTokenCounts.active ?? 0)}
                              </div>
                              <div className="af-metric-label card-metric-label">Active</div>
                              {(sessionTokenCounts.expired ?? 0) > 0 && (
                                <div style={{ fontSize: '0.68rem', color: 'var(--af-danger-text)' }}>
                                  {(sessionTokenCounts.expired ?? 0) >= (sessionTokenCounts.active ?? 0)
                                    ? 'all expired - refresh'
                                    : `${formatCount(sessionTokenCounts.expired)} expired`}
                                </div>
                              )}
                            </div>
                            <div className="af-metric-cell" title={sessionTtl.explain || ''}>
                              <div className={`af-metric-val ${sessionTtl.known ? '' : 'is-zero'}`.trim()} style={!sessionTtl.known ? { fontSize: '1rem' } : undefined}>
                                {sessionTtl.value}
                              </div>
                              <div className="af-metric-label card-metric-label">Session TTL</div>
                              {sessionTtl.detail && (
                                <div style={{ fontSize: '0.68rem', color: 'var(--af-text-tertiary)' }}>
                                  {sessionTtl.detail}
                                </div>
                              )}
                            </div>
                          </div>
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenRecordAuthFlowsModal} disabled={!activeTarget}>
                              Record Auth Flows
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenManualAuthFlowModal} disabled={!activeTarget}>
                              Manual Auth Flows
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenManageSessionsModal} disabled={!activeTarget}>
                              Manage Sessions
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenSessionInvestigateModal} disabled={!activeTarget}>
                              Investigate
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-scan" onClick={handleOpenRefreshSessionModal} disabled={!activeTarget}>
                              Refresh Session
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
    </>
  );
}

export function URLAuthorizationBody({ ws }) {
  const {
    activeTarget,
    authzCounts,
    handleOpenClientIdentityModal,
    handleOpenDiscretionaryAccessModal,
    handleOpenPolicyAccessModal,
    handleOpenRoleAccessModal,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col md={12}>
                    <Card className="h-100 text-center af-tool-card" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">Authorization</Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Model how this application decides who may do what, so later testing knows what should have been refused. Identity patterns record how the server works out who is asking and how much of that the caller controls; the three access-control sections record the rules the application claims to enforce.
                        </Card.Text>
                        <div className="mt-auto">
                          <div className="af-metric-grid mb-3 card-metric">
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${(authzCounts.parameter ?? 0) > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(authzCounts.parameter ?? 0)}</div>
                              <div className="af-metric-label card-metric-label">Attacker-Controlled IDs</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${(authzCounts.patterns ?? 0) > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(authzCounts.patterns ?? 0)}</div>
                              <div className="af-metric-label card-metric-label">Identity Patterns</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${(authzCounts.rules ?? 0) > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(authzCounts.rules ?? 0)}</div>
                              <div className="af-metric-label card-metric-label">Access Rules Modelled</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${(authzCounts.forbidden ?? 0) > 0 ? 'is-critical' : 'is-zero'}`.trim()}>{formatCount(authzCounts.forbidden ?? 0)}</div>
                              <div className="af-metric-label card-metric-label">Forbidden Actions</div>
                            </div>
                          </div>
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenClientIdentityModal} disabled={!activeTarget}>
                              Client Identity Patterns
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenPolicyAccessModal} disabled={!activeTarget}>
                              Policy-Based Access Controls
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenRoleAccessModal} disabled={!activeTarget}>
                              Role-Based Access Controls
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenDiscretionaryAccessModal} disabled={!activeTarget}>
                              Discretionary Access Controls
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
    </>
  );
}

export function URLArchiveJsMiningBody({ ws }) {
  const {
    archiveHostCounts,
    handleOpenGAUURLResultsModal,
    handleOpenLinkFinderURLResultsModal,
    handleOpenWaybackURLsResultsModal,
    isGAUURLScanning,
    isLinkFinderURLScanning,
    isWaybackURLsScanning,
    linkFinderJS,
    mostRecentGAUURLScanStatus,
    mostRecentLinkFinderURLScanStatus,
    mostRecentWaybackURLsScanStatus,
    setCrawlerConfigTool,
    startGAUURLScan,
    startLinkFinderURLScan,
    startWaybackURLsScan,
    toolEndpointCounts,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  {[
                    {
                      name: 'Waybackurls',
                      link: 'https://github.com/tomnomnom/waybackurls',
                      description: 'Fetch every URL the Wayback Machine knows about. Configure which hosts it asks about: by default the direct host and every in-scope adjacent host, queried one at a time. Queries the archive, never the target.',
                      isActive: true,
                      status: mostRecentWaybackURLsScanStatus,
                      isScanning: isWaybackURLsScanning,
                      onScan: startWaybackURLsScan,
                      onResults: handleOpenWaybackURLsResultsModal,
                      onConfig: () => setCrawlerConfigTool('waybackurls'),
                      secondaryLabel: 'Scan Targets',
                      secondaryCount: (archiveHostCounts.waybackurls
                        ? `${archiveHostCounts.waybackurls.selected} / ${archiveHostCounts.waybackurls.total}`
                        : '-'),
                      resultCount: toolEndpointCounts['waybackurls']?.total ?? 0,
                      resultLabel: 'Endpoints'
                    },
                    {
                      name: 'LinkFinder',
                      link: 'https://github.com/GerbenJavado/LinkFinder',
                      description: 'Reads crawled JS files',
                      isActive: true,
                      status: mostRecentLinkFinderURLScanStatus,
                      isScanning: isLinkFinderURLScanning,
                      onScan: startLinkFinderURLScan,
                      onResults: handleOpenLinkFinderURLResultsModal,
                      onConfig: () => setCrawlerConfigTool('linkfinder'),
                      secondaryLabel: 'JS Files',
                      // scanned / available, not available alone. LinkFinder reads discovered
                      // JavaScript by default but stops at maxJsFiles and never says so, so the
                      // ratio is the only place the truncation shows.
                      secondaryCount: (linkFinderJS
                        ? `${linkFinderJS.scanned} / ${linkFinderJS.available}`
                        : '-'),
                      resultCount: toolEndpointCounts['linkfinder']?.total ?? 0,
                      resultLabel: 'Endpoints'
                    },
                    {
                      name: 'GAU',
                      link: 'https://github.com/lc/gau',
                      description: 'Get All URLs - Fetch known URLs from AlienVault\'s OTX, Wayback Machine, and Common Crawl. Queries archives, never the target.',
                      isActive: true,
                      status: mostRecentGAUURLScanStatus,
                      isScanning: isGAUURLScanning,
                      onScan: startGAUURLScan,
                      onResults: handleOpenGAUURLResultsModal,
                      onConfig: () => setCrawlerConfigTool('gau'),
                      secondaryLabel: 'Scan Targets',
                      secondaryCount: (archiveHostCounts.gau
                        ? `${archiveHostCounts.gau.selected} / ${archiveHostCounts.gau.total}`
                        : '-'),
                      resultCount: toolEndpointCounts['gau']?.total ?? 0,
                      resultLabel: 'Endpoints'
                    }
                  ].map((tool) => (
                    <URLToolCard key={tool.name} tool={tool} />
                  ))}
                </Row>
    </>
  );
}

export function URLLiveCrawlingBody({ ws }) {
  const {
    archiveHostCounts,
    handleOpenGoSpiderURLResultsModal,
    handleOpenKatanaURLResultsModal,
    isGoSpiderURLScanning,
    isKatanaURLScanning,
    mostRecentGoSpiderURLScanStatus,
    mostRecentKatanaURLScanStatus,
    setCrawlerConfigTool,
    startGoSpiderURLScan,
    startKatanaURLScan,
    toolEndpointCounts,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  {[
                    {
                      name: 'Katana',
                      link: 'https://github.com/projectdiscovery/katana',
                      description: 'A next-generation crawling and spidering framework for discovering URLs and endpoints. Every request hits the target, so pace it with the probe.',
                      isActive: true,
                      status: mostRecentKatanaURLScanStatus,
                      isScanning: isKatanaURLScanning,
                      onScan: startKatanaURLScan,
                      onResults: handleOpenKatanaURLResultsModal,
                      onConfig: () => setCrawlerConfigTool('katana'),
                      secondaryLabel: 'Scan Targets',
                      secondaryCount: (archiveHostCounts.katana
                        ? `${archiveHostCounts.katana.selected} / ${archiveHostCounts.katana.total}`
                        : '-'),
                      resultCount: toolEndpointCounts['katana']?.total ?? 0,
                      resultLabel: 'Endpoints'
                    },
                    {
                      name: 'GoSpider',
                      link: 'https://github.com/jaeles-project/gospider',
                      description: 'Fast Go-based web crawler for large-scale link enumeration with concurrent crawling and third-party source integration.',
                      isActive: true,
                      status: mostRecentGoSpiderURLScanStatus,
                      isScanning: isGoSpiderURLScanning,
                      onScan: startGoSpiderURLScan,
                      onResults: handleOpenGoSpiderURLResultsModal,
                      onConfig: () => setCrawlerConfigTool('gospider'),
                      secondaryLabel: 'Scan Targets',
                      secondaryCount: (archiveHostCounts.gospider
                        ? `${archiveHostCounts.gospider.selected} / ${archiveHostCounts.gospider.total}`
                        : '-'),
                      resultCount: toolEndpointCounts['gospider']?.total ?? 0,
                      resultLabel: 'Endpoints'
                    }
                  ].map((tool) => (
                    <URLToolCard key={tool.name} tool={tool} />
                  ))}
                </Row>
    </>
  );
}

export function URLEndpointsBody({ ws }) {
  const {
    activeTarget,
    consolidatedEndpointCount,
    endpointScanProgress,
    endpointScanRun,
    endpointWorkflowError,
    handleCancelEndpointScan,
    handleConsolidateEndpoints,
    handleInvestigateEndpoints,
    handleOpenEndpointScanResultsModal,
    handleOpenManageEndpointsModal,
    isConsolidatingEndpoints,
    isEndpointScanRunning,
    setEndpointWorkflowError,
    verdictCount,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col md={12}>
                    <Card className={`h-100 text-center af-tool-card ${isConsolidatingEndpoints || isEndpointScanRunning ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">Consolidate Endpoints</Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Fold everything the crawlers, the archives and the manual crawl found into one list of unique endpoint and verb combinations. Investigate then runs both halves as one scan: it validates each endpoint against a control taken from its own directory to separate real pages from the target's catch-all, then gathers detail on everything validation did not rule out.
                        </Card.Text>

                        {endpointWorkflowError && (
                          <Alert variant="warning" className="py-2 small text-start mb-2"
                                 dismissible onClose={() => setEndpointWorkflowError('')}>
                            {endpointWorkflowError}
                          </Alert>
                        )}

                        <div className="mt-auto">
                          {(() => {
                            const validN = verdictCount('valid');
                            const unverifiedN = verdictCount('unverified');
                            const ruledOutN = verdictCount('ruled_out');
                            return (
                              <div className="af-metric-grid mb-3 card-metric">
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${consolidatedEndpointCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(consolidatedEndpointCount)}</div>
                                  <div className="af-metric-label card-metric-label">Endpoints</div>
                                </div>
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${validN > 0 ? 'is-success' : 'is-zero'}`.trim()}>{formatCount(validN)}</div>
                                  <div className="af-metric-label card-metric-label">Valid</div>
                                </div>
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${unverifiedN > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(unverifiedN)}</div>
                                  <div className="af-metric-label card-metric-label">Unverified</div>
                                </div>
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${ruledOutN > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(ruledOutN)}</div>
                                  <div className="af-metric-label card-metric-label">Ruled Out</div>
                                </div>
                              </div>
                            );
                          })()}

                          {isEndpointScanRunning && (
                            <div className="mb-3">
                              <div className="d-flex justify-content-between align-items-center mb-1">
                                <span className="small" style={{ color: 'var(--af-text-secondary)' }}>
                                  {endpointScanProgress?.label || 'Starting...'}
                                </span>
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  className="af-btn-cancel-scan py-0 px-2"
                                  style={{ fontSize: '0.75rem' }}
                                  onClick={handleCancelEndpointScan}
                                >
                                  Cancel
                                </Button>
                              </div>
                              <ProgressBar
                                now={endpointScanProgress?.measured ? endpointScanProgress.pct : 8}
                                variant="danger"
                                style={{ height: '7px', backgroundColor: 'var(--af-surface-raised)' }}
                                animated
                              />
                            </div>
                          )}

                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary"
                              onClick={handleConsolidateEndpoints}
                              disabled={!activeTarget || isConsolidatingEndpoints || isEndpointScanRunning}>
                              <span className="btn-content">
                                {isConsolidatingEndpoints ? <Spinner animation="border" size="sm" /> : 'Consolidate'}
                              </span>
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary"
                              onClick={handleOpenManageEndpointsModal}
                              disabled={!activeTarget}>
                              Manage Endpoints
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary"
                              onClick={handleOpenEndpointScanResultsModal}
                              disabled={!activeTarget || !endpointScanRun}>
                              Results
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-scan"
                              onClick={() => handleInvestigateEndpoints()}
                              disabled={!activeTarget || isEndpointScanRunning || isConsolidatingEndpoints || consolidatedEndpointCount === 0}>
                              <span className="btn-content">
                                {isEndpointScanRunning ? <Spinner animation="border" size="sm" /> : 'Investigate'}
                              </span>
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
    </>
  );
}

export function URLHiddenVectorsChunkingBody({ ws }) {
  const {
    activeTarget,
    handleOpenArjunConfigModal,
    handleOpenArjunResultsModal,
    handleOpenX8ConfigModal,
    handleOpenX8ResultsModal,
    isArjunScanning,
    isX8Scanning,
    mostRecentArjunScan,
    mostRecentArjunScanStatus,
    mostRecentX8Scan,
    mostRecentX8ScanStatus,
    paramScanProgressLabel,
    paramTargetCounts,
    startArjunScan,
    startX8Scan,
  } = ws;
  return (
    <>
<Row className="mb-4 g-3">
                  <Col md={6}>
                    <Card className={`h-100 text-center af-tool-card ${isArjunScanning ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '250px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="mb-2 fs-6">
                          <a href="https://github.com/s0md3v/Arjun" className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                            Arjun
                          </a>
                        </Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Brute-forces hidden HTTP parameters (GET/POST/JSON/XML) using a large built-in wordlist. Fast and accurate.
                        </Card.Text>
                        <div className="mt-auto">
                          <div className="af-metric-grid mb-3 card-metric">
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${paramTargetCounts.arjun?.enabled ? '' : 'is-zero'}`.trim()}>
                                {paramTargetCounts.arjun
                                  ? `${formatCount(paramTargetCounts.arjun.enabled)}/${formatCount(paramTargetCounts.arjun.total)}`
                                  : '-'}
                              </div>
                              <div className="af-metric-label card-metric-label">Targets Enabled</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${(mostRecentArjunScan?.parameters_found || 0) > 0 ? '' : 'is-zero'}`.trim()}>
                                {formatCount(mostRecentArjunScan?.parameters_found || 0)}
                              </div>
                              <div className="af-metric-label card-metric-label">Parameters Found</div>
                            </div>
                          </div>
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenArjunConfigModal} disabled={!activeTarget}>
                              Config
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenArjunResultsModal} disabled={!activeTarget || mostRecentArjunScanStatus !== 'success'}>
                              Results
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-scan" onClick={startArjunScan} disabled={!activeTarget || isArjunScanning}>
                              <span className="btn-content">
                                {isArjunScanning ? (
                                  <><Spinner animation="border" size="sm" className="me-1" />{paramScanProgressLabel(mostRecentArjunScan)}</>
                                ) : 'Scan'}
                              </span>
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>

                  <Col md={6}>
                    <Card className={`h-100 text-center af-tool-card ${isX8Scanning ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '250px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="mb-2 fs-6">
                          <a href="https://github.com/Sh1Yo/x8" className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                            x8
                          </a>
                        </Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Rust parameter fuzzer that injects candidates into the query, body, headers or cookies, learns the target's normal response variation, then bisects a batch to find which parameter caused a difference.
                        </Card.Text>
                        <div className="mt-auto">
                          <div className="af-metric-grid mb-3 card-metric">
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${paramTargetCounts.x8?.enabled ? '' : 'is-zero'}`.trim()}>
                                {paramTargetCounts.x8
                                  ? `${formatCount(paramTargetCounts.x8.enabled)}/${formatCount(paramTargetCounts.x8.total)}`
                                  : '-'}
                              </div>
                              <div className="af-metric-label card-metric-label">Targets Enabled</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${(mostRecentX8Scan?.parameters_found || 0) > 0 ? '' : 'is-zero'}`.trim()}>
                                {formatCount(mostRecentX8Scan?.parameters_found || 0)}
                              </div>
                              <div className="af-metric-label card-metric-label">Parameters Found</div>
                            </div>
                          </div>
                          {!isX8Scanning && mostRecentX8ScanStatus === 'partial' && (
                            <div className="small text-center mb-2" style={{ color: 'var(--af-warning-text)' }}>
                              Some passes failed
                            </div>
                          )}
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenX8ConfigModal} disabled={!activeTarget}>
                              Config
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-secondary"
                              onClick={handleOpenX8ResultsModal}
                              disabled={!activeTarget || !mostRecentX8Scan ||
                                mostRecentX8ScanStatus === 'pending' ||
                                mostRecentX8ScanStatus === 'running'}
                            >
                              Results
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-scan" onClick={startX8Scan} disabled={!activeTarget || isX8Scanning}>
                              <span className="btn-content">
                                {isX8Scanning ? (
                                  <><Spinner animation="border" size="sm" className="me-1" />{paramScanProgressLabel(mostRecentX8Scan)}</>
                                ) : 'Scan'}
                              </span>
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
    </>
  );
}

export function URLHiddenVectorsBruteForceBody({ ws }) {
  const {
    activeTarget,
    ffufFindingCount,
    ffufFlowSteps,
    ffufNotableCount,
    ffufRun,
    handleOpenFFUFConfigModal,
    handleOpenFFUFSettingsModal,
    handleOpenFFUFURLResultsModal,
    isFFUFRunning,
    startFFUFFlow,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col md={12}>
                    <Card className={`h-100 text-center af-tool-card ${isFFUFRunning ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '250px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">
                          <a href="https://github.com/ffuf/ffuf" className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                            FFUF
                          </a>
                        </Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Fast web fuzzer written in Go. Brute force endpoints, parameters, directories, and more with custom wordlists and extensive filtering options.
                        </Card.Text>
                        <div className="mt-auto">
                          {(() => {
                            const ffufDisplay = ffufNotableCount === null ? (ffufFindingCount ?? 0) : ffufNotableCount;
                            return (
                              <div className="af-metric-grid mb-3 card-metric">
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${ffufFlowSteps.enabled > 0 ? '' : 'is-zero'}`.trim()}>
                                    {ffufFlowSteps.total > 0
                                      ? `${formatCount(ffufFlowSteps.enabled)}/${formatCount(ffufFlowSteps.total)}`
                                      : '-'}
                                  </div>
                                  <div className="af-metric-label card-metric-label">Scans Enabled</div>
                                </div>
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${ffufDisplay > 0 ? '' : 'is-zero'}`.trim()}>
                                    {formatCount(ffufDisplay)}
                                  </div>
                                  <div className="af-metric-label card-metric-label">
                                    {ffufNotableCount !== null && ffufNotableCount !== ffufFindingCount
                                      ? `Worth Review (${formatCount(ffufFindingCount)} stored)`
                                      : 'Findings'}
                                  </div>
                                </div>
                              </div>
                            );
                          })()}

                          {isFFUFRunning && (
                            <div className="mb-3 text-start">
                              <div className="d-flex justify-content-between align-items-baseline">
                                <span className="small">
                                  {ffufRun?.steps_total
                                    ? `Scan ${Math.min((ffufRun.steps_done || 0) + 1, ffufRun.steps_total)} of ${ffufRun.steps_total}`
                                    : 'Starting'}
                                </span>
                                <span className="af-mono" style={{ fontSize: '0.75rem', color: 'var(--af-text-secondary)' }}>
                                  {ffufRun?.findings_new > 0 ? `${formatCount(ffufRun.findings_new)} new` : ''}
                                </span>
                              </div>
                              {ffufRun?.current_step && (
                                <div className="text-truncate af-mono"
                                  style={{ fontSize: '0.72rem', color: 'var(--af-text-tertiary)' }}
                                  title={`${ffufRun.current_step.name} on ${ffufRun.current_step.host}`}>
                                  {ffufRun.current_step.name || 'unnamed step'}
                                  {ffufRun.current_step.host ? ` on ${ffufRun.current_step.host}` : ''}
                                </div>
                              )}
                              <div className="progress mt-1" style={{ height: '5px', backgroundColor: 'var(--af-surface-raised)' }}>
                                <div className="progress-bar bg-danger"
                                  style={{
                                    width: `${ffufRun?.steps_total
                                      ? Math.round(((ffufRun.steps_done || 0) / ffufRun.steps_total) * 100)
                                      : 0}%`,
                                  }} />
                              </div>
                            </div>
                          )}

                          {!isFFUFRunning && ffufRun && ffufRun.steps_blocked > 0 && (
                            <div className="small text-center mb-2" style={{ color: 'var(--af-danger-text)' }}>
                              {ffufRun.steps_blocked} step(s) were refused before the last run started
                            </div>
                          )}
                          {!isFFUFRunning && ffufRun && ffufRun.status === 'error' && (
                            <div className="small text-center mb-2" style={{ color: 'var(--af-danger-text)' }}>Last run failed</div>
                          )}
                          {!isFFUFRunning && ffufRun && ffufRun.status === 'cancelled' && (
                            <div className="small text-center mb-2" style={{ color: 'var(--af-text-secondary)' }}>
                              Last run was cancelled
                            </div>
                          )}

                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenFFUFSettingsModal} disabled={!activeTarget}>
                              Settings
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenFFUFConfigModal} disabled={!activeTarget}>
                              Configure
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenFFUFURLResultsModal} disabled={!activeTarget}>
                              Results
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-scan" onClick={startFFUFFlow} disabled={!activeTarget || isFFUFRunning}>
                              <span className="btn-content">
                                {isFFUFRunning ? <Spinner animation="border" size="sm" /> : 'Scan'}
                              </span>
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
    </>
  );
}

export function URLAttackVectorsBody({ ws }) {
  const {
    activeTarget,
    attackVectorCounts,
    attackVectorCoverage,
    attackVectorReflection,
    attackVectorReflectionError,
    handleAddAttackVectorManually,
    handleCancelReflectionProbe,
    handleCancelTriageRun,
    handleConsolidateAttackVectors,
    handleOpenAttackVectorConfigureModal,
    handleOpenPointersModal,
    handleOpenUniqueAttackVectorsModal,
    handleProbeReflection,
    isConsolidatingAttackVectors,
    isProbingReflection,
    setShowTriageRunModal,
    triageLine,
    triageRunError,
    triageRunStatus,
    triageRunning,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col md={12}>
                    <Card className={`h-100 text-center af-tool-card ${isConsolidatingAttackVectors || isProbingReflection || triageRunning ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">Consolidate Attack Vectors</Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          An attack vector is one request carrying user-controlled input the application
                          actually processes: a verb, a host, a path, the parameters in play, and the
                          single place a payload goes. Consolidate folds everything the crawls, the
                          archives, Arjun, x8 and FFUF found into one list of unique vectors to test.
                          Investigate then sends a canary through each one and records what came
                          back, so the scanners can be aimed at the vectors that already put your
                          input into a response.
                        </Card.Text>
                        <div className="mt-auto">
                          {attackVectorCoverage && (
                            <div className="af-metric-grid mb-3 card-metric">
                              <div className="af-metric-cell">
                                <div className={`af-metric-val ${attackVectorCounts.total > 0 ? '' : 'is-zero'}`.trim()}>
                                  {formatCount(attackVectorCounts.total ?? 0)}
                                </div>
                                <div className="af-metric-label card-metric-label">Total</div>
                              </div>
                              {Array.from(new Set([
                                ...(attackVectorCoverage.points || []),
                                ...VECTOR_INSERTION_POINTS,
                              ])).map((point) => {
                                const n = (attackVectorCoverage.by_insertion_point || {})[point] ?? 0;
                                const candidates = ((attackVectorReflection || {}).grades_by_point
                                  || {})[point] || {};
                                const high = candidates.xss_candidate_high ?? 0;
                                const chain = candidates.xss_candidate_chain ?? 0;
                                const low = candidates.xss_candidate_low ?? 0;
                                const reflecting = high + chain + low;
                                return (
                                  <div className="af-metric-cell" key={point}>
                                    <div
                                      className={`af-metric-val ${reflecting > 0 ? 'is-critical card-metric-candidate' : (n > 0 ? '' : 'is-zero')}`.trim()}
                                      title={reflecting > 0
                                        ? `${reflecting} vector(s) here reflect a payload back unencoded. Open the results for the grade.`
                                        : undefined}>
                                      {formatCount(n)}
                                    </div>
                                    <div className="af-metric-label card-metric-label">
                                      {insertionPointLabel(point)}
                                    </div>
                                  </div>
                                );
                              })}
                            </div>
                          )}
                          {attackVectorReflectionError && (
                            <Alert variant="warning" className="py-2 small mb-3">
                              {attackVectorReflectionError}
                            </Alert>
                          )}
                          {attackVectorReflection && isProbingReflection && (
                            <div className="small text-center mb-3 d-flex align-items-center justify-content-center gap-2 flex-wrap" style={{ color: 'var(--af-text-secondary)' }}>
                              <Spinner animation="border" size="sm" />
                              <span>
                                {attackVectorReflection.cancelling
                                  ? 'Cancelling'
                                  : attackVectorReflection.phase === 'passive'
                                    ? 'Reading stored responses'
                                    : 'Probing'}
                                {!attackVectorReflection.cancelling
                                  && attackVectorReflection.phase !== 'passive'
                                  && attackVectorReflection.progress
                                  ? ` ${formatCount(attackVectorReflection.progress.done ?? 0)} of ${formatCount(attackVectorReflection.progress.total ?? 0)}`
                                  : ''}
                              </span>
                              {!attackVectorReflection.cancelling && (
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  className="af-btn-cancel-scan py-0 px-2"
                                  style={{ fontSize: '0.75rem' }}
                                  onClick={handleCancelReflectionProbe}
                                >
                                  Cancel
                                </Button>
                              )}
                            </div>
                          )}
                          {triageRunError && (
                            <Alert variant="warning" className="py-2 small mb-3">
                              {triageRunError}
                            </Alert>
                          )}
                          {triageLine && (
                            <div className="small text-center mb-3 d-flex align-items-center justify-content-center gap-2 flex-wrap"
                              style={{ color: triageLine.unknown ? 'var(--af-warning-text)' : 'var(--af-text-secondary)' }}>
                              {triageLine.running && <Spinner animation="border" size="sm" />}
                              <span>{triageLine.text}</span>
                              <Button variant="link"
                                className="p-0 small align-baseline"
                                style={{ color: 'var(--af-info-icon)' }}
                                data-triage-open="1"
                                onClick={() => setShowTriageRunModal(true)}
                                disabled={!activeTarget}>
                                Triage Coverage
                              </Button>
                              {triageRunning && !(triageRunStatus && triageRunStatus.cancelling) && (
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  className="af-btn-cancel-scan py-0 px-2"
                                  style={{ fontSize: '0.75rem' }}
                                  onClick={handleCancelTriageRun}
                                >
                                  Cancel
                                </Button>
                              )}
                            </div>
                          )}
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary"
                              onClick={handleConsolidateAttackVectors}
                              disabled={!activeTarget || isConsolidatingAttackVectors}>
                              <span className="btn-content">
                                {isConsolidatingAttackVectors ? <Spinner animation="border" size="sm" /> : 'Consolidate'}
                              </span>
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary"
                              onClick={handleOpenAttackVectorConfigureModal}
                              disabled={!activeTarget}>
                              Configure
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary"
                              onClick={handleAddAttackVectorManually} disabled={!activeTarget}>
                              Add Manually
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary"
                              onClick={handleOpenUniqueAttackVectorsModal} disabled={!activeTarget}>
                              Unique Attack Vectors
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary"
                              onClick={handleOpenPointersModal} disabled={!activeTarget}>
                              Pointers
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-scan"
                              onClick={handleProbeReflection}
                              disabled={!activeTarget || isProbingReflection || isConsolidatingAttackVectors}
                              title="Three passes. Passive reads the requests and responses the crawl already stored and records every input whose value comes back, sending nothing. Active sends one canary per input on the SAFE verbs only; POST, PUT, PATCH and DELETE are never sent, and a body input is answered from the stored exchange instead. The classifier pass then probes each input for the attack classes enabled on the Configure tab, and it does not send a mutating (state-changing) request unless you raise the mutating allowance on the Configure tab, which is zero by default. Use the Configure tab to narrow which endpoints are in scope.">
                              <span className="btn-content">
                                {isProbingReflection ? <Spinner animation="border" size="sm" /> : 'Investigate'}
                              </span>
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
    </>
  );
}
