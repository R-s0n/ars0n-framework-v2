import React from 'react';
import { StatusPill } from '../../components/ui';
import { formatCount } from '../../utils/formatters';
import { getHttpxResultsCount } from '../../utils/scanMetrics';
import { Alert, Button, Card, Col, ProgressBar, Row, Spinner } from 'react-bootstrap';

export function WildcardActiveEnumerationBody({ ws }) {
  const {
    amassElapsed,
    amassScanRunning,
    cloudDomains,
    dnsRecords,
    getResultLength,
    handleOpenCloudDomainsModal,
    handleOpenDNSRecordsModal,
    handleOpenInfraModal,
    handleOpenRawResultsModal,
    handleOpenScanHistoryModal,
    handleOpenSubdomainsModal,
    isScanning,
    mostRecentAmassScanStatus,
    scanHistory,
    setWildcardConfigTool,
    startAmassScan,
    subdomains,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col>
                    <Card className={`af-tool-card ${amassScanRunning ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '250px' }}>
                      <Card.Body className="d-flex flex-column justify-content-between">
                        <div>
                          <div className="d-flex align-items-center justify-content-between flex-wrap gap-2 mb-2">
                            <div className="flex-grow-1 text-center">
                              <Card.Title className="fs-4 mb-1">
                                <a href="https://github.com/OWASP/Amass" className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                                  Amass Enum
                                </a>
                              </Card.Title>
                              <Card.Text className="small mb-2" style={{ color: 'var(--af-text-secondary)' }}>
                                A powerful subdomain enumeration and OSINT tool for in-depth reconnaissance.
                              </Card.Text>
                              <div className="d-inline-flex align-items-center gap-2">
                                <StatusPill
                                  status={amassScanRunning ? 'running' : 'idle'}
                                  label={amassScanRunning ? (amassElapsed ? `Scan Running (${amassElapsed})` : 'Scan Running') : 'No Scan Running'}
                                />
                                {amassScanRunning && <Spinner animation="border" size="sm" />}
                              </div>
                            </div>
                          </div>

                          <div className="af-metric-grid mt-3 mb-3 card-metric">
                            {(() => {
                              const totalRes = getResultLength(scanHistory[scanHistory.length - 1]) || 0;
                              return (
                                <>
                                  <div className="af-metric-cell">
                                    <div className={`af-metric-val ${totalRes > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(totalRes)}</div>
                                    <div className="af-metric-label card-metric-label">Total Results</div>
                                  </div>
                                  <div className="af-metric-cell">
                                    <div className={`af-metric-val ${cloudDomains.length > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(cloudDomains.length || 0)}</div>
                                    <div className="af-metric-label card-metric-label">Cloud Domains</div>
                                  </div>
                                  <div className="af-metric-cell">
                                    <div className={`af-metric-val ${subdomains.length > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(subdomains.length || 0)}</div>
                                    <div className="af-metric-label card-metric-label">Subdomains</div>
                                  </div>
                                  <div className="af-metric-cell">
                                    <div className={`af-metric-val ${dnsRecords.length > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(dnsRecords.length || 0)}</div>
                                    <div className="af-metric-label card-metric-label">DNS Records</div>
                                  </div>
                                </>
                              );
                            })()}
                          </div>
                        </div>
                        <div className="af-card-actions mt-2">
                          <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenScanHistoryModal}>History</Button>
                          <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={() => setWildcardConfigTool({ key: 'amass', name: 'Amass' })}>Configure</Button>
                          <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenRawResultsModal}>Raw Results</Button>
                          <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenInfraModal}>Infrastructure</Button>
                          <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenDNSRecordsModal}>DNS Records</Button>
                          <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenSubdomainsModal}>Subdomains</Button>
                          <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenCloudDomainsModal}>Cloud Domains</Button>
                          <Button
                            variant="secondary"
                            size="sm"
                            className="af-btn-scan"
                            onClick={startAmassScan}
                            disabled={isScanning || mostRecentAmassScanStatus === "pending"}
                          >
                            <span className="btn-content">
                              {isScanning || mostRecentAmassScanStatus === "pending" ? (
                                <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                              ) : 'Scan'}
                            </span>
                          </Button>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
    </>
  );
}

export function WildcardSubdomainScrapingBody({ ws }) {
  const {
    handleOpenAssetfinderResultsModal,
    handleOpenCTLResultsModal,
    handleOpenGauResultsModal,
    handleOpenSubfinderResultsModal,
    handleOpenSublist3rResultsModal,
    isAssetfinderScanning,
    isCTLScanning,
    isGauScanning,
    isSubfinderScanning,
    isSublist3rScanning,
    mostRecentAssetfinderScan,
    mostRecentAssetfinderScanStatus,
    mostRecentCTLScan,
    mostRecentCTLScanStatus,
    mostRecentGauScan,
    mostRecentGauScanStatus,
    mostRecentSubfinderScan,
    mostRecentSubfinderScanStatus,
    mostRecentSublist3rScan,
    mostRecentSublist3rScanStatus,
    setShowCTLApiErrorModal,
    setWildcardConfigTool,
    startAssetfinderScan,
    startCTLScan,
    startGauScan,
    startSubfinderScan,
    startSublist3rScan,
  } = ws;
  return (
    <>
<Row className="row-cols-2 row-cols-md-3 row-cols-xl-5 g-3 mb-4">
                  {[
                    { name: 'Passive OSINT',
                      link: 'https://sidxparab.gitbook.io/subdomain-enumeration-guide/passive-enumeration/passive-sources',
                      isActive: true,
                      // The key this step is registered under in the server's Wildcard tool registry.
                      // The modal asks the server what that tool can be configured with; nothing about
                      // its options is decided here.
                      configTool: 'sublist3r',
                      status: mostRecentSublist3rScanStatus,
                      isScanning: isSublist3rScanning,
                      onScan: startSublist3rScan,
                      onResults: handleOpenSublist3rResultsModal,
                      resultCount: mostRecentSublist3rScan && mostRecentSublist3rScan.result ? 
                        mostRecentSublist3rScan.result.split('\n').filter(line => line.trim()).length : 0
                    },
                    { name: 'Assetfinder',
                      link: 'https://github.com/tomnomnom/assetfinder',
                      isActive: true,
                      configTool: 'assetfinder',
                      status: mostRecentAssetfinderScanStatus,
                      isScanning: isAssetfinderScanning,
                      onScan: startAssetfinderScan,
                      onResults: handleOpenAssetfinderResultsModal,
                      resultCount: mostRecentAssetfinderScan && mostRecentAssetfinderScan.result ? 
                        mostRecentAssetfinderScan.result.split('\n').filter(line => line.trim()).length : 0
                    },
                    { 
                      name: 'GAU',
                      link: 'https://github.com/lc/gau',
                      isActive: true,
                      configTool: 'gau',
                      status: mostRecentGauScanStatus,
                      isScanning: isGauScanning,
                      onScan: startGauScan,
                      onResults: handleOpenGauResultsModal,
                      resultCount: mostRecentGauScan && mostRecentGauScan.result ? 
                        (() => {
                          try {
                            const results = mostRecentGauScan.result.split('\n')
                              .filter(line => line.trim())
                              .map(line => JSON.parse(line));
                            const subdomainSet = new Set();
                            results.forEach(result => {
                              try {
                                const url = new URL(result.url);
                                subdomainSet.add(url.hostname);
                              } catch (e) {}
                            });
                            return subdomainSet.size;
                          } catch (e) {
                            return 0;
                          }
                        })() : 0
                    },
                    { 
                      name: 'CTL',
                      link: 'https://github.com/hannob/tlshelpers',
                      isActive: true,
                      configTool: 'ctl',
                      status: mostRecentCTLScanStatus,
                      isScanning: isCTLScanning,
                      onScan: startCTLScan,
                      onResults: handleOpenCTLResultsModal,
                      resultCount: mostRecentCTLScan && mostRecentCTLScan.result ? 
                        mostRecentCTLScan.result.split('\n').filter(line => line.trim()).length : 0,
                      apiError: mostRecentCTLScanStatus === 'error',
                      onApiError: () => setShowCTLApiErrorModal(true)
                    },
                    { name: 'Subfinder',
                      link: 'https://github.com/projectdiscovery/subfinder',
                      isActive: true,
                      configTool: 'subfinder',
                      status: mostRecentSubfinderScanStatus,
                      isScanning: isSubfinderScanning,
                      onScan: startSubfinderScan,
                      onResults: handleOpenSubfinderResultsModal,
                      resultCount: mostRecentSubfinderScan && mostRecentSubfinderScan.result ? 
                        mostRecentSubfinderScan.result.split('\n').filter(line => line.trim()).length : 0
                    }
                  ].map((tool, index) => (
                    <Col key={index}>
                      <Card className={`h-100 text-center af-tool-card ${tool.isScanning || tool.status === 'pending' ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '250px' }}>
                        <Card.Body className="d-flex flex-column">
                          <Card.Title className="mb-2 fs-6 d-flex align-items-center justify-content-center gap-2">
                            <a href={tool.link} className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                              {tool.name}
                            </a>
                            {tool.apiError && (
                              <i
                                className="bi bi-exclamation-triangle-fill"
                                style={{ color: 'var(--af-warning-icon)', cursor: 'pointer', fontSize: '1rem' }}
                                title="API error - click for details"
                                onClick={(e) => { e.stopPropagation(); tool.onApiError(); }}
                              />
                            )}
                          </Card.Title>
                          <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                            {tool.name === 'GAU' ? 'Get All URLs - Fetch known URLs from AlienVault\'s Open Threat Exchange, the Wayback Machine, and Common Crawl.' : tool.name === 'Passive OSINT' ? 'Unions subdomains from multiple free, key-less passive OSINT sources.' : 'A subdomain enumeration tool that uses OSINT techniques.'}
                          </Card.Text>
                          <div className="mt-auto">
                            <div className="af-metric-grid mb-3 card-metric">
                              <div className="af-metric-cell">
                                <div className={`af-metric-val ${(tool.resultCount || 0) > 0 ? '' : 'is-zero'}`.trim()}>
                                  {formatCount(tool.resultCount || 0)}
                                </div>
                                <div className="af-metric-label card-metric-label">Subdomains</div>
                              </div>
                            </div>
                            {/* Equal-third icon buttons: Config -> Results -> Scan (anchored far right). */}
                            <div className="af-card-actions btn-scrape-row">
                              <Button
                                variant="secondary"
                                size="sm"
                                className="btn-scrape af-btn-secondary"
                                onClick={() => setWildcardConfigTool({ key: tool.configTool, name: tool.name })}
                                disabled={!tool.isActive || !tool.configTool}
                                title="Config"
                                aria-label="Config"
                              >
                                <i className="bi bi-gear-fill" aria-hidden="true" />
                              </Button>
                              <Button
                                variant="secondary"
                                size="sm"
                                className="btn-scrape af-btn-secondary"
                                onClick={tool.onResults}
                                disabled={!tool.isActive}
                                title="Results"
                                aria-label="Results"
                              >
                                <i className="bi bi-list-ul" aria-hidden="true" />
                              </Button>
                              <Button
                                variant="secondary"
                                size="sm"
                                className="btn-scrape af-btn-scan"
                                onClick={tool.onScan}
                                disabled={!tool.isActive || tool.isScanning || tool.status === "pending"}
                                title="Scan"
                                aria-label="Scan"
                              >
                                <span className="btn-content">
                                  {tool.isScanning || tool.status === "pending"
                                    ? <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                    : <i className="bi bi-play-fill" aria-hidden="true" />}
                                </span>
                              </Button>
                            </div>
                          </div>
                        </Card.Body>
                      </Card>
                    </Col>
                  ))}
                </Row>
    </>
  );
}

export function WildcardConsolidateRound1Body({ ws }) {
  const {
    consolidatedCount,
    consolidatedSubdomains,
    handleConsolidate,
    handleOpenConfigureHttpxModal,
    handleOpenHttpxResultsModal,
    handleOpenUniqueSubdomainsModal,
    isConsolidating,
    isHttpxScanning,
    mostRecentHttpxScan,
    mostRecentHttpxScanStatus,
    startHttpxScan,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col>
                    <Card className={`h-100 text-center af-tool-card ${isConsolidating || isHttpxScanning || mostRecentHttpxScanStatus === 'pending' ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">Consolidate Subdomains &amp; Discover Live Web Servers</Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Each tool has discovered a list of subdomains. Review the results, consolidate them into a single list, and discover live web servers.
                        </Card.Text>
                        <div className="mt-auto">
                          {(() => {
                            const liveCount = getHttpxResultsCount(mostRecentHttpxScan);
                            return (
                              <div className="af-metric-grid mb-3 card-metric">
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${consolidatedCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(consolidatedCount)}</div>
                                  <div className="af-metric-label card-metric-label">Unique Subdomains</div>
                                </div>
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${liveCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(liveCount)}</div>
                                  <div className="af-metric-label card-metric-label">Live Web Servers</div>
                                </div>
                              </div>
                            );
                          })()}
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleConsolidate} disabled={isConsolidating}>
                              <span className="btn-content">
                                {isConsolidating ? <Spinner animation="border" size="sm" role="status" aria-hidden="true" /> : 'Consolidate'}
                              </span>
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenUniqueSubdomainsModal} disabled={consolidatedSubdomains.length === 0}>
                              Unique Subdomains
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenConfigureHttpxModal}>
                              Configure HTTPX
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenHttpxResultsModal}>
                              Live Web Servers
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-scan"
                              onClick={startHttpxScan}
                              disabled={isHttpxScanning || mostRecentHttpxScanStatus === "pending" || consolidatedSubdomains.length === 0}
                            >
                              <span className="btn-content">
                                {isHttpxScanning || mostRecentHttpxScanStatus === "pending" ? (
                                  <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                ) : 'HTTPX Scan'}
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

export function WildcardBruteForceBody({ ws }) {
  const {
    handleOpenCeWLResultsModal,
    handleOpenShuffleDNSResultsModal,
    isCeWLScanning,
    isShuffleDNSScanning,
    mostRecentCeWLScanStatus,
    mostRecentShuffleDNSCustomScan,
    mostRecentShuffleDNSScan,
    mostRecentShuffleDNSScanStatus,
    setWildcardConfigTool,
    startCeWLScan,
    startShuffleDNSScan,
  } = ws;
  return (
    <>
<Row className="justify-content-between mb-4">
                  {[
                    { 
                      name: 'ShuffleDNS',
                      link: 'https://github.com/projectdiscovery/shuffledns',
                      isActive: true,
                      configTool: 'shuffledns',
                      status: mostRecentShuffleDNSScanStatus,
                      isScanning: isShuffleDNSScanning,
                      onScan: startShuffleDNSScan,
                      onResults: handleOpenShuffleDNSResultsModal,
                      resultCount: mostRecentShuffleDNSScan && mostRecentShuffleDNSScan.result ? 
                        mostRecentShuffleDNSScan.result.split('\n').filter(line => line.trim()).length : 0
                    },
                    { 
                      name: 'CeWL',
                      link: 'https://github.com/digininja/CeWL',
                      isActive: true,
                      configTool: 'cewl',
                      status: mostRecentCeWLScanStatus,
                      isScanning: isCeWLScanning,
                      onScan: startCeWLScan,
                      onResults: handleOpenCeWLResultsModal,
                      resultCount: mostRecentShuffleDNSCustomScan && mostRecentShuffleDNSCustomScan.result ? 
                        mostRecentShuffleDNSCustomScan.result.split('\n').filter(line => line.trim()).length : 0
                    }
                  ].map((tool, index) => (
                    <Col md={6} className="mb-3" key={index}>
                      <Card className={`h-100 text-center af-tool-card ${tool.isScanning || tool.status === 'pending' ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '220px' }}>
                        <Card.Body className="d-flex flex-column">
                          <Card.Title className="mb-2 fs-6">
                            <a href={tool.link} className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                              {tool.name}
                            </a>
                          </Card.Title>
                          <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                            {tool.name === 'ShuffleDNS'
                              ? 'A subdomain resolver tool that utilizes massdns for resolving subdomains.'
                              : 'A custom word list generator for target-specific wordlists.'}
                          </Card.Text>
                          <div className="mt-auto">
                            {tool.isActive && (
                              <div className="af-metric-grid mb-3 card-metric">
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${(tool.resultCount || 0) > 0 ? '' : 'is-zero'}`.trim()}>
                                    {formatCount(tool.resultCount || 0)}
                                  </div>
                                  <div className="af-metric-label card-metric-label">Subdomains</div>
                                </div>
                              </div>
                            )}
                            <div className="af-card-actions">
                              <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={() => setWildcardConfigTool({ key: tool.configTool, name: tool.name })} disabled={!tool.configTool}>
                                Config
                              </Button>
                              <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={tool.onResults} disabled={!tool.isActive || !tool.resultCount}>
                                Results
                              </Button>
                              <Button variant="secondary" size="sm" className="af-btn-scan" onClick={tool.onScan} disabled={!tool.isActive || tool.isScanning || tool.status === "pending"}>
                                <span className="btn-content">
                                  {tool.isScanning || tool.status === "pending" ? (
                                    <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                  ) : 'Scan'}
                                </span>
                              </Button>
                            </div>
                          </div>
                        </Card.Body>
                      </Card>
                    </Col>
                  ))}
                </Row>
    </>
  );
}

export function WildcardConsolidateRound2Body({ ws }) {
  const {
    consolidatedCount,
    consolidatedSubdomains,
    handleConsolidate,
    handleOpenConfigureHttpxModal,
    handleOpenHttpxResultsModal,
    handleOpenUniqueSubdomainsModal,
    isConsolidating,
    isHttpxScanning,
    mostRecentHttpxScan,
    mostRecentHttpxScanStatus,
    startHttpxScan,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col>
                    <Card className={`h-100 text-center af-tool-card ${isConsolidating || isHttpxScanning || mostRecentHttpxScanStatus === 'pending' ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">Consolidate Subdomains &amp; Discover Live Web Servers</Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Each tool has discovered a list of subdomains. Review the results, consolidate them into a single list, and discover live web servers.
                        </Card.Text>
                        <div className="mt-auto">
                          {(() => {
                            const liveCount = getHttpxResultsCount(mostRecentHttpxScan);
                            return (
                              <div className="af-metric-grid mb-3 card-metric">
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${consolidatedCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(consolidatedCount)}</div>
                                  <div className="af-metric-label card-metric-label">Unique Subdomains</div>
                                </div>
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${liveCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(liveCount)}</div>
                                  <div className="af-metric-label card-metric-label">Live Web Servers</div>
                                </div>
                              </div>
                            );
                          })()}
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleConsolidate} disabled={isConsolidating}>
                              <span className="btn-content">
                                {isConsolidating ? <Spinner animation="border" size="sm" role="status" aria-hidden="true" /> : 'Consolidate'}
                              </span>
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenUniqueSubdomainsModal} disabled={consolidatedSubdomains.length === 0}>
                              Unique Subdomains
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenConfigureHttpxModal}>
                              Configure HTTPX
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenHttpxResultsModal}>
                              Live Web Servers
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-scan"
                              onClick={startHttpxScan}
                              disabled={isHttpxScanning || mostRecentHttpxScanStatus === "pending" || consolidatedSubdomains.length === 0}
                            >
                              <span className="btn-content">
                                {isHttpxScanning || mostRecentHttpxScanStatus === "pending" ? (
                                  <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                ) : 'HTTPX Scan'}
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

export function WildcardJavascriptDiscoveryBody({ ws }) {
  const {
    handleOpenGoSpiderResultsModal,
    handleOpenSubdomainizerResultsModal,
    isGoSpiderScanning,
    isSubdomainizerScanning,
    mostRecentGoSpiderScan,
    mostRecentGoSpiderScanStatus,
    mostRecentSubdomainizerScan,
    mostRecentSubdomainizerScanStatus,
    setWildcardConfigTool,
    startGoSpiderScan,
    startSubdomainizerScan,
  } = ws;
  return (
    <>
<Row className="justify-content-between mb-4">
                  {[
                    { 
                      name: 'GoSpider',
                      link: 'https://github.com/jaeles-project/gospider',
                      isActive: true,
                      configTool: 'gospider',
                      status: mostRecentGoSpiderScanStatus,
                      isScanning: isGoSpiderScanning,
                      onScan: startGoSpiderScan,
                      onResults: handleOpenGoSpiderResultsModal,
                      resultCount: mostRecentGoSpiderScan && mostRecentGoSpiderScan.result ? 
                        mostRecentGoSpiderScan.result.split('\n').filter(line => line.trim()).length : 0
                    },
                    { 
                      name: 'Subdomainizer',
                      link: 'https://github.com/nsonaniya2010/SubDomainizer',
                      isActive: true,
                      configTool: 'subdomainizer',
                      status: mostRecentSubdomainizerScanStatus,
                      isScanning: isSubdomainizerScanning,
                      onScan: startSubdomainizerScan,
                      onResults: handleOpenSubdomainizerResultsModal,
                      resultCount: mostRecentSubdomainizerScan && mostRecentSubdomainizerScan.result ? 
                        mostRecentSubdomainizerScan.result.split('\n').filter(line => line.trim()).length : 0
                    }
                  ].map((tool, index) => (
                    <Col md={6} className="mb-3" key={index}>
                      <Card className={`h-100 text-center af-tool-card ${tool.isScanning || tool.status === 'pending' ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '220px' }}>
                        <Card.Body className="d-flex flex-column">
                          <Card.Title className="mb-2 fs-6">
                            <a href={tool.link} className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                              {tool.name}
                            </a>
                          </Card.Title>
                          <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                            {tool.name === 'Subdomainizer'
                              ? 'Analyzes JavaScript files to discover hidden subdomains, cloud services, and sensitive endpoints.'
                              : 'A fast web spider written in Go for web scraping and crawling.'}
                          </Card.Text>
                          <div className="mt-auto">
                            {tool.isActive && (
                              <div className="af-metric-grid mb-3 card-metric">
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${(tool.resultCount || 0) > 0 ? '' : 'is-zero'}`.trim()}>
                                    {formatCount(tool.resultCount || 0)}
                                  </div>
                                  <div className="af-metric-label card-metric-label">Subdomains</div>
                                </div>
                              </div>
                            )}
                            <div className="af-card-actions">
                              <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={() => setWildcardConfigTool({ key: tool.configTool, name: tool.name })} disabled={!tool.configTool}>
                                Config
                              </Button>
                              <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={tool.onResults} disabled={!tool.isActive || !tool.resultCount}>
                                Results
                              </Button>
                              <Button variant="secondary" size="sm" className="af-btn-scan" onClick={tool.onScan} disabled={!tool.isActive || tool.isScanning || tool.status === "pending"}>
                                <span className="btn-content">
                                  {tool.isScanning || tool.status === "pending" ? (
                                    <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                  ) : 'Scan'}
                                </span>
                              </Button>
                            </div>
                          </div>
                        </Card.Body>
                      </Card>
                    </Col>
                  ))}
                </Row>
    </>
  );
}

export function WildcardConsolidateRound3Body({ ws }) {
  const {
    consolidatedCount,
    consolidatedSubdomains,
    handleConsolidate,
    handleOpenConfigureHttpxModal,
    handleOpenHttpxResultsModal,
    handleOpenUniqueSubdomainsModal,
    isConsolidating,
    isHttpxScanning,
    mostRecentHttpxScan,
    mostRecentHttpxScanStatus,
    startHttpxScan,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col>
                    <Card className={`h-100 text-center af-tool-card ${isConsolidating || isHttpxScanning || mostRecentHttpxScanStatus === 'pending' ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">Subdomain Discovery Results</Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Each tool has discovered additional subdomains through JavaScript analysis and link discovery. Review the results, consolidate them into a single list, and discover live web servers.
                        </Card.Text>
                        <div className="mt-auto">
                          {(() => {
                            const liveCount = getHttpxResultsCount(mostRecentHttpxScan);
                            return (
                              <div className="af-metric-grid mb-3 card-metric">
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${consolidatedCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(consolidatedCount)}</div>
                                  <div className="af-metric-label card-metric-label">Unique Subdomains</div>
                                </div>
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${liveCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(liveCount)}</div>
                                  <div className="af-metric-label card-metric-label">Live Web Servers</div>
                                </div>
                              </div>
                            );
                          })()}
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleConsolidate} disabled={isConsolidating}>
                              <span className="btn-content">
                                {isConsolidating ? <Spinner animation="border" size="sm" role="status" aria-hidden="true" /> : 'Consolidate'}
                              </span>
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenUniqueSubdomainsModal} disabled={consolidatedSubdomains.length === 0}>
                              Unique Subdomains
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenConfigureHttpxModal}>
                              Configure HTTPX
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenHttpxResultsModal}>
                              Live Web Servers
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-scan"
                              onClick={startHttpxScan}
                              disabled={isHttpxScanning || mostRecentHttpxScanStatus === "pending" || consolidatedSubdomains.length === 0}
                            >
                              <span className="btn-content">
                                {isHttpxScanning || mostRecentHttpxScanStatus === "pending" ? (
                                  <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                ) : 'HTTPX Scan'}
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

export function WildcardDecisionPointBody({ ws }) {
  const {
    handleOpenConfigureMetaDataModal,
    handleOpenMetaDataModal,
    handleOpenROIReport,
    handleOpenReconResultsModal,
    httpxScans,
    isMetaDataScanning,
    metaDataElapsedTime,
    mostRecentHttpxScan,
    mostRecentMetaDataScan,
    mostRecentMetaDataScanStatus,
    startMetaDataScan,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col>
                    <Card className="shadow-sm" style={{ minHeight: '250px' }}>
                      <Card.Body className="d-flex flex-column justify-content-between">
                        <div>
                          <Card.Title className="text-danger fs-3 mb-3 text-center">MetaData Reconnaissance</Card.Title>
                          <Card.Text className="text-white small fst-italic text-center mb-3">
                            Gather comprehensive intelligence about each web application to identify high-value targets for bug bounty hunting.
                          </Card.Text>
                          
                          {/* Show alert if viewing data from cancelled scan */}
                          {mostRecentMetaDataScan && mostRecentMetaDataScan.status === 'cancelled' && (
                            <Alert variant="warning" className="small mb-3 py-2">
                              <i className="bi bi-info-circle me-2"></i>
                              <strong>Partial Data:</strong> This scan was cancelled. You can view the data collected before cancellation.
                            </Alert>
                          )}
                          
                          {/* MetaData Scan Progress Section */}
                          <div className="mb-3">
                            <div className="d-flex justify-content-between align-items-center mb-2">
                              <div className="d-flex flex-column">
                                <div className="d-flex align-items-center mb-1">
                                  <span className={`fw-bold text-${
                                    mostRecentMetaDataScanStatus === 'running' || mostRecentMetaDataScanStatus === 'pending' ? 'danger' : 
                                    mostRecentMetaDataScanStatus === 'cancelling' ? 'warning' :
                                    mostRecentMetaDataScanStatus === 'success' ? 'success' : 
                                    mostRecentMetaDataScanStatus === 'cancelled' ? 'secondary' :
                                    mostRecentMetaDataScanStatus === 'error' || mostRecentMetaDataScanStatus === 'failed' ? 'danger' :
                                    'secondary'
                                  }`}>
                                    Status: {
                                      mostRecentMetaDataScanStatus === 'running' || mostRecentMetaDataScanStatus === 'pending' ? 'Running' :
                                      mostRecentMetaDataScanStatus === 'cancelling' ? 'Cancelling' :
                                      mostRecentMetaDataScanStatus === 'success' ? 'Completed' :
                                      mostRecentMetaDataScanStatus === 'cancelled' ? 'Cancelled' :
                                      mostRecentMetaDataScanStatus === 'error' || mostRecentMetaDataScanStatus === 'failed' ? 'Failed' :
                                      'Ready'
                                    }
                                  </span>
                                  {(mostRecentMetaDataScanStatus === 'running' || mostRecentMetaDataScanStatus === 'pending' || mostRecentMetaDataScanStatus === 'cancelling') && 
                                    <Spinner animation="border" size="sm" variant="danger" className="ms-2" />
                                  }
                                </div>
                                {mostRecentMetaDataScan && mostRecentMetaDataScan.created_at && (
                                  <div className="mb-1">
                                    <span className="text-white-50 small">Start Time: </span>
                                    <span className="text-white small">{new Date(mostRecentMetaDataScan.created_at).toLocaleTimeString()}</span>
                                  </div>
                                )}
                                {(mostRecentMetaDataScanStatus === 'running' || mostRecentMetaDataScanStatus === 'pending' || mostRecentMetaDataScanStatus === 'cancelling') && mostRecentMetaDataScan && mostRecentMetaDataScan.created_at && (
                                  <div className="mb-1">
                                    <span className="text-white-50 small">Elapsed: </span>
                                    <span className="text-white small">{metaDataElapsedTime}</span>
                                  </div>
                                )}
                              </div>
                              <div className="text-end">
                                {mostRecentMetaDataScan && mostRecentMetaDataScan.execution_time && (
                                  <div className="text-white-50 small">
                                    Duration: {mostRecentMetaDataScan.execution_time}
                                  </div>
                                )}
                              </div>
                            </div>
                            
                            {/* Current Step and URL Display */}
                            {(mostRecentMetaDataScanStatus === 'running' || mostRecentMetaDataScanStatus === 'pending' || mostRecentMetaDataScanStatus === 'cancelling') && (
                              <div className="mt-2 mb-2">
                                <div className="d-flex justify-content-between align-items-center">
                                  <div className="text-white-50 small">
                                    <span className={`text-${mostRecentMetaDataScanStatus === 'cancelling' ? 'warning' : 'danger'}`}>●</span>
                                    {mostRecentMetaDataScan && mostRecentMetaDataScan.current_step && (
                                      <span className="ms-2">
                                        {mostRecentMetaDataScan.current_step === 'initializing' ? 'Initializing scan...' :
                                         mostRecentMetaDataScan.current_step === 'screenshots' ? 'Capturing screenshots' :
                                         mostRecentMetaDataScan.current_step === 'katana' ? 'Web crawling with Katana' :
                                         mostRecentMetaDataScan.current_step === 'ssl' ? 'Analyzing SSL/TLS certificates' :
                                         mostRecentMetaDataScan.current_step === 'technology' ? 'Detecting technologies' :
                                         mostRecentMetaDataScan.current_step === 'ffuf' ? 'Directory fuzzing' :
                                         mostRecentMetaDataScan.current_step}
                                      </span>
                                    )}
                                  </div>
                                </div>
                                {mostRecentMetaDataScan && mostRecentMetaDataScan.current_url && (
                                  <div className="text-white-50 small mt-1" style={{ 
                                    overflow: 'hidden', 
                                    textOverflow: 'ellipsis',
                                    whiteSpace: 'nowrap'
                                  }}>
                                    <span className="text-secondary">↳</span> {mostRecentMetaDataScan.current_url}
                                  </div>
                                )}
                              </div>
                            )}
                            
                            {/* Progress Bar */}
                            {(mostRecentMetaDataScanStatus === 'running' || mostRecentMetaDataScanStatus === 'pending' || mostRecentMetaDataScanStatus === 'cancelling') && mostRecentMetaDataScan && (
                              <div className="mt-2">
                                <div className="d-flex justify-content-between mb-1">
                                  <span className="text-white-50 small">Overall Progress</span>
                                  <span className="text-white small">
                                    {mostRecentMetaDataScan.total_urls > 0 
                                      ? (() => {
                                          let config = null;
                                          try {
                                            config = mostRecentMetaDataScan.config ? JSON.parse(mostRecentMetaDataScan.config) : null;
                                          } catch (e) {
                                            config = null;
                                          }
                                          
                                          const enabledSteps = config?.steps || {
                                            screenshots: true,
                                            technology: true,
                                            ssl: true,
                                            katana: false,
                                            ffuf: false
                                          };
                                          
                                        const allStepWeights = {
                                          'initializing': 2,
                                          'screenshots': 25,
                                          'katana': 30,
                                          'technology': 15,
                                          'ssl': 20,
                                          'ffuf': 30
                                        };
                                        
                                        const activeSteps = Object.keys(enabledSteps).filter(key => enabledSteps[key] && allStepWeights[key]);
                                        const totalWeight = activeSteps.reduce((sum, step) => sum + allStepWeights[step], 0) + allStepWeights['initializing'];
                                        
                                        const normalizedWeights = {};
                                        normalizedWeights['initializing'] = (allStepWeights['initializing'] / totalWeight) * 95;
                                        activeSteps.forEach(step => {
                                          normalizedWeights[step] = (allStepWeights[step] / totalWeight) * 95;
                                        });
                                        
                                        const stepOrder = ['initializing', 'screenshots', 'katana', 'ssl', 'technology', 'ffuf'];
                                        const activeStepOrder = ['initializing'].concat(stepOrder.slice(1).filter(s => activeSteps.includes(s)));
                                        
                                        const completedStepsProgress = {};
                                        let accumulated = 0;
                                        activeStepOrder.forEach(step => {
                                          completedStepsProgress[step] = accumulated;
                                          accumulated += normalizedWeights[step];
                                        });
                                        
                                        const currentStep = mostRecentMetaDataScan.current_step || 'initializing';
                                        const baseProgress = completedStepsProgress[currentStep] || 0;
                                        const currentStepWeight = normalizedWeights[currentStep] || 0;
                                        const stepProgress = mostRecentMetaDataScan.processed_urls > 0 
                                          ? (mostRecentMetaDataScan.processed_urls / mostRecentMetaDataScan.total_urls) * currentStepWeight
                                          : 0;
                                        
                                        return Math.min(Math.round(baseProgress + stepProgress), 95);
                                        })()
                                      : 5}%
                                  </span>
                                </div>
                                <ProgressBar 
                                  now={mostRecentMetaDataScan.total_urls > 0 
                                    ? (() => {
                                        let config = null;
                                        try {
                                          config = mostRecentMetaDataScan.config ? JSON.parse(mostRecentMetaDataScan.config) : null;
                                        } catch (e) {
                                          config = null;
                                        }
                                        
                                        const enabledSteps = config?.steps || {
                                          screenshots: true,
                                          technology: true,
                                          ssl: true,
                                          katana: false,
                                          ffuf: false
                                        };
                                        
                                        const allStepWeights = {
                                          'initializing': 2,
                                          'screenshots': 25,
                                          'katana': 30,
                                          'technology': 15,
                                          'ssl': 20,
                                          'ffuf': 30
                                        };
                                        
                                        const activeSteps = Object.keys(enabledSteps).filter(key => enabledSteps[key] && allStepWeights[key]);
                                        const totalWeight = activeSteps.reduce((sum, step) => sum + allStepWeights[step], 0) + allStepWeights['initializing'];
                                        
                                        const normalizedWeights = {};
                                        normalizedWeights['initializing'] = (allStepWeights['initializing'] / totalWeight) * 95;
                                        activeSteps.forEach(step => {
                                          normalizedWeights[step] = (allStepWeights[step] / totalWeight) * 95;
                                        });
                                        
                                        const stepOrder = ['initializing', 'screenshots', 'katana', 'ssl', 'technology', 'ffuf'];
                                        const activeStepOrder = ['initializing'].concat(stepOrder.slice(1).filter(s => activeSteps.includes(s)));
                                        
                                        const completedStepsProgress = {};
                                        let accumulated = 0;
                                        activeStepOrder.forEach(step => {
                                          completedStepsProgress[step] = accumulated;
                                          accumulated += normalizedWeights[step];
                                        });
                                        
                                        const currentStep = mostRecentMetaDataScan.current_step || 'initializing';
                                        const baseProgress = completedStepsProgress[currentStep] || 0;
                                        const currentStepWeight = normalizedWeights[currentStep] || 0;
                                        const stepProgress = mostRecentMetaDataScan.processed_urls > 0 
                                          ? (mostRecentMetaDataScan.processed_urls / mostRecentMetaDataScan.total_urls) * currentStepWeight
                                          : 0;
                                        
                                        return Math.min(Math.round(baseProgress + stepProgress), 95);
                                      })()
                                    : 5}
                                  variant={mostRecentMetaDataScanStatus === 'cancelling' ? 'warning' : 'danger'}
                                  className="bg-dark" 
                                  style={{ height: '8px' }}
                                  animated={mostRecentMetaDataScanStatus !== 'cancelling'}
                                />
                              </div>
                            )}
                          </div>
                        </div>
                        
                        {/* Action Buttons (Gather Metadata / Cancel Scan anchored far right) */}
                        <div className="mt-3">
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenReconResultsModal}>Recon Results</Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-secondary"
                              onClick={handleOpenConfigureMetaDataModal}
                              disabled={!mostRecentHttpxScan ||
                                      mostRecentHttpxScan.status !== "success" ||
                                      !httpxScans ||
                                      httpxScans.length === 0}
                            >
                              Configure
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-secondary"
                              onClick={handleOpenMetaDataModal}
                              disabled={!mostRecentMetaDataScan ||
                                      (mostRecentMetaDataScan.status !== "success" &&
                                       mostRecentMetaDataScan.status !== "cancelled")}
                            >
                              View Metadata
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-secondary"
                              onClick={handleOpenROIReport}
                              disabled={!mostRecentMetaDataScan ||
                                      (mostRecentMetaDataScan.status !== "success" &&
                                       mostRecentMetaDataScan.status !== "cancelled")}
                            >
                              ROI Report
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className={(isMetaDataScanning || mostRecentMetaDataScanStatus === "pending" || mostRecentMetaDataScanStatus === "running" || mostRecentMetaDataScanStatus === "cancelling") ? 'af-btn-cancel-scan' : 'af-btn-scan'}
                              onClick={() => startMetaDataScan()}
                              disabled={
                                mostRecentMetaDataScanStatus === "cancelling" ? true :
                                (isMetaDataScanning || mostRecentMetaDataScanStatus === "pending" || mostRecentMetaDataScanStatus === "running")
                                  ? false
                                  : (!mostRecentHttpxScan ||
                                     mostRecentHttpxScan.status !== "success" ||
                                     !httpxScans ||
                                     httpxScans.length === 0)
                              }
                            >
                              <span className="btn-content">
                                {mostRecentMetaDataScanStatus === "cancelling" ? (
                                  <>
                                    <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                    <span>Cancelling...</span>
                                  </>
                                ) : (isMetaDataScanning || mostRecentMetaDataScanStatus === "pending" || mostRecentMetaDataScanStatus === "running") ? (
                                  <>
                                    <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                    <span>Cancel Scan</span>
                                  </>
                                ) : 'Gather Metadata'}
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

export function WildcardNucleiBody({ ws }) {
  const {
    getWildcardNucleiImpactfulFindings,
    getWildcardNucleiSelectedTargetsCount,
    getWildcardNucleiSelectedTemplatesCount,
    getWildcardNucleiTotalFindings,
    handleOpenWildcardNucleiConfigModal,
    handleOpenWildcardNucleiHistoryModal,
    handleOpenWildcardNucleiResultsModal,
    isWildcardNucleiScanDisabled,
    isWildcardNucleiScanning,
    setWildcardConfigTool,
    startWildcardNucleiScan,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col>
                    <Card className={`h-100 text-center af-tool-card ${isWildcardNucleiScanning ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">
                          <a href="https://github.com/projectdiscovery/nuclei" className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                            Nuclei Scanning
                          </a>
                        </Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Scan your live web servers for vulnerabilities using Nuclei templates. Configure individual templates, categories, and advanced settings for targeted security testing.
                        </Card.Text>
                        <div className="mt-auto">
                          {(() => {
                            const selTargets = getWildcardNucleiSelectedTargetsCount();
                            const selTemplates = getWildcardNucleiSelectedTemplatesCount();
                            const totalFindings = getWildcardNucleiTotalFindings();
                            const impactful = getWildcardNucleiImpactfulFindings();
                            return (
                              <div className="af-metric-grid mb-3 card-metric">
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${selTargets > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(selTargets)}</div>
                                  <div className="af-metric-label card-metric-label">Selected Targets</div>
                                </div>
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${selTemplates > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(selTemplates)}</div>
                                  <div className="af-metric-label card-metric-label">Selected Templates</div>
                                </div>
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${totalFindings > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(totalFindings)}</div>
                                  <div className="af-metric-label card-metric-label">Total Findings</div>
                                </div>
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${impactful > 0 ? 'is-critical' : 'is-zero'}`.trim()}>{formatCount(impactful)}</div>
                                  <div className="af-metric-label card-metric-label">Impactful Findings</div>
                                </div>
                              </div>
                            );
                          })()}
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenWildcardNucleiHistoryModal}>History</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={() => setWildcardConfigTool({ key: 'nuclei', name: 'Nuclei' })}>Settings</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenWildcardNucleiConfigModal}>Configure</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenWildcardNucleiResultsModal}>Results</Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-scan"
                              disabled={isWildcardNucleiScanDisabled() || isWildcardNucleiScanning}
                              onClick={startWildcardNucleiScan}
                            >
                              {isWildcardNucleiScanning ? <Spinner animation="border" size="sm" /> : 'Scan'}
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
