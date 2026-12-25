import React from 'react';
import { formatCount } from '../../utils/formatters';
import { calculateEstimatedScanTime } from '../../utils/scanMetrics';
import { Button, Card, Col, Row, Spinner } from 'react-bootstrap';

export function CompanyNetworkRangesBody({ ws }) {
  const {
    amassIntelNetworkRanges,
    handleOpenAmassIntelHistoryModal,
    handleOpenAmassIntelResultsModal,
    handleOpenMetabigorCompanyHistoryModal,
    handleOpenMetabigorCompanyResultsModal,
    isAmassIntelScanning,
    isMetabigorCompanyScanning,
    metabigorNetworkRanges,
    mostRecentAmassIntelScan,
    mostRecentAmassIntelScanStatus,
    mostRecentMetabigorCompanyScan,
    mostRecentMetabigorCompanyScanStatus,
    setCompanyConfigTool,
    startAmassIntelScan,
    startMetabigorCompanyScan,
  } = ws;
  return (
    <>
<Row className="mb-4 g-3">
                  {[
                    {
                      name: 'Amass Intel',
                      link: 'https://github.com/OWASP/Amass',
                      description: 'Intelligence gathering and ASN enumeration for comprehensive network range discovery.',
                      isActive: true,
                      status: mostRecentAmassIntelScanStatus,
                      isScanning: isAmassIntelScanning,
                      onScan: startAmassIntelScan,
                      onResults: handleOpenAmassIntelResultsModal,
                      onHistory: handleOpenAmassIntelHistoryModal,
                      resultCount: (() => {
                        // If no scan exists, show 0 immediately
                        if (!mostRecentAmassIntelScan) return 0;
                        // If scan exists but state not yet populated, show 0 while fetching
                        return amassIntelNetworkRanges.length;
                      })(),
                      resultLabel: 'Network Ranges',
                      // The key this step is registered under in the server's Company tool registry.
                      // The modal asks the server what this tool can be configured with; nothing
                      // about its options lives in this file.
                      configTool: { key: 'amass_intel', name: 'Amass Intel' }
                    },
                    {
                      name: 'Metabigor',
                      link: 'https://github.com/j3ssie/metabigor',
                      description: 'OSINT tool for network intelligence gathering including ASN and IP range discovery.',
                      isActive: true,
                      status: mostRecentMetabigorCompanyScanStatus,
                      isScanning: isMetabigorCompanyScanning,
                      onScan: startMetabigorCompanyScan,
                      onResults: handleOpenMetabigorCompanyResultsModal,
                      onHistory: handleOpenMetabigorCompanyHistoryModal,
                      resultCount: (() => {
                        // If no scan exists, show 0 immediately  
                        if (!mostRecentMetabigorCompanyScan) return 0;
                        // If scan exists but state not yet populated, show 0 while fetching
                        return metabigorNetworkRanges.length;
                      })(),
                      resultLabel: 'Network Ranges',
                      configTool: { key: 'metabigor_company', name: 'Metabigor' }
                    }
                  ].map((tool, index) => (
                    <Col md={6} key={index}>
                      <Card className={`h-100 text-center af-tool-card ${tool.isScanning ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '250px' }}>
                        <Card.Body className="d-flex flex-column">
                          <Card.Title className="mb-2 fs-6">
                            <a href={tool.link} className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                              {tool.name}
                            </a>
                          </Card.Title>
                          <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                            {tool.description}
                          </Card.Text>
                          <div className="mt-auto">
                            <div className="af-metric-grid mb-3 card-metric">
                              <div className="af-metric-cell">
                                <div className={`af-metric-val ${(tool.resultCount || 0) > 0 ? '' : 'is-zero'}`.trim()}>
                                  {formatCount(tool.resultCount || 0)}
                                </div>
                                <div className="af-metric-label card-metric-label">{tool.resultLabel}</div>
                              </div>
                            </div>
                            <div className="af-card-actions">
                              <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={tool.onHistory}>History</Button>
                              {tool.configTool && (
                                <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={() => setCompanyConfigTool(tool.configTool)}>Config</Button>
                              )}
                              <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={tool.onResults}>Results</Button>
                              <Button
                                variant="secondary"
                                size="sm"
                                className="af-btn-scan"
                                onClick={tool.onScan}
                                disabled={!tool.isActive || tool.disabled || tool.isScanning}
                                title={tool.disabledMessage}
                              >
                                <span className="btn-content">
                                  {tool.isScanning ? <Spinner animation="border" size="sm" /> : 'Scan'}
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

export function CompanyLiveWebServersBody({ ws }) {
  const {
    consolidatedNetworkRanges,
    consolidatedNetworkRangesCount,
    handleConsolidateNetworkRanges,
    handleDiscoverLiveIPs,
    handleLiveWebServersResults,
    handlePortScanning,
    handleTrimNetworkRanges,
    isCompanyMetaDataScanning,
    isConsolidatingNetworkRanges,
    isIPPortScanning,
    mostRecentCompanyMetaDataScanStatus,
    mostRecentIPPortScan,
    setShowIPPortScanConfigModal,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col>
                    <Card className={`h-100 text-center af-tool-card ${isIPPortScanning || isCompanyMetaDataScanning ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">Discover Live Web Servers (On-Prem)</Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Process discovered network ranges to identify live IP addresses and perform port scanning to discover active web servers within the organization's infrastructure.
                        </Card.Text>
                        <div className="mt-auto">
                          <div className="af-metric-grid mb-3 card-metric">
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${consolidatedNetworkRangesCount > 0 ? '' : 'is-zero'}`.trim()}>
                                {formatCount(consolidatedNetworkRangesCount)}
                              </div>
                              <div className="af-metric-label card-metric-label">Network Ranges</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className="af-metric-val">
                                {calculateEstimatedScanTime(consolidatedNetworkRanges)}
                              </div>
                              <div className="af-metric-label card-metric-label">Est. Scan Time</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${(mostRecentIPPortScan?.live_web_servers_found || 0) > 0 ? '' : 'is-zero'}`.trim()}>
                                {formatCount(mostRecentIPPortScan?.live_web_servers_found || 0)}
                              </div>
                              <div className="af-metric-label card-metric-label">Live Web Servers</div>
                            </div>
                          </div>
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleTrimNetworkRanges}>Trim Network Ranges</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleConsolidateNetworkRanges} disabled={isConsolidatingNetworkRanges}>
                              <span className="btn-content">
                                {isConsolidatingNetworkRanges ? <Spinner animation="border" size="sm" role="status" aria-hidden="true" /> : 'Consolidate'}
                              </span>
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={() => setShowIPPortScanConfigModal(true)}>Configure</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleLiveWebServersResults} disabled={!mostRecentIPPortScan || !mostRecentIPPortScan.scan_id}>Results</Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-secondary"
                              onClick={handlePortScanning}
                              disabled={isCompanyMetaDataScanning ||
                                       mostRecentCompanyMetaDataScanStatus === "pending" ||
                                       mostRecentCompanyMetaDataScanStatus === "running" ||
                                       !mostRecentIPPortScan?.live_web_servers_found ||
                                       mostRecentIPPortScan?.live_web_servers_found === 0}
                            >
                              <span className="btn-content">
                                {isCompanyMetaDataScanning || mostRecentCompanyMetaDataScanStatus === "pending" || mostRecentCompanyMetaDataScanStatus === "running" ? (
                                  <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                ) : 'Gather Metadata'}
                              </span>
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-scan" onClick={handleDiscoverLiveIPs} disabled={isIPPortScanning}>
                              <span className="btn-content">
                                {isIPPortScanning ? <Spinner animation="border" size="sm" role="status" aria-hidden="true" /> : 'IP/Port Scan'}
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

export function CompanyRootDomainsNoKeyBody({ ws }) {
  const {
    googleDorkingDomains,
    handleOpenCTLCompanyHistoryModal,
    handleOpenCTLCompanyResultsModal,
    handleOpenGoogleDorkingHistoryModal,
    handleOpenGoogleDorkingResultsModal,
    handleOpenReverseWhoisResultsModal,
    isCTLCompanyScanning,
    isGoogleDorkingScanning,
    mostRecentCTLCompanyScan,
    mostRecentCTLCompanyScanStatus,
    mostRecentGoogleDorkingScanStatus,
    reverseWhoisDomains,
    setShowCTLApiErrorModal,
    startCTLCompanyScan,
    startGoogleDorkingManualScan,
    startReverseWhoisManualScan,
  } = ws;
  return (
    <>
<Row className="row-cols-1 row-cols-md-2 row-cols-lg-3 g-3 mb-4">
                  {[
                    { 
                      name: 'Google Dorking', 
                      link: 'https://www.google.com',
                      description: 'Advanced Google search techniques to discover company domains, subdomains, and exposed information using search operators.',
                      isActive: true,
                      status: mostRecentGoogleDorkingScanStatus,
                      isScanning: isGoogleDorkingScanning,
                      onManual: startGoogleDorkingManualScan,
                      onResults: handleOpenGoogleDorkingResultsModal,
                      onHistory: handleOpenGoogleDorkingHistoryModal,
                      resultCount: googleDorkingDomains.length,
                      isGoogleDorking: true
                    },
                    { 
                      name: 'CRT', 
                      link: 'https://crt.sh',
                      description: 'Certificate Transparency logs analysis for company domain discovery.',
                      isActive: true,
                      status: mostRecentCTLCompanyScanStatus,
                      isScanning: isCTLCompanyScanning,
                      onScan: startCTLCompanyScan,
                      onResults: handleOpenCTLCompanyResultsModal,
                      onHistory: handleOpenCTLCompanyHistoryModal,
                      resultCount: mostRecentCTLCompanyScan && mostRecentCTLCompanyScan.result ? 
                        mostRecentCTLCompanyScan.result.split('\n').filter(line => line.trim()).length : 0,
                      apiError: mostRecentCTLCompanyScanStatus === 'error',
                      onApiError: () => setShowCTLApiErrorModal(true)
                    },
                    { 
                      name: 'Reverse Whois', 
                      link: 'https://www.whoxy.com/reverse-whois/',
                      description: 'Reverse WHOIS lookup using Whoxy to find other domains registered by the same entity or contact information.',
                      isActive: true,
                      status: null,
                      isScanning: false,
                      onManual: startReverseWhoisManualScan,
                      onResults: handleOpenReverseWhoisResultsModal,
                      resultCount: reverseWhoisDomains.length,
                      isReverseWhois: true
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
                            {tool.description}
                          </Card.Text>
                          <div className="mt-auto">
                            <div className="af-metric-grid mb-3 card-metric">
                              <div className="af-metric-cell">
                                <div className={`af-metric-val ${(tool.resultCount || 0) > 0 ? '' : 'is-zero'}`.trim()}>
                                  {formatCount(tool.resultCount || 0)}
                                </div>
                                <div className="af-metric-label card-metric-label">Domains</div>
                              </div>
                            </div>
                            {tool.isGoogleDorking || tool.isReverseWhois ? (
                              <div className="af-card-actions">
                                <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={tool.onResults}>Results</Button>
                                <Button variant="secondary" size="sm" className="af-btn-scan" onClick={tool.onManual}>Manual</Button>
                              </div>
                            ) : (
                              <div className="af-card-actions">
                                <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={tool.onHistory}>History</Button>
                                <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={tool.onResults}>Results</Button>
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  className="af-btn-scan"
                                  onClick={tool.onScan}
                                  disabled={tool.isScanning || tool.status === "pending"}
                                >
                                  <span className="btn-content">
                                    {tool.isScanning || tool.status === "pending" ? (
                                      <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                    ) : 'Scan'}
                                  </span>
                                </Button>
                              </div>
                            )}
                          </div>
                        </Card.Body>
                      </Card>
                    </Col>
                  ))}
                </Row>
    </>
  );
}

export function CompanyRootDomainsApiKeyBody({ ws }) {
  const {
    handleOpenCensysCompanyHistoryModal,
    handleOpenCensysCompanyResultsModal,
    handleOpenGitHubReconHistoryModal,
    handleOpenGitHubReconResultsModal,
    handleOpenSecurityTrailsCompanyHistoryModal,
    handleOpenSecurityTrailsCompanyResultsModal,
    handleOpenShodanCompanyHistoryModal,
    handleOpenShodanCompanyResultsModal,
    hasCensysApiKey,
    hasGitHubApiKey,
    hasSecurityTrailsApiKey,
    hasShodanApiKey,
    isCensysCompanyScanning,
    isGitHubReconScanning,
    isSecurityTrailsCompanyScanning,
    isShodanCompanyScanning,
    mostRecentCensysCompanyScan,
    mostRecentCensysCompanyScanStatus,
    mostRecentGitHubReconScan,
    mostRecentGitHubReconScanStatus,
    mostRecentSecurityTrailsCompanyScan,
    mostRecentSecurityTrailsCompanyScanStatus,
    mostRecentShodanCompanyScan,
    mostRecentShodanCompanyScanStatus,
    startCensysCompanyScan,
    startGitHubReconScan,
    startSecurityTrailsCompanyScan,
    startShodanCompanyScan,
  } = ws;
  return (
    <>
<Row className="row-cols-1 row-cols-md-2 row-cols-xl-4 g-3 mb-4">
                  {[
                    { 
                      name: 'SecurityTrails', 
                      link: 'https://securitytrails.com',
                      description: 'SecurityTrails is a comprehensive DNS, domain, and IP data provider that helps security teams discover and monitor their digital assets.',
                      isActive: true,
                      status: mostRecentSecurityTrailsCompanyScanStatus,
                      isScanning: isSecurityTrailsCompanyScanning,
                      onScan: startSecurityTrailsCompanyScan,
                      onResults: handleOpenSecurityTrailsCompanyResultsModal,
                      onHistory: handleOpenSecurityTrailsCompanyHistoryModal,
                      resultCount: mostRecentSecurityTrailsCompanyScan && mostRecentSecurityTrailsCompanyScan.result ? 
                        (() => {
                          try {
                            const parsed = JSON.parse(mostRecentSecurityTrailsCompanyScan.result);
                            return parsed && parsed.domains ? parsed.domains.length : 0;
                          } catch (e) {
                            return 0;
                          }
                        })() : 0,
                      disabled: !hasSecurityTrailsApiKey,
                      disabledMessage: !hasSecurityTrailsApiKey ? 'SecurityTrails API key not configured' : null
                    },
                    { 
                      name: 'GitHub Recon Tools', 
                      link: 'https://github.com/gwen001/github-search',
                      description: 'Looks for organization mentions and domain patterns in public GitHub repos to discover config files, email addresses, or links to other root domains.',
                      isActive: true,
                      status: mostRecentGitHubReconScanStatus,
                      isScanning: isGitHubReconScanning,
                      onScan: startGitHubReconScan,
                      onResults: handleOpenGitHubReconResultsModal,
                      onHistory: handleOpenGitHubReconHistoryModal,
                      resultCount: mostRecentGitHubReconScan && mostRecentGitHubReconScan.result ? 
                        (() => {
                          try {
                            // Handle null, undefined, or empty string cases
                            if (!mostRecentGitHubReconScan.result || mostRecentGitHubReconScan.result === '' || 
                                mostRecentGitHubReconScan.result === 'undefined' || mostRecentGitHubReconScan.result === 'null') {
                              return 0;
                            }
                            
                            const parsed = JSON.parse(mostRecentGitHubReconScan.result);
                            
                            // Handle different possible result structures
                            if (Array.isArray(parsed)) {
                              return parsed.length;
                            } else if (parsed.domains && Array.isArray(parsed.domains)) {
                              return parsed.domains.length;
                            }
                            
                            return 0;
                          } catch (e) {
                            return 0;
                          }
                        })() : 0,
                      disabled: !hasGitHubApiKey,
                      disabledMessage: !hasGitHubApiKey ? 'GitHub API key not configured' : null
                    },
                    { 
                      name: 'Shodan CLI / API', 
                      link: 'https://shodan.io',
                      description: 'Search engine for internet-connected devices and services.',
                      isActive: true,
                      status: mostRecentShodanCompanyScanStatus,
                      isScanning: isShodanCompanyScanning,
                      onScan: startShodanCompanyScan,
                      onResults: handleOpenShodanCompanyResultsModal,
                      onHistory: handleOpenShodanCompanyHistoryModal,
                      resultCount: mostRecentShodanCompanyScan && mostRecentShodanCompanyScan.result ? 
                        (() => {
                          try {
                            const parsed = JSON.parse(mostRecentShodanCompanyScan.result);
                            return parsed && parsed.domains ? parsed.domains.length : 0;
                          } catch (e) {
                            return 0;
                          }
                        })() : 0,
                      disabled: !hasShodanApiKey,
                      disabledMessage: !hasShodanApiKey ? 'Shodan API key not configured' : null
                    },
                    { 
                      name: 'Censys', 
                      link: 'https://censys.io',
                      description: 'Censys helps security teams discover, monitor, and analyze assets to prevent exposure and reduce risk.',
                      isActive: true,
                      status: mostRecentCensysCompanyScanStatus,
                      isScanning: isCensysCompanyScanning,
                      onScan: startCensysCompanyScan,
                      onResults: handleOpenCensysCompanyResultsModal,
                      onHistory: handleOpenCensysCompanyHistoryModal,
                      resultCount: mostRecentCensysCompanyScan && mostRecentCensysCompanyScan.result ? 
                        (() => {
                          try {
                            const parsed = JSON.parse(mostRecentCensysCompanyScan.result);
                            return parsed && parsed.domains ? parsed.domains.length : 0;
                          } catch (e) {
                            return 0;
                          }
                        })() : 0,
                      disabled: !hasCensysApiKey,
                      disabledMessage: !hasCensysApiKey ? 'Censys API key not configured' : null
                    },
                  ].map((tool, index) => (
                    <Col key={index}>
                      <Card className={`h-100 text-center position-relative af-tool-card ${tool.isScanning ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '250px' }}>
                        {(tool.name === 'Shodan CLI / API' || tool.name === 'Censys') && (
                          <div className="position-absolute" style={{ top: '12px', right: '12px', zIndex: 1 }}>
                            <i className="bi bi-currency-dollar" style={{ fontSize: '1.05rem', color: 'var(--af-warning-icon)' }} title="Requires paid API key" />
                          </div>
                        )}
                        <Card.Body className="d-flex flex-column">
                          <Card.Title className="mb-2 fs-6">
                            <a href={tool.link} className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                              {tool.name}
                            </a>
                          </Card.Title>
                          <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                            {tool.description}
                          </Card.Text>
                          <div className="mt-auto">
                            <div className="af-metric-grid mb-3 card-metric">
                              <div className="af-metric-cell">
                                <div className={`af-metric-val ${(tool.resultCount || 0) > 0 ? '' : 'is-zero'}`.trim()}>
                                  {formatCount(tool.resultCount || 0)}
                                </div>
                                <div className="af-metric-label card-metric-label">Domains</div>
                              </div>
                            </div>
                            <div className="af-card-actions">
                              <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={tool.onHistory}>History</Button>
                              <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={tool.onResults}>Results</Button>
                              <Button
                                variant="secondary"
                                size="sm"
                                className="af-btn-scan"
                                onClick={tool.onScan}
                                disabled={!tool.isActive || tool.disabled || tool.isScanning}
                                title={tool.disabledMessage}
                              >
                                <span className="btn-content">
                                  {tool.isScanning ? <Spinner animation="border" size="sm" role="status" aria-hidden="true" /> : 'Scan'}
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

export function CompanyConsolidateRootDomainsBody({ ws }) {
  const {
    consolidatedCompanyDomains,
    consolidatedCompanyDomainsCount,
    handleConsolidateCompanyDomains,
    handleInvestigateRootDomains,
    handleOpenAddWildcardTargetsModal,
    handleOpenTrimRootDomainsModal,
    handleValidateRootDomains,
    isConsolidatingCompanyDomains,
    isInvestigateScanning,
    scopeTargets,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col>
                    <Card className={`h-100 text-center af-tool-card ${isConsolidatingCompanyDomains || isInvestigateScanning ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">Consolidate Root Domains</Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Each tool has discovered root domains for the company. Consolidate them into a single list of unique domains and then add them as Wildcard targets for subdomain enumeration.
                        </Card.Text>
                        <div className="mt-auto">
                          {(() => {
                            const createdWildcards = scopeTargets.filter(target => {
                              if (target.type !== 'Wildcard' || !target.scope_target) return false;
                              const baseDomain = target.scope_target.startsWith('*.')
                                ? target.scope_target.substring(2)
                                : target.scope_target;
                              return consolidatedCompanyDomains.some(item => {
                                const domain = typeof item === 'string' ? item : item.domain;
                                return domain && domain.toLowerCase() === baseDomain.toLowerCase();
                              });
                            }).length;
                            return (
                              <div className="af-metric-grid mb-3 card-metric">
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${consolidatedCompanyDomainsCount > 0 ? '' : 'is-zero'}`.trim()}>
                                    {formatCount(consolidatedCompanyDomainsCount)}
                                  </div>
                                  <div className="af-metric-label card-metric-label">Unique Root Domains</div>
                                </div>
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${createdWildcards > 0 ? '' : 'is-zero'}`.trim()}>
                                    {formatCount(createdWildcards)}
                                  </div>
                                  <div className="af-metric-label card-metric-label">Wildcard Targets Created</div>
                                </div>
                              </div>
                            );
                          })()}
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenTrimRootDomainsModal}>Trim Root Domains</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleInvestigateRootDomains} disabled={consolidatedCompanyDomainsCount === 0 || isInvestigateScanning}>
                              <span className="btn-content">
                                {isInvestigateScanning ? <Spinner animation="border" size="sm" role="status" aria-hidden="true" /> : 'Investigate'}
                              </span>
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleValidateRootDomains} disabled={true}>Validate</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenAddWildcardTargetsModal} disabled={consolidatedCompanyDomainsCount === 0}>Add Wildcard Target</Button>
                            <Button variant="secondary" size="sm" className="af-btn-scan" onClick={handleConsolidateCompanyDomains} disabled={isConsolidatingCompanyDomains}>
                              <span className="btn-content">
                                {isConsolidatingCompanyDomains ? <Spinner animation="border" size="sm" role="status" aria-hidden="true" /> : 'Consolidate'}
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

export function CompanyCloudAssetsDnsBody({ ws }) {
  const {
    amassEnumCompanyCloudDomains,
    amassEnumScannedDomainsCount,
    dnsxCompanyDnsRecords,
    dnsxScannedDomainsCount,
    handleOpenAmassEnumCompanyHistoryModal,
    handleOpenAmassEnumCompanyResultsModal,
    handleOpenAmassEnumConfigModal,
    handleOpenDNSxCompanyHistoryModal,
    handleOpenDNSxCompanyResultsModal,
    handleOpenDNSxConfigModal,
    isAmassEnumCompanyScanning,
    isDNSxCompanyScanning,
    mostRecentAmassEnumCompanyScanStatus,
    mostRecentDNSxCompanyScanStatus,
    startAmassEnumCompanyScan,
    startDNSxCompanyScan,
  } = ws;
  return (
    <>
<Row className="row-cols-1 row-cols-md-2 g-3 mb-4">
                  <Col>
                    <Card className={`h-100 text-center af-tool-card ${isAmassEnumCompanyScanning || mostRecentAmassEnumCompanyScanStatus === "pending" || mostRecentAmassEnumCompanyScanStatus === "running" ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '280px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">
                          <a href="https://github.com/OWASP/Amass" className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                            Amass Enum
                          </a>
                        </Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Advanced DNS enumeration and cloud asset discovery using multiple techniques including DNS brute-forcing, reverse DNS, and certificate transparency.
                        </Card.Text>
                        <div className="mt-auto">
                          <div className="af-metric-grid mb-3 card-metric">
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${amassEnumScannedDomainsCount > 0 ? '' : 'is-zero'}`.trim()}>
                                {formatCount(amassEnumScannedDomainsCount)}
                              </div>
                              <div className="af-metric-label card-metric-label">Company Domains Scanned</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${(amassEnumCompanyCloudDomains?.length || 0) > 0 ? '' : 'is-zero'}`.trim()}>
                                {formatCount(amassEnumCompanyCloudDomains?.length || 0)}
                              </div>
                              <div className="af-metric-label card-metric-label">Cloud Assets Discovered</div>
                            </div>
                          </div>
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenAmassEnumCompanyHistoryModal}>History</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenAmassEnumConfigModal}>Config</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenAmassEnumCompanyResultsModal}>Results</Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-scan"
                              onClick={startAmassEnumCompanyScan}
                              disabled={isAmassEnumCompanyScanning || mostRecentAmassEnumCompanyScanStatus === "pending" || mostRecentAmassEnumCompanyScanStatus === "running"}
                            >
                              <span className="btn-content">
                                {isAmassEnumCompanyScanning || mostRecentAmassEnumCompanyScanStatus === "pending" || mostRecentAmassEnumCompanyScanStatus === "running" ? (
                                  <Spinner animation="border" size="sm" />
                                ) : 'Scan'}
                              </span>
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                  <Col>
                    <Card className={`h-100 text-center af-tool-card ${isDNSxCompanyScanning || mostRecentDNSxCompanyScanStatus === "pending" || mostRecentDNSxCompanyScanStatus === "running" ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '280px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">
                          <a href="https://github.com/projectdiscovery/dnsx" className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                            DNSx
                          </a>
                        </Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Fast and multi-purpose DNS toolkit for running multiple DNS queries and comprehensive DNS record discovery through advanced resolution techniques.
                        </Card.Text>
                        <div className="mt-auto">
                          <div className="af-metric-grid mb-3 card-metric">
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${dnsxScannedDomainsCount > 0 ? '' : 'is-zero'}`.trim()}>
                                {formatCount(dnsxScannedDomainsCount)}
                              </div>
                              <div className="af-metric-label card-metric-label">Company Domains Scanned</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${(dnsxCompanyDnsRecords?.length || 0) > 0 ? '' : 'is-zero'}`.trim()}>
                                {formatCount(dnsxCompanyDnsRecords?.length || 0)}
                              </div>
                              <div className="af-metric-label card-metric-label">DNS Records Discovered</div>
                            </div>
                          </div>
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenDNSxCompanyHistoryModal}>History</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenDNSxConfigModal}>Config</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenDNSxCompanyResultsModal}>Results</Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-scan"
                              onClick={startDNSxCompanyScan}
                              disabled={isDNSxCompanyScanning || mostRecentDNSxCompanyScanStatus === "pending" || mostRecentDNSxCompanyScanStatus === "running"}
                            >
                              <span className="btn-content">
                                {isDNSxCompanyScanning || mostRecentDNSxCompanyScanStatus === "pending" || mostRecentDNSxCompanyScanStatus === "running" ? (
                                  <Spinner animation="border" size="sm" />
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

export function CompanyCloudAssetsBruteForceBody({ ws }) {
  const {
    handleOpenCloudEnumConfigModal,
    handleOpenCloudEnumHistoryModal,
    handleOpenCloudEnumResultsModal,
    handleOpenKatanaCompanyConfigModal,
    handleOpenKatanaCompanyHistoryModal,
    handleOpenKatanaCompanyResultsModal,
    isCloudEnumScanning,
    isKatanaCompanyScanning,
    katanaCompanyCloudAssets,
    mostRecentCloudEnumScan,
    mostRecentCloudEnumScanStatus,
    mostRecentKatanaCompanyScanStatus,
    startCloudEnumScan,
    startKatanaCompanyScan,
  } = ws;
  return (
    <>
<Row className="row-cols-1 row-cols-md-2 g-3 mb-4">
                  <Col>
                    <Card className={`h-100 text-center af-tool-card ${isCloudEnumScanning || mostRecentCloudEnumScanStatus === "pending" || mostRecentCloudEnumScanStatus === "running" ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '280px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">
                          <a href="https://github.com/initstring/cloud_enum" className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                            Cloud Enum
                          </a>
                        </Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Multi-cloud OSINT tool for enumerating public resources in AWS, Azure, and Google Cloud through brute-force techniques.
                        </Card.Text>
                        <div className="mt-auto">
                          {(() => {
                            let cloudCount = 0;
                            if (mostRecentCloudEnumScan?.result) {
                              try {
                                const cloudAssets = JSON.parse(mostRecentCloudEnumScan.result);
                                if (Array.isArray(cloudAssets)) {
                                  cloudCount = cloudAssets.filter(asset => asset.platform && asset.target).length;
                                }
                              } catch {
                                cloudCount = 0;
                              }
                            }
                            return (
                              <div className="af-metric-grid mb-3 card-metric">
                                <div className="af-metric-cell">
                                  <div className={`af-metric-val ${cloudCount > 0 ? '' : 'is-zero'}`.trim()}>
                                    {formatCount(cloudCount)}
                                  </div>
                                  <div className="af-metric-label card-metric-label">Cloud Assets Discovered</div>
                                </div>
                              </div>
                            );
                          })()}
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenCloudEnumHistoryModal}>History</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenCloudEnumConfigModal}>Config</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenCloudEnumResultsModal}>Results</Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-scan"
                              onClick={startCloudEnumScan}
                              disabled={isCloudEnumScanning || mostRecentCloudEnumScanStatus === "pending" || mostRecentCloudEnumScanStatus === "running"}
                            >
                              {isCloudEnumScanning || mostRecentCloudEnumScanStatus === "pending" || mostRecentCloudEnumScanStatus === "running" ? (
                                <Spinner animation="border" size="sm" />
                              ) : 'Scan'}
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                  <Col>
                    <Card className={`h-100 text-center af-tool-card ${isKatanaCompanyScanning || mostRecentKatanaCompanyScanStatus === "pending" || mostRecentKatanaCompanyScanStatus === "running" ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '280px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">
                          <a href="https://github.com/projectdiscovery/katana" className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                            Katana
                          </a>
                        </Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Next-generation crawling and spidering framework designed for comprehensive web asset discovery and enumeration through intelligent crawling techniques.
                        </Card.Text>
                        <div className="mt-auto">
                          <div className="af-metric-grid mb-3 card-metric">
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${(katanaCompanyCloudAssets?.length || 0) > 0 ? '' : 'is-zero'}`.trim()}>
                                {formatCount(katanaCompanyCloudAssets ? katanaCompanyCloudAssets.length : 0)}
                              </div>
                              <div className="af-metric-label card-metric-label">Cloud Assets Discovered</div>
                            </div>
                          </div>
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenKatanaCompanyHistoryModal}>History</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenKatanaCompanyConfigModal}>Config</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenKatanaCompanyResultsModal}>Results</Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-scan"
                              onClick={startKatanaCompanyScan}
                              disabled={isKatanaCompanyScanning || mostRecentKatanaCompanyScanStatus === "pending" || mostRecentKatanaCompanyScanStatus === "running"}
                            >
                              {isKatanaCompanyScanning || mostRecentKatanaCompanyScanStatus === "pending" || mostRecentKatanaCompanyScanStatus === "running" ? (
                                <Spinner animation="border" size="sm" />
                              ) : 'Scan'}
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

export function CompanyAttackSurfaceBody({ ws }) {
  const {
    activeTarget,
    attackSurfaceASNsCount,
    attackSurfaceCloudAssetsCount,
    attackSurfaceFQDNsCount,
    attackSurfaceIPAddressesCount,
    attackSurfaceLiveWebServersCount,
    attackSurfaceNetworkRangesCount,
    handleConsolidateAttackSurface,
    handleInvestigateFQDNs,
    handleOpenAttackSurfaceVisualizationModal,
    handleOpenExploreAttackSurfaceModal,
    handleOpenManageAttackSurfaceModal,
    isConsolidatingAttackSurface,
    isInvestigatingFQDNs,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col>
                    <Card className={`h-100 text-center af-tool-card ${isConsolidatingAttackSurface || isInvestigatingFQDNs ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">{activeTarget.scope_target}'s Full Attack Surface</Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Comprehensive attack surface management and analysis for your company's digital footprint across all discovered assets, domains, and cloud resources.
                        </Card.Text>
                        <div className="mt-auto">
                          <div className="af-metric-grid mb-3 card-metric">
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${attackSurfaceASNsCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(attackSurfaceASNsCount)}</div>
                              <div className="af-metric-label card-metric-label">ASNs</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${attackSurfaceNetworkRangesCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(attackSurfaceNetworkRangesCount)}</div>
                              <div className="af-metric-label card-metric-label">Network Ranges</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${attackSurfaceIPAddressesCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(attackSurfaceIPAddressesCount)}</div>
                              <div className="af-metric-label card-metric-label">IP Addresses</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${attackSurfaceFQDNsCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(attackSurfaceFQDNsCount)}</div>
                              <div className="af-metric-label card-metric-label">Domain Names</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${attackSurfaceCloudAssetsCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(attackSurfaceCloudAssetsCount)}</div>
                              <div className="af-metric-label card-metric-label">Cloud Domains</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${attackSurfaceLiveWebServersCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(attackSurfaceLiveWebServersCount)}</div>
                              <div className="af-metric-label card-metric-label">Live Web Servers</div>
                            </div>
                          </div>
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenManageAttackSurfaceModal}>Manage</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenExploreAttackSurfaceModal}>Explore</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenAttackSurfaceVisualizationModal}>Visualize</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleInvestigateFQDNs} disabled={isInvestigatingFQDNs}>
                              {isInvestigatingFQDNs ? <Spinner animation="border" size="sm" role="status" aria-hidden="true" /> : 'Investigate'}
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-scan" onClick={handleConsolidateAttackSurface} disabled={isConsolidatingAttackSurface}>
                              {isConsolidatingAttackSurface ? <Spinner animation="border" size="sm" role="status" aria-hidden="true" /> : 'Consolidate'}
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

export function CompanyNucleiBody({ ws }) {
  const {
    getNucleiEstimatedScanTime,
    getNucleiImpactfulFindings,
    getNucleiSelectedTargetsCount,
    getNucleiSelectedTemplatesCount,
    getNucleiTotalFindings,
    handleOpenNucleiConfigModal,
    handleOpenNucleiHistoryModal,
    handleOpenNucleiResultsModal,
    isNucleiScanDisabled,
    isNucleiScanning,
    setCompanyConfigTool,
    startNucleiScan,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col>
                    <Card className={`h-100 text-center af-tool-card ${isNucleiScanning ? 'af-card-running' : ''}`.trim()} style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">
                          <a href="https://github.com/projectdiscovery/nuclei" className="text-decoration-none" style={{ color: 'var(--af-text)' }} target="_blank" rel="noopener noreferrer">
                            Nuclei Scanning
                          </a>
                        </Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Comprehensive vulnerability scanning across your entire company attack surface using Nuclei templates to identify security issues and potential bug bounty targets.
                        </Card.Text>
                        <div className="mt-auto">
                          {(() => {
                            const selTargets = getNucleiSelectedTargetsCount();
                            const selTemplates = getNucleiSelectedTemplatesCount();
                            const totalFindings = getNucleiTotalFindings();
                            const impactful = getNucleiImpactfulFindings();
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
                                  <div className="af-metric-val">{getNucleiEstimatedScanTime()}</div>
                                  <div className="af-metric-label card-metric-label">Estimated Scan Time</div>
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
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenNucleiHistoryModal}>History</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={() => setCompanyConfigTool({ key: 'nuclei', name: 'Nuclei' })}>Settings</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenNucleiConfigModal}>Configure</Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenNucleiResultsModal}>Results</Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              className="af-btn-scan"
                              disabled={isNucleiScanDisabled() || isNucleiScanning}
                              onClick={startNucleiScan}
                            >
                              {isNucleiScanning ? <Spinner animation="border" size="sm" /> : 'Scan'}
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
