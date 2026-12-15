import { Row, Col, Button, Card, Alert, Spinner, ProgressBar } from 'react-bootstrap';
import { useState, useEffect, useRef, memo, useMemo } from 'react';
import AutoScanConfigModal from '../modals/autoScanConfigModal';
import { getHttpxResultsCount } from '../utils/miscUtils';
import { formatCount } from '../utils/formatters';
import { StatusPill } from './ui';

const ManageScopeTargets = memo(function ManageScopeTargets({ 
  handleOpen, 
  handleActiveModalOpen, 
  activeTarget, 
  scopeTargets, 
  getTypeIcon,
  onAutoScan,
  isAutoScanning,
  isAutoScanPaused,
  isAutoScanPausing,
  isAutoScanCancelling,
  setIsAutoScanPausing,
  setIsAutoScanCancelling,
  autoScanCurrentStep,
  mostRecentGauScanStatus,
  consolidatedSubdomains = [],
  mostRecentHttpxScan,
  onOpenAutoScanHistory
}) {
  const [showConfigModal, setShowConfigModal] = useState(false);
  const [autoScanConfig, setAutoScanConfig] = useState(null);
  const [configLoading, setConfigLoading] = useState(true);
  const [scanStartTime, setScanStartTime] = useState(null);
  const [scanEndTime, setScanEndTime] = useState(null);
  const [elapsed, setElapsed] = useState('');
  const [finalDuration, setFinalDuration] = useState('');
  const prevIsAutoScanning = useRef(isAutoScanning);
  const intervalRef = useRef(null);
  const [displayStatus, setDisplayStatus] = useState('idle');
  const resetTimeoutRef = useRef(null);
  const [isResuming, setIsResuming] = useState(false);

  useEffect(() => {
    const fetchConfig = async () => {
      setConfigLoading(true);
      try {
        const response = await fetch(`/api/api/auto-scan-config`);
        if (response.ok) {
          const data = await response.json();
          setAutoScanConfig(data);
          console.log('[AutoScanConfig] Fetched from backend:', data);
        }
      } catch (e) {
        const fallback = {
          amass: true, sublist3r: true, assetfinder: true, gau: true, ctl: true, subfinder: true, consolidate_httpx_round1: true, shuffledns: true, cewl: true, consolidate_httpx_round2: true, gospider: true, subdomainizer: true, consolidate_httpx_round3: true, nuclei_screenshot: true, metadata: true, maxConsolidatedSubdomains: 2500, maxLiveWebServers: 500
        };
        setAutoScanConfig(fallback);
        console.log('[AutoScanConfig] Fallback to defaults:', fallback);
      } finally {
        setConfigLoading(false);
      }
    };
    fetchConfig();
  }, []);

  useEffect(() => {
    if (!prevIsAutoScanning.current && isAutoScanning) {
      // Scan starting
      setScanStartTime(new Date());
      setScanEndTime(null);
      setFinalDuration('');
      setDisplayStatus('running');
      
      // Clear any pending reset timeout
      if (resetTimeoutRef.current) {
        clearTimeout(resetTimeoutRef.current);
        resetTimeoutRef.current = null;
      }
    } else if (prevIsAutoScanning.current && !isAutoScanning) {
      // Scan completing
      setScanEndTime(new Date());
      setDisplayStatus('completed');
      
      if (scanStartTime) {
        const now = new Date();
        const diff = now - new Date(scanStartTime);
        const mins = Math.floor(diff / 60000);
        const secs = Math.floor((diff % 60000) / 1000);
        setFinalDuration(`${mins}m ${secs < 10 ? '0' : ''}${secs}s`);
      }
      
      // Set a timeout to reset status to idle after 5 seconds
      resetTimeoutRef.current = setTimeout(() => {
        setDisplayStatus('idle');
        setScanStartTime(null);
        setScanEndTime(null);
        setFinalDuration('');
        console.log('Reset to idle status after 5-second delay');
      }, 5000);
    }
    
    // Update displayStatus based on pause state
    if (isAutoScanning && isAutoScanPaused) {
      setDisplayStatus('paused');
    } else if (isAutoScanning && !isAutoScanPaused) {
      setDisplayStatus('running');
    }
    
    prevIsAutoScanning.current = isAutoScanning;
  }, [isAutoScanning, scanStartTime, isAutoScanPaused]);

  // Clean up timeout on unmount
  useEffect(() => {
    return () => {
      if (resetTimeoutRef.current) {
        clearTimeout(resetTimeoutRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (isAutoScanning && scanStartTime) {
      intervalRef.current = setInterval(() => {
        const now = scanEndTime ? new Date(scanEndTime) : new Date();
        const diff = now - new Date(scanStartTime);
        const mins = Math.floor(diff / 60000);
        const secs = Math.floor((diff % 60000) / 1000);
        setElapsed(`${mins}m ${secs < 10 ? '0' : ''}${secs}s`);
      }, 1000);
      return () => clearInterval(intervalRef.current);
    } else {
      setElapsed('');
      clearInterval(intervalRef.current);
    }
  }, [isAutoScanning, scanStartTime, scanEndTime]);

  // Add a useEffect to reset the UI when autoScanCurrentStep changes to idle
  useEffect(() => {
    if (autoScanCurrentStep === 'idle' && !isAutoScanning) {
      // This means a scan is about to start or has been reset
      setDisplayStatus('idle');
      setScanStartTime(null);
      setScanEndTime(null);
      setFinalDuration('');
      setElapsed('');
      
      // Clear any pending reset timeout
      if (resetTimeoutRef.current) {
        clearTimeout(resetTimeoutRef.current);
        resetTimeoutRef.current = null;
      }
    }
  }, [autoScanCurrentStep, isAutoScanning]);

  const handleConfigure = async () => {
    // Fetch latest config before showing the modal
    setConfigLoading(true);
    try {
      const response = await fetch(`/api/api/auto-scan-config`);
      if (response.ok) {
        const data = await response.json();
        setAutoScanConfig(data);
        console.log('[AutoScanConfig] Fetched fresh config before opening modal:', data);
      }
    } catch (e) {
      console.error('[AutoScanConfig] Error fetching config:', e);
    } finally {
      setConfigLoading(false);
      setShowConfigModal(true);
    }
  };

  const handleConfigSave = async (config) => {
    setConfigLoading(true);
    console.log('[AutoScanConfig] Saving config to backend:', config);
    try {
      // The config is already saved by the modal, just update our local state
      setAutoScanConfig(config);
      setShowConfigModal(false);
      console.log('[AutoScanConfig] Updated local config from modal:', config);
    } finally {
      setConfigLoading(false);
    }
  };

  const handlePause = async () => {
    if (!activeTarget || !activeTarget.id) return;
    
    if (!isAutoScanPaused) {
      // Pause the scan
      setIsAutoScanPausing(true);
      try {
        const response = await fetch(
          `/api/api/auto-scan-state/${activeTarget.id}`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ 
              current_step: autoScanCurrentStep,
              is_paused: true,
              is_cancelled: false
            })
          }
        );
        if (!response.ok) {
          console.error('Error pausing auto scan:', await response.text());
          setIsAutoScanPausing(false);
        }
      } catch (error) {
        console.error('Error pausing auto scan:', error);
        setIsAutoScanPausing(false);
      }
    } else {
      // Resume the scan - set resuming state immediately
      setIsResuming(true);
      try {
        const response = await fetch(
          `/api/api/auto-scan-state/${activeTarget.id}`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ 
              current_step: autoScanCurrentStep,
              is_paused: false,
              is_cancelled: false
            })
          }
        );
        if (!response.ok) {
          console.error('Error resuming auto scan:', await response.text());
          setIsResuming(false);
        }
        
        // Poll to detect when the scan actually resumes
        const checkInterval = setInterval(async () => {
          try {
            const statusResponse = await fetch(
              `/api/api/auto-scan-state/${activeTarget.id}`
            );
            
            if (statusResponse.ok) {
              const data = await statusResponse.json();
              if (!data.is_paused) {
                setIsResuming(false);
                clearInterval(checkInterval);
              }
            }
          } catch (error) {
            console.error('Error checking auto scan state:', error);
          }
        }, 1000);
        
        // Clear the interval after 10 seconds maximum
        setTimeout(() => {
          clearInterval(checkInterval);
          setIsResuming(false); // Reset resuming state after timeout
        }, 10000);
      } catch (error) {
        console.error('Error resuming auto scan:', error);
        setIsResuming(false);
      }
    }
  };

  const handleCancel = async () => {
    if (!activeTarget || !activeTarget.id) return;
    
    setIsAutoScanCancelling(true);
    try {
      const response = await fetch(
        `/api/api/auto-scan-state/${activeTarget.id}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ 
            current_step: autoScanCurrentStep,
            is_paused: false,
            is_cancelled: true
          })
        }
      );
      
      if (!response.ok) {
        console.error('Error cancelling auto scan:', await response.text());
        setIsAutoScanCancelling(false);
      } else {
        // Poll status to check if scan has already completed
        const checkInterval = setInterval(async () => {
          try {
            const statusResponse = await fetch(
              `/api/api/auto-scan-state/${activeTarget.id}`
            );
            
            if (statusResponse.ok) {
              const data = await statusResponse.json();
              if (data.current_step === 'completed' || !isAutoScanning) {
                setIsAutoScanCancelling(false);
                clearInterval(checkInterval);
              }
            }
          } catch (error) {
            console.error('Error checking auto scan state:', error);
          }
        }, 1000);
        
        // Clear the interval after 10 seconds maximum
        setTimeout(() => {
          clearInterval(checkInterval);
        }, 10000);
      }
    } catch (error) {
      console.error('Error cancelling auto scan:', error);
      setIsAutoScanCancelling(false);
    }
  };

  const formatStepName = (stepKey) => {
    // If this is a step for a disabled tool, don't show it
    if (autoScanConfig) {
      const stepConfigMapping = {
        'amass': 'amass',
        'sublist3r': 'sublist3r',
        'assetfinder': 'assetfinder',
        'gau': 'gau',
        'ctl': 'ctl',
        'subfinder': 'subfinder',
        'consolidate': 'consolidate_httpx_round1',
        'httpx': 'consolidate_httpx_round1',
        'shuffledns': 'shuffledns',
        'shuffledns_cewl': 'cewl',
        'consolidate_round2': 'consolidate_httpx_round2',
        'httpx_round2': 'consolidate_httpx_round2',
        'gospider': 'gospider',
        'subdomainizer': 'subdomainizer',
        'consolidate_round3': 'consolidate_httpx_round3',
        'httpx_round3': 'consolidate_httpx_round3',
        'nuclei-screenshot': 'nuclei_screenshot',
        'metadata': 'metadata',
        'nuclei': 'nuclei'
      };
      
      const configKey = stepConfigMapping[stepKey];
      if (configKey && autoScanConfig[configKey] === false) {
        return 'away from responsibilities...';
      }
    }
    
    if (!stepKey) return 'Processing';
    
    return stepKey
      .split('_')
      .map(word => word.charAt(0).toUpperCase() + word.slice(1))
      .join(' ')
      .replace('Httpx', 'HTTPX')
      .replace('Sublist3r', 'Passive OSINT')
      .replace('Subdomainizer', 'Subdomainizer')
      .replace('Cewl', 'CeWL')
      .replace('Ctl', 'CTL')
      .replace('Gau', 'GAU')
      .replace('Nuclei-screenshot', 'Nuclei Screenshot');
  };

  const currentProgress = useMemo(() => {
    // If the display status is idle, always return 0
    if (displayStatus === 'idle' || !autoScanConfig || !autoScanCurrentStep || autoScanCurrentStep === 'idle') return 0;
    
    // If the display status is completed, return 100 for 5 seconds before resetting
    if (displayStatus === 'completed') return 100;
    
    // Define the full step sequence in execution order
    const fullStepSequence = [
      'amass', 'sublist3r', 'assetfinder', 'gau', 'ctl', 'subfinder',
      'consolidate', 'httpx', 
      'shuffledns', 'shuffledns_cewl',
      'consolidate_round2', 'httpx_round2',
      'gospider', 'subdomainizer',
      'consolidate_round3', 'httpx_round3',
      'nuclei-screenshot', 'metadata', 'nuclei', 'completed'
    ];
    
    // Map steps to their config keys
    const stepToConfigKeyMap = {
      'amass': 'amass', 
      'sublist3r': 'sublist3r', 
      'assetfinder': 'assetfinder', 
      'gau': 'gau', 
      'ctl': 'ctl', 
      'subfinder': 'subfinder',
      'consolidate': 'consolidate_httpx_round1',
      'httpx': 'consolidate_httpx_round1',
      'shuffledns': 'shuffledns',
      'shuffledns_cewl': 'cewl',
      'consolidate_round2': 'consolidate_httpx_round2',
      'httpx_round2': 'consolidate_httpx_round2',
      'gospider': 'gospider',
      'subdomainizer': 'subdomainizer',
      'consolidate_round3': 'consolidate_httpx_round3',
      'httpx_round3': 'consolidate_httpx_round3',
      'nuclei-screenshot': 'nuclei_screenshot',
      'metadata': 'metadata',
      'nuclei': 'nuclei'
    };
    
    const currentStepIndex = fullStepSequence.indexOf(autoScanCurrentStep);
    if (currentStepIndex === -1) return 0; // Step not found in sequence
    
    
    // Filter and sort enabled steps
    let enabledSteps = [];
    for (const [stepName, configKey] of Object.entries(stepToConfigKeyMap)) {
      if (autoScanConfig[configKey] === true) {
        // Only add steps once (avoid duplicates like consolidate/httpx)
        if (!enabledSteps.includes(stepName) && 
            (!stepName.includes('httpx') || !enabledSteps.includes(stepName.replace('httpx', 'consolidate')))) {
          enabledSteps.push(stepName);
        }
      }
    }
    
    // Sort enabled steps by their order in the full sequence
    enabledSteps.sort((a, b) => 
      fullStepSequence.indexOf(a) - fullStepSequence.indexOf(b));
    
    // If no enabled steps, return 0
    if (enabledSteps.length === 0) return 0;
    
    // Count how many enabled steps have been completed
    let completedEnabledSteps = 0;
    for (let i = 0; i < enabledSteps.length; i++) {
      const enabledStep = enabledSteps[i];
      const enabledStepIndex = fullStepSequence.indexOf(enabledStep);
      
      if (currentStepIndex > enabledStepIndex) {
        // We've passed this enabled step
        completedEnabledSteps++;
      } else if (currentStepIndex === enabledStepIndex) {
        // We're on this enabled step - count it as halfway done
        completedEnabledSteps += 0.5;
        break;
      } else {
        // We haven't reached this enabled step yet
        break;
      }
    }
    
    // Calculate progress as a percentage of enabled steps completed
    const progress = Math.round((completedEnabledSteps / enabledSteps.length) * 100);
    
    // Add debug logging for troubleshooting
    console.log(`[Progress] Current step: ${autoScanCurrentStep}, index: ${currentStepIndex}`);
    console.log(`[Progress] Enabled steps (${enabledSteps.length}):`, enabledSteps);
    console.log(`[Progress] Completed steps: ${completedEnabledSteps}, Progress: ${progress}%`);
    
    // Cap at 95% until completed
    return Math.min(progress, 95);
  }, [displayStatus, autoScanConfig, autoScanCurrentStep]);


  return (
    <>
      <Row className="align-items-center mb-3 g-2">
        <Col>
          <h3 className="mb-0 fs-5 fw-semibold" style={{ color: 'var(--af-text-secondary)' }}>
            Active Scope Target
          </h3>
        </Col>
        <Col xs="auto" className="d-flex align-items-center gap-2 flex-wrap">
          <Button
            variant="secondary"
            className="af-btn-secondary"
            onClick={handleActiveModalOpen}
            disabled={isAutoScanning}
          >
            Select Active Target
          </Button>
          <Button
            variant="light"
            className="af-btn-primary"
            onClick={handleOpen}
            disabled={isAutoScanning}
          >
            Add Scope Target
          </Button>
        </Col>
      </Row>
      <Row className="mb-4">
        <Col>
          {activeTarget && (
            <Card className="af-scope-card">
              <Card.Body className="p-3 p-md-4">
                <div className="d-flex justify-content-between align-items-center gap-3 flex-wrap mb-2">
                  <div className="d-flex align-items-center gap-2 flex-wrap">
                    <span className="fw-semibold" style={{ fontSize: '1.35rem', color: '#ffffff', letterSpacing: '-0.02em' }}>
                      {activeTarget.scope_target}
                    </span>
                    <span className="af-tag">{activeTarget.type}</span>
                    {activeTarget.type === 'URL' && (
                      <button
                        type="button"
                        className="af-btn-icon"
                        title="Open URL in a new tab"
                        aria-label="Open URL in a new tab"
                        onClick={() => window.open(activeTarget.scope_target, '_blank', 'noopener,noreferrer')}
                      >
                        <i className="bi bi-box-arrow-up-right" style={{ fontSize: '1rem' }} aria-hidden="true" />
                      </button>
                    )}
                  </div>
                  <div className="d-flex align-items-center gap-2">
                    {activeTarget.type === 'Wildcard' && (
                      <StatusPill
                        status={displayStatus}
                        label={
                          displayStatus === 'running'
                            ? `Running ${formatStepName(autoScanCurrentStep)}`
                            : (displayStatus === 'paused' ? 'Paused' : undefined)
                        }
                      />
                    )}
                    <img src={getTypeIcon(activeTarget.type)} alt={activeTarget.type} style={{ width: '28px' }} />
                  </div>
                </div>

                {/* Only show auto scan UI for Wildcard targets */}
                {activeTarget.type === 'Wildcard' && (
                  <>
                    {/* Auto Scan Telemetry Well */}
                    <div className="af-metric-well mt-3 mb-3">
                      <Row className="g-3 align-items-center">
                        <Col xs={12} md={6}>
                          <div className="d-flex justify-content-between py-1 small">
                            <span style={{ color: 'var(--af-text-secondary)' }}>Auto Scan Status</span>
                            <span className="fw-semibold af-mono d-inline-flex align-items-center gap-2">
                              {displayStatus === 'running' && <Spinner animation="border" size="sm" />}
                              {displayStatus === 'running'
                                ? 'Running'
                                : displayStatus === 'completed'
                                  ? 'Completed'
                                  : displayStatus === 'paused'
                                    ? 'Paused'
                                    : 'Idle'}
                            </span>
                          </div>
                          <div className="d-flex justify-content-between py-1 small">
                            <span style={{ color: 'var(--af-text-secondary)' }}>Start Time</span>
                            <span className="af-mono">
                              {scanStartTime ? new Date(scanStartTime).toLocaleTimeString() : '-'}
                            </span>
                          </div>
                          <div className="d-flex justify-content-between py-1 small">
                            <span style={{ color: 'var(--af-text-secondary)' }}>
                              {isAutoScanning ? 'Elapsed' : 'Duration'}
                            </span>
                            <span className="af-mono">
                              {isAutoScanning
                                ? (elapsed || '0m 00s')
                                : (finalDuration || (scanEndTime ? '0m 00s' : '-'))}
                            </span>
                          </div>
                        </Col>
                        <Col xs={12} md={6}>
                          <div
                            className={`d-flex justify-content-between py-1 small ${
                              isAutoScanPaused &&
                              consolidatedSubdomains.length > (autoScanConfig?.maxConsolidatedSubdomains ?? 2500)
                                ? 'text-danger flashing-text'
                                : ''
                            }`.trim()}
                          >
                            <span style={{ color: 'var(--af-text-secondary)' }}>Consolidated Subdomains</span>
                            <span className="af-mono fw-semibold">
                              {formatCount(consolidatedSubdomains.length)} / {formatCount(autoScanConfig?.maxConsolidatedSubdomains ?? 2500)}
                            </span>
                          </div>
                          <div
                            className={`d-flex justify-content-between py-1 small ${
                              isAutoScanPaused &&
                              getHttpxResultsCount(mostRecentHttpxScan) > (autoScanConfig?.maxLiveWebServers ?? 500)
                                ? 'text-danger flashing-text'
                                : ''
                            }`.trim()}
                          >
                            <span style={{ color: 'var(--af-text-secondary)' }}>Live Web Servers</span>
                            <span className="af-mono fw-semibold">
                              {formatCount(getHttpxResultsCount(mostRecentHttpxScan))} / {formatCount(autoScanConfig?.maxLiveWebServers ?? 500)}
                            </span>
                          </div>
                          <div className="d-flex justify-content-between py-1 small">
                            <span style={{ color: 'var(--af-text-secondary)' }}>Current Step</span>
                            <span className="af-mono">
                              {displayStatus === 'running'
                                ? formatStepName(autoScanCurrentStep)
                                : displayStatus === 'completed'
                                  ? 'Completed'
                                  : displayStatus === 'paused'
                                    ? (isAutoScanPaused &&
                                      ((consolidatedSubdomains.length > (autoScanConfig?.maxConsolidatedSubdomains ?? 2500)) ||
                                        (getHttpxResultsCount(mostRecentHttpxScan) > (autoScanConfig?.maxLiveWebServers ?? 500)))
                                        ? 'Paused (Limits exceeded)'
                                        : 'Paused')
                                    : 'Ready to scan'}
                            </span>
                          </div>
                        </Col>
                      </Row>

                      {/* Progress Bar */}
                      <div className="mt-2 pt-2" style={{ borderTop: '1px solid var(--af-border-hairline)' }}>
                        <div className="d-flex justify-content-between mb-1 small">
                          <span style={{ color: 'var(--af-text-secondary)' }}>Progress</span>
                          <span className="af-mono">
                            {displayStatus === 'idle' ? '0' : currentProgress}%
                          </span>
                        </div>
                        <ProgressBar
                          now={currentProgress}
                          variant="danger"
                          style={{ height: '7px', backgroundColor: 'var(--af-surface-raised)' }}
                        />
                      </div>
                    </div>

                    {/* Evenly distributed 5-button row with Auto Scan anchored far right */}
                    <div className="af-card-actions mt-3">
                      <Button
                        variant="secondary"
                        className="af-btn-secondary"
                        onClick={onOpenAutoScanHistory}
                        disabled={activeTarget?.type !== 'Wildcard'}
                      >
                        History
                      </Button>
                      <Button
                        variant="secondary"
                        className="af-btn-secondary"
                        onClick={handleConfigure}
                        disabled={activeTarget?.type !== 'Wildcard'}
                      >
                        Configure
                      </Button>
                      {isAutoScanPaused ? (
                        <Button
                          variant="secondary"
                          className="af-btn-secondary"
                          onClick={handlePause}
                          disabled={!isAutoScanning || isResuming}
                        >
                          {isResuming ? (
                            <span className="btn-content">
                              <span>Resuming</span>
                              <Spinner animation="border" size="sm" />
                            </span>
                          ) : 'Resume'}
                        </Button>
                      ) : (
                        <Button
                          variant="secondary"
                          className="af-btn-secondary"
                          onClick={handlePause}
                          disabled={!isAutoScanning || isAutoScanCancelling}
                        >
                          {isAutoScanPausing ? (
                            <span className="btn-content">
                              <span>Pausing</span>
                              <Spinner animation="border" size="sm" />
                            </span>
                          ) : 'Pause'}
                        </Button>
                      )}
                      <Button
                        variant="secondary"
                        className={isAutoScanning && !isAutoScanPaused ? 'af-btn-cancel-scan' : 'af-btn-secondary'}
                        onClick={handleCancel}
                        disabled={!isAutoScanning || isAutoScanPaused}
                      >
                        {isAutoScanCancelling ? (
                          <span className="btn-content">
                            <span>Cancelling</span>
                            <Spinner animation="border" size="sm" />
                          </span>
                        ) : 'Cancel'}
                      </Button>
                      <Button
                        variant="secondary"
                        className="af-btn-scan"
                        onClick={onAutoScan}
                        disabled={isAutoScanning || activeTarget?.type !== 'Wildcard'}
                      >
                        <span className="btn-content">
                          {isAutoScanning ? (
                            <>
                              <Spinner animation="border" size="sm" />
                              <span>Scanning</span>
                            </>
                          ) : 'Auto Scan'}
                        </span>
                      </Button>
                    </div>
                  </>
                )}
              </Card.Body>
            </Card>
          )}
        </Col>
      </Row>
      {scopeTargets.length === 0 && (
        <Alert variant="danger" className="mt-3">
          No scope targets available. Please add a new target.
        </Alert>
      )}

      <AutoScanConfigModal
        show={showConfigModal}
        handleClose={() => setShowConfigModal(false)}
        onSave={handleConfigSave}
        config={autoScanConfig}
        loading={configLoading}
      />
    </>
  );
});

export default ManageScopeTargets;
