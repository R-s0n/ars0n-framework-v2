import React from 'react';
import { normalizeScanStatus } from '../../utils/formatters';
import Spin from './Spin';

const TONE_COMPAT = {
  muted: 'off',
  running: 'neutral',
  off: 'off',
  neutral: 'neutral',
  warning: 'warning',
  info: 'info',
  success: 'success',
  danger: 'danger',
};

/**
 * Closed ten-word scan status pill (BUILD-SPEC 2.9).
 * Running renders a neutral spinner, never a blue dot.
 */
function StatusPill({
  status,
  label = null,
  tone = null,
  suffix = null,
  spinner = null,
  pendingMeans = 'queued',
  className = '',
}) {
  const normalized = status !== undefined ? normalizeScanStatus(status, { pendingMeans }) : null;
  const key = normalized?.key ?? 'not_run';
  const finalLabel = label ?? normalized?.label ?? 'Not run';
  const rawTone = tone ?? normalized?.tone ?? 'off';
  const finalTone = TONE_COMPAT[rawTone] || 'off';
  const showSpinner = spinner !== null ? Boolean(spinner) : key === 'running';

  return (
    <span
      className={`af-pill is-${finalTone} ${className}`.trim()}
      data-status={key}
    >
      {showSpinner ? (
        <Spin size={14} />
      ) : (
        <span className="af-pill-dot" aria-hidden="true" />
      )}
      <span>{finalLabel}</span>
      {suffix !== null && suffix !== undefined && suffix !== '' && (
        <>
          <span aria-hidden="true">{'\u00b7'}</span>
          <span className="af-num">{suffix}</span>
        </>
      )}
    </span>
  );
}

export default StatusPill;
