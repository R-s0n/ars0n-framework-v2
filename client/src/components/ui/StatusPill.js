import React from 'react';
import { normalizeScanStatus } from '../../utils/formatters';

function StatusPill({ status, label = null, tone = null, className = '' }) {
  const normalized = status !== undefined ? normalizeScanStatus(status) : null;
  const finalLabel = label ?? normalized?.label ?? 'Idle';
  const finalTone = tone ?? normalized?.tone ?? 'muted';

  return (
    <span className={`af-pill is-${finalTone} ${className}`.trim()}>
      <span className="af-pill-dot" aria-hidden="true" />
      <span>{finalLabel}</span>
    </span>
  );
}

export default StatusPill;
