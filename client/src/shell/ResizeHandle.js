import React from 'react';

const KEY_STEP = 16;
const KEY_STEP_LARGE = 40;

/**
 * Accessible vertical window splitter (WAI-ARIA APG separator pattern).
 * Supports pointer drag, double-click reset, and keyboard Arrow / Shift+Arrow / Home / End / Enter.
 */
export default function ResizeHandle({
  side = 'left',
  controlsId,
  label,
  value,
  min,
  max,
  isDragging = false,
  className = '',
  onPointerDown,
  onPointerMove,
  onPointerUp,
  onPointerCancel,
  onLostPointerCapture,
  onDoubleClick,
  onStep,
  onMin,
  onMax,
  onReset,
}) {
  const handleKeyDown = (e) => {
    const step = e.shiftKey ? KEY_STEP_LARGE : KEY_STEP;
    const dir = side === 'left' ? 1 : -1;

    if (e.key === 'ArrowRight') {
      e.preventDefault();
      onStep?.(step * dir);
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      onStep?.(-step * dir);
    } else if (e.key === 'Home') {
      e.preventDefault();
      onMin?.();
    } else if (e.key === 'End') {
      e.preventDefault();
      onMax?.();
    } else if (e.key === 'Enter') {
      e.preventDefault();
      onReset?.();
    }
  };

  const classes = [
    'af-resize-handle',
    side === 'right' ? 'af-resize-handle--right' : 'af-resize-handle--left',
    isDragging ? 'is-dragging' : '',
    className,
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <div
      role="separator"
      tabIndex={0}
      aria-orientation="vertical"
      aria-label={label}
      aria-controls={controlsId}
      aria-valuenow={value}
      aria-valuemin={min}
      aria-valuemax={max}
      aria-valuetext={`${value} pixels`}
      title="Drag to resize. Double-click to reset."
      className={classes}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onPointerCancel={onPointerCancel}
      onLostPointerCapture={onLostPointerCapture}
      onDoubleClick={onDoubleClick}
      onKeyDown={handleKeyDown}
    >
      <span className="af-resize-handle-grip" aria-hidden="true" />
    </div>
  );
}
