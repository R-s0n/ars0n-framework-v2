import React from 'react';

/**
 * Shared arc spinner from the v2 design boards (BUILD-SPEC 2.2, 2.6).
 * Stops automatically under prefers-reduced-motion.
 */
export default function Spin({ size = 14, className = '' }) {
  return (
    <svg
      className={`af-spin ${className}`.trim()}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.5"
      strokeLinecap="round"
      aria-hidden="true"
    >
      <path d="M12 3a9 9 0 1 0 9 9" />
    </svg>
  );
}
