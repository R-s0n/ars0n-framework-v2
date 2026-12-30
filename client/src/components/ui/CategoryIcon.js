import React from 'react';
import { categoryInfo } from '../../data/categories';

/**
 * Small monochrome icon representing one of the three workflow categories:
 * Recon (magnifier), Enumeration (tree/list), or Testing (crosshair).
 * Includes screen-reader text unless decorative={true} (when visible text sits next to it).
 */
export default function CategoryIcon({
  category,
  size = 14,
  decorative = false,
  className = '',
}) {
  const info = categoryInfo(category);
  if (!info) return null;

  const svg = (
    <svg
      aria-hidden="true"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={`af-cat-icon ${className}`.trim()}
    >
      <path d={info.iconPath} />
    </svg>
  );

  if (decorative) {
    return svg;
  }

  return (
    <span className="af-cat-icon-wrap" title={info.name}>
      {svg}
      <span className="visually-hidden">{info.name}</span>
    </span>
  );
}
