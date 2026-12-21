import React, { forwardRef } from 'react';

const VALID_TIERS = new Set(['primary', 'secondary', 'ghost', 'link', 'danger', 'icon']);
const VALID_SIZES = new Set(['lg', 'md', 'sm']);

function renderIcon(icon) {
  if (!icon) return null;
  if (typeof icon === 'string') {
    const cls = icon.startsWith('bi ') ? icon : `bi ${icon}`;
    return <i className={`${cls} af-ui-btn-icon`} aria-hidden="true" />;
  }
  return (
    <span className="af-ui-btn-icon" aria-hidden="true">
      {icon}
    </span>
  );
}

function BusySpinner() {
  return (
    <svg
      className="af-btn-spin"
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

const Button = forwardRef(function Button(
  {
    tier = 'secondary',
    size = 'md',
    busy = false,
    busyLabel = null,
    icon = null,
    disabled = false,
    type = 'button',
    className = '',
    onClick,
    children,
    ...rest
  },
  ref
) {
  const safeTier = VALID_TIERS.has(tier) ? tier : 'secondary';
  const safeSize = VALID_SIZES.has(size) ? size : 'md';

  if (
    safeTier === 'icon' &&
    !rest['aria-label'] &&
    !rest['aria-labelledby'] &&
    typeof process !== 'undefined' &&
    process.env?.NODE_ENV !== 'production'
  ) {
    console.warn('Button with tier="icon" requires an aria-label or aria-labelledby.');
  }

  const classes = [
    'af-ui-btn',
    `af-ui-btn--${safeTier}`,
    `af-ui-btn--${safeSize}`,
    className,
  ]
    .filter(Boolean)
    .join(' ');

  const handleClick = (event) => {
    if (disabled || busy) {
      event.preventDefault();
      event.stopPropagation();
      return;
    }
    if (onClick) onClick(event);
  };

  const iconEl = renderIcon(icon);
  const idleContent = (
    <>
      {iconEl}
      {children}
    </>
  );

  const activeBusyLabel = busyLabel ?? children;

  return (
    <button
      ref={ref}
      type={type}
      className={classes}
      disabled={disabled}
      aria-busy={busy ? 'true' : undefined}
      aria-disabled={busy && !disabled ? 'true' : undefined}
      onClick={handleClick}
      {...rest}
    >
      {busy ? (
        <span className="af-swap">
          <span aria-hidden="true">{idleContent}</span>
          <span>
            <BusySpinner />
            {activeBusyLabel}
          </span>
        </span>
      ) : (
        idleContent
      )}
    </button>
  );
});

export default Button;
