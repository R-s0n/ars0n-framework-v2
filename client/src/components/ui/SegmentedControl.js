import React, { useRef } from 'react';

function formatSegmentCount(count) {
  if (typeof count === 'number' && Number.isFinite(count)) {
    return count.toLocaleString('en-US');
  }
  return count;
}

export default function SegmentedControl({
  options = [],
  value,
  onChange,
  disabled = false,
  className = '',
  ariaLabel = undefined,
  label = undefined,
  ...rest
}) {
  const buttonRefs = useRef([]);

  const enabledIndices = [];
  options.forEach((opt, index) => {
    if (!disabled && !opt.disabled) {
      enabledIndices.push(index);
    }
  });

  const selectedIndex = options.findIndex((opt) => opt.value === value && !disabled && !opt.disabled);
  const focusableIndex = selectedIndex >= 0 ? selectedIndex : (enabledIndices[0] ?? -1);

  const moveTo = (targetIndex) => {
    if (targetIndex < 0 || targetIndex >= options.length) return;
    const targetOption = options[targetIndex];
    if (!targetOption || disabled || targetOption.disabled) return;
    if (onChange && targetOption.value !== value) {
      onChange(targetOption.value);
    }
    const el = buttonRefs.current[targetIndex];
    if (el && typeof el.focus === 'function') {
      el.focus();
    }
  };

  const handleKeyDown = (event, currentIndex) => {
    if (enabledIndices.length === 0) return;
    const pos = enabledIndices.indexOf(currentIndex);

    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
      event.preventDefault();
      const nextPos = pos >= 0 ? (pos + 1) % enabledIndices.length : 0;
      moveTo(enabledIndices[nextPos]);
    } else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
      event.preventDefault();
      const prevPos = pos >= 0 ? (pos - 1 + enabledIndices.length) % enabledIndices.length : enabledIndices.length - 1;
      moveTo(enabledIndices[prevPos]);
    } else if (event.key === 'Home') {
      event.preventDefault();
      moveTo(enabledIndices[0]);
    } else if (event.key === 'End') {
      event.preventDefault();
      moveTo(enabledIndices[enabledIndices.length - 1]);
    }
  };

  const groupAriaLabel = rest['aria-label'] ?? ariaLabel ?? label;
  const classes = ['af-seg', className].filter(Boolean).join(' ');

  return (
    <div
      className={classes}
      role="radiogroup"
      aria-label={groupAriaLabel}
      {...rest}
    >
      {options.map((opt, index) => {
        const isChecked = opt.value === value;
        const isDisabled = disabled || Boolean(opt.disabled);
        const showCount = opt.count !== undefined && opt.count !== null;
        return (
          <button
            key={opt.value}
            ref={(el) => {
              buttonRefs.current[index] = el;
            }}
            type="button"
            role="radio"
            aria-checked={isChecked ? 'true' : 'false'}
            tabIndex={index === focusableIndex ? 0 : -1}
            disabled={isDisabled}
            className="af-seg-btn"
            onClick={() => {
              if (!isDisabled && onChange && opt.value !== value) {
                onChange(opt.value);
              }
            }}
            onKeyDown={(event) => handleKeyDown(event, index)}
          >
            <span>{opt.label}</span>
            {showCount && (
              <span className="af-seg-count">{formatSegmentCount(opt.count)}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}
