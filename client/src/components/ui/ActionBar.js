import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import Button from './Button';
import OverflowMenu from './OverflowMenu';
import { VERB_BUSY, FRAMEWORK_ACTIONS } from '../../data/toolNames';

export { VERB_BUSY, FRAMEWORK_ACTIONS };

/**
 * Derive busy label for a primary/step button from the closed verb vocabulary (BUILD-SPEC 2.8.1).
 */
export function busyLabelFor(label) {
  if (!label) return 'Scanning\u2026';
  const trimmed = String(label).trim();
  if (FRAMEWORK_ACTIONS[trimmed]) return FRAMEWORK_ACTIONS[trimmed];
  const firstWord = trimmed.split(/\s+/)[0];
  if (VERB_BUSY[firstWord]) return VERB_BUSY[firstWord];
  if (FRAMEWORK_ACTIONS[firstWord]) return FRAMEWORK_ACTIONS[firstWord];
  return 'Working\u2026';
}

const FOLD_PRIORITY = ['configure', 'history', 'view-2', 'view-1'];

/**
 * Pure fold planner for ActionBar (BUILD-SPEC 2.8.1, R21, D3).
 * Folds Configure first, then History, then named views from last to second (view-2, view-1).
 * Primary and the first view (view-0) never fold.
 */
export function planActionBarFold({
  available,
  widths = {},
  gap = 8,
  moreWidth = 40,
  hasMore = false,
  reservedWidth = 0,
}) {
  const presentKeys = Object.keys(widths).filter(
    (k) => typeof widths[k] === 'number' && widths[k] > 0
  );
  if (!Number.isFinite(available) || available <= 0 || presentKeys.length === 0) {
    return { shown: presentKeys, folded: [], wrapped: false };
  }

  const shown = [...presentKeys];
  const foldedSet = new Set();

  const totalFor = (keys, needMore) => {
    const count = keys.length + (needMore ? 1 : 0);
    let sum = reservedWidth;
    for (const k of keys) sum += widths[k] || 0;
    if (needMore) sum += moreWidth;
    if (count > 1) sum += gap * (count - 1);
    return sum;
  };

  for (const candidate of FOLD_PRIORITY) {
    const needMore = hasMore || foldedSet.size > 0;
    if (totalFor(shown, needMore) <= available) break;
    const idx = shown.indexOf(candidate);
    if (idx !== -1) {
      shown.splice(idx, 1);
      foldedSet.add(candidate);
    }
  }

  // Folded slots keep bar order at the top of the menu (2.8.1, 2.8.2)
  const folded = presentKeys.filter((k) => foldedSet.has(k));
  const finalNeedMore = hasMore || folded.length > 0;
  const wrapped = totalFor(shown, finalNeedMore) > available;

  return { shown, folded, wrapped };
}

/**
 * Decision-1 card ActionBar:
 * [primary] [views[0..2]] [History] [Configure] [More] [cancelLink] [meta (right)]
 */
export default function ActionBar({
  actions = {},
  name = '',
  meta = null,
  size = 'default',
  className = '',
}) {
  const barRef = useRef(null);
  const measureRef = useRef(null);
  const [hasLayoutWidth, setHasLayoutWidth] = useState(false);
  const [foldState, setFoldState] = useState({ shown: null, folded: [], wrapped: false });

  const btnSize = size === 'small' ? 'sm' : 'md';
  const views = useMemo(
    () => (Array.isArray(actions.views) ? actions.views.filter(Boolean) : []),
    [actions.views]
  );
  const callerMore = useMemo(
    () => (Array.isArray(actions.more) ? actions.more.filter(Boolean) : []),
    [actions.more]
  );
  const fixedMore = useMemo(
    () => (Array.isArray(actions.fixedMore) ? actions.fixedMore.filter(Boolean) : []),
    [actions.fixedMore]
  );

  // Development caps (BUILD-SPEC 2.8.1, 2.8.2)
  if (typeof process !== 'undefined' && process.env?.NODE_ENV !== 'production') {
    if (views.length > 3) {
      console.warn(`ActionBar(${name}): views has ${views.length} items (max 3).`);
    }
    if (callerMore.length > 3) {
      console.warn(`ActionBar(${name}): more has ${callerMore.length} items (max 3).`);
    }
  }

  const slots = useMemo(() => {
    const list = [];
    if (actions.primary) {
      const label = actions.primary.label || 'Scan';
      list.push({
        key: 'primary',
        tier: 'primary',
        label,
        busy: Boolean(actions.primary.busy),
        busyLabel: actions.primary.busyLabel || busyLabelFor(label),
        disabled: Boolean(actions.primary.disabled),
        title: actions.primary.title,
        onClick: actions.primary.onClick,
      });
    }
    views.slice(0, 3).forEach((v, i) => {
      list.push({
        key: `view-${i}`,
        tier: 'secondary',
        label: v.label,
        disabled: Boolean(v.disabled),
        title: v.title,
        onClick: v.onClick,
      });
    });
    if (actions.history) {
      list.push({
        key: 'history',
        tier: 'secondary',
        label: 'History',
        disabled: Boolean(actions.history.disabled),
        title: actions.history.title,
        onClick: actions.history.onClick,
      });
    }
    if (actions.configure) {
      list.push({
        key: 'configure',
        tier: 'secondary',
        label: 'Configure',
        disabled: Boolean(actions.configure.disabled),
        title: actions.configure.title,
        onClick: actions.configure.onClick,
      });
    }
    return list;
  }, [actions.primary, views, actions.history, actions.configure]);

  const hasIntrinsicMore = callerMore.length > 0 || fixedMore.length > 0;

  // Measure and plan folding via ResizeObserver when real layout widths exist
  useLayoutEffect(() => {
    if (typeof ResizeObserver === 'undefined') return undefined;
    const barEl = barRef.current;
    if (!barEl) return undefined;

    const recompute = () => {
      const available = barEl.clientWidth;
      if (!available) return;
      if (!hasLayoutWidth) {
        setHasLayoutWidth(true);
        return;
      }
      const measEl = measureRef.current;
      if (!measEl) return;
      const widths = {};
      measEl.querySelectorAll('[data-slot-key]').forEach((el) => {
        const k = el.getAttribute('data-slot-key');
        if (k) widths[k] = el.offsetWidth;
      });
      const moreMeasure = measEl.querySelector('[data-measure-more]');
      const moreWidth = moreMeasure ? moreMeasure.offsetWidth || 40 : 40;
      const cancelMeasure = measEl.querySelector('[data-measure-cancel]');
      const metaMeasure = measEl.querySelector('[data-measure-meta]');
      const reservedWidth =
        (cancelMeasure ? cancelMeasure.offsetWidth + 8 : 0) +
        (metaMeasure ? metaMeasure.offsetWidth + 8 : 0);

      const next = planActionBarFold({
        available,
        widths,
        gap: 8,
        moreWidth,
        hasMore: hasIntrinsicMore,
        reservedWidth,
      });
      setFoldState((prev) => {
        if (
          prev.wrapped === next.wrapped &&
          prev.folded.length === next.folded.length &&
          prev.folded.every((k, i) => k === next.folded[i]) &&
          prev.shown &&
          prev.shown.length === next.shown.length &&
          prev.shown.every((k, i) => k === next.shown[i])
        ) {
          return prev;
        }
        return next;
      });
    };

    recompute();
    const ro = new ResizeObserver(recompute);
    ro.observe(barEl);
    return () => ro.disconnect();
  }, [slots, hasIntrinsicMore, actions.cancelLink, meta, hasLayoutWidth]);

  // Reset fold state cleanly if ResizeObserver is unavailable (e.g., jsdom)
  useEffect(() => {
    if (typeof ResizeObserver === 'undefined') {
      setFoldState({ shown: null, folded: [], wrapped: false });
    }
  }, [slots]);

  const foldedSet = useMemo(() => new Set(foldState.folded), [foldState.folded]);
  const visibleSlots = useMemo(
    () => slots.filter((s) => !foldedSet.has(s.key)),
    [slots, foldedSet]
  );

  const foldedMenuItems = useMemo(
    () =>
      slots
        .filter((s) => foldedSet.has(s.key))
        .map((s) => ({
          id: `folded-${s.key}`,
          group: 'folded',
          label: s.label,
          disabled: s.disabled,
          onClick: s.onClick,
        })),
    [slots, foldedSet]
  );

  const allMenuItems = useMemo(() => {
    const normalizedCaller = callerMore.map((item) => ({
      ...item,
      group: item.group || 'views',
    }));
    const normalizedFixed = fixedMore.map((item) => ({
      ...item,
      group: 'fixed',
    }));
    return [...foldedMenuItems, ...normalizedCaller, ...normalizedFixed];
  }, [foldedMenuItems, callerMore, fixedMore]);

  const showMore = allMenuItems.length > 0;

  if (visibleSlots.length === 0 && !showMore && !actions.cancelLink && !meta) {
    return null;
  }

  const canMeasure = hasLayoutWidth && typeof ResizeObserver !== 'undefined';

  return (
    <div
      ref={barRef}
      className={`af-actions${foldState.wrapped ? ' is-wrap' : ''} ${className}`.trim()}
    >
      {/* Hidden measuring row for exact slot widths when ResizeObserver is available */}
      {canMeasure && (
        <div ref={measureRef} className="af-actions-measure" aria-hidden="true">
          {slots.map((s) => (
            <Button
              key={s.key}
              data-slot-key={s.key}
              tier={s.tier}
              size={btnSize}
              busy={s.busy}
              busyLabel={s.busyLabel}
              tabIndex={-1}
            >
              {s.label}
            </Button>
          ))}
          <span data-measure-more="">
            <Button tier="icon" size={btnSize} icon="bi-three-dots-vertical" tabIndex={-1} aria-label="More" />
          </span>
          {actions.cancelLink && (
            <span data-measure-cancel="">
              <Button tier="link" size="sm" tabIndex={-1}>
                {actions.cancelLink.label}
              </Button>
            </span>
          )}
          {meta && <span data-measure-meta="">{meta}</span>}
        </div>
      )}

      {visibleSlots.map((s) => (
        <Button
          key={s.key}
          data-slot={s.key}
          tier={s.tier}
          size={btnSize}
          busy={s.busy}
          busyLabel={s.busyLabel}
          disabled={s.disabled}
          title={s.title}
          onClick={s.onClick}
        >
          {s.label}
        </Button>
      ))}

      {showMore && (
        <OverflowMenu
          items={allMenuItems}
          size={btnSize}
          label={name ? `More actions for ${name}` : 'More actions'}
          className="af-actions-more"
          data-slot="more"
        />
      )}

      {actions.cancelLink && (
        <Button
          data-slot="cancel-link"
          tier="link"
          size="sm"
          disabled={Boolean(actions.cancelLink.disabled)}
          title={actions.cancelLink.title}
          onClick={actions.cancelLink.onClick}
        >
          {actions.cancelLink.label}
        </Button>
      )}

      {meta && <span className="af-actions-meta">{meta}</span>}
    </div>
  );
}
