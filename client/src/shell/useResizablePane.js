import { useCallback, useEffect, useRef, useState } from 'react';

const RESIZING_CLASS = 'af-resizing-col';

function clamp(value, min, max) {
  if (max <= min) return min;
  return Math.min(max, Math.max(min, value));
}

function readStoredWidth(storageKey, fallback, min, max) {
  if (!storageKey || typeof window === 'undefined') return clamp(fallback, min, max);
  try {
    const raw = window.localStorage.getItem(storageKey);
    if (raw === null || raw === '') return clamp(fallback, min, max);
    const parsed = Number(raw);
    if (!Number.isFinite(parsed)) return clamp(fallback, min, max);
    return clamp(Math.round(parsed), min, max);
  } catch {
    return clamp(fallback, min, max);
  }
}

function writeStoredWidth(storageKey, width) {
  if (!storageKey || typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(storageKey, String(Math.round(width)));
  } catch {
    // ignore storage quota or privacy-mode errors
  }
}

function clearStoredWidth(storageKey) {
  if (!storageKey || typeof window === 'undefined') return;
  try {
    window.localStorage.removeItem(storageKey);
  } catch {
    // ignore storage errors
  }
}

/**
 * Manages a bounded, persistent resizable sidebar width with pointer capture,
 * viewport-aware clamping, keyboard stepping, and double-click / Enter reset.
 */
export function useResizablePane({
  storageKey,
  defaultWidth,
  minWidth,
  maxWidth,
  side = 'left',
  getDynamicMax = null,
  containerRef = null,
}) {
  const [preferredWidth, setPreferredWidth] = useState(() =>
    readStoredWidth(storageKey, defaultWidth, minWidth, maxWidth)
  );
  const [viewportTick, setViewportTick] = useState(0);
  const [isDragging, setIsDragging] = useState(false);

  const dragRef = useRef(null);
  const getDynamicMaxRef = useRef(getDynamicMax);
  getDynamicMaxRef.current = getDynamicMax;

  useEffect(() => {
    if (typeof window === 'undefined') return undefined;
    const onResize = () => setViewportTick((n) => n + 1);
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, []);

  // A container can also change without a window resize, for example when the
  // help panel opens beside it.
  useEffect(() => {
    const el = containerRef?.current;
    if (!el || typeof ResizeObserver === 'undefined') return undefined;
    const observer = new ResizeObserver(() => setViewportTick((n) => n + 1));
    observer.observe(el);
    return () => observer.disconnect();
  }, [containerRef]);

  void viewportTick;
  const rawDynamicMax =
    typeof getDynamicMaxRef.current === 'function' ? getDynamicMaxRef.current() : maxWidth;
  const effectiveMax = Number.isFinite(rawDynamicMax)
    ? Math.max(minWidth, Math.min(maxWidth, Math.floor(rawDynamicMax)))
    : maxWidth;

  const width = clamp(preferredWidth, minWidth, effectiveMax);
  const widthRef = useRef(width);
  widthRef.current = width;
  const effectiveMaxRef = useRef(effectiveMax);
  effectiveMaxRef.current = effectiveMax;

  const setResizingClass = useCallback((active) => {
    if (typeof document === 'undefined' || !document.documentElement) return;
    document.documentElement.classList.toggle(RESIZING_CLASS, active);
  }, []);

  useEffect(() => {
    return () => {
      dragRef.current = null;
      setResizingClass(false);
    };
  }, [setResizingClass]);

  const commitWidth = useCallback(
    (next) => {
      const clamped = clamp(Math.round(next), minWidth, effectiveMaxRef.current);
      widthRef.current = clamped;
      setPreferredWidth(clamped);
      writeStoredWidth(storageKey, clamped);
      return clamped;
    },
    [minWidth, storageKey]
  );

  const reset = useCallback(() => {
    const clampedDefault = clamp(defaultWidth, minWidth, effectiveMaxRef.current);
    widthRef.current = clampedDefault;
    setPreferredWidth(defaultWidth);
    clearStoredWidth(storageKey);
  }, [defaultWidth, minWidth, storageKey]);

  const stepBy = useCallback(
    (deltaPx) => {
      commitWidth(widthRef.current + deltaPx);
    },
    [commitWidth]
  );

  const setToMin = useCallback(() => {
    commitWidth(minWidth);
  }, [commitWidth, minWidth]);

  const setToMax = useCallback(() => {
    commitWidth(effectiveMaxRef.current);
  }, [commitWidth]);

  const onPointerDown = useCallback(
    (e) => {
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      e.preventDefault();
      if (typeof e.currentTarget?.setPointerCapture === 'function') {
        try {
          e.currentTarget.setPointerCapture(e.pointerId);
        } catch {
          // ignore if synthetic event pointerId is not active
        }
      }
      dragRef.current = {
        pointerId: e.pointerId,
        startX: e.clientX,
        startWidth: widthRef.current,
        latestWidth: widthRef.current,
        moved: false,
      };
      setIsDragging(true);
      setResizingClass(true);
    },
    [setResizingClass]
  );

  const onPointerMove = useCallback(
    (e) => {
      const drag = dragRef.current;
      if (!drag || e.pointerId !== drag.pointerId) return;
      const rawDelta = e.clientX - drag.startX;
      const signedDelta = side === 'left' ? rawDelta : -rawDelta;
      const next = clamp(Math.round(drag.startWidth + signedDelta), minWidth, effectiveMaxRef.current);
      if (next !== drag.latestWidth) {
        drag.latestWidth = next;
        drag.moved = true;
        widthRef.current = next;
        setPreferredWidth(next);
      }
    },
    [minWidth, side]
  );

  const finishDrag = useCallback(
    (e) => {
      const drag = dragRef.current;
      if (!drag) return;
      if (e?.pointerId !== undefined && e.pointerId !== drag.pointerId) return;
      dragRef.current = null;
      if (
        e?.currentTarget &&
        typeof e.currentTarget.hasPointerCapture === 'function' &&
        typeof e.currentTarget.releasePointerCapture === 'function'
      ) {
        try {
          if (e.currentTarget.hasPointerCapture(drag.pointerId)) {
            e.currentTarget.releasePointerCapture(drag.pointerId);
          }
        } catch {
          // ignore release errors
        }
      }
      setIsDragging(false);
      setResizingClass(false);
      // A plain click must not replace a wider saved width with the one that
      // happens to fit right now.
      if (drag.moved) writeStoredWidth(storageKey, drag.latestWidth);
    },
    [setResizingClass, storageKey]
  );

  return {
    width,
    minWidth,
    maxWidth: effectiveMax,
    defaultWidth,
    isDragging,
    reset,
    handleProps: {
      side,
      value: width,
      min: minWidth,
      max: effectiveMax,
      defaultValue: defaultWidth,
      isDragging,
      onPointerDown,
      onPointerMove,
      onPointerUp: finishDrag,
      onPointerCancel: finishDrag,
      onLostPointerCapture: finishDrag,
      onDoubleClick: reset,
      onStep: stepBy,
      onMin: setToMin,
      onMax: setToMax,
      onReset: reset,
    },
  };
}
