import React, { forwardRef, useCallback, useEffect, useImperativeHandle, useRef, useState } from 'react';
import { VariableSizeList } from 'react-window';

/**
 * VirtualizedList - dynamic-height vertical virtualization (G1.5, BUILD-SPEC 3.1.9).
 *
 * Exposes `scrollToIndex(index, align)` via ref so keyboard navigation in DataTable
 * can keep the active row in view.
 */

const Row = ({ index, style, data }) => {
  const { items, renderItem, setSize } = data;
  const rowRef = useRef(null);

  useEffect(() => {
    const el = rowRef.current;
    if (!el) return undefined;
    const measure = () => {
      const h = el.getBoundingClientRect().height;
      if (h > 0) setSize(index, h);
    };
    measure();
    if (typeof ResizeObserver === 'undefined') return undefined;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  });

  return (
    <div style={style}>
      <div ref={rowRef}>{renderItem(items[index], index)}</div>
    </div>
  );
};

function fallbackViewportHeight(height) {
  if (typeof height === 'number' && Number.isFinite(height) && height > 0) return height;
  if (typeof height === 'string') {
    const px = height.match(/^(\d+(?:\.\d+)?)px$/i);
    if (px) return Math.max(120, Math.round(parseFloat(px[1])));
  }
  return 480;
}

const VirtualizedList = forwardRef(function VirtualizedList(
  {
    items = [],
    renderItem,
    estimatedItemSize = 40,
    overscanCount = 4,
    height = '62vh',
    width = '100%',
    itemKey,
    className,
    style,
  },
  ref
) {
  const listRef = useRef(null);
  const outerRef = useRef(null);
  const sizeMap = useRef({});
  const [measuredHeight, setMeasuredHeight] = useState(0);

  useImperativeHandle(
    ref,
    () => ({
      scrollToIndex(index, align = 'smart') {
        if (listRef.current && typeof listRef.current.scrollToItem === 'function') {
          listRef.current.scrollToItem(index, align);
        }
      },
      resetAfterIndex(index = 0) {
        if (listRef.current && typeof listRef.current.resetAfterIndex === 'function') {
          listRef.current.resetAfterIndex(index);
        }
      },
    }),
    []
  );

  useEffect(() => {
    const el = outerRef.current;
    if (!el) return undefined;
    const update = () => {
      if (el.clientHeight > 0) setMeasuredHeight(el.clientHeight);
    };
    update();
    if (typeof ResizeObserver === 'undefined') return undefined;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const setSize = useCallback((index, size) => {
    const rounded = Math.ceil(size);
    if (rounded > 0 && sizeMap.current[index] !== rounded) {
      sizeMap.current[index] = rounded;
      if (listRef.current) listRef.current.resetAfterIndex(index);
    }
  }, []);

  const getSize = useCallback(
    (index) => sizeMap.current[index] || estimatedItemSize,
    [estimatedItemSize]
  );

  useEffect(() => {
    sizeMap.current = {};
    if (listRef.current) listRef.current.resetAfterIndex(0);
  }, [items]);

  const effectiveHeight = measuredHeight > 0 ? measuredHeight : fallbackViewportHeight(height);
  const itemData = { items, renderItem, setSize };

  return (
    <div ref={outerRef} className={className} style={{ height, width, ...style }}>
      {effectiveHeight > 0 && items.length > 0 && (
        <VariableSizeList
          ref={listRef}
          height={effectiveHeight}
          width={width}
          itemCount={items.length}
          itemSize={getSize}
          estimatedItemSize={estimatedItemSize}
          overscanCount={overscanCount}
          itemData={itemData}
          itemKey={itemKey ? (index, data) => itemKey(data.items[index], index) : undefined}
        >
          {Row}
        </VariableSizeList>
      )}
    </div>
  );
});

export default VirtualizedList;
