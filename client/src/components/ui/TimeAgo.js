import React from 'react';
import { useNow } from '../../scan/useNow';
import { parseServerTime, formatRelativeTime, formatExactTime } from '../../utils/formatters';

/**
 * Relative timestamp for cards, run strips, and the Activity drawer (BUILD-SPEC 2.14).
 * Uses the shared minute ticker so multiple instances share one interval.
 */
export default function TimeAgo({ value, empty = '-', className = '' }) {
  const ms = parseServerTime(value);
  const now = useNow('minute', ms !== null);

  if (ms === null) {
    return <span className={className || undefined}>{empty}</span>;
  }

  const iso = new Date(ms).toISOString();
  const title = formatExactTime(ms, { empty });
  // The minute clock is rounded down, so something that just happened can be up to a minute "ahead" of it.
  const text = formatRelativeTime(ms, ms > now && ms - now < 60000 ? ms : now, { empty });

  return (
    <time dateTime={iso} title={title} className={className || undefined}>
      {text}
    </time>
  );
}
